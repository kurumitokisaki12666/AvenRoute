use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Endpoint, RecvStream, SendStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

use crate::dns::DnsResolver;
use crate::outbound::tls::{BoxStream, build_rustls_client_config};
use crate::route::Target;

#[allow(dead_code)]
type Blake2b256 = Blake2b<U32>;

pub struct PooledHy2 {
    conn: quinn::Connection,
    _ctrl_send: SendStream,
    _endpoint: Endpoint,
}

#[derive(Default)]
pub(crate) struct Pool(Mutex<HashMap<[u8;32], Arc<Slot>>>);
type Slot = tokio::sync::Mutex<Option<Arc<PooledHy2>>>;
impl Drop for PooledHy2 {
    fn drop(&mut self) { self.conn.close(0u32.into(), b""); }
}
impl Pool {
    fn slot(&self, key: [u8;32]) -> Arc<Slot> {
        let mut map = self.0.lock().unwrap_or_else(|e|e.into_inner());
        if let Some(slot) = map.get(&key) { return slot.clone(); }
        map.retain(|_, slot| Arc::strong_count(slot)>1 || slot.try_lock().map_or(true,|v|v.is_some()));
        let slot = Arc::new(Slot::new(None));
        if map.len()<16 { map.insert(key,slot.clone()); }
        slot
    }
}
// One reaper per established transport. Keep no strong reference while asleep.
fn reap_idle(slot: &Arc<Slot>, entry:&Arc<PooledHy2>) {
    let slot=Arc::downgrade(slot);
    let entry=Arc::downgrade(entry);
    tokio::spawn(async move {
        let mut idle=0;
        loop {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            let Some(slot)=slot.upgrade() else {return};
            let mut guard=slot.lock().await;
            let Some(current)=guard.as_ref() else {return};
            if !entry.ptr_eq(&Arc::downgrade(current)){return}
            if Arc::strong_count(current)>1 {idle=0} else {idle+=1}
            if idle>=15 || current.conn.close_reason().is_some() {
                *guard=None;
                return
            }
        }
    });
}

pub(super) fn tun_active()->bool{
    #[cfg(windows)]
    {crate::egress::active()}
    #[cfg(not(windows))]
    {false}
}

/// Pure-Rust Hysteria2 Salamander obfuscation (8-byte salt + BLAKE2b-256 keystream XOR).
#[allow(dead_code)]
pub fn salamander_obfuscate(password: &[u8], salt: &[u8; 8], payload: &[u8]) -> Vec<u8> {
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    let key: [u8; 32] = hasher.finalize().into();

    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(salt);
    for (i, &b) in payload.iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    out
}

#[allow(dead_code)]
pub fn salamander_deobfuscate(password: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() < 8 {
        return None;
    }
    let salt = &packet[..8];
    let mut hasher = Blake2b256::new();
    hasher.update(password);
    hasher.update(salt);
    let key: [u8; 32] = hasher.finalize().into();

    let mut out = Vec::with_capacity(packet.len() - 8);
    for (i, &b) in packet[8..].iter().enumerate() {
        out.push(b ^ key[i % 32]);
    }
    Some(out)
}

pub struct QuicBiStream {
    pub send: SendStream,
    pub recv: RecvStream,
    // Keep HTTP/3 control stream alive (dropping it sends FIN -> H3_CLOSED_CRITICAL_STREAM!)
    pub _ctrl_send: Option<SendStream>,
    // Keep endpoint & connection alive for the lifetime of the stream
    pub _conn: quinn::Connection,
    pub _endpoint: Endpoint,
    pub _pooled: Option<Arc<PooledHy2>>,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.send)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.send)
            .poll_shutdown(cx)
            .map_err(io::Error::other)
    }
}

pub async fn dial_quic(
    server: &str,
    port: u16,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    dns: &DnsResolver,
) -> io::Result<(Endpoint, quinn::Connection)> {
    dial_transport(server,port,sni,skip_cert_verify,alpn,dns,None).await
}
pub(super) async fn dial_transport(
    server: &str,
    port: u16,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    dns: &DnsResolver,
    obfs: Option<&str>,
) -> io::Result<(Endpoint, quinn::Connection)> {
    let addrs = dns.resolve(server, port).await?;
    let remote = *addrs.first().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::NotFound,
            "no resolved address for QUIC server",
        )
    })?;

    let tls_cfg = build_rustls_client_config(skip_cert_verify, alpn);
    let quic_crypto = QuicClientConfig::try_from(tls_cfg).map_err(|e| {
        io::Error::new(io::ErrorKind::InvalidInput, format!("QUIC TLS config: {e}"))
    })?;
    let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.keep_alive_interval(Some(std::time::Duration::from_secs(15)));
    if let Ok(idle) = std::time::Duration::from_secs(60).try_into() {
        transport.max_idle_timeout(Some(idle));
    }
    let unit = 256 * 1024;
    transport.receive_window(quinn::VarInt::from_u32(16 * unit));
    transport.stream_receive_window(quinn::VarInt::from_u32(8 * unit));
    transport.send_window(u64::from(16 * unit));
    transport.datagram_receive_buffer_size(Some(4 * unit as usize));
    transport.datagram_send_buffer_size(4 * unit as usize);
    transport.initial_mtu(1200);
    transport.mtu_discovery_config(obfs.is_none().then(quinn::MtuDiscoveryConfig::default));
    client_cfg.transport_config(Arc::new(transport));

    let bind_addr = if remote.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let mut endpoint = crate::egress::quic(bind_addr.parse().unwrap(),remote,obfs)?;
    endpoint.set_default_client_config(client_cfg);

    let server_name = sni.unwrap_or(server);
    let conn = endpoint
        .connect(remote, server_name)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("QUIC connect error: {e}"),
            )
        })?
        .await
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("QUIC handshake failed: {e}"),
            )
        })?;

    Ok((endpoint, conn))
}

pub fn pick_hy2_port(port: u16, ports: Option<&str>) -> u16 {
    let Some(raw)=ports else{return if port==0 {443}else{port}};
    let parts:Vec<_>=raw.split(',').filter_map(port_range).collect();
    if parts.is_empty(){return port}
    use rand::Rng;
    let mut rng=rand::thread_rng();
    let (lo,hi)=parts[rng.gen_range(0..parts.len())];
    rng.gen_range(lo..=hi)
}

fn port_range(s:&str)->Option<(u16,u16)>{
    let (a,b)=s.split_once(['-',':']).unwrap_or((s,s));
    let a=a.trim().parse::<u16>().ok()?;
    let b=b.trim().parse::<u16>().ok()?;
    (a>0 && b>=a).then_some((a,b))
}

pub(crate) fn validate(cfg:&crate::config::ProxyConfig)->io::Result<()>{
    if cfg.ports.as_deref().is_some_and(|s|s.len()>4096 || s.split(',').any(|x|port_range(x).is_none())){
        return Err(io::Error::other("invalid hysteria2 ports range"));
    }
    match (cfg.obfs.as_deref(),cfg.obfs_password.as_deref()){
        (None,None)=>Ok(()),
        (Some("salamander"),Some(k)) if !k.is_empty()=>Ok(()),
        _=>Err(io::Error::other("invalid hysteria2 obfs or missing obfs-password")),
    }
}

#[expect(clippy::too_many_arguments, reason="Keep the established protocol adapter signature")]
pub async fn connect_hysteria2(
    server: &str,
    port: u16,
    ports: Option<&str>,
    obfs: Option<&str>,
    password: &str,
    sni: Option<&str>,
    skip_cert_verify: bool,
    alpn: &[String],
    target: &Target,
    dns: &DnsResolver,
) -> io::Result<BoxStream> {
    // Scope reuse to the current resolver, route and authenticated transport.
    let mut hash=Blake2b256::new();
    for field in [server,sni.unwrap_or(server),password,obfs.unwrap_or("")].into_iter().chain(alpn.iter().map(String::as_str)){
        hash.update(field.len().to_be_bytes());
        hash.update(field.as_bytes());
    }
    if let Some(ranges)=ports {
        let mut ranges:Vec<_>=ranges.split(',').filter_map(port_range).collect();
        ranges.sort_unstable();
        ranges.dedup();
        for (lo,hi) in ranges { hash.update(lo.to_be_bytes());hash.update(hi.to_be_bytes()); }
    } else { hash.update(port.to_be_bytes()); }
    hash.update([skip_cert_verify as u8,tun_active() as u8]);
    let pool_key:[u8;32]=hash.finalize().into();
    let slot=dns.hy2_tcp.slot(pool_key);
    let mut retried=false;
    let (pooled,send,mut recv,status)=loop {
    let mut guard=slot.lock().await;
    let reused=guard.as_ref().is_some_and(|e| e.conn.close_reason().is_none());
    let pooled = if let Some(entry) = guard.as_ref().filter(|e| e.conn.close_reason().is_none()) {
        entry.clone()
    } else {
        let actual_port = pick_hy2_port(port, ports);
        let effective_alpn = if alpn.is_empty() {
            vec!["h3".to_owned()]
        } else {
            alpn.to_vec()
        };
        let (endpoint, conn) = dial_transport(
            server,
            actual_port,
            sni,
            skip_cert_verify,
            &effective_alpn,
            dns,
            obfs,
        )
        .await?;

        // 1. Open HTTP/3 control stream (type 0x00) + empty SETTINGS frame (0x04, 0x00)
        // MUST stay open for the entire connection lifetime (RFC 9114 Section 6.2.1)
        let mut ctrl_send = conn.open_uni().await.map_err(|e| {
            io::Error::other(format!("Hysteria2 ctrl stream: {e}"))
        })?;
        ctrl_send.write_all(&[0x00, 0x04, 0x00]).await?;

        // 2. Send Hysteria2 HTTP/3 POST /auth request with QPACK literal headers
        let (mut auth_send, mut auth_recv) = conn.open_bi().await.map_err(|e| {
            io::Error::other(format!("Hysteria2 auth stream: {e}"))
        })?;

        let headers_frame = build_h3_auth_frame(password);
        auth_send.write_all(&headers_frame).await?;
        auth_send.finish().map_err(|e| {
            io::Error::other(format!("Hysteria2 auth finish: {e}"))
        })?;

        read_auth_status(&mut auth_recv).await?;

        let entry = Arc::new(PooledHy2 {
            conn,
            _ctrl_send: ctrl_send,
            _endpoint: endpoint,
        });
        *guard=Some(entry.clone());
        reap_idle(&slot,&entry);
        entry
    };
    drop(guard);
    // 3. Open TCP request bidirectional stream on pooled QUIC connection
    let start=async {
        let (mut send,mut recv)=pooled.conn.open_bi().await.map_err(io::Error::other)?;
    let authority = target.authority();
    let mut req = Vec::with_capacity(32 + authority.len());
    encode_quic_varint(0x401, &mut req);
    encode_quic_varint(authority.len() as u64, &mut req);
    req.extend_from_slice(authority.as_bytes());
    encode_quic_varint(0, &mut req); // 0-byte padding
    send.write_all(&req).await?;

    // 4. Read TCP response header: status(1) + msg_len(varint) + msg + pad_len(varint) + pad
    let status = recv.read_u8().await?;
        Ok::<_,io::Error>((send,recv,status))
    };
    // No caller bytes have been sent. Never replay after a server status.
    let result=if reused && !retried {
        // open_bi may succeed locally after a silent server restart. Distinguish
        // a dead transport from a live peer waiting on a slow destination.
        let before=pooled.conn.stats().udp_rx.datagrams;
        let budget=(pooled.conn.rtt()*8).clamp(std::time::Duration::from_secs(2),std::time::Duration::from_secs(8));
        tokio::pin!(start);
        match tokio::time::timeout(budget,&mut start).await {
            Ok(out)=>out,
            Err(_) if pooled.conn.stats().udp_rx.datagrams!=before=>start.await,
            Err(_)=>Err(io::Error::new(io::ErrorKind::TimedOut,"idle Hy2 peer stopped responding")),
        }
    } else {start.await};
    match result {
        Ok((send,recv,status))=>break (pooled,send,recv,status),
        Err(e)=>{
            let mut guard=slot.lock().await;
            if guard.as_ref().is_some_and(|current|Arc::ptr_eq(current,&pooled)){*guard=None;}
            if !reused || retried {return Err(e)}
            retried=true;
        }
    }
    };
    let msg_len = read_quic_varint(&mut recv).await? as usize;
    let mut msg = vec![0u8; msg_len.min(1024)];
    if msg_len > 0 {
        recv.read_exact(&mut msg)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
    }
    let pad_len = read_quic_varint(&mut recv).await? as usize;
    if pad_len > 0 {
        let mut pad = vec![0u8; pad_len.min(4096)];
        recv.read_exact(&mut pad)
            .await
            .map_err(|e| io::Error::new(io::ErrorKind::UnexpectedEof, e))?;
    }
    if status != 0 {
        let reason = String::from_utf8_lossy(&msg);
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("Hysteria2 TCP request failed (status {status}): {reason}"),
        ));
    }

    Ok(Box::new(QuicBiStream {
        send,
        recv,
        _ctrl_send: None,
        _conn: pooled.conn.clone(),
        _endpoint: pooled._endpoint.clone(),
        _pooled: Some(pooled),
    }))
}

pub(super) async fn read_auth_status(reader: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
    const MAX_RESPONSE: u64 = 4096;
    let mut reader = reader.take(MAX_RESPONSE);
    loop {
        let kind = read_quic_varint(&mut reader).await?;
        let len = read_quic_varint(&mut reader).await?;
        if len > reader.limit() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Hysteria2 authentication headers exceed size limit",
            ));
        }
        let mut payload = vec![0; len as usize];
        reader.read_exact(&mut payload).await?;
        if kind == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "HTTP/3 DATA before authentication headers",
            ));
        }
        if kind != 1 {
            continue;
        }
        let headers = qpack::decode_stateless(&mut payload.as_slice(), 8192).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria2 authentication headers",
            )
        })?;
        let mut statuses = headers
            .fields
            .iter()
            .filter(|h| h.name.as_ref() == b":status");
        let status = statuses
            .next()
            .map(|h| h.value.as_ref())
            .unwrap_or_default();
        if statuses.next().is_some() || status.len() != 3 || !status.iter().all(u8::is_ascii_digit)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid Hysteria2 authentication status",
            ));
        }
        match status[0] {
            b'1' => continue,
            _ if status == b"233" => return Ok(()),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Hysteria2 authentication rejected (expected HTTP/3 status 233)",
                ));
            }
        }
    }
}

pub(super) fn build_h3_auth_frame(password: &str) -> Vec<u8> {
    // QPACK encoded field section (Required Insert Count=0, Delta Base=0)
    let mut qpack = vec![0x00, 0x00];
    // Static indexed :method = POST (index 20 -> 0xC0 | 20 = 0xD4)
    qpack.push(0xC0 | 20);
    // Static indexed :scheme = https (index 23 -> 0xC0 | 23 = 0xD7)
    qpack.push(0xC0 | 23);
    // Literal :authority = hysteria (static name index 0 -> 0x50 | 0)
    encode_qpack_literal_with_name_ref(&mut qpack, 0, b"hysteria");
    // Literal :path = /auth (static name index 1 -> 0x50 | 1)
    encode_qpack_literal_with_name_ref(&mut qpack, 1, b"/auth");
    // Literal headers without name reference
    encode_qpack_literal(&mut qpack, b"hysteria-auth", password.as_bytes());
    encode_qpack_literal(&mut qpack, b"hysteria-cc-rx", b"0");
    encode_qpack_literal(&mut qpack, b"hysteria-padding", b"avenroute002");

    // HTTP/3 HEADERS frame: type=0x01 + varint(len) + qpack
    let mut frame = Vec::with_capacity(8 + qpack.len());
    encode_quic_varint(0x01, &mut frame);
    encode_quic_varint(qpack.len() as u64, &mut frame);
    frame.extend_from_slice(&qpack);
    frame
}

fn encode_qpack_literal_with_name_ref(out: &mut Vec<u8>, static_idx: u8, value: &[u8]) {
    // 01 N=0 T=1 (static) + 4-bit prefix index
    out.push(0x50 | (static_idx & 0x0F));
    encode_qpack_str(out, value);
}

fn encode_qpack_literal(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    // 001 N=0 H=0 + 3-bit prefix name length
    encode_qpack_prefixed_int(out, 0x20, 3, name.len());
    out.extend_from_slice(name);
    encode_qpack_str(out, value);
}

fn encode_qpack_str(out: &mut Vec<u8>, val: &[u8]) {
    // H=0 (plain ASCII) + 7-bit prefix length
    encode_qpack_prefixed_int(out, 0x00, 7, val.len());
    out.extend_from_slice(val);
}

fn encode_qpack_prefixed_int(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(first_mask | (val as u8));
    } else {
        out.push(first_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val as u8) & 0x7F) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

pub fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let b = (val as u16 | 0x4000).to_be_bytes();
        out.extend_from_slice(&b);
    } else if val < 1_073_741_824 {
        let b = (val as u32 | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    } else {
        let b = (val | 0xC000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&b);
    }
}

async fn read_quic_varint(recv: &mut (impl AsyncRead + Unpin)) -> io::Result<u64> {
    let first = recv.read_u8().await?;
    let tag = first >> 6;
    let mut val = u64::from(first & 0x3F);
    let extra = match tag {
        0 => 0,
        1 => 1,
        2 => 3,
        _ => 7,
    };
    for _ in 0..extra {
        val = (val << 8) | u64::from(recv.read_u8().await?);
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn auth_completes_when_final_headers_arrive_without_fin() {
        use tokio::io::AsyncWriteExt;
        let (mut sender, mut receiver) = tokio::io::duplex(128);
        sender
            .write_all(&[1, 8, 0, 0, 0x5f, 9, 3, b'2', b'3', b'3'])
            .await
            .unwrap();
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(150),
            read_auth_status(&mut receiver),
        )
        .await;
        assert!(
            matches!(result, Ok(Ok(()))),
            "authentication waited for stream closure: {result:?}"
        );
        drop(sender);
    }

    #[tokio::test]
    async fn h3_auth_accepts_huffman_encoded_status_233() {
        // QPACK literal value with static name reference 24 (:status).
        let bits = u32::from_str_radix("000100110010110011111111", 2).unwrap();
        let status = bits.to_be_bytes();
        let response = [1, 8, 0, 0, 0x5f, 9, 0x83, status[1], status[2], status[3]];
        assert!(read_auth_status(&mut response.as_slice()).await.is_ok());
    }

    #[tokio::test]
    async fn auth_rejects_non_233_final_status() {
        let response = [1, 8, 0, 0, 0x5f, 9, 3, b'4', b'0', b'3'];
        let err = read_auth_status(&mut response.as_slice())
            .await
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn quic_varint_and_h3_auth_frame() {
        let mut buf = Vec::new();
        encode_quic_varint(0x401, &mut buf);
        assert_eq!(buf, vec![0x44, 0x01]);

        let frame = build_h3_auth_frame("my-hy2-pass");
        assert_eq!(frame[0], 0x01); // H3 HEADERS frame type
        assert!(frame.windows(11).any(|w| w == b"my-hy2-pass"));

        let obfs = salamander_obfuscate(b"salamander-key", &[1, 2, 3, 4, 5, 6, 7, 8], b"quic-pkt");
        let plain = salamander_deobfuscate(b"salamander-key", &obfs).unwrap();
        assert_eq!(plain, b"quic-pkt");
    }
}

#[test]
fn ports_override_fallback(){
    assert_eq!(pick_hy2_port(443, Some("8443-8443")),8443);
    assert_eq!(pick_hy2_port(7443,None),7443);
    for invalid in ["0","-1","10:2","70000",""]{assert!(port_range(invalid).is_none())}
}

pub(crate) struct Salamander {
    inner:Arc<dyn quinn::AsyncUdpSocket>,
    key:Vec<u8>,
    receive:Mutex<GroBatch>,
}
impl Salamander{
    pub(crate) fn new(inner:Arc<dyn quinn::AsyncUdpSocket>,password:&str)->Self{
        Self{inner,key:password.as_bytes().to_vec(),receive:Mutex::new(GroBatch::new())}
    }
}
impl std::fmt::Debug for Salamander{
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("Salamander")}
}
impl quinn::AsyncUdpSocket for Salamander{
 fn create_io_poller(self:Arc<Self>)->Pin<Box<dyn quinn::UdpPoller>>{
    self.inner.clone().create_io_poller()
 }
 fn local_addr(&self)->io::Result<std::net::SocketAddr>{self.inner.local_addr()}
 fn try_send(&self,t:&quinn::udp::Transmit<'_>)->io::Result<()>{
    let data=salamander_obfuscate(&self.key,&rand::random(),t.contents);
    self.inner.try_send(&quinn::udp::Transmit{contents:&data,segment_size:None,..*t})
 }
 fn poll_recv(&self,cx:&mut Context<'_>,bufs:&mut [std::io::IoSliceMut<'_>],meta:&mut [quinn::udp::RecvMeta])->Poll<io::Result<usize>>{
    let mut batch=self.receive.lock().map_err(|_|io::Error::other("QUIC receive buffer unavailable"))?;
    if batch.offset>=batch.meta.len {
        let mut m=[quinn::udp::RecvMeta::default()];
        let n=std::task::ready!(self.inner.poll_recv(cx,&mut [std::io::IoSliceMut::new(&mut batch.data)],&mut m))?;
        if n==0 {cx.waker().wake_by_ref();return Poll::Pending}
        batch.offset=0;
        batch.meta=m[0];
    }
    let count=batch.drain(&self.key,bufs,meta);
    if count==0{cx.waker().wake_by_ref();Poll::Pending}else{Poll::Ready(Ok(count))}
 }
}

// Keep unread segments in the original allocation, bounded by one GRO batch.
struct GroBatch {
    data: Vec<u8>,
    offset: usize,
    meta: quinn::udp::RecvMeta,
}
impl GroBatch {
    fn new() -> Self {
        Self { data: vec![0;65535],offset:0,meta:Default::default() }
    }
    fn drain(&mut self,key:&[u8],bufs:&mut [std::io::IoSliceMut<'_>],meta:&mut [quinn::udp::RecvMeta])->usize {
        let mut count=0;
        while self.offset<self.meta.len && count<bufs.len().min(meta.len()){
            let end=self.offset.saturating_add(self.meta.stride.max(1)).min(self.meta.len);
            let packet=&self.data[self.offset..end];
            self.offset=end;
            if let Some(plain)=salamander_deobfuscate(key,packet)
                && !plain.is_empty() && plain.len()<=bufs[count].len(){
                bufs[count][..plain.len()].copy_from_slice(&plain);
                meta[count]=self.meta;
                meta[count].len=plain.len();
                meta[count].stride=plain.len();
                count+=1;
            }
        }
        count
    }
}
#[test]
fn gro_pending_segments_survive_single_slot(){
    let mut batch=GroBatch::new();
    for i in 1..=3 {
        let packet=salamander_obfuscate(b"test",&[i;8],&[i;32]);
        batch.meta.stride=packet.len();
        let pos=batch.meta.len;
        batch.data[pos..pos+packet.len()].copy_from_slice(&packet);
        batch.meta.len+=packet.len();
    }
    for i in 1..=3 {
        let mut out=[0;32];
        let mut m=[quinn::udp::RecvMeta::default()];
        assert_eq!(batch.drain(b"test",&mut [std::io::IoSliceMut::new(&mut out)],&mut m),1);
        assert_eq!(out,[i;32]);
        assert_eq!(m[0].stride,32);
    }
    assert_eq!(batch.offset,batch.meta.len);
}
