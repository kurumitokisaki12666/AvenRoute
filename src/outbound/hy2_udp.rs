//! UDP associations share one authenticated connection within one DNS/network policy.
use super::{
    hysteria2,
    udp::{build_hysteria2_udp_datagram, decode_quic_varint_slice},
};
use crate::{config::ProxyConfig, dns::DnsResolver, route::Target};
use std::{
    collections::HashMap,
    io,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout},
};

#[derive(Hash, Eq, PartialEq)]
struct Key(
    String,
    u16,
    Option<String>,
    Option<String>,
    Option<String>,
    bool,
    Vec<String>,
    Option<String>,bool,
);
type Slot = Arc<tokio::sync::Mutex<Weak<Link>>>;
#[derive(Default)]
pub(crate) struct Pool(Mutex<HashMap<Key, Slot>>);

struct Link {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    _control: quinn::SendStream,
    sessions: Mutex<HashMap<u32, mpsc::Sender<Vec<u8>>>>,
}
impl Drop for Link {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}
pub(super) struct Session {
    link: Arc<Link>,
    id: u32,
    serial: u16,
    rx: mpsc::Receiver<Vec<u8>>,
    fragments: Fragments,
}
impl Drop for Session {
    fn drop(&mut self) {
        if let Ok(mut map) = self.link.sessions.lock() {
            map.remove(&self.id);
        }
    }
}

async fn connect(cfg: &ProxyConfig, password: &str, dns: &DnsResolver) -> io::Result<Arc<Link>> {
    let port = hysteria2::pick_hy2_port(cfg.port, cfg.ports.as_deref());
    let defaults = ["h3".to_owned()];
    let alpn = if cfg.alpn.is_empty() {
        &defaults[..]
    } else {
        &cfg.alpn
    };
    let (endpoint, conn) = hysteria2::dial_transport(
        &cfg.server,
        port,
        cfg.sni.as_deref(),
        cfg.skip_cert_verify,
        alpn,
        dns,
        cfg.obfs_password.as_deref(),
    )
    .await?;
    let mut control = conn.open_uni().await.map_err(io::Error::other)?;
    control.write_all(&[0, 4, 0]).await?;
    let (mut tx, mut rx) = conn.open_bi().await.map_err(io::Error::other)?;
    tx.write_all(&hysteria2::build_h3_auth_frame(password))
        .await?;
    tx.finish().map_err(io::Error::other)?;
    hysteria2::read_auth_status(&mut rx).await?;
    let link = Arc::new(Link {
        conn: conn.clone(),
        _endpoint: endpoint,
        _control: control,
        sessions: Mutex::default(),
    });
    let weak = Arc::downgrade(&link);
    tokio::spawn(async move {
        while let Ok(bytes) = conn.read_datagram().await {
            let Some(link) = weak.upgrade() else { break };
            let Some(header) = bytes.first_chunk::<4>() else {
                continue;
            };
            if let Ok(map) = link.sessions.lock()
                && let Some(tx) = map.get(&u32::from_be_bytes(*header))
            {
                let _ = tx.try_send(bytes.to_vec());
            }
        }
        if let Some(link) = weak.upgrade()
            && let Ok(mut map) = link.sessions.lock()
        {
            map.clear();
        }
    });
    Ok(link)
}

impl Session {
    pub(super) async fn open(
        cfg: &ProxyConfig,
        password: &str,
        dns: &DnsResolver,
    ) -> io::Result<Self> {
        let key = Key(
            cfg.server.clone(),
            cfg.port,
            cfg.ports.clone(),
            Some(password.to_owned()),
            cfg.sni.clone(),
            cfg.skip_cert_verify,
            cfg.alpn.clone(),
            cfg.obfs_password.clone(),hysteria2::tun_active(),
        );
        let slot = {
            let mut slots = dns
                .hy2_udp
                .0
                .lock()
                .map_err(|_| io::Error::other("UDP pool unavailable"))?;
            slots.retain(|_, s| {
                Arc::strong_count(s) > 1 || s.try_lock().map_or(true, |l| l.strong_count() > 0)
            });
            if slots.len() >= 64 && !slots.contains_key(&key) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            slots.entry(key).or_default().clone()
        };
        let mut cached = slot.lock().await;
        let link =
            if let Some(existing) = cached.upgrade().filter(|l| l.conn.close_reason().is_none()) {
                existing
            } else {
                let link = timeout(Duration::from_secs(10), connect(cfg, password, dns))
                    .await
                    .map_err(|_| io::ErrorKind::TimedOut)??;
                *cached = Arc::downgrade(&link);
                link
            };
        let (tx, rx) = mpsc::channel(32);
        let mut id = rand::random::<u32>().max(1);
        {
            let mut map = link
                .sessions
                .lock()
                .map_err(|_| io::Error::other("UDP sessions unavailable"))?;
            while map.contains_key(&id) {
                id = id.wrapping_add(1).max(1);
            }
            map.insert(id, tx);
        }
        Ok(Self {
            link,
            id,
            serial: 1,
            rx,
            fragments: Fragments::default(),
        })
    }
    pub(super) fn send(&mut self, target: &Target, data: &[u8]) -> io::Result<()> {
        let max = self
            .link
            .conn
            .max_datagram_size()
            .ok_or(io::ErrorKind::Unsupported)?;
        for packet in packets(self.id, self.serial, target, data, max)? {
            self.link
                .conn
                .send_datagram(packet.into())
                .map_err(io::Error::other)?;
        }
        self.serial = self.serial.wrapping_add(1).max(1);
        Ok(())
    }
    pub(super) async fn recv(&mut self, target: &Target) -> io::Result<Vec<u8>> {
        while let Some(packet) = self.rx.recv().await {
            if let Some(data) = self.fragments.accept(self.id, target, &packet) {
                return Ok(data);
            }
        }
        Err(io::ErrorKind::ConnectionAborted.into())
    }
}

fn packets(
    id: u32,
    seq: u16,
    target: &Target,
    data: &[u8],
    max: usize,
) -> io::Result<Vec<Vec<u8>>> {
    let mut header = build_hysteria2_udp_datagram(id, seq, target, &[]);
    let size = max
        .checked_sub(header.len())
        .filter(|n| *n > 0)
        .ok_or(io::ErrorKind::InvalidInput)?;
    if data.len() > 65507 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    if data.is_empty() {
        return Ok(vec![header]);
    }
    header[7] = data
        .len()
        .div_ceil(size)
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    Ok(data
        .chunks(size)
        .enumerate()
        .map(|(i, chunk)| {
            let mut p = header.clone();
            p[6] = i as u8;
            p.extend_from_slice(chunk);
            p
        })
        .collect())
}
struct Assembly {
    start: Instant,
    address: String,
    parts: Vec<Option<Vec<u8>>>,
    size: usize,
}
#[derive(Default)]
struct Fragments(HashMap<u16, Assembly>);
impl Fragments {
    fn accept(&mut self, id: u32, target: &Target, p: &[u8]) -> Option<Vec<u8>> {
        if p.len() < 9 || p[..4] != id.to_be_bytes() || p[6] >= p[7] {
            return None;
        }
        let (n, width) = decode_quic_varint_slice(&p[8..]).ok()?;
        if n > 512 {
            return None;
        }
        let start = 8 + width;
        let end = start + n as usize;
        let addr = std::str::from_utf8(p.get(start..end)?).ok()?;
        let peer = Target::from_authority(addr).ok()?;
        if peer.port() != target.port()
            || (target.ip().is_some() && peer.ip() != target.ip())
            || (peer.domain_name().is_some() && peer.domain_name() != target.domain_name())
        {
            return None;
        }
        let data = &p[end..];
        if data.len() > 65507 {
            return None;
        }
        if p[7] == 1 {
            return Some(data.to_vec());
        }
        let seq = u16::from_be_bytes([p[4], p[5]]);
        if seq == 0 {
            return None;
        }
        self.0
            .retain(|_, a| a.start.elapsed() < Duration::from_secs(3));
        if self.0.len() >= 4 && !self.0.contains_key(&seq) {
            return None;
        }
        let a = self.0.entry(seq).or_insert_with(|| Assembly {
            start: Instant::now(),
            address: addr.into(),
            parts: vec![None; p[7] as usize],
            size: 0,
        });
        if a.address != addr || a.parts.len() != p[7] as usize || a.size + data.len() > 65507 {
            return None;
        }
        let slot = &mut a.parts[p[6] as usize];
        if slot.is_some() {
            return None;
        }
        *slot = Some(data.to_vec());
        a.size += data.len();
        if a.parts.iter().any(Option::is_none) {
            return None;
        }
        Some(
            self.0
                .remove(&seq)?
                .parts
                .into_iter()
                .flatten()
                .flatten()
                .collect(),
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn isolate_and_reassemble() {
        let t = Target::new("example.invalid", 443).unwrap();
        let data = vec![7; 7400];
        let mut parts = packets(42, 9, &t, &data, 1100).unwrap();
        let mut f = Fragments::default();
        let first = parts.remove(0);
        assert!(f.accept(43, &t, &first).is_none());
        assert!(
            f.accept(42, &Target::new("example.invalid", 80).unwrap(), &first)
                .is_none()
        );
        for part in parts.iter().rev() {
            assert!(part.len() <= 1100);
            assert!(f.accept(42, &t, part).is_none());
            assert!(f.accept(42, &t, part).is_none());
        }
        assert_eq!(f.accept(42, &t, &first), Some(data));
        let mut bad = first;
        bad[7] = 0;
        assert!(f.accept(42, &t, &bad).is_none());
    }
}
