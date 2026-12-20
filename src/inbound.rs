use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::config::AuthCredential;
use crate::route::{Router, Target};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_HEADER_LIMIT: usize = 16384;
const HANDSHAKE_LOOKAHEAD: usize = 2 * 1024;

type Client = BufReader<TcpStream>;

#[derive(Clone, Copy)]
pub enum Inbound {
    Socks5,
    Http,
    Mixed,
    Redir,
}

#[derive(Clone)]
struct ActiveConn {
    _stop: tokio::sync::watch::Sender<u64>,
    id: u64,
    host: String,
    port: u16,
    outbound: String,
    network: &'static str,
    upload: Arc<AtomicU64>,
    download: Arc<AtomicU64>,
    flushed_up: Arc<AtomicU64>,
    flushed_down: Arc<AtomicU64>,
}

#[derive(Default)]
struct PolicyStats {
    upload: u64,
    download: u64,
    peak_up_bps: u64,
    peak_down_bps: u64,
    connections: u64,
    sec_epoch: u64,
    sec_up: u64,
    sec_down: u64,
    hourly_epoch: [u64; 24],
    hourly_bytes: [u64; 24],
}

impl PolicyStats {
    fn record_bytes(&mut self, up: u64, down: u64, now_secs: u64) {
        if up == 0 && down == 0 {
            return;
        }
        self.upload = self.upload.saturating_add(up);
        self.download = self.download.saturating_add(down);

        if self.sec_epoch != now_secs {
            self.sec_epoch = now_secs;
            self.sec_up = up;
            self.sec_down = down;
        } else {
            self.sec_up = self.sec_up.saturating_add(up);
            self.sec_down = self.sec_down.saturating_add(down);
        }
        if self.sec_up > self.peak_up_bps {
            self.peak_up_bps = self.sec_up;
        }
        if self.sec_down > self.peak_down_bps {
            self.peak_down_bps = self.sec_down;
        }

        let hour_epoch = now_secs / 3600;
        let slot = (hour_epoch % 24) as usize;
        if self.hourly_epoch[slot] != hour_epoch {
            self.hourly_epoch[slot] = hour_epoch;
            self.hourly_bytes[slot] = 0;
        }
        self.hourly_bytes[slot] = self.hourly_bytes[slot]
            .saturating_add(up)
            .saturating_add(down);
    }

    fn ordered_hourly(&self, now_hour_epoch: u64) -> [u64; 24] {
        // Returns 24 buckets ending at `now_hour_epoch` (index 23 = current hour, 0 = 23h ago).
        let mut out = [0u64; 24];
        for i in 0..24u64 {
            let target_epoch = now_hour_epoch.saturating_sub(23 - i);
            let slot = (target_epoch % 24) as usize;
            if self.hourly_epoch[slot] == target_epoch {
                out[i as usize] = self.hourly_bytes[slot];
            }
        }
        out
    }
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub struct ConnectionTracker {
    pub rewrite: crate::rewrite::RewriteEngine,
    next_id: AtomicU64,
    started_at_ms: AtomicU64,
    upload_total: AtomicU64,
    download_total: AtomicU64,
    active: RwLock<HashMap<u64, ActiveConn>>,
    policies: RwLock<HashMap<String, PolicyStats>>,
    cancel_tx: tokio::sync::watch::Sender<u64>,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        let (cancel_tx, _) = tokio::sync::watch::channel(0u64);
        Self {
            rewrite: crate::rewrite::RewriteEngine::new(),
            next_id: AtomicU64::new(1),
            started_at_ms: AtomicU64::new(unix_now_ms()),
            upload_total: AtomicU64::new(0),
            download_total: AtomicU64::new(0),
            active: RwLock::new(HashMap::new()),
            policies: RwLock::new(HashMap::new()),
            cancel_tx,
        }
    }

    pub(crate) fn add_traffic(&self, up: u64, down: u64) {
        if up > 0 {
            self.upload_total.fetch_add(up, Ordering::Relaxed);
        }
        if down > 0 {
            self.download_total.fetch_add(down, Ordering::Relaxed);
        }
    }

    pub(crate) fn add_policy_traffic(&self, policy: &str, up: u64, down: u64) {
        self.add_traffic(up, down);
        if up == 0 && down == 0 {
            return;
        }
        let now_secs = unix_now_ms() / 1000;
        if let Ok(mut policies) = self.policies.write() {
            policies
                .entry(policy.to_owned())
                .or_default()
                .record_bytes(up, down, now_secs);
        }
    }

    fn flush_active_into_policies(&self) {
        let deltas: Vec<(String, u64, u64)> = self
            .active
            .read()
            .map(|map| {
                map.values()
                    .filter_map(|c| {
                        let cur_up = c.upload.load(Ordering::Relaxed);
                        let cur_down = c.download.load(Ordering::Relaxed);
                        let prev_up = c.flushed_up.fetch_max(cur_up, Ordering::Relaxed);
                        let prev_down = c.flushed_down.fetch_max(cur_down, Ordering::Relaxed);
                        let du = cur_up.saturating_sub(prev_up);
                        let dd = cur_down.saturating_sub(prev_down);
                        if du > 0 || dd > 0 {
                            Some((c.outbound.clone(), du, dd))
                        } else {
                            None
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        if deltas.is_empty() {
            return;
        }
        let now_secs = unix_now_ms() / 1000;
        if let Ok(mut policies) = self.policies.write() {
            for (name, du, dd) in deltas {
                policies
                    .entry(name)
                    .or_default()
                    .record_bytes(du, dd, now_secs);
            }
        }
    }

    fn register(
        &self,
        target: &Target,
        outbound: &str,
        network: &'static str,
    ) -> (u64, tokio::sync::watch::Receiver<u64>, Arc<AtomicU64>, Arc<AtomicU64>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let upload = Arc::new(AtomicU64::new(0));
        let download = Arc::new(AtomicU64::new(0));
        if let Ok(mut policies) = self.policies.write() {
            policies.entry(outbound.to_owned()).or_default().connections += 1;
        }
        if let Ok(mut map) = self.active.write() {
            let (_stop,cancel) = tokio::sync::watch::channel(0);
            map.insert(
                id,
                ActiveConn {
                    _stop, id,
                    host: target.host_str(),
                    port: target.port(),
                    outbound: outbound.to_owned(),
                    network,
                    upload: Arc::clone(&upload),
                    download: Arc::clone(&download),
                    flushed_up: Arc::new(AtomicU64::new(0)),
                    flushed_down: Arc::new(AtomicU64::new(0)),
                },
            );
            return (id, cancel, upload, download);
        }
        (id, self.cancel_tx.subscribe(), upload, download)
    }

    fn unregister(&self, id: u64) {
        let removed = self.active.write().ok().and_then(|mut map| map.remove(&id));
        if let Some(c) = removed {
            let cur_up = c.upload.load(Ordering::Relaxed);
            let cur_down = c.download.load(Ordering::Relaxed);
            let prev_up = c.flushed_up.fetch_max(cur_up, Ordering::Relaxed);
            let prev_down = c.flushed_down.fetch_max(cur_down, Ordering::Relaxed);
            let du = cur_up.saturating_sub(prev_up);
            let dd = cur_down.saturating_sub(prev_down);
            if du > 0 || dd > 0 {
                let now_secs = unix_now_ms() / 1000;
                if let Ok(mut policies) = self.policies.write() {
                    policies
                        .entry(c.outbound)
                        .or_default()
                        .record_bytes(du, dd, now_secs);
                }
            }
        }
    }

    pub fn close_one(&self,id:u64)->bool {
        self.active.read().is_ok_and(|map| map.get(&id).is_some_and(|c|c._stop.send(1).is_ok()))
    }
    pub fn clear_active(&self) {
        self.flush_active_into_policies();
        if let Ok(mut map) = self.active.write() {
            map.clear();
            self.cancel_tx.send_modify(|n| *n = n.wrapping_add(1));
        }
    }

    pub fn reset_policies(&self) {
        self.flush_active_into_policies();
        if let Ok(mut policies) = self.policies.write() {
            policies.clear();
        }
        self.started_at_ms.store(unix_now_ms(), Ordering::Relaxed);
    }

    pub fn snapshot_policies(&self) -> Value {
        self.flush_active_into_policies();
        let now_secs = unix_now_ms() / 1000;
        let now_hour_epoch = now_secs / 3600;
        let mut items: Vec<(u64, Value)> = self
            .policies
            .read()
            .map(|map| {
                map.iter()
                    .filter(|(_, s)| s.upload > 0 || s.download > 0 || s.connections > 0)
                    .map(|(name, s)| {
                        let total = s.upload.saturating_add(s.download);
                        let hourly = s.ordered_hourly(now_hour_epoch);
                        (
                            total,
                            json!({
                                "name": name,
                                "upload": s.upload,
                                "download": s.download,
                                "total": total,
                                "peakUp": s.peak_up_bps,
                                "peakDown": s.peak_down_bps,
                                "connections": s.connections,
                                "hourly": hourly,
                            }),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        items.sort_by_key(|a| std::cmp::Reverse(a.0));
        let policies_json: Vec<Value> = items.into_iter().map(|(_, v)| v).collect();
        json!({
            "startedAtMs": self.started_at_ms.load(Ordering::Relaxed),
            "nowMs": unix_now_ms(),
            "uploadTotal": self.upload_total.load(Ordering::Relaxed),
            "downloadTotal": self.download_total.load(Ordering::Relaxed),
            "policies": policies_json,
        })
    }

    pub fn snapshot(&self) -> Value {
        let conns: Vec<Value> = self
            .active
            .read()
            .map(|map| {
                map.values()
                    .map(|c| {
                        json!({
                            "id": c.id.to_string(),
                            "upload": c.upload.load(Ordering::Relaxed),
                            "download": c.download.load(Ordering::Relaxed),
                            "metadata": {
                                "network": c.network,
                                "host": c.host,
                                "destinationPort": c.port.to_string(),
                            },
                            "chains": [c.outbound],
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();

        json!({
            "downloadTotal": self.download_total.load(Ordering::Relaxed),
            "uploadTotal": self.upload_total.load(Ordering::Relaxed),
            "connections": conns,
        })
    }
}

const RELAY_START: usize = 16 * 1024;
const RELAY_GROW: usize = if cfg!(target_os = "android") { 64 * 1024 } else { 128 * 1024 };
const RELAY_GROW_AFTER: u64 = 64 * 1024;
// A socket read and write each consume Tokio budget. Leave room for the
// opposite direction and other tasks even when both sockets stay ready.
const RELAY_TURNS: usize = 32;
const RELAY_BULK: usize = if cfg!(target_os = "android") { 128 * 1024 } else { 256 * 1024 };
const RELAY_SLICE: u64 = 2 * 1024 * 1024;

// One reusable buffer per worker and size class. A backpressured writer
// keeps ownership of its outstanding bytes across polls, even on migration.
// At most 64 active bulk leases (16 MiB on desktop), allocated on demand.
static BULK_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(64);
thread_local! {
    static BURST_BUF: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
    static BULK_BUF: std::cell::Cell<Vec<u8>> = const { std::cell::Cell::new(Vec::new()) };
}

#[derive(PartialEq)]
enum RelayPhase {
    Copy,
    Flush,
    Shutdown,
    Done,
}

struct RelayDirection<'a> {
    buf: Vec<u8>,
    burst: bool,
    lease: Option<tokio::sync::SemaphorePermit<'static>>,
    pos: usize,
    cap: usize,
    total: u64,
    dirty: bool,
    phase: RelayPhase,
    conn_counter: Option<Arc<AtomicU64>>,
    global_counter: Option<&'a AtomicU64>,
}

impl<'a> RelayDirection<'a> {
    #[cfg(test)]
    fn new() -> Self {
        Self {
            buf: vec![0; RELAY_START],
            burst: false,
            lease: None,
            pos: 0,
            cap: 0,
            total: 0,
            dirty: false,
            phase: RelayPhase::Copy,
            conn_counter: None,
            global_counter: None,
        }
    }

    fn with_counters(conn_counter: Arc<AtomicU64>, global_counter: &'a AtomicU64) -> Self {
        Self {
            buf: vec![0; RELAY_START],
            burst: false,
            lease: None,
            pos: 0,
            cap: 0,
            total: 0,
            dirty: false,
            phase: RelayPhase::Copy,
            conn_counter: Some(conn_counter),
            global_counter: Some(global_counter),
        }
    }

    fn grow_if_needed(&mut self) {
        if self.pos != self.cap { return; }
        if self.buf.len() == RELAY_START && (self.cap == RELAY_START || self.total >= RELAY_GROW_AFTER) {
            self.burst = true;
            self.buf = BURST_BUF.take();
            self.buf.resize(RELAY_GROW, 0);
        }
    }

    fn poll<R, W>(&mut self, cx: &mut Context<'_>, src: &mut R, dst: &mut W)
        -> Poll<io::Result<u64>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        if self.phase == RelayPhase::Done { return Poll::Ready(Ok(self.total)); }
        if self.burst && self.buf.is_empty() && self.phase == RelayPhase::Copy {
            if self.total >= RELAY_GROW_AFTER {
                self.lease = BULK_SLOTS.try_acquire().ok();
            }
            if self.lease.is_some() {
                self.buf = BULK_BUF.take();
                self.buf.resize(RELAY_BULK, 0);
            } else {
                self.buf = BURST_BUF.take();
                self.buf.resize(RELAY_GROW, 0);
            }
        }
        let result = self.poll_chunk(cx, src, dst);
        if self.burst && self.pos == self.cap && !self.buf.is_empty() {
            self.pos = 0;
            self.cap = 0;
            if self.lease.take().is_some() {
                BULK_BUF.set(std::mem::take(&mut self.buf));
            } else {
                BURST_BUF.set(std::mem::take(&mut self.buf));
            }
        }
        result
    }

    fn poll_chunk<R, W>(&mut self, cx: &mut Context<'_>, src: &mut R, dst: &mut W)
        -> Poll<io::Result<u64>>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        // Bound work per direction even for a stream that never returns Pending.
        macro_rules! retry {
            ($result:expr) => {
                match $result {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    result => result?,
                }
            };
        }
        let start = self.total;
        for _ in 0..RELAY_TURNS {
            match self.phase {
                RelayPhase::Done => return Poll::Ready(Ok(self.total)),
                RelayPhase::Flush => {
                    retry!(ready!(Pin::new(&mut *dst).poll_flush(cx)));
                    self.phase = RelayPhase::Shutdown;
                }
                RelayPhase::Shutdown => {
                    retry!(ready!(Pin::new(&mut *dst).poll_shutdown(cx)));
                    self.phase = RelayPhase::Done;
                }
                RelayPhase::Copy => {
                    if self.pos == self.cap {
                        self.grow_if_needed();
                        let mut read = ReadBuf::new(&mut self.buf);
                        match Pin::new(&mut *src).poll_read(cx, &mut read) {
                            Poll::Pending => {
                                // A buffered upstream may need a flush before it
                                // can reply to a still-open request stream.
                                if self.dirty {
                                    retry!(ready!(Pin::new(&mut *dst).poll_flush(cx)));
                                    self.dirty = false;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(result) => retry!(result),
                        }
                        self.pos = 0;
                        self.cap = read.filled().len();
                        if self.cap == 0 {
                            self.phase = RelayPhase::Flush;
                            continue;
                        }
                    }
                    let n = retry!(ready!(Pin::new(&mut *dst).poll_write(cx, &self.buf[self.pos..self.cap])));
                    if n == 0 {
                        return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
                    }
                    self.pos += n;
                    self.total += n as u64;
                    if let Some(counter) = &self.conn_counter {
                        counter.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    if let Some(global) = self.global_counter {
                        global.fetch_add(n as u64, Ordering::Relaxed);
                    }
                    self.dirty = true;
                    if self.total - start >= RELAY_SLICE { break; }
                }
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

async fn relay_io<A, B>(
    client: &mut A,
    upstream: &mut B,
    upload: &mut RelayDirection<'_>,
    download: &mut RelayDirection<'_>,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let mut down_first = false;
    std::future::poll_fn(|cx| {
        down_first = !down_first;
        let (up, down) = if down_first {
            let down = download.poll(cx, upstream, client)?;
            (upload.poll(cx, client, upstream)?, down)
        } else {
            let up = upload.poll(cx, client, upstream)?;
            (up, download.poll(cx, upstream, client)?)
        };
        match (up, down) {
            (Poll::Ready(sent), Poll::Ready(received)) => Poll::Ready(Ok((sent, received))),
            _ => Poll::Pending,
        }
    }).await
}

#[cfg(test)]
async fn relay<A, B>(client: &mut A, upstream: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    relay_io(client, upstream, &mut RelayDirection::new(), &mut RelayDirection::new()).await
}

pub(crate) async fn tracked_relay<A, B>(
    client: &mut A,
    upstream: &mut B,
    tracker: &ConnectionTracker,
    target: &Target,
    outbound: &str,
) -> io::Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let (id, mut cancel, conn_up, conn_down) = tracker.register(target, outbound, "tcp");
    struct Registration<'a>(&'a ConnectionTracker,u64);
    impl Drop for Registration<'_>{
        fn drop(&mut self){self.0.unregister(self.1)}
    }
    let _registration=Registration(tracker,id);
    let mut up = RelayDirection::with_counters(conn_up, &tracker.upload_total);
    let mut down = RelayDirection::with_counters(conn_down, &tracker.download_total);
    tokio::select! {
        r = relay_io(client, upstream, &mut up, &mut down) => r.map(|_| ()),
        _ = cancel.changed() => Ok(()),
    }
}

pub async fn handle(
    stream: TcpStream,
    inbound: Inbound,
    router: &Arc<Router>,
    auth: &[AuthCredential],
    tracker: &Arc<ConnectionTracker>,
) -> io::Result<()> {
    let _ = stream.set_nodelay(true);
    let peer_ip = stream.peer_addr().map(|a| a.ip()).unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    // This reader lives for the entire tunnel. Large headers are assembled
    // incrementally up to HTTP_HEADER_LIMIT. Relay reads bypass this smaller
    // lookahead once any pipelined bytes have been consumed.
    let mut client = BufReader::with_capacity(HANDSHAKE_LOOKAHEAD, stream);

    let effective = match inbound {
        Inbound::Redir => {
            let target = crate::redir::original(client.get_ref())?;
            let (mut upstream, name) = timeout(CONNECT_TIMEOUT, router.connect(&target)).await??;
            return tracked_relay(&mut client, &mut upstream, tracker, &target, &name).await;
        }
        Inbound::Socks5 => Inbound::Socks5,
        Inbound::Http => Inbound::Http,
        Inbound::Mixed => {
            let buf = timeout(HANDSHAKE_TIMEOUT, client.fill_buf()).await??;
            if buf.is_empty() {
                return Ok(());
            }
            if buf[0] == 5 {
                Inbound::Socks5
            } else {
                Inbound::Http
            }
        }
    };

    match effective {
        Inbound::Socks5 => handle_socks5(&mut client, peer_ip, router, auth, tracker).await,
        Inbound::Http => handle_http(&mut client, router, auth, tracker).await,
        Inbound::Redir | Inbound::Mixed => unreachable!(),
    }
}

struct Failure {
    reply: Option<u16>,
    error: io::Error,
}

impl Failure {
    fn protocol(code: u16, message: &'static str) -> Self {
        Self {
            reply: Some(code),
            error: io::Error::new(io::ErrorKind::InvalidData, message),
        }
    }
}

impl From<io::Error> for Failure {
    fn from(error: io::Error) -> Self {
        Self { reply: None, error }
    }
}

enum SocksRequest {
    Connect(Target),
    UdpAssociate,
}

async fn handle_socks5(
    client: &mut Client,
    peer_ip: IpAddr,
    router: &Arc<Router>,
    auth: &[AuthCredential],
    tracker: &Arc<ConnectionTracker>,
) -> io::Result<()> {
    let req = match timeout(HANDSHAKE_TIMEOUT, read_socks5(client, auth)).await? {
        Ok(req) => req,
        Err(failure) => {
            if let Some(code) = failure.reply {
                let _ = reply_socks5(client, code as u8, None).await;
            }
            return Err(failure.error);
        }
    };

    match req {
        SocksRequest::Connect(target) => {
            let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
            let (mut upstream, outbound_name) =
                match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
                    Ok(res) => res,
                    Err(error) => {
                        eprintln!("[route] SOCKS5 {} failed: {error}", target.authority());
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 2,
                            io::ErrorKind::NetworkUnreachable => 3,
                            io::ErrorKind::ConnectionRefused => 5,
                            _ => 4,
                        };
                        let _ = reply_socks5(client, code, None).await;
                        return Err(error);
                    }
                };
            let local_bind = client.get_ref().local_addr().ok();
            reply_socks5(client, 0, local_bind).await?;

            tracked_relay(client, &mut upstream, tracker, &target, &outbound_name).await
        }
        SocksRequest::UdpAssociate => {
            handle_socks5_udp(client, peer_ip, router).await
        }
    }
}

async fn read_socks5(client: &mut Client, auth: &[AuthCredential]) -> Result<SocksRequest, Failure> {
    let mut greeting = [0u8; 2];
    client.read_exact(&mut greeting).await?;
    if greeting[0] != 5 {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "expected SOCKS5 greeting").into());
    }
    let mut methods = [0u8; 255];
    let methods = &mut methods[..usize::from(greeting[1])];
    client.read_exact(methods).await?;

    if auth.is_empty() {
        if !methods.contains(&0) {
            client.write_all(&[5, 255]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "no supported SOCKS5 auth method",
            )
            .into());
        }
        client.write_all(&[5, 0]).await?;
    } else {
        if !methods.contains(&2) {
            client.write_all(&[5, 255]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "SOCKS5 username/password auth required",
            )
            .into());
        }
        client.write_all(&[5, 2]).await?;

        let ver = client.read_u8().await?;
        if ver != 1 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid SOCKS5 auth version").into());
        }
        let ulen = usize::from(client.read_u8().await?);
        let mut ubuf = vec![0u8; ulen];
        client.read_exact(&mut ubuf).await?;
        let plen = usize::from(client.read_u8().await?);
        let mut pbuf = vec![0u8; plen];
        client.read_exact(&mut pbuf).await?;

        let valid = auth.iter().any(|cred| {
            cred.username.as_bytes() == ubuf && cred.password.as_bytes() == pbuf
        });
        if !valid {
            client.write_all(&[1, 1]).await?;
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid SOCKS5 credentials",
            )
            .into());
        }
        client.write_all(&[1, 0]).await?;
    }

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    if request[0] != 5 || request[2] != 0 {
        return Err(Failure::protocol(1, "invalid SOCKS5 request"));
    }

    let cmd = request[1];
    let host = match request[3] {
        1 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        3 => {
            let len = usize::from(client.read_u8().await?);
            let mut bytes = [0u8; 255];
            client.read_exact(&mut bytes[..len]).await?;
            std::str::from_utf8(&bytes[..len])
                .map_err(|_| Failure::protocol(8, "invalid SOCKS5 domain encoding"))?
                .to_owned()
        }
        4 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => return Err(Failure::protocol(8, "unsupported SOCKS5 address type")),
    };
    let port = client.read_u16().await?;

    match cmd {
        1 => {
            let target = Target::new(&host, port)
                .map_err(|_| Failure::protocol(8, "invalid SOCKS5 destination"))?;
            Ok(SocksRequest::Connect(target))
        }
        3 => Ok(SocksRequest::UdpAssociate),
        _ => Err(Failure::protocol(
            7,
            "only SOCKS5 CONNECT and UDP ASSOCIATE are supported",
        )),
    }
}

async fn handle_socks5_udp(
    client: &mut Client,
    peer_ip: IpAddr,
    router: &Arc<Router>,
) -> io::Result<()> {
    let bind_ip = client
        .get_ref()
        .local_addr()
        .map(|a| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let client_udp = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
    let relay_addr = client_udp.local_addr()?;
    reply_socks5(client, 0, Some(relay_addr)).await?;

    let remote_bind = if relay_addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let upstream_udp = UdpSocket::bind(remote_bind).await?;
    crate::egress::bind(&upstream_udp,remote_bind.parse().map_err(io::Error::other)?)?;

    let mut tcp_buf = [0u8; 16];
    let mut c_buf = vec![0u8; 65535];
    let mut u_buf = vec![0u8; 65535];
    let mut client_src: Option<SocketAddr> = None;

    loop {
        tokio::select! {
            // Keep-alive TCP control channel; closing it tears down UDP association
            res = client.read(&mut tcp_buf) => {
                match res {
                    Ok(0) | Err(_) => return Ok(()),
                    Ok(_) => {}
                }
            }
            res = client_udp.recv_from(&mut c_buf) => {
                let (n, src) = res?;
                if src.ip() != peer_ip && !peer_ip.is_loopback() {
                    continue;
                }
                client_src = Some(src);
                if let Some((target, payload)) = parse_socks5_udp_packet(&c_buf[..n]) {
                    let (outbound, effective_target, resolved) = router.decide_udp(&target).await;
                    if router.outbounds().is_reject(&outbound) {
                        continue;
                    }
                    // Try UDP-over-Proxy first; None means DIRECT
                    match router
                        .outbounds()
                        .exchange_udp(&outbound, &effective_target, payload)
                        .await
                    {
                        Ok(Some(reply_payload)) => {
                            let fake_from = effective_target
                                .ip()
                                .map(|ip| SocketAddr::new(ip, effective_target.port()))
                                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), effective_target.port()));
                            let wrapped = build_socks5_udp_packet(fake_from, &reply_payload);
                            let _ = client_udp.send_to(&wrapped, src).await;
                        }
                        Ok(None) => {
                            if let Ok(dest) = router.outbounds().resolve_direct_udp(&effective_target, resolved.as_deref()).await {
                                let _ = upstream_udp.send_to(payload, dest).await;
                            }
                        }
                        Err(_) => {}
                    }
                }
            }
            res = upstream_udp.recv_from(&mut u_buf) => {
                let (n, from) = res?;
                if let Some(c_src) = client_src {
                    let wrapped = build_socks5_udp_packet(from, &u_buf[..n]);
                    let _ = client_udp.send_to(&wrapped, c_src).await;
                }
            }
        }
    }
}

fn parse_socks5_udp_packet(packet: &[u8]) -> Option<(Target, &[u8])> {
    if packet.len() < 4 || packet[0] != 0 || packet[1] != 0 || packet[2] != 0 {
        return None;
    }
    let (host, offset) = match packet[3] {
        1 => {
            if packet.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(packet[4], packet[5], packet[6], packet[7]);
            (ip.to_string(), 8)
        }
        3 => {
            if packet.len() < 5 {
                return None;
            }
            let len = usize::from(packet[4]);
            if packet.len() < 5 + len + 2 {
                return None;
            }
            let domain = std::str::from_utf8(&packet[5..5 + len]).ok()?;
            (domain.to_owned(), 5 + len)
        }
        4 => {
            if packet.len() < 22 {
                return None;
            }
            let mut bytes = [0u8; 16];
            bytes.copy_from_slice(&packet[4..20]);
            (Ipv6Addr::from(bytes).to_string(), 20)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([packet[offset], packet[offset + 1]]);
    let target = Target::new(&host, port).ok()?;
    Some((target, &packet[offset + 2..]))
}

fn build_socks5_udp_packet(from: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(22 + payload.len());
    out.extend_from_slice(&[0, 0, 0]);
    match from {
        SocketAddr::V4(v4) => {
            out.push(1);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        SocketAddr::V6(v6) => {
            out.push(4);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    out.extend_from_slice(payload);
    out
}

async fn reply_socks5(
    client: &mut Client,
    code: u8,
    bound: Option<SocketAddr>,
) -> io::Result<()> {
    let mut response = Vec::with_capacity(22);
    response.extend_from_slice(&[5, code, 0]);
    match bound {
        Some(SocketAddr::V4(address)) => {
            response.push(1);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        Some(SocketAddr::V6(address)) => {
            response.push(4);
            response.extend_from_slice(&address.ip().octets());
            response.extend_from_slice(&address.port().to_be_bytes());
        }
        None => response.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0]),
    }
    client.write_all(&response).await
}

enum HttpRequest {
    Connect(Target),
    Plain { target: Target, rewritten_head: Vec<u8>, url: String, head_only: bool },
}

async fn handle_http(
    client: &mut Client,
    router: &Arc<Router>,
    auth: &[AuthCredential],
    tracker: &Arc<ConnectionTracker>,
) -> io::Result<()> {
    let req = match timeout(HANDSHAKE_TIMEOUT, read_http(client, auth)).await? {
        Ok(req) => req,
        Err(failure) => {
            if let Some(code) = failure.reply {
                let _ = reply_http(client, code).await;
            }
            return Err(failure.error);
        }
    };

    match req {
        HttpRequest::Connect(target) => {
            let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
            let (mut upstream, outbound_name) =
                match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
                    Ok(res) => res,
                    Err(error) => {
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 403,
                            io::ErrorKind::TimedOut => 504,
                            _ => 502,
                        };
                        let _ = reply_http(client, code).await;
                        eprintln!("[route] HTTP {} failed: {error}", target.authority());
                        return Err(error);
                    }
                };
            if client.get_ref().peer_addr()?.ip().to_canonical().is_loopback()
                && outbound_name.eq_ignore_ascii_case("DIRECT")
                && let Some(endpoint)=tracker.rewrite.local_tls(&target.authority())
            {
                reply_http(client, 200).await?;
                let (tx,rx)=tokio::sync::watch::channel(tokio::time::Instant::now());
                return tokio::select!{
                    result=endpoint.serve(crate::payload::Activity(client,tx),upstream,&target,&tracker.rewrite)=>result,
                    timeout=crate::payload::idle(rx)=>timeout,
                };
            }
            reply_http(client, 200).await?;

            tracked_relay(client, &mut upstream, tracker, &target, &outbound_name).await
        }
        HttpRequest::Plain {
            target,
            mut rewritten_head, url, head_only,
        } => {
            let enabled=tracker.rewrite.enabled();
            let action=if enabled {
                crate::hooks::request(tracker.rewrite.clone(),url,&mut rewritten_head).await?
            }else{crate::rewrite::RewriteAction::Pass(vec![])};
            let hooks = match action {
                crate::rewrite::RewriteAction::Pass(hooks) => hooks,
                crate::rewrite::RewriteAction::Respond { status, headers, body } => {
                let mut reply = format!("HTTP/1.1 {status} Local\r\nConnection: close\r\nContent-Length: {}\r\n", body.len());
                for (name, value) in headers {
                    if http::HeaderValue::from_str(&value).is_err() {
                        return reply_http(client, 502).await;
                    }
                    reply.push_str(&format!("{name}: {value}\r\n"));
                }
                reply.push_str("\r\n");
                client.write_all(reply.as_bytes()).await?;
                if !head_only { client.write_all(&body).await?; }
                return client.flush().await;
                }
            };
            let connection = timeout(CONNECT_TIMEOUT, router.connect(&target)).await;
            let (mut upstream, outbound_name) =
                match connection.unwrap_or_else(|elapsed| Err(elapsed.into())) {
                    Ok(res) => res,
                    Err(error) => {
                        let code = match error.kind() {
                            io::ErrorKind::PermissionDenied => 403,
                            io::ErrorKind::TimedOut => 504,
                            _ => 502,
                        };
                        let _ = reply_http(client, code).await;
                        eprintln!("[route] HTTP {} failed: {error}", target.authority());
                        return Err(error);
                    }
                };
            if crate::hooks::has_body(&hooks) {
                if !client.get_ref().peer_addr()?.ip().to_canonical().is_loopback() || !target.ip().is_some_and(|ip|ip.is_loopback()) || !outbound_name.eq_ignore_ascii_case("DIRECT") {
                    return reply_http(client,403).await;
                }
                let (tx,rx)=tokio::sync::watch::channel(tokio::time::Instant::now());
                let mut client=crate::payload::Activity(client,tx);
                return tokio::select!{
                    result=crate::payload::exchange(&mut client,upstream,rewritten_head,hooks)=>result,
                    timeout=crate::payload::idle(rx)=>timeout,
                };
            }
            // A raw relay cannot apply HTTP rules to the next request. Re-enter
            // the proxy parser on a fresh connection when rewriting is active.
            let close=enabled && !is_upgrade(&rewritten_head);
            if close { crate::hooks::force_close(&mut rewritten_head); }
            upstream.write_all(&rewritten_head).await?;
            if close || !hooks.is_empty() {
                let mut filtered = crate::hooks::Filter::new(upstream, hooks,close);
                return tracked_relay(client, &mut filtered, tracker, &target, &outbound_name).await;
            }

            tracked_relay(client, &mut upstream, tracker, &target, &outbound_name).await
        }
    }
}

async fn read_http(client: &mut Client, auth: &[AuthCredential]) -> Result<HttpRequest, Failure> {
    let mut request = Vec::new();
    loop {
        let remaining = (HTTP_HEADER_LIMIT - request.len()) as u64;
        if remaining == 0 {
            return Err(Failure::protocol(431, "HTTP headers too large"));
        }
        if (&mut *client)
            .take(remaining)
            .read_until(b'\n', &mut request)
            .await?
            == 0
        {
            return Err(Failure::protocol(400, "incomplete HTTP request"));
        }
        if request.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut headers);
    match parsed.parse(&request) {
        Ok(httparse::Status::Complete(_)) => {}
        Err(httparse::Error::TooManyHeaders) => {
            return Err(Failure::protocol(431, "too many HTTP headers"));
        }
        _ => return Err(Failure::protocol(400, "malformed HTTP request")),
    }

    if !auth.is_empty() {
        let authorized = parsed
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Proxy-Authorization"))
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .and_then(|v| v.strip_prefix("Basic ").or_else(|| v.strip_prefix("basic ")))
            .and_then(|b64| STANDARD.decode(b64.trim()).ok())
            .and_then(|raw| String::from_utf8(raw).ok())
            .and_then(|cred| {
                let (u, p) = cred.split_once(':')?;
                Some(auth.iter().any(|a| a.username == u && a.password == p))
            })
            .unwrap_or(false);
        if !authorized {
            return Err(Failure::protocol(407, "proxy authentication required"));
        }
    }

    let method = parsed.method.unwrap_or_default();
    let raw_path = parsed.path.unwrap_or_default();

    if method == "CONNECT" {
        if parsed.headers.iter().any(|header| {
            header.name.eq_ignore_ascii_case("Transfer-Encoding")
                || (header.name.eq_ignore_ascii_case("Content-Length") && header.value != b"0")
        }) {
            return Err(Failure::protocol(400, "CONNECT request has a body"));
        }
        let target = Target::from_authority(raw_path)
            .map_err(|_| Failure::protocol(400, "invalid CONNECT authority"))?;
        return Ok(HttpRequest::Connect(target));
    }

    // Plain HTTP proxy request: e.g., GET http://example.com:8080/path HTTP/1.1
    let (host_port, origin_path) = if let Some(rest) = raw_path.strip_prefix("http://").or_else(||{
        if is_upgrade(&request){ raw_path.strip_prefix("ws://") }else{ None }
    }) {
        match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        }
    } else if let Some(host_hdr) = parsed
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("Host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
    {
        if raw_path.starts_with('/') {
            // Non-proxy origin request without scheme -> treat as invalid proxy target unless Host has authority
            (host_hdr.trim(), raw_path)
        } else {
            return Err(Failure::protocol(400, "invalid HTTP proxy URI"));
        }
    } else {
        return Err(Failure::protocol(400, "missing target host in HTTP request"));
    };

    let target = if host_port.contains(':') && !(host_port.starts_with('[') && host_port.ends_with(']')) {
        Target::from_authority(host_port)
    } else {
        let clean_host = host_port
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_port);
        Target::new(clean_host, 80)
    }
    .map_err(|_| Failure::protocol(400, "invalid HTTP proxy target"))?;

    let version = if parsed.version == Some(0) { "1.0" } else { "1.1" };
    let mut rewritten = format!("{method} {origin_path} HTTP/{version}\r\n");
    let mut has_host = false;
    for h in parsed.headers.iter() {
        if h.name.eq_ignore_ascii_case("Proxy-Connection")
            || h.name.eq_ignore_ascii_case("Proxy-Authorization")
        {
            continue;
        }
        if h.name.eq_ignore_ascii_case("Host") {
            has_host = true;
        }
        rewritten.push_str(h.name);
        rewritten.push_str(": ");
        rewritten.push_str(&String::from_utf8_lossy(h.value));
        rewritten.push_str("\r\n");
    }
    if !has_host {
        rewritten.push_str(&format!("Host: {host_port}\r\n"));
    }
    rewritten.push_str("\r\n");

    Ok(HttpRequest::Plain {
        target,
        rewritten_head: rewritten.into_bytes(),
        url: format!("http://{host_port}{origin_path}"),
        head_only: method == "HEAD",
    })
}

async fn reply_http(client: &mut Client, code: u16) -> io::Result<()> {
    if code == 200 {
        return client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await;
    }
    let (reason, extra) = match code {
        400 => ("Bad Request", ""),
        403 => ("Forbidden", ""),
        405 => ("Method Not Allowed", "Allow: CONNECT\r\n"),
        407 => (
            "Proxy Authentication Required",
            "Proxy-Authenticate: Basic realm=\"AvenRoute\"\r\n",
        ),
        431 => ("Request Header Fields Too Large", ""),
        504 => ("Gateway Timeout", ""),
        _ => ("Bad Gateway", ""),
    };
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    client.write_all(response.as_bytes()).await?;
    if code == 431 {
        // On Windows a close with unread bytes may reset the connection before
        // the peer sees the error. Send FIN first, then drain a bounded tail.
        client.shutdown().await?;
        let mut tail = client.take(HTTP_HEADER_LIMIT as u64);
        let mut sink = tokio::io::sink();
        let _ = timeout(Duration::from_millis(100), tokio::io::copy(&mut tail, &mut sink)).await;
    }
    Ok(())
}

#[cfg(test)]
mod relay_tests {
    use super::*;
    use tokio::io::duplex;

    #[tokio::test]
    async fn relay_preserves_pipelined_payload_after_large_connect_header() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (stream, _) = listener.accept().await.unwrap();
        let mut reader = BufReader::with_capacity(HANDSHAKE_LOOKAHEAD, stream);
        let mut request = format!("CONNECT localhost:80 HTTP/1.1\r\nX-Padding: {}\r\n\r\n",
                                  "a".repeat(9500)).into_bytes();
        request.extend_from_slice(b"first payload");
        sender.write_all(&request).await.unwrap();
        sender.shutdown().await.unwrap();
        assert!(matches!(read_http(&mut reader, &[]).await, Ok(HttpRequest::Connect(_))));
        let (mut upstream, mut peer) = duplex(32);
        peer.shutdown().await.unwrap();
        let counts = timeout(Duration::from_secs(5), relay(&mut reader, &mut upstream))
            .await.unwrap().unwrap();
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, b"first payload");
        assert_eq!(counts, (13, 0));
    }

    #[tokio::test]
    async fn relay_moves_data_in_both_directions() {
        let (mut a, mut client) = duplex(8);
        let (mut b, mut server) = duplex(8);
        a.write_all(b"hello").await.unwrap();
        b.write_all(b"world").await.unwrap();
        a.shutdown().await.unwrap();
        b.shutdown().await.unwrap();
        assert_eq!(relay(&mut client, &mut server).await.unwrap(), (5, 5));
        let mut buf = [0; 5];
        a.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
        b.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
    }

    #[tokio::test]
    async fn relay_propagates_half_close() {
        let (mut a, mut client) = duplex(2);
        let (mut b, mut server) = duplex(2);
        let exchange = async {
            let left = async {
                a.write_all(b"get").await.unwrap();
                a.shutdown().await.unwrap();
                let mut reply = Vec::new();
                a.read_to_end(&mut reply).await.unwrap();
                assert_eq!(reply, b"after EOF!");
            };
            let right = async {
                let mut request = Vec::new();
                b.read_to_end(&mut request).await.unwrap();
                assert_eq!(request, b"get");
                b.write_all(b"after EOF!").await.unwrap();
                b.shutdown().await.unwrap();
            };
            tokio::join!(left, right);
        };
        let (counts, ()) = timeout(Duration::from_secs(5), async {
            tokio::join!(relay(&mut client, &mut server), exchange)
        }).await.unwrap();
        assert_eq!(counts.unwrap(), (3, 10));
    }

    #[tokio::test]
    async fn relay_grows_buffers_without_losing_bytes() {
        let (mut a, mut client) = duplex(65536);
        let (mut b, mut server) = duplex(997);
        let data: Vec<_> = (0..300 * 1024).map(|i| (i % 251) as u8).collect();
        let mut received = Vec::new();
        b.shutdown().await.unwrap();
        let (counts, (), read) = timeout(Duration::from_secs(5), async {
            tokio::join!(relay(&mut client, &mut server), async {
                a.write_all(&data).await.unwrap();
                a.shutdown().await.unwrap();
            }, b.read_to_end(&mut received))
        }).await.unwrap();
        assert_eq!(read.unwrap(), data.len());
        assert_eq!(counts.unwrap(), (data.len() as u64, 0));
        assert_eq!(received, data);
    }

    #[test]
    fn relay_grows_once_only_after_draining_a_burst_or_threshold() {
        for (cap, total) in [(RELAY_START, 0), (11, RELAY_GROW_AFTER)] {
            let mut d = RelayDirection::new();
            d.total = RELAY_GROW_AFTER - 1;
            d.grow_if_needed();
            assert_eq!(d.buf.len(), RELAY_START);
            d.cap = cap;
            d.total = total;
            d.grow_if_needed();
            assert_eq!(d.buf.len(), RELAY_START);
            d.pos = cap;
            d.grow_if_needed();
            assert_eq!(d.buf.len(), RELAY_GROW);
            d.grow_if_needed();
            assert_eq!(d.buf.len(), RELAY_GROW);
        }
    }

    #[test]
    fn relay_bounds_work_even_on_always_ready_streams() {
        let mut state = RelayDirection::new();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut reader = tokio::io::repeat(1);
        let mut writer = tokio::io::sink();
        assert!(state.poll(&mut cx, &mut reader, &mut writer).is_pending());
        assert!(state.total > 0 && state.total <= RELAY_SLICE + RELAY_BULK as u64);
    }

    #[tokio::test]
    async fn relay_retries_interrupted_io_without_losing_the_tail() {
        struct Flaky { read: usize, write: usize, flush: usize, close: usize }
        impl AsyncRead for Flaky {
            fn poll_read(mut self: Pin<&mut Self>, _: &mut Context<'_>, buf: &mut ReadBuf<'_>)
                -> Poll<io::Result<()>> {
                self.read += 1;
                match self.read {
                    1 => return Poll::Ready(Err(io::ErrorKind::Interrupted.into())),
                    2 => buf.put_slice(b"abc"),
                    _ => {}
                }
                Poll::Ready(Ok(()))
            }
        }
        impl AsyncWrite for Flaky {
            fn poll_write(mut self: Pin<&mut Self>, _: &mut Context<'_>, data: &[u8])
                -> Poll<io::Result<usize>> {
                self.write += 1;
                if self.write == 2 { return Poll::Ready(Err(io::ErrorKind::Interrupted.into())); }
                assert_eq!(data, if self.write == 1 { &b"abc"[..] } else { &b"bc"[..] });
                Poll::Ready(Ok(if self.write == 1 { 1 } else { 2 }))
            }
            fn poll_flush(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.flush += 1;
                if self.flush == 1 { return Poll::Ready(Err(io::ErrorKind::Interrupted.into())); }
                Poll::Ready(Ok(()))
            }
            fn poll_shutdown(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                self.close += 1;
                if self.close == 1 { return Poll::Ready(Err(io::ErrorKind::Interrupted.into())); }
                Poll::Ready(Ok(()))
            }
        }
        let flaky = || Flaky { read: 0, write: 0, flush: 0, close: 0 };
        let (mut a, mut b) = (flaky(), flaky());
        assert_eq!(relay(&mut a, &mut b).await.unwrap(), (3, 3));
        for side in [a, b] { assert_eq!((side.read, side.write, side.flush, side.close), (3,3,2,2)); }
    }

    #[tokio::test]
    async fn relay_recycles_only_drained_buffers() {
        let mut d = RelayDirection::new();
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let (mut src, mut peer) = duplex(RELAY_GROW);
        peer.write_all(&vec![7; RELAY_GROW]).await.unwrap();
        assert!(d.poll(&mut cx, &mut src, &mut tokio::io::sink()).is_pending());
        assert!(d.buf.is_empty());
        d.total = RELAY_GROW_AFTER;
        peer.write_all(b"hello").await.unwrap();
        let (mut writer, mut receiver) = duplex(2);
        assert!(d.poll(&mut cx, &mut src, &mut writer).is_pending());
        assert_eq!(&d.buf[d.pos..d.cap], b"llo");
        assert!(d.lease.is_some());
        let mut result = [0; 5];
        receiver.read_exact(&mut result[..2]).await.unwrap();
        assert!(d.poll(&mut cx, &mut src, &mut writer).is_pending());
        receiver.read_exact(&mut result[2..4]).await.unwrap();
        assert!(d.poll(&mut cx, &mut src, &mut writer).is_pending());
        receiver.read_exact(&mut result[4..]).await.unwrap();
        assert_eq!(&result, b"hello");
        assert!(d.buf.is_empty() && d.lease.is_none());
        assert_eq!(d.total, RELAY_GROW_AFTER + 5);
    }

    #[tokio::test]
    async fn relay_write_zero_is_an_error() {
        let mut state = RelayDirection::new();
        let mut input: &[u8] = b"x";
        let mut output = io::Cursor::new(&mut [][..]);
        let error = std::future::poll_fn(|cx| state.poll(cx, &mut input, &mut output))
            .await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::WriteZero);
    }
}

fn is_upgrade(head:&[u8])->bool {
    let mut upgrade=false;
    let mut connection=false;
    for line in head.split(|b|*b==b'\n').skip(1) {
        let Some(i)=line.iter().position(|b|*b==b':') else{continue};
        let value=line[i+1..].trim_ascii();
        upgrade|=line[..i].eq_ignore_ascii_case(b"upgrade") && !value.is_empty();
        connection|=line[..i].eq_ignore_ascii_case(b"connection") &&
            value.split(|b|*b==b',').any(|v|v.trim_ascii().eq_ignore_ascii_case(b"upgrade"));
    }
    upgrade && connection
}
#[test]
fn upgrade_needs_both_headers(){
    assert!(is_upgrade(b"GET / HTTP/1.1\r\nConnection: keep-alive, UpGrade\r\nUpgrade: websocket\r\n\r\n"));
    assert!(!is_upgrade(b"GET / HTTP/1.1\r\nUpgrade: websocket\r\n\r\n"));
}
