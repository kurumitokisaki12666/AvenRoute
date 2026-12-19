use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

const MAX_FLOWS: usize = 512;
const QUEUE_SIZE: usize = 8;
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct FlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub peer: SocketAddr,
    pub generation: usize,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct ConeKey {
    source: SocketAddr,
    ipv4: bool,
    alias: Option<SocketAddr>,
    generation: usize,
}

pub(super) struct DirectOutbound {
    pub peer: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Vec<u8>,
}

#[derive(Clone, Default)]
pub(super) struct FlowPool(Arc<Mutex<HashMap<ConeKey, mpsc::Sender<DirectOutbound>>>>);

impl FlowPool {
    /// Returns the underlying `mpsc::Sender` so the TUN fast-path can enqueue
    /// subsequent packets synchronously in strict FIFO order without spawning.
    pub(super) fn get_or_spawn(
        &self,
        key: FlowKey,
        mut epoch: tokio::sync::watch::Receiver<usize>,
        mut shutdown: tokio::sync::watch::Receiver<()>,
        reply: impl FnMut(SocketAddr, &[u8]) -> bool + Send + 'static,
    ) -> Option<mpsc::Sender<DirectOutbound>> {
        let cone = ConeKey {
            source: key.source,
            ipv4: key.peer.is_ipv4(),
            alias: (key.destination != key.peer).then_some(key.destination),
            generation: key.generation,
        };
        let mut flows = self.0.lock().unwrap();
        if let Some(tx) = flows.get(&cone)
            && !tx.is_closed()
        {
            return Some(tx.clone());
        }
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= MAX_FLOWS {
            return None;
        }
        let (tx, rx) = mpsc::channel(QUEUE_SIZE);
        flows.insert(cone, tx.clone());
        tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = epoch.changed() => {}
                _ = shutdown.changed() => {}
                _ = run_flow(key.peer, rx, reply) => {}
            }
        });
        Some(tx)
    }

    #[cfg(test)]
    pub(super) fn send(
        &self,
        key: FlowKey,
        payload: &[u8],
        reply: impl FnMut(SocketAddr, &[u8]) -> bool + Send + 'static,
    ) -> Option<mpsc::Sender<DirectOutbound>> {
        let (epoch, version) = tokio::sync::watch::channel(key.generation);
        let (alive, shutdown) = tokio::sync::watch::channel(());
        let mut reply = reply;
        let tx = self.get_or_spawn(key, version, shutdown, move |addr, data| {
            let _keep = (&epoch, &alive);
            reply(addr, data)
        })?;
        let _ = tx.try_send(DirectOutbound {
            peer: key.peer,
            destination: key.destination,
            payload: payload.to_vec(),
        });
        Some(tx)
    }
}

async fn run_flow(
    initial_peer: SocketAddr,
    mut rx: mpsc::Receiver<DirectOutbound>,
    mut reply: impl FnMut(SocketAddr, &[u8]) -> bool,
) {
    let bind = if initial_peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(socket) = UdpSocket::bind(bind).await else {
        return;
    };
    if crate::egress::bind(&socket, initial_peer).is_err() {
        return;
    }
    crate::egress::tune_udp(&socket);
    // Map real remote peer -> virtual destination (Fake-IP or real IP) so replies
    // from multiple servers or STUN/Full-Cone ports carry the exact right source IP:port!
    let mut peer_to_dest: HashMap<SocketAddr, (SocketAddr, Instant)> = HashMap::with_capacity(8);
    // No thread-local borrow may cross an await. Drain only after readiness
    // so even a maximum-size datagram needs no per-flow receive allocation.
    thread_local! {
        static BUFFER: std::cell::RefCell<Vec<u8>> = std::cell::RefCell::new(vec![0; 65_535]);
    }
    let idle = sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => break,
            packet = rx.recv() => {
                let Some(pkt) = packet else { break };
                if !matches!(timeout(Duration::from_secs(4), socket.send_to(&pkt.payload, pkt.peer)).await, Ok(Ok(_))) {
                    dropped();
                    continue;
                }
                if peer_to_dest.len() >= 256 {
                    peer_to_dest.retain(|_, (_, time)| time.elapsed() < IDLE_TIMEOUT);
                    if peer_to_dest.len() >= 256 && let Some(old) = peer_to_dest.iter().min_by_key(|(_, (_, t))| *t).map(|(p, _)| *p) {
                        peer_to_dest.remove(&old);
                    }
                }
                peer_to_dest.insert(pkt.peer, (pkt.destination, Instant::now()));
                idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
            }
            ready = socket.readable() => {
                if ready.is_err() { break; }
                let result = BUFFER.with_borrow_mut(|buf| {
                    let (n, from) = socket.try_recv_from(buf)?;
                    let src = peer_to_dest.get(&from)
                        .filter(|(_, t)| t.elapsed() < IDLE_TIMEOUT)
                        .map_or(from, |(addr, _)| *addr);
                    Ok::<_, std::io::Error>(reply(src, &buf[..n]))
                });
                match result {
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                    Ok(true) => (),
                    Ok(false) => break,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionRefused |
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::HostUnreachable |
                        std::io::ErrorKind::NetworkUnreachable) => {
                        sleep(Duration::from_millis(5)).await;
                        continue;
                    }
                    Err(_) => break,
                };
                idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
            }
        }
    }
}

type Mailbox = (usize, mpsc::Sender<Vec<u8>>);

/// Exactly one consumer per flow, including while its first route is pending.
#[derive(Default)]
pub(super) struct Mailboxes(HashMap<(SocketAddr, SocketAddr), Mailbox>);

impl Mailboxes {
    pub(super) fn enqueue(
        &mut self,
        key: (SocketAddr, SocketAddr),
        epoch: usize,
        data: &[u8],
        mtu: usize,
    ) -> Option<mpsc::Receiver<Vec<u8>>> {
        if let Some((generation, tx)) = self.0.get(&key)
            && *generation == epoch
            && !tx.is_closed()
        {
            match tx.try_send(data.to_vec()) {
                Ok(()) => return None,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    dropped();
                    return None;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        }
        if self.0.len() >= MAX_FLOWS {
            self.0
                .retain(|_, (generation, tx)| *generation == epoch && !tx.is_closed());
            if self.0.len() >= MAX_FLOWS {
                dropped();
                return None;
            }
        }
        let (tx, rx) = mpsc::channel((65536 / mtu.max(1)).clamp(1, 48));
        tx.try_send(data.to_vec()).ok()?;
        self.0.insert(key, (epoch, tx));
        Some(rx)
    }
}

pub(super) fn dropped() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static DROPS: AtomicUsize = AtomicUsize::new(0);
    let n = DROPS.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
    if n.is_power_of_two() {
        eprintln!("[tun] queue drops: {n}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    use tokio::time::{Duration, timeout};

    #[tokio::test]
    async fn shared_receive_buffer_keeps_large_datagrams_intact() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pool = FlowPool::default();
        let (tx, mut rx) = mpsc::unbounded_channel();
        let key = FlowKey {
            source: "192.0.2.9:2300".parse().unwrap(),
            destination: peer.local_addr().unwrap(),
            peer: peer.local_addr().unwrap(),
            generation: 1,
        };
        pool.send(key, b"hello", move |_, bytes| tx.send(bytes.to_vec()).is_ok()).unwrap();
        timeout(Duration::from_secs(3), async {
            let (_, addr) = peer.recv_from(&mut [0; 8]).await.unwrap();
            for size in [60000, 17, 16385] {
                let payload = vec![size as u8; size];
                peer.send_to(&payload, addr).await.unwrap();
                assert_eq!(rx.recv().await.unwrap(), payload);
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn alias_isolation_and_cross_port_reply() {
        timeout(Duration::from_secs(3), async {
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let pool = FlowPool::default();
            let (tx, mut rx) = mpsc::unbounded_channel();
            let mut before = None;
            for alias in ["198.18.0.1:1234", "198.18.0.2:1234"] {
                let destination = alias.parse().unwrap();
                let key = FlowKey {
                    source: "192.0.2.9:2300".parse().unwrap(),
                    destination,
                    peer: a.local_addr().unwrap(),
                    generation: 3,
                };
                let tx = tx.clone();
                pool.send(key, b"query", move |source, _| tx.send(source).is_ok()).unwrap();
                let (_,nat) = a.recv_from(&mut [0; 8]).await.unwrap();
                assert_ne!(before, Some(nat));
                before = Some(nat);
                a.send_to(b"reply",nat).await.unwrap();
                assert_eq!(rx.recv().await, Some(destination));
                b.send_to(b"cross",nat).await.unwrap();
                assert_eq!(rx.recv().await, Some(b.local_addr().unwrap()));
            }
        }).await.unwrap();
    }

    #[tokio::test]
    async fn pending_fifo_and_policy_replacement() {
        let key = (
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:2".parse().unwrap(),
        );
        let mut flows = Mailboxes::default();
        let mut first = flows.enqueue(key, 1, &[0], 1280).unwrap();
        for i in 1..32 {
            assert!(flows.enqueue(key, 1, &[i], 1280).is_none());
        }
        for i in 0..32 {
            assert_eq!(first.recv().await.unwrap(), [i]);
        }
        let mut second = flows.enqueue(key, 2, &[42], 1280).unwrap();
        assert!(first.recv().await.is_none());
        assert_eq!(second.recv().await.unwrap(), [42]);
        drop(second);
        assert!(flows.enqueue(key, 2, &[43], 1280).is_some());
    }

    #[tokio::test]
    async fn reuses_source_port_and_delivers_multiple_replies_per_packet() {
        timeout(Duration::from_secs(3), async {
            let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let peer = upstream.local_addr().unwrap();
            let key = FlowKey {
                source: "192.0.2.1:12345".parse().unwrap(),
                destination: peer,
                peer,
                generation: 1,
            };
            let pool = FlowPool::default();
            let (replies, mut rx) = tokio::sync::mpsc::unbounded_channel();
            for payload in [b"one", b"two"] {
                let replies = replies.clone();
                pool.send(key, payload, move |_from, bytes| {
                    replies.send(bytes.to_vec()).unwrap();
                    true
                });
            }
            let mut buf = [0; 32];
            let (n, src) = upstream.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"one");
            let (n, next) = upstream.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"two");
            assert_eq!(next, src);
            for payload in [b"abc", b"def", b"ghi"] {
                upstream.send_to(payload, src).await.unwrap();
                assert_eq!(rx.recv().await.unwrap(), payload);
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn full_cone_preserves_distinct_reply_source_for_multi_server_game_socket() {
        timeout(Duration::from_secs(3), async {
            let server_a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let server_b = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr_a = server_a.local_addr().unwrap();
            let addr_b = server_b.local_addr().unwrap();
            let game_src: SocketAddr = "198.19.254.2:45678".parse().unwrap();

            let pool = FlowPool::default();
            let (replies, mut rx) = tokio::sync::mpsc::unbounded_channel();

            let r1 = replies.clone();
            pool.send(
                FlowKey {
                    source: game_src,
                    destination: addr_a,
                    peer: addr_a,
                    generation: 7,
                },
                b"hello-a",
                move |from, bytes| {
                    r1.send((from, bytes.to_vec())).unwrap();
                    true
                },
            );
            let r2 = replies.clone();
            pool.send(
                FlowKey {
                    source: game_src,
                    destination: addr_b,
                    peer: addr_b,
                    generation: 7,
                },
                b"hello-b",
                move |from, bytes| {
                    r2.send((from, bytes.to_vec())).unwrap();
                    true
                },
            );

            let mut buf = [0; 32];
            let (na, nat_a) = server_a.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..na], b"hello-a");
            let (nb, nat_b) = server_b.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..nb], b"hello-b");
            // True Full-Cone: both servers see the SAME external NAT port!
            assert_eq!(nat_a, nat_b);

            server_b.send_to(b"reply-from-b", nat_b).await.unwrap();
            let (from_b, data_b) = rx.recv().await.unwrap();
            assert_eq!(from_b, addr_b);
            assert_eq!(data_b, b"reply-from-b");

            server_a.send_to(b"reply-from-a", nat_a).await.unwrap();
            let (from_a, data_a) = rx.recv().await.unwrap();
            assert_eq!(from_a, addr_a);
            assert_eq!(data_a, b"reply-from-a");
        })
        .await
        .unwrap();
    }
}
