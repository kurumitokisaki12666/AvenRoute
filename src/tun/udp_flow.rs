use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

const MAX_FLOWS: usize = 4096;
const QUEUE_SIZE: usize = 1024;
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
        reply: impl FnMut(SocketAddr, &[u8]) -> bool + Send + 'static,
    ) -> Option<mpsc::Sender<DirectOutbound>> {
        let cone = ConeKey {
            source: key.source,
            ipv4: key.peer.is_ipv4(),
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
        tokio::spawn(run_flow(key.peer, rx, reply));
        Some(tx)
    }

    pub(super) fn send(
        &self,
        key: FlowKey,
        payload: &[u8],
        reply: impl FnMut(SocketAddr, &[u8]) -> bool + Send + 'static,
    ) -> Option<mpsc::Sender<DirectOutbound>> {
        let tx = self.get_or_spawn(key, reply)?;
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
    let mut peer_to_dest: HashMap<SocketAddr, SocketAddr> = HashMap::with_capacity(8);
    let mut buffer = vec![0; 65_535];
    let idle = sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => break,
            packet = rx.recv() => {
                let Some(pkt) = packet else { break };
                peer_to_dest.insert(pkt.peer, pkt.destination);
                if !matches!(timeout(Duration::from_secs(4), socket.send_to(&pkt.payload, pkt.peer)).await, Ok(Ok(_))) {
                    break;
                }
                idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
            }
            result = socket.recv_from(&mut buffer) => {
                let Ok((n, from)) = result else { break };
                idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
                let reply_src = peer_to_dest.get(&from).copied().unwrap_or(from);
                if !reply(reply_src, &buffer[..n]) { break; }
            }
        }
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
pub(super) struct ProxyFlowKey {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub outbound: String,
    pub generation: usize,
}

#[derive(Clone, Default)]
pub(super) struct ProxyFlowPool(Arc<Mutex<HashMap<ProxyFlowKey, mpsc::Sender<Vec<u8>>>>>);

impl ProxyFlowPool {
    pub(super) fn send(
        &self,
        key: ProxyFlowKey,
        cfg: crate::config::ProxyConfig,
        target: crate::route::Target,
        dns: Arc<crate::dns::DnsResolver>,
        payload: &[u8],
        reply: impl FnMut(&[u8]) -> bool + Send + 'static,
    ) -> Option<mpsc::Sender<Vec<u8>>> {
        let mut flows = self.0.lock().unwrap();
        if let Some(tx) = flows.get(&key)
            && !tx.is_closed()
        {
            let _ = tx.try_send(payload.to_vec());
            return Some(tx.clone());
        }
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= MAX_FLOWS {
            return None;
        }
        let (tx, rx) = mpsc::channel(QUEUE_SIZE);
        if tx.try_send(payload.to_vec()).is_ok() {
            flows.insert(key, tx.clone());
            tokio::spawn(async move {
                let _ = crate::outbound::udp::run_udp_session(&cfg, target, &dns, rx, reply).await;
            });
            return Some(tx);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UdpSocket;
    use tokio::time::{Duration, timeout};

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
