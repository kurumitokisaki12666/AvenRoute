use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, sleep, timeout};

const MAX_FLOWS: usize = 1024;
const QUEUE_SIZE: usize = 512;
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

#[derive(Clone, Default)]
pub(super) struct FlowPool(Arc<Mutex<HashMap<ConeKey, mpsc::Sender<(SocketAddr, Vec<u8>)>>>>);

impl FlowPool {
    pub(super) fn send(
        &self,
        key: FlowKey,
        payload: &[u8],
        reply: impl FnMut(&[u8]) -> bool + Send + 'static,
    ) {
        let cone = ConeKey {
            source: key.source,
            ipv4: key.peer.is_ipv4(),
            generation: key.generation,
        };
        let mut flows = self.0.lock().unwrap();
        if let Some(tx) = flows.get(&cone) {
            match tx.try_send((key.peer, payload.to_vec())) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => (),
            }
        }
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= MAX_FLOWS {
            return;
        }
        let (tx, rx) = mpsc::channel(QUEUE_SIZE);
        if tx.try_send((key.peer, payload.to_vec())).is_ok() {
            flows.insert(cone, tx);
            tokio::spawn(run_flow(key.peer, rx, reply));
        }
    }
}

async fn run_flow(
    initial_peer: SocketAddr,
    mut rx: mpsc::Receiver<(SocketAddr, Vec<u8>)>,
    mut reply: impl FnMut(&[u8]) -> bool,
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
    let mut buffer = vec![0; 65_535];
    let idle = sleep(IDLE_TIMEOUT);
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = &mut idle => break,
            packet = rx.recv() => {
                let Some((peer, packet)) = packet else { break };
                if !matches!(timeout(Duration::from_secs(4), socket.send_to(&packet, peer)).await, Ok(Ok(_))) {
                    break;
                }
                idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
            }
            result = socket.recv_from(&mut buffer) => {
                let Ok((n, _from)) = result else { break };
                idle.as_mut().reset(Instant::now() + IDLE_TIMEOUT);
                if !reply(&buffer[..n]) { break; }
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
    ) {
        let mut flows = self.0.lock().unwrap();
        if let Some(tx) = flows.get(&key) {
            match tx.try_send(payload.to_vec()) {
                Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => return,
                Err(mpsc::error::TrySendError::Closed(_)) => (),
            }
        }
        flows.retain(|_, tx| !tx.is_closed());
        if flows.len() >= MAX_FLOWS {
            return;
        }
        let (tx, rx) = mpsc::channel(QUEUE_SIZE);
        if tx.try_send(payload.to_vec()).is_ok() {
            flows.insert(key, tx);
            tokio::spawn(async move {
                let _ = crate::outbound::udp::run_udp_session(&cfg, target, &dns, rx, reply).await;
            });
        }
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
                pool.send(key, payload, move |bytes| {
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
}
