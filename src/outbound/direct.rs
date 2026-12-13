use std::io;
use std::net::SocketAddr;



use crate::dns::DnsResolver;
use crate::outbound::OutboundManager;
use crate::outbound::tls::BoxStream;
use crate::route::Target;

async fn resolve_direct_addrs(target: &Target, dns: &DnsResolver) -> io::Result<Vec<SocketAddr>> {
    match target.ip() {
        Some(ip) => Ok(vec![SocketAddr::new(ip, target.port())]),
        None => dns.resolve(&target.dns_name(), target.port()).await,
    }
}

fn check_local_destination(addr: SocketAddr, blocked_local_ports: &[u16]) -> io::Result<()> {
    let ip = addr.ip().to_canonical();
    // Unspecified destinations can also reach local listeners on some platforms.
    if (ip.is_loopback() || ip.is_unspecified()) && blocked_local_ports.contains(&addr.port()) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "blocked direct destination on a local listener port",
        ));
    }
    Ok(())
}

impl OutboundManager {
    pub(crate) async fn resolve_direct_udp(
        &self,
        target: &Target,
        resolved: Option<&[SocketAddr]>,
    ) -> io::Result<SocketAddr> {
        let addr = match resolved {
            Some(addrs) => addrs.first().copied(),
            None => resolve_direct_addrs(target, self.dns()).await?.into_iter().next(),
        }
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no destination addresses"))?;
        check_local_destination(addr, &self.blocked_local_ports)?;
        Ok(addr)
    }
}

pub async fn connect_direct(
    target: &Target,
    dns: &DnsResolver,
    blocked_local_ports: &[u16],
) -> io::Result<BoxStream> {
    use tokio::time::{Duration, timeout};
    let host = target.dns_name();
    let port = target.port();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let mut lookup = Box::pin(dns.resolve_inner(&host, port, Some(&tx)));
    let first = tokio::select! {
        biased;
        all = &mut lookup => return connect_direct_addrs(&all?, blocked_local_ports).await,
        Some(ip) = rx.recv() => SocketAddr::new(ip, port),
    };
    if let Ok(all) = timeout(Duration::from_millis(40), &mut lookup).await {
        return connect_direct_addrs(&all?, blocked_local_ports).await;
    }
    check_local_destination(first, blocked_local_ports)?;
    let single = [first];
    let mut dial = Box::pin(connect_direct_addrs(&single, blocked_local_ports));
    let remaining = async {
        let mut rest = lookup.await?;
        rest.retain(|addr| *addr != first);
        connect_direct_addrs(&rest, blocked_local_ports).await
    };
    tokio::pin!(remaining);
    // Keep the original lookup alive, including when the early dial fails.
    // Drop both outstanding work and any losing socket on first success.
    tokio::select! {
        result = &mut dial => match result {
            Ok(stream) => Ok(stream),
            Err(first_err) => remaining.await.map_err(|_| first_err),
        },
        result = &mut remaining => match result {
            Ok(stream) => Ok(stream),
            Err(_) => dial.await,
        }
    }
}

pub async fn connect_direct_addrs(
    addrs: &[SocketAddr],
    blocked_local_ports: &[u16],
) -> io::Result<BoxStream> {
    for &addr in addrs {
        check_local_destination(addr, blocked_local_ports)?;
    }
    let stream = match addrs {
        [] => return Err(io::Error::new(io::ErrorKind::NotFound, "no destination addresses")),
        [addr] => {
            let stream = tokio::time::timeout(
                std::time::Duration::from_millis(2500),
                crate::egress::tcp(*addr),
            ).await??;
            let _ = stream.set_nodelay(true);
            stream
        }
        _ => super::tls::stagger(addrs.to_vec(), crate::egress::tcp).await?,
    };
    Ok(Box::new(stream))
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Arc;

    use super::*;
    use crate::config::DnsConfig;
    use crate::outbound::OutboundManager;

    fn manager() -> OutboundManager {
        OutboundManager::new(
            vec![],
            &HashMap::new(),
            vec![],
            Arc::new(DnsResolver::new(&DnsConfig {
                system_resolver_fallback: Some(true),
                ..Default::default()
            })),
            vec![5353],
        )
    }

    #[tokio::test]
    async fn direct_udp_checks_literal_destinations() {
        let manager = manager();
        for host in ["127.1.2.3", "::1", "::ffff:127.1.2.3", "0.0.0.0", "::"] {
            let target = Target::new(host, 5353).unwrap();
            let err = manager.resolve_direct_udp(&target, None).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied, "{host}");
        }
        for (host, port) in [("127.0.0.1", 5354), ("192.0.2.1", 5353)] {
            let target = Target::new(host, port).unwrap();
            assert_eq!(
                manager.resolve_direct_udp(&target, None).await.unwrap(),
                SocketAddr::new(host.parse().unwrap(), port)
            );
        }
    }

    #[tokio::test]
    async fn direct_udp_checks_resolved_destinations() {
        let manager = manager();
        let target = Target::new("localhost", 5353).unwrap();
        let err = manager.resolve_direct_udp(&target, None).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn direct_guard_checks_mapped_socket_addresses() {
        let addr = "[::ffff:127.1.2.3]:5353".parse().unwrap();
        assert_eq!(
            check_local_destination(addr, &[5353]).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
