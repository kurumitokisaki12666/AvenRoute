use super::{Duration, Future, IpAddr, Upstream, io, timeout};

pub(crate) type Hint<'a> = Option<&'a tokio::sync::mpsc::Sender<IpAddr>>;

// A slow second family should cost at most one grace window per host.
// Remember only timing, never an address. A policy reload starts fresh.
#[derive(Default)]
pub(super) struct SlowFamilies(
    std::sync::Mutex<std::collections::HashMap<Box<str>, std::time::Instant>>,
);

impl SlowFamilies {
    fn recent(&self, host: &str) -> bool {
        self.0.lock().is_ok_and(|times| {
            times
                .get(host)
                .is_some_and(|until| *until > std::time::Instant::now())
        })
    }

    fn record(&self, host: &str) {
        if let Ok(mut times) = self.0.lock() {
            let now = std::time::Instant::now();
            if times.len() >= 128 {
                times.retain(|_, until| *until > now);
            }
            if times.len() < 128 {
                times.insert(host.into(), now + Duration::from_secs(30));
            }
        }
    }
}

impl super::DnsResolver {
    pub(crate) async fn finish_pair<F: Future>(&self, host: &str, lookup: F) -> Option<F::Output> {
        if self.slow_families.recent(host) {
            return None;
        }
        match timeout(Duration::from_millis(40), lookup).await {
            Ok(result) => Some(result),
            Err(_) => {
                self.slow_families.record(host);
                None
            }
        }
    }
}

#[test]
fn slow_family_timing_is_bounded_expires_and_never_transfers_between_hosts() {
    let times = SlowFamilies::default();
    times.record("a.test");
    assert!(times.recent("a.test"));
    assert!(!times.recent("b.test"));
    times
        .0
        .lock()
        .unwrap()
        .insert("a.test".into(), std::time::Instant::now());
    assert!(!times.recent("a.test"));
    for i in 0..200 {
        times.record(&format!("{i}.test"));
    }
    assert_eq!(times.0.lock().unwrap().len(), 128);
}

// Hedge only adjacent peers of the same transport in one selected DNS tier.
// Never speculate across a policy, fallback boundary or system resolver.
pub(super) async fn first_usable<'a, T, F, Fut>(
    mut servers: &'a [Upstream],
    run: F,
) -> io::Result<T>
where
    F: Fn(&'a Upstream) -> Fut,
    Fut: Future<Output = io::Result<T>>,
{
    let mut last = io::ErrorKind::NotFound.into();
    while let Some((first, rest)) = servers.split_first() {
        servers = rest;
        // Transport futures contain TLS and bootstrap state. Keep them off
        // the inbound task's poll stack, especially for Windows debug builds.
        let mut primary = Box::pin(run(first));
        let result = if let Some((peer, tail)) = rest.split_first()
            && !matches!(first, Upstream::System)
            && std::mem::discriminant(first) == std::mem::discriminant(peer)
        {
            match timeout(Duration::from_millis(150), &mut primary).await {
                Ok(result) => result,
                Err(_) => {
                    servers = tail;
                    let mut secondary = Box::pin(run(peer));
                    tokio::select! {
                        a = &mut primary => if a.is_ok() { a } else { secondary.await },
                        b = &mut secondary => if b.is_ok() { b } else { primary.await },
                    }
                }
            }
        } else {
            primary.await
        };
        match result {
            Ok(value) => return Ok(value),
            Err(e) => last = e,
        }
    }
    Err(last)
}

// Only direct TCP can subscribe. The unresolved family stays alive while
// the first address is tried. Neither the cache nor IP rules see the hint.
pub(crate) async fn families(
    v4: impl Future<Output = io::Result<Vec<IpAddr>>>,
    v6: impl Future<Output = io::Result<Vec<IpAddr>>>,
    hint: Hint<'_>,
) -> io::Result<Vec<IpAddr>> {
    let mut v4 = Box::pin(v4);
    let mut v6 = Box::pin(v6);
    let notify = |answer: &io::Result<Vec<IpAddr>>| {
        if let Some(tx) = hint
            && let Ok(ips) = answer
            && let Some(ip) = ips.first()
        {
            let _ = tx.try_send(ip.to_canonical());
        }
    };
    let (first, second) = tokio::select! {
        biased;
        a = &mut v4 => {
            notify(&a);
            (a, v6.await)
        }
        b = &mut v6 => {
            notify(&b);
            (v4.await, b)
        }
    };
    match (first, second) {
        (Ok(mut a), Ok(b)) => {
            a.extend(b);
            Ok(a)
        }
        (Ok(ips), Err(_)) | (Err(_), Ok(ips)) if !ips.is_empty() => Ok(ips),
        (Err(e), _) | (_, Err(e)) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use tokio::time::sleep;

    #[tokio::test]
    async fn early_v6_is_partial_and_empty_answers_do_not_win() {
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let ip = "::1".parse().unwrap();
        let lookup = families(pending(), ready(Ok(vec![ip])), Some(&tx));
        tokio::select! {
            _ = lookup => panic!("incomplete lookup finished"),
            hint = rx.recv() => assert_eq!(hint, Some(ip)),
            _ = sleep(Duration::from_secs(1)) => panic!("missing hint"),
        }
        let full = families(ready(Ok(vec![])), ready(Ok(vec![ip])), Some(&tx))
            .await
            .unwrap();
        assert_eq!(full, vec![ip]);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn slow_dns_does_not_speculate_across_transports() {
        let servers = [
            Upstream::Udp("127.0.0.1:53".parse().unwrap()),
            Upstream::System,
        ];
        let winner = first_usable(&servers, |server| async move {
            assert!(matches!(server, Upstream::Udp(_)));
            sleep(Duration::from_millis(220)).await;
            Ok(1)
        })
        .await
        .unwrap();
        assert_eq!(winner, 1);
    }

    #[tokio::test]
    async fn failed_peer_does_not_cancel_a_slow_success() {
        let servers = [53, 54].map(|port| Upstream::Udp(([127, 0, 0, 1], port).into()));
        let result = first_usable(&servers, |server| async move {
            if matches!(server, Upstream::Udp(a) if a.port() == 53) {
                sleep(Duration::from_millis(220)).await;
                return Ok(1);
            }
            Err(io::ErrorKind::TimedOut.into())
        })
        .await
        .unwrap();
        assert_eq!(result, 1);
    }
}
