//! One owner for Wintun. API toggles are serialized with policy reloads.
use super::{CaptureChecks, TunConfig, WindowsTun};
use crate::{config::AppConfig, inbound::ConnectionTracker, route::Router};
use std::{
    io,
    sync::{Arc, RwLock},
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinSet,
};

pub(crate) struct Plan {
    cfg: TunConfig,
    checks: Option<CaptureChecks>,
}

impl Plan {
    pub fn new(cfg: &AppConfig, providers: &crate::provider::LoadedProviders) -> Self {
        let checks = (cfg.tun.auto_route && !cfg.tun.route_addresses.is_empty())
            .then(|| CaptureChecks::collect(cfg, &providers.proxy_sets, false));
        Self {
            cfg: cfg.tun.clone(),
            checks,
        }
    }
}

type Reply = oneshot::Sender<io::Result<()>>;
pub(crate) struct Switch {
    plan: RwLock<Arc<Plan>>,
    active: RwLock<Option<TunConfig>>,
    tx: mpsc::Sender<(bool, Reply)>,
}

impl Switch {
    pub fn new(plan: Plan, enabled: bool) -> (Arc<Self>, mpsc::Receiver<(bool, Reply)>) {
        let (tx, rx) = mpsc::channel(1);
        let active = RwLock::new(enabled.then(|| plan.cfg.clone()));
        (
            Arc::new(Self {
                tx,
                active,
                plan: RwLock::new(Arc::new(plan)),
            }),
            rx,
        )
    }

    pub fn update(&self, plan: Plan) {
        *self.plan.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(plan);
    }

    pub fn current(&self) -> Option<TunConfig> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub async fn set(&self, enabled: bool) -> io::Result<()> {
        let (tx, rx) = oneshot::channel();
        self.tx
            .try_send((enabled, tx))
            .map_err(|_| io::Error::other("TUN switch busy"))?;
        rx.await
            .map_err(|_| io::Error::other("TUN worker stopped"))?
    }

    pub async fn run(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<(bool, Reply)>,
        initial: Option<WindowsTun>,
        router: Arc<RwLock<Arc<Router>>>,
        tracker: Arc<ConnectionTracker>,
    ) -> io::Result<()> {
        let mut tasks = JoinSet::new();
        if let Some(tun) = initial {
            let cfg = self
                .current()
                .ok_or_else(|| io::Error::other("missing TUN config"))?;
            tasks.spawn(tun.serve(cfg, router.clone(), tracker.clone(), None));
        }
        loop {
            tokio::select! {
                biased;
                result = tasks.join_next(), if !tasks.is_empty() => {
                    // Same fail-closed behavior as a startup TUN failure.
                    return match result {
                        Some(Ok(Err(e))) => Err(e),
                        _ => Err(io::Error::other("Windows TUN stopped unexpectedly")),
                    };
                }
                command = rx.recv() => {
                    let Some((enable, reply)) = command else { return Ok(()); };
                    let result = if enable == self.current().is_some() {
                        Ok(())
                    } else if enable {
                        self.start(&mut tasks, router.clone(), tracker.clone()).await
                    } else {
                        // Wait for route and session guards before unbinding egress.
                        tasks.shutdown().await;
                        crate::egress::disable();
                        *self.active.write().unwrap_or_else(|e| e.into_inner()) = None;
                        println!("TUN-OFF");
                        Ok(())
                    };
                    let _ = reply.send(result);
                }
            }
        }
    }

    async fn start(
        &self,
        tasks: &mut JoinSet<io::Result<()>>,
        router: Arc<RwLock<Arc<Router>>>,
        tracker: Arc<ConnectionTracker>,
    ) -> io::Result<()> {
        let plan = self.plan.read().unwrap_or_else(|e| e.into_inner()).clone();
        let mut cfg = plan.cfg.clone();
        cfg.enable = true;
        if let Some(checks) = &plan.checks {
            for warning in checks.validate(&cfg, false).await? {
                eprintln!("[warn] {warning}");
            }
        }
        let setup = cfg.clone();
        let opened = tokio::task::spawn_blocking(move || {
            if setup.auto_route {
                crate::egress::enable()?;
            }
            WindowsTun::open(&setup)
        })
        .await
        .map_err(io::Error::other)
        .and_then(|res| res);
        let tun = opened.inspect_err(|_| crate::egress::disable())?;
        let (tx, rx) = oneshot::channel();
        tasks.spawn(tun.serve(cfg.clone(), router, tracker, Some(tx)));
        if rx.await.is_err() {
            tasks.shutdown().await;
            crate::egress::disable();
            return Err(io::Error::other("TUN data plane failed to start"));
        }
        *self.active.write().unwrap_or_else(|e| e.into_inner()) = Some(cfg);
        Ok(())
    }
}
