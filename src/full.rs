mod api;
mod egress;
mod config;
mod dns;
mod geoip;
mod inbound;
mod ip_device;
mod outbound;
mod provider;
mod rewrite;
mod hooks;
mod local_tls;
mod payload;
mod schedule;
mod route;
mod tun;

use std::env;
use std::error::Error;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use api::ApiState;
use config::AuthCredential;
use dns::{DnsListener, DnsResolver};
use geoip::GeoIpDb;
use inbound::{ConnectionTracker, Inbound};
use outbound::OutboundManager;
use route::Router;

const EXAMPLE: &str = include_str!("../avenroute.example.toml");

fn validate_listener_conflicts(cfg: &config::AppConfig) -> io::Result<()> {
    let endpoints = [("mixed-port", cfg.mixed), ("socks-port", cfg.socks5),
        ("port", cfg.http_connect), ("redir-port", cfg.redir),
        ("external-controller", cfg.external_controller), ("dns.listen", dns::listener_addr(&cfg.dns)?)];
    for (i, &(label, addr)) in endpoints.iter().enumerate() {
        let Some(addr) = addr.filter(|s| s.port() != 0) else { continue };
        for &(other, candidate) in &endpoints[..i] {
            let Some(candidate) = candidate.filter(|s| s.port() == addr.port()) else { continue };
            let a = addr.ip().to_canonical();
            let b = candidate.ip().to_canonical();
            if a == b || (a.is_ipv4() == b.is_ipv4() && (a.is_unspecified() || b.is_unspecified())) {
                return Err(io::Error::new(io::ErrorKind::AddrInUse,
                    format!("listener conflict: {label} and {other} overlap on port {}", addr.port())));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn static_bind_conflicts_respect_dynamic_ports_and_interfaces() {
    let mut cfg = config::load_config(Some(std::path::Path::new("cfg.yaml")),
        "mixed-port: 0\nsocks-port: 0\nport: 8080\nexternal-controller: 127.0.0.2:8080").unwrap();
    assert!(validate_listener_conflicts(&cfg).is_ok());
    cfg.redir = Some("0.0.0.0:8080".parse().unwrap());
    assert!(validate_listener_conflicts(&cfg).unwrap_err().to_string().contains("redir-port"));
    cfg.redir = None;
    cfg.dns.enable = true;
    cfg.dns.listen = Some("127.0.0.1:8080".into());
    assert!(validate_listener_conflicts(&cfg).unwrap_err().to_string().contains("dns.listen"));
}

fn main() -> Result<(), Box<dyn Error>> {
    #[cfg(target_os = "android")]
    if let Some(owner) = std::env::var("KAZENLO_OWNER_PID").ok().and_then(|s| s.parse::<i32>().ok()).filter(|pid| *pid > 1) {
        // Android can kill the whole Java process without calling Service.onDestroy.
        // Signal zero probes existence only. Never signal the parent.
        std::thread::Builder::new().name("vpn-owner".into()).spawn(move || loop {
            if unsafe { libc::kill(owner, 0) } != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                std::process::exit(0);
            }
            std::thread::sleep(std::time::Duration::from_secs(1));
        })?;
    }
    let args: Vec<String> = env::args().skip(1).collect();
    if args.iter().any(|a| a == "--check") {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        let result = runtime.block_on(cli(args));
        // A timed-out blocking provider read or OS lookup must not extend the CLI deadline.
        runtime.shutdown_background();
        return result;
    }
    tokio::runtime::Runtime::new()?.block_on(cli(args))
}

async fn cli(args: Vec<String>) -> Result<(), Box<dyn Error>> {
    #[cfg(windows)]
    if args.as_slice() == ["--recover-tun"] || args.as_slice() == ["--recover-tun","--force"] {
        match tun::recover_windows(args.len()==2) {
            Ok(n)=>println!("TUN-RECOVERED {n}"),
            Err(e)=>{println!("TUN-RECOVERED-FAILED {e}"); return Err(e.into());}
        }
        return Ok(());
    }
    const USAGE: &str = "usage: avenroute [-f FILE | FILE | --check FILE [--offline] [--check-timeout SECS]]";
    if matches!(args.as_slice(), [arg] if arg == "--version" || arg == "-v") {
        println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    if matches!(args.as_slice(), [arg] if arg == "--help" || arg == "-h") {
        println!("{USAGE}\nSupports YAML, JSON and TOML. Default check timeout: 30 seconds. Omit FILE to run the example.");
        return Ok(());
    }
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, USAGE);
    if args.iter().any(|a| a == "--check") {
        let mut offline = false;
        let mut check = false;
        let mut timeout = None;
        let mut path = None;
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--check" if !check => check = true,
                "--offline" if !offline => offline = true,
                "--check-timeout" if timeout.is_none() => {
                    let secs = args.next().and_then(|s| s.parse::<u32>().ok()).filter(|n| *n > 0)
                        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--check-timeout requires positive seconds"))?;
                    timeout = Some(secs);
                }
                value if !value.starts_with('-') && path.is_none() => path = Some(PathBuf::from(value)),
                _ => return Err(invalid().into()),
            }
        }
        let config_path = path.ok_or_else(invalid)?;
        let seconds = timeout.unwrap_or(30);
        let limit = std::time::Duration::from_secs(seconds.into());
        return tokio::time::timeout(limit, run(Some(config_path), true, offline)).await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("--check timed out after {seconds}s")))?;
    }
    let path = match args.as_slice() {
        [] => None,
        [flag, path] if !path.starts_with('-') && matches!(flag.as_str(), "-f" | "--config") => Some(path.into()),
        [path] if !path.starts_with('-') => Some(path.into()),
        _ => return Err(invalid().into()),
    };
    run(path, false, false).await
}

async fn run(config_path: Option<PathBuf>, check_only: bool, offline: bool) -> Result<(), Box<dyn Error>> {
    let base_dir = config_path
        .as_deref()
        .and_then(|p| p.parent())
        .map(PathBuf::from);
    let source = match &config_path {
        Some(path) => {
            let path = path.clone();
            tokio::task::spawn_blocking(move || {
                provider::read_bounded_text(&path, config::MAX_CONFIG_BYTES)
            }).await??
        }
        None => EXAMPLE.to_owned(),
    };

    let mut cfg = config::load_config(config_path.as_deref(), &source)?;
    if !check_only && cfg.source_format == "legacy-toml"
        && let Ok(endpoint) = env::var("AVENROUTE_DESKTOP_API")
    {
        let addr = endpoint.parse::<std::net::SocketAddr>()?;
        let token = env::var("AVENROUTE_DESKTOP_TOKEN")?;
        if !addr.ip().is_loopback() || addr.port()==0 || token.len()!=64 || !token.bytes().all(|v|v.is_ascii_hexdigit()) {
            return Err("invalid local controller".into());
        }
        cfg.external_controller=Some(addr);
        cfg.secret=Some(token);
    }
    #[cfg(windows)]
    let tun_enabled = match env::var("AVENROUTE_TUN_ENABLE").as_deref() {
        Ok("1") => true,
        Ok("0") => false,
        _ => cfg.tun.enable,
    };
    #[cfg(not(windows))]
    let tun_enabled = cfg.tun.enable;
    if cfg.mixed.is_none() && cfg.socks5.is_none() && cfg.http_connect.is_none()
        && cfg.redir.is_none() && !tun_enabled && !(cfg.dns.enable && cfg.dns.listen.is_some())
    {
        return Err(io::Error::new(io::ErrorKind::InvalidInput,
            "no inbound configured: specify mixed-port, socks-port, port, redir-port, DNS or TUN").into());
    }
    validate_listener_conflicts(&cfg)?;
    for warning in &cfg.warnings {
        eprintln!("[warn] {warning}");
    }

    if let Some(addr) = cfg.external_controller {
        api::validate_bind(addr, cfg.secret.as_deref())?;
    }

    // Load providers (proxy-providers & rule-providers)
    let provider_total = cfg.proxy_providers.len() + cfg.rule_providers.len();
    if !check_only && provider_total > 0 {
        eprintln!("[info] loading {provider_total} providers...");
    }
    let mut providers = provider::load_all_providers(
        &cfg.proxy_providers,
        &cfg.rule_providers,
        base_dir.as_deref(),
        cfg.strict_routing,
        check_only,
        offline,
    )
    .await?;
    providers.require_available(&cfg, check_only)?;
    if !check_only && provider_total > 0 {
        eprintln!("[info] providers ready");
    }
    let policy_warnings = cfg.validate_policy_outbounds(&mut providers.proxy_sets)?;
    for warning in &policy_warnings {
        eprintln!("[warn] {warning}");
    }
    for warning in &providers.warnings {
        eprintln!("[warn] {warning}");
    }

    let dns = Arc::new(DnsResolver::with_domain_sets(
        &cfg.dns,
        &providers.rule_sets,
        base_dir.as_deref(),
    ));
    for warning in &dns.warnings {
        eprintln!("[warn] {warning}");
    }
    let geoip = Arc::new(GeoIpDb::load(cfg.mmdb_path.as_deref(), base_dir.as_deref()));
    if !check_only && let Some(mmdb) = geoip.loaded_path() {
        eprintln!("[info] loaded GeoIP database: {}", mmdb.display());
    }

    let global_target = if cfg
        .proxy_groups
        .iter()
        .any(|g| g.name.eq_ignore_ascii_case("GLOBAL"))
    {
        "GLOBAL".to_owned()
    } else if let Some(first_group) = cfg.proxy_groups.first() {
        first_group.name.clone()
    } else {
        cfg.default_target.clone()
    };

    #[cfg(windows)]
    let capture_warnings = if tun_enabled && cfg.tun.auto_route {
        let warnings = if !cfg.tun.route_addresses.is_empty() {
            tun::validate_capture(&cfg.tun, &cfg, &providers.proxy_sets, check_only, offline).await?
        } else {
            Vec::new()
        };
        if !check_only { egress::enable()?; }
        for warning in &warnings {
            eprintln!("[warn] {warning}");
        }
        warnings
    } else {
        Vec::new()
    };
    // Only the local authenticated desktop controller can opt into live TUN.
    #[cfg(windows)]
    let runtime = (!check_only && cfg.external_controller.is_some_and(|a| a.ip().is_loopback())
        && cfg.secret.as_ref().is_some_and(|s| !s.trim().is_empty())
        && env::var("AVENROUTE_RUNTIME_TUN").as_deref() == Ok("1")
        && env::var_os("AVENROUTE_TUN_ENABLE").is_none())
        .then(|| tun::runtime::Switch::new(tun::runtime::Plan::new(&cfg, &providers), tun_enabled));
    // A check still loads providers and compiles the complete routing policy.
    async fn bind_tcp(addr: Option<std::net::SocketAddr>, check: bool) -> io::Result<Option<TcpListener>> {
        match addr {
            Some(addr) if !check => TcpListener::bind(addr).await.map(Some),
            _ => Ok(None),
        }
    }
    let socks_listener = bind_tcp(cfg.socks5, check_only).await?;
    let http_listener = bind_tcp(cfg.http_connect, check_only).await?;
    let mixed_listener = bind_tcp(cfg.mixed, check_only).await?;
    let redir_listener = bind_tcp(cfg.redir, check_only).await?;
    let api_listener = bind_tcp(cfg.external_controller, check_only).await?;

    let mut blocked_local_ports = Vec::new();
    if let Some(l) = &redir_listener {
        blocked_local_ports.push(l.local_addr()?.port());
        println!("Redir listening on {}", l.local_addr()?);
    }
    let dns_listener = if check_only { None } else { DnsListener::bind(&cfg.dns).await? };
    if let Some(l) = &dns_listener {
        blocked_local_ports.push(l.local_addr()?.port());
    }
    let socks_port = if let Some(l) = &socks_listener {
        let p = l.local_addr()?.port();
        blocked_local_ports.push(p);
        p
    } else {
        0
    };
    let http_port = if let Some(l) = &http_listener {
        let p = l.local_addr()?.port();
        blocked_local_ports.push(p);
        p
    } else {
        0
    };
    let mixed_port = if let Some(l) = &mixed_listener {
        let p = l.local_addr()?.port();
        blocked_local_ports.push(p);
        p
    } else {
        0
    };
    if let Some(l) = &api_listener {
        blocked_local_ports.push(l.local_addr()?.port());
    }

    let missing_http_rule_providers: std::collections::BTreeMap<String, crate::config::RuleProviderConfig> =
        if !check_only && !offline {
            cfg.rule_providers
                .iter()
                .filter(|(name, rp)| {
                    rp.provider_type.eq_ignore_ascii_case("http")
                        && providers.rule_sets.get(*name).is_none_or(Vec::is_empty)
                })
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        } else {
            std::collections::BTreeMap::new()
        };
    let bootstrap_ctx = if !missing_http_rule_providers.is_empty() && (mixed_port > 0 || http_port > 0) {
        Some((
            missing_http_rule_providers,
            cfg.clone(),
            providers.rule_sets.clone(),
            cfg.default_target.clone(),
            global_target.clone(),
            cfg.strict_routing,
            base_dir.clone(),
            Arc::clone(&geoip),
        ))
    } else {
        None
    };

    let sites = crate::route::Sites::load(&cfg, base_dir.as_deref(), &providers.rule_sets);
    let outbounds = Arc::new(
        OutboundManager::new(
            cfg.proxies,
            &providers.proxy_sets,
            cfg.proxy_groups,
            Arc::clone(&dns),
            blocked_local_ports.clone(),
        )
        .with_unified_delay(cfg.unified_delay),
    );

    let router = Arc::new(Router::new(
        cfg.rules,
        &providers.rule_sets,
        cfg.default_target,
        global_target,
        cfg.mode,
        Arc::clone(&outbounds),
        geoip,
        cfg.strict_routing, sites,
    )?);
    for warning in outbounds.warnings.iter().chain(&router.warnings) {
        eprintln!("[warn] {warning}");
    }

    let mut all_warnings = cfg.warnings;
    all_warnings.extend(policy_warnings);
    #[cfg(windows)]
    all_warnings.extend(capture_warnings);
    all_warnings.extend(dns.warnings.clone());
    all_warnings.extend(providers.warnings);
    all_warnings.extend(outbounds.warnings.clone());
    all_warnings.extend(router.warnings.clone());

    if check_only {
        println!("OK {} ({} warnings)", cfg.source_format, all_warnings.len());
        return Ok(());
    }
    let shared_router = Arc::new(RwLock::new(Arc::clone(&router)));
    let tracker = Arc::new(ConnectionTracker::new());
    if cfg.external_controller.is_some() {
        let weak=Arc::downgrade(&tracker);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                let Some(active)=weak.upgrade() else {break};
                let _=tokio::task::spawn_blocking(move || active.rewrite.tick()).await;
            }
        });
    }
    let auth: Arc<[AuthCredential]> = cfg.authentication.into();
    let slots = Arc::new(Semaphore::new(cfg.max_connections));

    // Get a usable Wintun session before announcing listener readiness.
    #[cfg(windows)]
    let prepared_tun = if tun_enabled {
        eprintln!("[info] opening Windows TUN...");
        Some(tun::WindowsTun::open(&cfg.tun)?)
    } else {
        None
    };

    for warning in providers.caches.publish() {
        eprintln!("[warn] {warning}");
        all_warnings.push(warning);
    }
    println!("AvenRoute {}", env!("CARGO_PKG_VERSION"));
    if let Some(l) = &socks_listener {
        println!("SOCKS5 {}", l.local_addr()?);
    }
    if let Some(l) = &http_listener {
        println!("HTTP CONNECT {}", l.local_addr()?);
    }
    if let Some(l) = &mixed_listener {
        println!("MIXED {}", l.local_addr()?);
    }
    if let Some(l) = &dns_listener {
        println!("DNS {}", l.local_addr()?);
    }
    if let Some(l) = &api_listener {
        println!("API {}", api::bind_info(l.local_addr()?));
    }

    let health_check_reload = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(run_health_checks(
        Arc::clone(&shared_router),
        Arc::clone(&health_check_reload),
    ));

    if let Some((
        missing_rule_providers,
        bootstrap_cfg,
        mut rule_sets,
        default_target,
        global_target,
        strict_routing,
        base_dir,
        geoip,
    )) = bootstrap_ctx
    {
        let proxy_port = if mixed_port > 0 { mixed_port } else { http_port };
        let shared = Arc::clone(&shared_router);
        let outbounds_ref = Arc::clone(&outbounds);
        let mut expected = Arc::clone(&router);
        tokio::spawn(async move {
            let proxy_url = format!("http://127.0.0.1:{proxy_port}");
            let mut remaining = missing_rule_providers;
            for delay_secs in [2u64, 8u64] {
                tokio::time::sleep(std::time::Duration::from_secs(delay_secs)).await;
                if remaining.is_empty() || !shared.read().is_ok_and(|r| Arc::ptr_eq(&r, &expected)) {
                    break;
                }
                eprintln!(
                    "[info] bootstrapping {} rule-provider(s) via local proxy {proxy_url}...",
                    remaining.len()
                );
                let Ok(fetched) = provider::load_rule_providers_via_proxy(
                    &remaining,
                    base_dir.as_deref(),
                    false,
                    &proxy_url,
                )
                .await
                else {
                    continue;
                };
                let mut newly_loaded = 0usize;
                for (name, rules) in fetched.rule_sets {
                    if !rules.is_empty() {
                        rule_sets.insert(name.clone(), rules);
                        remaining.remove(&name);
                        newly_loaded += 1;
                    }
                }
                if newly_loaded > 0 {
                    let sites = crate::route::Sites::load(&bootstrap_cfg, base_dir.as_deref(), &rule_sets);
                    match Router::new(
                        bootstrap_cfg.rules.clone(),
                        &rule_sets,
                        default_target.clone(),
                        global_target.clone(),
                        expected.mode(),
                        Arc::clone(&outbounds_ref),
                        Arc::clone(&geoip),
                        strict_routing,
                        sites,
                    ) {
                        Ok(updated) => {
                            // A concurrent subscription switch supersedes this bootstrap.
                            let Ok(mut guard) = shared.write() else { return };
                            if !Arc::ptr_eq(&guard, &expected) { return; }
                            guard.outbounds().invalidate_routes();
                            updated.set_mode(guard.mode());
                            expected = Arc::new(updated);
                            *guard = Arc::clone(&expected);
                            for warning in fetched.caches.publish() {
                                eprintln!("[warn] {warning}");
                            }
                            drop(guard);
                            eprintln!(
                                "[info] bootstrapped {newly_loaded} rule-provider(s) via proxy; routing table updated ({} remaining)",
                                remaining.len()
                            );
                        }
                        Err(err) => {
                            eprintln!("[warn] failed to rebuild router after rule-provider bootstrap: {err}");
                        }
                    }
                }
            }
        });
    }

    let addr = |l: &Option<TcpListener>| l.as_ref().map(TcpListener::local_addr).transpose();
    let listeners = [addr(&mixed_listener)?, addr(&socks_listener)?, addr(&http_listener)?,
        addr(&redir_listener)?, addr(&api_listener)?, dns_listener.as_ref().map(DnsListener::local_addr).transpose()?];
    let mut servers = JoinSet::new();
    #[cfg(windows)]
    let runtime_tun = if let Some((switch, rx)) = runtime {
        servers.spawn(switch.clone().run(rx, prepared_tun, shared_router.clone(), tracker.clone()));
        Some(switch)
    } else {
        if let Some(tun) = prepared_tun {
            servers.spawn(tun.serve(cfg.tun.clone(), shared_router.clone(), tracker.clone(), None));
        }
        None
    };
    #[cfg(not(windows))]
    if cfg.tun.enable {
        servers.spawn(tun::start_tun(
            cfg.tun.clone(),
            Arc::clone(&shared_router),
            Arc::clone(&tracker),
        ));
    }

    if let Some(l) = dns_listener {
        let r = Arc::clone(&shared_router);
        servers.spawn(async move { l.serve(r).await });
    }
    if let Some(l) = socks_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Socks5, r, s, a, t).await });
    }
    if let Some(l) = http_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Http, r, s, a, t).await });
    }
    if let Some(l) = mixed_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Mixed, r, s, a, t).await });
    }
    if let Some(l) = redir_listener {
        let r = Arc::clone(&shared_router);
        let s = Arc::clone(&slots);
        let a = Arc::clone(&auth);
        let t = Arc::clone(&tracker);
        servers.spawn(async move { serve_inbound(l, Inbound::Redir, r, s, a, t).await });
    }
    if let Some(l) = api_listener {
        let state = Arc::new(ApiState {
            router: Arc::clone(&shared_router),
            health_check_reload,
            tracker: Arc::clone(&tracker),
            secret: cfg.secret,
            authentication: auth,
            max_connections: cfg.max_connections,
            allow_lan: cfg.allow_lan,
            mixed_port,
            socks_port,
            http_port,
            source_format: RwLock::new(cfg.source_format),
            warnings: RwLock::new(all_warnings),
            listeners,
            #[cfg(windows)]
            runtime_tun,
            active_tun: tun_enabled.then_some(cfg.tun),
            tun_task: std::sync::Mutex::new(None),
            tun_active: std::sync::atomic::AtomicBool::new(false),
            blocked_local_ports,
        });
        servers.spawn(async move { api::serve(l, state).await });
    }

    let result: Result<(), Box<dyn Error>> = tokio::select! {
        result = servers.join_next() => match result {
            Some(Ok(result)) => result.map_err(Into::into),
            Some(Err(error)) => Err(error.into()),
            None => Ok(()),
        },
        result = wait_for_shutdown() => result.map_err(Into::into),
    };
    // Dropping the TUN task wakes Wintun's blocking reader before runtime exit.
    servers.shutdown().await;
    result
}

async fn wait_for_shutdown() -> std::io::Result<()> {
    #[cfg(windows)]
    {
        use tokio::signal::windows::{ctrl_close, ctrl_logoff, ctrl_shutdown};
        let (mut close, mut logoff, mut shutdown) = (ctrl_close()?, ctrl_logoff()?, ctrl_shutdown()?);
        tokio::select! {
            _ = close.recv() => Ok(()),
            _ = logoff.recv() => Ok(()),
            _ = shutdown.recv() => Ok(()),
            result = wait_for_stop() => result,
        }
    }
    #[cfg(not(windows))]
    wait_for_stop().await
}

async fn wait_for_stop() -> std::io::Result<()> {
    #[cfg(windows)]
    if let Some(path) = std::env::var_os("AVENROUTE_STOP_FILE") {
        let path = std::path::PathBuf::from(path);
        let mut interval = tokio::time::interval(std::time::Duration::from_millis(250));
        return tokio::select! {
            signal = tokio::signal::ctrl_c() => signal,
            _ = async {
                loop {
                    interval.tick().await;
                    if path.is_file() {
                        break;
                    }
                }
            } => Ok(()),
        };
    }
    tokio::signal::ctrl_c().await
}

async fn run_health_checks(
    shared_router: Arc<RwLock<Arc<Router>>>,
    reload: Arc<tokio::sync::Notify>,
) {
    loop {
        let outbounds = match shared_router.read() {
            Ok(router) => Arc::clone(router.outbounds()),
            Err(_) => return,
        };
        tokio::select! {
            biased;
            _ = reload.notified() => {},
            _ = outbounds.run_auto_checks() => return,
        }
    }
}

async fn serve_inbound(
    listener: TcpListener,
    inbound: Inbound,
    shared_router: Arc<RwLock<Arc<Router>>>,
    slots: Arc<Semaphore>,
    auth: Arc<[AuthCredential]>,
    tracker: Arc<ConnectionTracker>,
) -> io::Result<()> {
    loop {
        let (stream, _) = listener.accept().await?;
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            eprintln!("[warn] max_connections limit reached; dropping incoming connection");
            continue;
        };
        let router = shared_router.read().unwrap().clone();
        let auth = Arc::clone(&auth);
        let tracker = Arc::clone(&tracker);
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = inbound::handle(stream, inbound, &router, &auth, &tracker).await {
                eprintln!("Connection ended: {error}");
            }
        });
    }
}
