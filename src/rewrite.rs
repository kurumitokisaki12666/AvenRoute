use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct UrlRewriteRule {
    pub id: String,
    pub pattern: String,
    pub replacement: String,
    /// "302", "307", or "reject"
    #[serde(default = "default_rewrite_mode")]
    pub mode: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HeaderRewriteRule {
    pub id: String,
    pub pattern: String,
    pub header: String,
    pub value: String,
    /// "request" or "response"
    #[serde(default = "default_request_scope")]
    pub scope: String,
    /// "set" or "delete"
    #[serde(default = "default_set_action")]
    pub action: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MapLocalRule {
    pub id: String,
    pub pattern: String,
    #[serde(default = "default_status_200")]
    pub status: u16,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub body: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ScriptHookRule {
    pub id: String,
    pub name: String,
    /// "http-request", "http-response", or "cron"
    #[serde(default = "default_script_type")]
    pub hook_type: String,
    #[serde(default)]
    pub interval_seconds: u32,
    #[serde(default, alias = "schedule")]
    pub cron: Option<String>,
    pub pattern: String,
    #[serde(default)]
    pub script: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MitmConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub hostnames: Vec<String>,
    #[serde(default)]
    pub skip_server_cert_verify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct RewriteConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub url_rewrites: Vec<UrlRewriteRule>,
    #[serde(default)]
    pub header_rewrites: Vec<HeaderRewriteRule>,
    #[serde(default)]
    pub map_locals: Vec<MapLocalRule>,
    #[serde(default)]
    pub scripts: Vec<ScriptHookRule>,
    #[serde(default)]
    pub mitm: MitmConfig,
}

fn default_true() -> bool {
    true
}
fn default_rewrite_mode() -> String {
    "302".to_owned()
}
fn default_request_scope() -> String {
    "request".to_owned()
}
fn default_set_action() -> String {
    "set".to_owned()
}
fn default_status_200() -> u16 {
    200
}
fn default_content_type() -> String {
    "application/json; charset=utf-8".to_owned()
}
fn default_script_type() -> String {
    "http-request".to_owned()
}

pub enum RewriteAction {
    /// Return a synthetic HTTP response directly (302/307 redirect, 403 reject, or Map Local).
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Pass through, optionally mutating request headers.
    Pass(Vec<crate::hooks::Op>),
}

#[derive(Default)]
struct Compiled {
    tls: Option<crate::local_tls::Endpoint>,
    config: RewriteConfig,
    patterns: Vec<regex::Regex>,
    programs: Vec<crate::hooks::Program>,
    jobs: Vec<std::sync::Arc<Job>>,
}
struct Job {
    id: String,
    source: String,
    pattern: regex::Regex,
    period: std::time::Duration,
    cron: Option<crate::schedule::Cron>,
    state: std::sync::Mutex<JobState>,
}
struct JobState {
    next: std::time::Instant,
    last_minute: Option<i64>,
    runs: u64,
    errors: u64,
    headers: Vec<crate::hooks::Op>,
}
#[derive(Clone)]
pub struct RewriteEngine {
    cfg: std::sync::Arc<RwLock<std::sync::Arc<Compiled>>>,
}

impl RewriteEngine {
    pub fn new() -> Self {
        Self {
            cfg: Default::default(),
        }
    }
    pub fn tick(&self) {
        let jobs = match self.cfg.read() {
            Ok(c) if c.config.enabled => c.jobs.clone(),
            _ => return,
        };
        for job in jobs {
            let Ok(mut state) = job.state.lock() else {
                continue;
            };
            let now = std::time::Instant::now();
            if let Some(cron) = &job.cron {
                let wall = time::OffsetDateTime::now_utc();
                let minute = wall.unix_timestamp().div_euclid(60);
                if state.last_minute.is_some_and(|m| m >= minute) || !cron.matches(wall) {
                    continue;
                }
                state.last_minute = Some(minute);
            } else {
                if state.next > now {
                    continue;
                }
                state.next = now + job.period;
            }
            drop(state);
            let result = crate::hooks::javascript(&job.source, Some("TIMER"), false);
            if let Ok(mut s) = job.state.lock() {
                s.runs += 1;
                match result {
                    Some(ops) => s.headers = ops,
                    None => {
                        s.errors += 1;
                        s.headers.clear();
                    }
                }
            }
        }
    }
    pub fn jobs(&self) -> Value {
        let Ok(cfg) = self.cfg.read() else {
            return json!([]);
        };
        Value::Array(cfg.jobs.iter().filter_map(|job|{
            let s=job.state.lock().ok()?;
            Some(json!({"id":job.id,"runs":s.runs,"errors":s.errors,"interval_seconds":job.period.as_secs()}))
        }).collect())
    }
    pub fn snapshot(&self) -> Value {
        self.cfg
            .read()
            .ok()
            .and_then(|c| serde_json::to_value(&c.config).ok())
            .unwrap_or_else(|| json!({}))
    }

    // Compile the complete candidate before replacing the previous policy.
    pub fn update(&self, next: RewriteConfig) -> bool {
        let mut jobs = Vec::new();
        for rule in next
            .scripts
            .iter()
            .filter(|r| r.enabled && r.hook_type == "cron")
        {
            let cron = match &rule.cron {
                Some(expr) if rule.interval_seconds == 0 => {
                    let Some(schedule) = crate::schedule::Cron::parse(expr) else {
                        return false;
                    };
                    Some(schedule)
                }
                None if (1..=86400).contains(&rule.interval_seconds) => None,
                _ => return false,
            };
            if jobs.len() >= 8
                || rule.script.len() > 8192
                || rule.pattern.is_empty()
                || rule.pattern.len() > 2048
            {
                return false;
            }
            let Some(source) = rule.script.trim().strip_prefix("js:") else {
                return false;
            };
            if crate::hooks::javascript(source, None, false).is_none() {
                return false;
            }
            let Ok(pattern) = regex::RegexBuilder::new(&rule.pattern)
                .size_limit(256 * 1024)
                .dfa_size_limit(128 * 1024)
                .build()
            else {
                return false;
            };
            jobs.push(std::sync::Arc::new(Job {
                id: rule.id.clone(),
                source: source.into(),
                pattern,
                cron,
                period: std::time::Duration::from_secs(rule.interval_seconds.into()),
                state: std::sync::Mutex::new(JobState {
                    next: std::time::Instant::now(),
                    last_minute: None,
                    runs: 0,
                    errors: 0,
                    headers: vec![],
                }),
            }));
        }
        let tls = if next.mitm.enabled {
            let Some(endpoint) = crate::local_tls::Endpoint::load(&next.mitm) else {
                return false;
            };
            Some(endpoint)
        } else {
            None
        };
        if next.mitm.skip_server_cert_verify
            || next.map_locals.iter().any(|r| {
                !(200..=599).contains(&r.status)
                    || http::HeaderValue::from_str(&r.content_type).is_err()
            })
            || next.url_rewrites.iter().any(|r| {
                !matches!(r.mode.as_str(), "302" | "307" | "reject")
                    || (r.mode != "reject"
                        && !r.replacement.starts_with("http://")
                        && !r.replacement.starts_with("https://"))
                    || r.replacement.contains(['\r', '\n'])
            })
            || next.header_rewrites.iter().any(|r| {
                !matches!(r.scope.as_str(), "request" | "response")
                    || !matches!(r.action.as_str(), "set" | "delete")
                    || http::header::HeaderName::from_bytes(r.header.as_bytes()).is_err()
                    || http::HeaderValue::from_str(&r.value).is_err()
                    || matches!(
                        r.header.to_ascii_lowercase().as_str(),
                        "host"
                            | "content-length"
                            | "transfer-encoding"
                            | "connection"
                            | "upgrade"
                            | "trailer"
                            | "te"
                            | "expect"
                            | "proxy-authorization"
                            | "proxy-connection"
                    )
            })
        {
            return false;
        }
        let Some(programs) = crate::hooks::compile(&next) else {
            return false;
        };
        let mut patterns = Vec::new();
        for pattern in next
            .map_locals
            .iter()
            .map(|r| &r.pattern)
            .chain(next.url_rewrites.iter().map(|r| &r.pattern))
            .chain(next.header_rewrites.iter().map(|r| &r.pattern))
        {
            if patterns.len() >= 128 || pattern.trim().is_empty() || pattern.len() > 2048 {
                return false;
            }
            let Ok(re) = regex::RegexBuilder::new(pattern)
                .size_limit(256 * 1024)
                .dfa_size_limit(128 * 1024)
                .build()
            else {
                return false;
            };
            patterns.push(re);
        }
        let Ok(mut guard) = self.cfg.write() else {
            return false;
        };
        *guard = std::sync::Arc::new(Compiled {
            tls,
            jobs,
            config: next,
            programs,
            patterns,
        });
        true
    }
    pub fn local_tls(&self, authority: &str) -> Option<crate::local_tls::Endpoint> {
        let guard = self.cfg.read().ok()?;
        if !guard.config.enabled || !guard.config.mitm.hostnames.iter().any(|x| x == authority) {
            return None;
        }
        guard.tls.clone()
    }
    pub fn enabled(&self) -> bool {
        self.cfg.read().is_ok_and(|state| state.config.enabled)
    }
    pub async fn evaluate_http(&self, url: String, head: &mut Vec<u8>) -> std::io::Result<RewriteAction> {
        let state=self.cfg.read().map_err(|_|std::io::Error::other("rewrite unavailable"))?.clone();
        if !state.programs.iter().any(|p| p.request_js(&url)){
            return Ok(Self::evaluate(&state,&url,head));
        }
        let mut h=std::mem::take(head);
        let (result,new)=crate::hooks::blocking(move ||(Self::evaluate(&state,&url,&mut h),h)).await?;
        *head=new;
        Ok(result)
    }
    fn evaluate(guard:&Compiled,url:&str,head:&mut Vec<u8>)->RewriteAction {
        let cfg = &guard.config;
        if !cfg.enabled {
            return RewriteAction::Pass(vec![]);
        }
        let mut patterns = guard.patterns.iter();
        for (rule, re) in cfg.map_locals.iter().zip(&mut patterns) {
            if rule.enabled && re.is_match(url) {
                return RewriteAction::Respond {
                    status: rule.status,
                    headers: vec![("Content-Type".into(), rule.content_type.clone())],
                    body: rule.body.as_bytes().to_vec(),
                };
            }
        }
        for (rule, re) in cfg.url_rewrites.iter().zip(&mut patterns) {
            if rule.enabled && re.is_match(url) {
                if rule.mode == "reject" {
                    return RewriteAction::Respond {
                        status: 403,
                        headers: vec![("Content-Type".into(), "text/plain".into())],
                        body: b"Rejected".to_vec(),
                    };
                }
                let target = re.replace(url, rule.replacement.as_str()).into_owned();
                return RewriteAction::Respond {
                    status: if rule.mode == "307" { 307 } else { 302 },
                    headers: vec![("Location".into(), target)],
                    body: vec![],
                };
            }
        }
        for (rule, re) in cfg.header_rewrites.iter().zip(patterns) {
            if !rule.enabled || rule.scope != "request" || !re.is_match(url) {
                continue;
            }
            let Ok(text) = std::str::from_utf8(head) else {
                continue;
            };
            let mut lines = text.split("\r\n");
            let mut result = format!("{}\r\n", lines.next().unwrap_or_default());
            for line in lines.take_while(|v| !v.is_empty()) {
                if !line
                    .split_once(':')
                    .is_some_and(|(k, _)| k.eq_ignore_ascii_case(&rule.header))
                {
                    result.push_str(line);
                    result.push_str("\r\n");
                }
            }
            if rule.action == "set" {
                result.push_str(&format!("{}: {}\r\n", rule.header, rule.value));
            }
            result.push_str("\r\n");
            *head = result.into_bytes();
        }
        for job in guard.jobs.iter().filter(|j| j.pattern.is_match(url)) {
            if let Ok(state) = job.state.lock()
                && !crate::hooks::apply(head, &state.headers, false)
            {
                return RewriteAction::Respond {
                    status: 431,
                    headers: vec![],
                    body: vec![],
                };
            }
        }
        crate::hooks::run(&guard.programs, url, head)
    }
}

#[test]
fn preview_reject_response() {
    let engine = RewriteEngine::new();
    engine.update(RewriteConfig {
        enabled: true,
        url_rewrites: vec![UrlRewriteRule {
            enabled: true,
            pattern: "example".into(),
            mode: "reject".into(),
            ..Default::default()
        }],
        ..Default::default()
    });
    let RewriteAction::Respond {
        status,
        headers,
        body,
    } = RewriteEngine::evaluate(&engine.cfg.read().unwrap(),"http://example.test", &mut vec![])
    else {
        panic!("expected rejection")
    };
    assert_eq!(status, 403);
    assert_eq!(headers[0].1, "text/plain");
    assert!(!body.is_empty());
}
