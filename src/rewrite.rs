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
}
pub struct RewriteEngine {
    cfg: RwLock<Compiled>,
}

impl RewriteEngine {
    pub fn new() -> Self {
        Self {
            cfg: RwLock::default(),
        }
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
        *guard = Compiled {
            tls,
            config: next,
            programs,
            patterns,
        };
        true
    }
    pub fn local_tls(&self, authority: &str) -> Option<crate::local_tls::Endpoint> {
        let guard = self.cfg.read().ok()?;
        if !guard.config.enabled || !guard.config.mitm.hostnames.iter().any(|x| x == authority) {
            return None;
        }
        guard.tls.clone()
    }
    pub fn evaluate_http(&self, url: &str, head: &mut Vec<u8>) -> RewriteAction {
        let Ok(guard) = self.cfg.read() else {
            return RewriteAction::Pass(vec![]);
        };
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
    } = engine.evaluate_http("http://example.test", &mut vec![])
    else {
        panic!("expected rejection")
    };
    assert_eq!(status, 403);
    assert_eq!(headers[0].1, "text/plain");
    assert!(!body.is_empty());
}
