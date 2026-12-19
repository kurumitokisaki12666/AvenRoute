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

// Evaluation is not yet wired to the forwarding path. Keep it test-only.
#[cfg(test)]
pub enum RewriteAction {
    /// Return a synthetic HTTP response directly (302/307 redirect, 403 reject, or Map Local).
    Respond {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Pass through, optionally mutating request headers.
    Pass,
}

pub struct RewriteEngine {
    cfg: RwLock<RewriteConfig>,
}

impl RewriteEngine {
    pub fn new() -> Self {
        Self {
            cfg: RwLock::new(RewriteConfig::default()),
        }
    }

    pub fn snapshot(&self) -> Value {
        self.cfg
            .read()
            .ok()
            .and_then(|c| serde_json::to_value(&*c).ok())
            .unwrap_or_else(|| json!({}))
    }

    pub fn update(&self, next: RewriteConfig) {
        if let Ok(mut guard) = self.cfg.write() {
            *guard = next;
        }
    }

    /// Evaluate Map Local and URL Rewrite rules against a plain HTTP request URL.
    #[cfg(test)]
    pub fn evaluate_http(&self, url: &str) -> RewriteAction {
        let Ok(cfg) = self.cfg.read() else {
            return RewriteAction::Pass;
        };
        if !cfg.enabled {
            return RewriteAction::Pass;
        }
        for rule in &cfg.map_locals {
            if !rule.enabled || rule.pattern.trim().is_empty() {
                continue;
            }
            if let Ok(re) = regex::Regex::new(&rule.pattern)
                && re.is_match(url)
            {
                return RewriteAction::Respond {
                    status: rule.status,
                    headers: vec![("Content-Type".to_owned(), rule.content_type.clone())],
                    body: rule.body.as_bytes().to_vec(),
                };
            }
        }
        for rule in &cfg.url_rewrites {
            if !rule.enabled || rule.pattern.trim().is_empty() {
                continue;
            }
            if let Ok(re) = regex::Regex::new(&rule.pattern)
                && re.is_match(url)
            {
                let mode = rule.mode.trim().to_ascii_lowercase();
                if mode == "reject" {
                    return RewriteAction::Respond {
                        status: 403,
                        headers: vec![("Content-Type".to_owned(), "text/plain".to_owned())],
                        body: b"Rejected by AvenRoute URL Rewrite".to_vec(),
                    };
                }
                let target = re.replace(url, rule.replacement.as_str()).into_owned();
                let status = if mode == "307" { 307 } else { 302 };
                return RewriteAction::Respond {
                    status,
                    headers: vec![("Location".to_owned(), target)],
                    body: Vec::new(),
                };
            }
        }
        RewriteAction::Pass
    }
}

#[test]
fn preview_reject_response() {
    let engine = RewriteEngine::new();
    engine.update(RewriteConfig {
        enabled: true,
        url_rewrites: vec![UrlRewriteRule {
            enabled: true, pattern: "example".into(), mode: "reject".into(), ..Default::default()
        }],
        ..Default::default()
    });
    let RewriteAction::Respond { status, headers, body } = engine.evaluate_http("http://example.test")
        else { panic!("expected rejection") };
    assert_eq!(status, 403);
    assert_eq!(headers[0].1, "text/plain");
    assert!(!body.is_empty());
}
