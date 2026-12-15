//! HTTPS client. TLS via rustls with the Mozilla root store; plain http is refused.

use std::time::Duration;

use serde_json::Value;

use crate::error::{Error, Result};

pub fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout(Duration::from_secs(60))
        .user_agent("the-pit")
        .https_only(test_base().is_none())
        .redirects(0)
        .build()
}

/// ADR-0003, ADR-0013: in e2e builds only, the end-to-end suite aims the API rails (aws,
/// cloudflare, netlify, railway, render, supabase) at a stand-in server on the loopback address
/// with `PIT_TEST_API_BASE=http://127.0.0.1:PORT`. Release builds compile this out.
fn test_base() -> Option<String> {
    #[cfg(feature = "e2e")]
    if let Ok(b) = std::env::var("PIT_TEST_API_BASE") {
        if b.starts_with("http://127.0.0.1:") {
            return Some(b.trim_end_matches('/').to_string());
        }
    }
    None
}

/// The scheme and host to call: `default` (e.g. `https://api.render.com`), or the test stand-in.
pub fn base(default: &str) -> String {
    test_base().unwrap_or_else(|| default.to_string())
}

pub struct Resp {
    pub status: u16,
    pub body: Value,
    pub headers: Vec<(String, String)>,
}

pub fn send(req: ureq::Request, body: Option<&Value>) -> Result<Resp> {
    let r = match body {
        Some(b) => req.send_json(b.clone()),
        None => req.call(),
    };
    finish(r)
}

/// Send a body already serialized (and held in a zeroizing buffer by the caller).
pub fn send_bytes(req: ureq::Request, content_type: &str, body: &[u8]) -> Result<Resp> {
    finish(req.set("Content-Type", content_type).send_bytes(body))
}

fn finish(r: std::result::Result<ureq::Response, ureq::Error>) -> Result<Resp> {
    let resp = match r {
        Ok(r) => r,
        Err(ureq::Error::Status(_, r)) => r,
        Err(ureq::Error::Transport(t)) => {
            return Err(Error::Remote(format!("network: {}", t.kind())))
        }
    };
    let status = resp.status();
    let headers = resp
        .headers_names()
        .into_iter()
        .filter_map(|n| resp.header(&n).map(|v| (n.clone(), v.to_string())))
        .collect();
    let text = resp.into_string().unwrap_or_default();
    let body = serde_json::from_str(&text).unwrap_or(Value::Null);
    Ok(Resp {
        status,
        body,
        headers,
    })
}

/// A short, value-free description of an API error.
pub fn api_error(service: &str, r: &Resp) -> Error {
    let msg = r
        .body
        .pointer("/error/message")
        .or_else(|| r.body.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    Error::Remote(format!(
        "{service} answered HTTP {}{}",
        r.status,
        if msg.is_empty() {
            String::new()
        } else {
            format!(": {msg}")
        }
    ))
}

/// Serialize a request body that carries secret values into a zeroizing buffer.
pub fn json_body(v: &impl serde::Serialize) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    Ok(zeroize::Zeroizing::new(serde_json::to_vec(v)?))
}

/// A value-free description of an API error, for services whose message sits elsewhere.
pub fn error_at(service: &str, r: &Resp, pointers: &[&str]) -> Error {
    let msg = pointers
        .iter()
        .find_map(|p| r.body.pointer(p).and_then(|v| v.as_str()))
        .unwrap_or("");
    Error::Remote(format!(
        "{service} answered HTTP {}{}",
        r.status,
        if msg.is_empty() {
            String::new()
        } else {
            format!(": {msg}")
        }
    ))
}

/// A request with `Authorization: Bearer TOKEN`.
pub fn bearer(a: &ureq::Agent, method: &str, url: &str, token: &str) -> ureq::Request {
    a.request(method, url)
        .set("Authorization", &format!("Bearer {token}"))
        .set("Accept", "application/json")
}
