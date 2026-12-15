//! Cloudflare Workers secrets: REST API, one PUT per secret.

use serde_json::Value;

use super::http::{agent, base, bearer, error_at, json_body, send, send_bytes};
use super::vercel::urlencode;
use super::{Ctx, Item, Report};
use crate::error::{Error, Result};

const API: &str = "https://api.cloudflare.com";
const ERR: &[&str] = &["/errors/0/message", "/message"];

fn url(ctx: &Ctx) -> Result<String> {
    Ok(format!(
        "{}/client/v4/accounts/{}/workers/scripts/{}/secrets",
        base(API),
        urlencode(ctx.req("account")?),
        urlencode(ctx.req("script")?)
    ))
}

#[derive(serde::Serialize)]
struct Secret<'a> {
    name: &'a str,
    text: &'a str,
    r#type: &'static str,
}

pub fn push(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let url = url(ctx)?;
    super::all_text(items)?;
    let mut rep = Report {
        address: super::address("cloudflare", &ctx.config),
        ..Default::default()
    };
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let token = ctx.token()?;
    let a = agent();
    for it in items {
        let body = json_body(&Secret {
            name: &it.name,
            text: it.text()?,
            r#type: "secret_text",
        })?;
        let r = send_bytes(bearer(&a, "PUT", &url, token), "application/json", &body)?;
        if !(200..300).contains(&r.status) {
            return Err(Error::Remote(format!(
                "{} (while setting {}; {} set before it)",
                error_at("Cloudflare", &r, ERR),
                it.name,
                rep.sent.len()
            )));
        }
        rep.sent.push(it.name.clone());
    }
    rep.notes
        .push("Cloudflare deploys a new version of the Worker with each secret.".into());
    Ok(rep)
}

/// Secret names (the list carries names and types only).
pub fn names(ctx: &Ctx) -> Result<Vec<String>> {
    let url = url(ctx)?;
    let r = send(bearer(&agent(), "GET", &url, ctx.token()?), None)?;
    if r.status != 200 {
        return Err(error_at("Cloudflare", &r, ERR));
    }
    let mut out: Vec<String> = r
        .body
        .get("result")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|s| s.get("name").and_then(Value::as_str).map(String::from))
        .collect();
    out.sort();
    Ok(out)
}

pub fn whoami(token: &str) -> Result<String> {
    let r = send(
        bearer(
            &agent(),
            "GET",
            &format!("{}/client/v4/user/tokens/verify", base(API)),
            token,
        ),
        None,
    )?;
    if r.status != 200 {
        return Err(error_at("Cloudflare", &r, ERR));
    }
    Ok(format!(
        "API token ({})",
        r.body
            .pointer("/result/status")
            .and_then(Value::as_str)
            .unwrap_or("?")
    ))
}
