//! Supabase Edge Function secrets: the Management API, one bulk upsert per push.

use serde_json::Value;

use super::http::{agent, api_error, base, bearer, json_body, send, send_bytes};
use super::vercel::urlencode;
use super::{Ctx, Item, Report};
use crate::error::{Error, Result};

const API: &str = "https://api.supabase.com";

fn url(ctx: &Ctx) -> Result<String> {
    Ok(format!(
        "{}/v1/projects/{}/secrets",
        base(API),
        urlencode(ctx.req("project")?)
    ))
}

#[derive(serde::Serialize)]
struct Secret<'a> {
    name: &'a str,
    value: &'a str,
}

pub fn push(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let url = url(ctx)?;
    super::all_text(items)?;
    for it in items {
        if it.name.starts_with("SUPABASE_") {
            return Err(Error::Invalid(format!(
                "{}: Supabase reserves names starting with SUPABASE_",
                it.name
            )));
        }
    }
    let mut rep = Report {
        address: super::address("supabase", &ctx.config),
        ..Default::default()
    };
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let token = ctx.token()?;
    let mut list = vec![];
    for it in items {
        list.push(Secret {
            name: &it.name,
            value: it.text()?,
        });
    }
    let body = json_body(&list)?;
    let r = send_bytes(
        bearer(&agent(), "POST", &url, token),
        "application/json",
        &body,
    )?;
    if !(200..300).contains(&r.status) {
        return Err(api_error("Supabase", &r));
    }
    rep.sent = items.iter().map(|i| i.name.clone()).collect();
    Ok(rep)
}

/// Secret names. Supabase lists each value as a digest, which is ignored.
pub fn names(ctx: &Ctx) -> Result<Vec<String>> {
    let r = send(bearer(&agent(), "GET", &url(ctx)?, ctx.token()?), None)?;
    if r.status != 200 {
        return Err(api_error("Supabase", &r));
    }
    let mut out: Vec<String> = r
        .body
        .as_array()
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
            &format!("{}/v1/projects", base(API)),
            token,
        ),
        None,
    )?;
    if r.status != 200 {
        return Err(api_error("Supabase", &r));
    }
    let n = r.body.as_array().map(|a| a.len()).unwrap_or(0);
    Ok(format!(
        "access token ({n} project{})",
        if n == 1 { "" } else { "s" }
    ))
}
