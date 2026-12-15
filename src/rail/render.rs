//! Render service environment variables: REST API, one PUT per variable (adds or updates it,
//! leaving the service's other variables alone).

use serde_json::Value;

use super::http::{agent, api_error, base, bearer, json_body, send, send_bytes};
use super::vercel::urlencode;
use super::{Ctx, Item, Report};
use crate::error::{Error, Result};

const API: &str = "https://api.render.com";

#[derive(serde::Serialize)]
struct SetValue<'a> {
    value: &'a str,
}

pub fn push(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let service = ctx.req("service")?;
    super::all_text(items)?;
    let mut rep = Report {
        address: super::address("render", &ctx.config),
        ..Default::default()
    };
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let token = ctx.token()?;
    let a = agent();
    for it in items {
        let url = format!(
            "{}/v1/services/{}/env-vars/{}",
            base(API),
            urlencode(service),
            urlencode(&it.name)
        );
        let body = json_body(&SetValue { value: it.text()? })?;
        let r = send_bytes(bearer(&a, "PUT", &url, token), "application/json", &body)?;
        if !(200..300).contains(&r.status) {
            return Err(Error::Remote(format!(
                "{} (while setting {}; {} set before it)",
                api_error("Render", &r),
                it.name,
                rep.sent.len()
            )));
        }
        rep.sent.push(it.name.clone());
    }
    rep.notes
        .push("Render applies new values on the next deploy.".into());
    Ok(rep)
}

pub fn whoami(token: &str) -> Result<String> {
    let r = send(
        bearer(
            &agent(),
            "GET",
            &format!("{}/v1/owners?limit=20", base(API)),
            token,
        ),
        None,
    )?;
    if r.status != 200 {
        return Err(api_error("Render", &r));
    }
    let names: Vec<&str> = r
        .body
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|o| o.pointer("/owner/name").and_then(Value::as_str))
        .collect();
    Ok(if names.is_empty() {
        "?".into()
    } else {
        names.join(", ")
    })
}
