//! Netlify site environment variables: REST API, one value per variable and deploy context.

use serde_json::Value;

use super::http::{agent, api_error, base, bearer, json_body, send, send_bytes};
use super::vercel::urlencode;
use super::{Ctx, Item, Report};
use crate::error::{Error, Result};

const API: &str = "https://api.netlify.com";
const CONTEXTS: &[&str] = &[
    "all",
    "production",
    "deploy-preview",
    "branch-deploy",
    "dev",
];

fn context<'a>(ctx: &'a Ctx) -> Result<&'a str> {
    let c = ctx.opt("context").unwrap_or("all");
    if !CONTEXTS.contains(&c) {
        return Err(Error::Invalid(format!(
            "netlify context must be one of {} (got {c})",
            CONTEXTS.join(", ")
        )));
    }
    Ok(c)
}

/// The account that owns the site: the `account` setting, or asked of Netlify.
fn account(ctx: &Ctx, a: &ureq::Agent, token: &str, site: &str) -> Result<String> {
    if let Some(acc) = ctx.opt("account") {
        return Ok(acc.to_string());
    }
    let r = send(
        bearer(
            a,
            "GET",
            &format!("{}/api/v1/sites/{}", base(API), urlencode(site)),
            token,
        ),
        None,
    )?;
    if r.status != 200 {
        return Err(api_error("Netlify (looking up the site)", &r));
    }
    r.body
        .get("account_id")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| Error::Remote("Netlify sent no account id for the site".into()))
}

#[derive(serde::Serialize)]
struct SetValue<'a> {
    context: &'a str,
    value: &'a str,
}

#[derive(serde::Serialize)]
struct NewVar<'a> {
    key: &'a str,
    values: [SetValue<'a>; 1],
}

pub fn push(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let site = ctx.req("site_id")?;
    let context = context(ctx)?;
    super::all_text(items)?;
    let mut rep = Report {
        address: super::address("netlify", &ctx.config),
        ..Default::default()
    };
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let token = ctx.token()?;
    let a = agent();
    let acct = account(ctx, &a, token, site)?;
    let root = format!("{}/api/v1/accounts/{}/env", base(API), urlencode(&acct));
    let site_q = format!("site_id={}", urlencode(site));
    for it in items {
        let value = it.text()?;
        let body = json_body(&SetValue { context, value })?;
        let mut r = send_bytes(
            bearer(
                &a,
                "PATCH",
                &format!("{root}/{}?{site_q}", urlencode(&it.name)),
                token,
            ),
            "application/json",
            &body,
        )?;
        if r.status == 404 {
            let body = json_body(&[NewVar {
                key: &it.name,
                values: [SetValue { context, value }],
            }])?;
            r = send_bytes(
                bearer(&a, "POST", &format!("{root}?{site_q}"), token),
                "application/json",
                &body,
            )?;
        }
        if !(200..300).contains(&r.status) {
            return Err(Error::Remote(format!(
                "{} (while setting {}; {} set before it)",
                api_error("Netlify", &r),
                it.name,
                rep.sent.len()
            )));
        }
        rep.sent.push(it.name.clone());
    }
    rep.notes
        .push("Netlify applies new values on the next deploy.".into());
    Ok(rep)
}

pub fn whoami(token: &str) -> Result<String> {
    let r = send(
        bearer(
            &agent(),
            "GET",
            &format!("{}/api/v1/user", base(API)),
            token,
        ),
        None,
    )?;
    if r.status != 200 {
        return Err(api_error("Netlify", &r));
    }
    Ok(["email", "full_name"]
        .iter()
        .filter_map(|k| r.body.get(*k).and_then(Value::as_str))
        .find(|s| !s.is_empty())
        .unwrap_or("?")
        .to_string())
}
