//! Railway service (or shared) variables: one GraphQL `variableCollectionUpsert` per push.

use std::collections::BTreeMap;

use serde_json::Value;

use super::http::{agent, base, bearer, error_at, json_body, send_bytes, Resp};
use super::{Ctx, Item, Report};
use crate::error::{Error, Result};

const API: &str = "https://backboard.railway.com";
const UPSERT: &str =
    "mutation($input: VariableCollectionUpsertInput!) { variableCollectionUpsert(input: $input) }";

fn graphql(token: &str, body: &[u8]) -> Result<Resp> {
    send_bytes(
        bearer(
            &agent(),
            "POST",
            &format!("{}/graphql/v2", base(API)),
            token,
        ),
        "application/json",
        body,
    )
}

/// GraphQL reports failures in `errors`, often with HTTP 200.
fn failed(r: &Resp) -> Option<Error> {
    if r.status == 200 && r.body.get("errors").is_none() {
        return None;
    }
    Some(error_at("Railway", r, &["/errors/0/message", "/message"]))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Input<'a> {
    project_id: &'a str,
    environment_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_id: Option<&'a str>,
    variables: BTreeMap<&'a str, &'a str>,
}

#[derive(serde::Serialize)]
struct Vars<'a> {
    input: Input<'a>,
}

#[derive(serde::Serialize)]
struct Query<'a, V> {
    query: &'a str,
    variables: V,
}

pub fn push(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let project_id = ctx.req("project")?;
    let environment_id = ctx.req("environment")?;
    let service_id = ctx.opt("service");
    super::all_text(items)?;
    let mut rep = Report {
        address: super::address("railway", &ctx.config),
        ..Default::default()
    };
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let token = ctx.token()?;
    let mut variables = BTreeMap::new();
    for it in items {
        variables.insert(it.name.as_str(), it.text()?);
    }
    let body = json_body(&Query {
        query: UPSERT,
        variables: Vars {
            input: Input {
                project_id,
                environment_id,
                service_id,
                variables,
            },
        },
    })?;
    let r = graphql(token, &body)?;
    if let Some(e) = failed(&r) {
        return Err(e);
    }
    rep.sent = items.iter().map(|i| i.name.clone()).collect();
    rep.notes.push(match service_id {
        Some(_) => "Railway redeploys the service with the new values.".into(),
        None => "Set as shared variables of the environment.".into(),
    });
    Ok(rep)
}

pub fn whoami(token: &str) -> Result<String> {
    let body = serde_json::to_vec(&Query {
        query: "query { me { email } }",
        variables: serde_json::json!({}),
    })?;
    let r = graphql(token, &body)?;
    if let Some(e) = failed(&r) {
        return Err(Error::Remote(format!(
            "{e} — The Pit needs an account token (railway.com/account/tokens)"
        )));
    }
    Ok(r.body
        .pointer("/data/me/email")
        .and_then(Value::as_str)
        .unwrap_or("?")
        .to_string())
}
