//! AWS Secrets Manager (`aws-secrets`) and SSM Parameter Store (`aws-ssm`): the services' JSON
//! APIs over HTTPS, each request signed with Signature Version 4 (ADR-0003).

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use serde_json::{json, Value};
use zeroize::Zeroizing;

use super::aws_sig;
use super::http::{agent, base, json_body, send_bytes, Resp};
use super::{Ctx, Item, Report};
use crate::error::{Error, Result};

pub struct Creds {
    pub access: String,
    pub secret: Zeroizing<String>,
    pub session: Option<Zeroizing<String>>,
}

/// A connection's credential: `ACCESS_KEY_ID:SECRET_ACCESS_KEY[:SESSION_TOKEN]`, or the JSON that
/// `aws configure export-credentials --format process` prints.
pub fn parse_creds(t: &str) -> Result<Creds> {
    let t = t.trim();
    let (access, secret, session) = if t.starts_with('{') {
        let v: Value = serde_json::from_str(t)
            .map_err(|_| Error::Invalid("AWS credentials are not valid JSON".into()))?;
        let g = |k: &str| v.get(k).and_then(|x| x.as_str()).map(String::from);
        (
            g("AccessKeyId").unwrap_or_default(),
            Zeroizing::new(g("SecretAccessKey").unwrap_or_default()),
            g("SessionToken")
                .filter(|s| !s.is_empty())
                .map(Zeroizing::new),
        )
    } else {
        let mut parts = t.splitn(3, ':');
        (
            parts.next().unwrap_or("").to_string(),
            Zeroizing::new(parts.next().unwrap_or("").to_string()),
            parts
                .next()
                .filter(|s| !s.is_empty())
                .map(|s| Zeroizing::new(s.to_string())),
        )
    };
    if access.len() < 16 || !access.chars().all(|c| c.is_ascii_alphanumeric()) || secret.is_empty()
    {
        return Err(Error::Invalid(
            "AWS credentials must be ACCESS_KEY_ID:SECRET_ACCESS_KEY (add :SESSION_TOKEN for temporary ones)".into(),
        ));
    }
    Ok(Creds {
        access,
        secret,
        session,
    })
}

fn creds(ctx: &Ctx) -> Result<Creds> {
    parse_creds(ctx.token()?)
}

fn region<'a>(ctx: &'a Ctx) -> Result<&'a str> {
    let r = ctx.req("region")?;
    if r.is_empty()
        || !r
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    {
        return Err(Error::Invalid(format!(
            "destination {} has an invalid region `{r}` (like us-east-1)",
            ctx.dest_name
        )));
    }
    Ok(r)
}

fn amz_date() -> Result<String> {
    time::OffsetDateTime::now_utc()
        .format(&time::macros::format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .map_err(|e| Error::Invalid(e.to_string()))
}

/// One signed POST to `https://{host}/`.
fn post(
    c: &Creds,
    region: &str,
    service: &str,
    host: &str,
    headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
) -> Result<Resp> {
    let url = format!("{}/", base(&format!("https://{host}")));
    let host = url
        .split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or(host)
        .to_string();
    let date = amz_date()?;
    let mut signed: Vec<(&str, &str)> = vec![
        ("content-type", content_type),
        ("host", &host),
        ("x-amz-date", &date),
    ];
    signed.extend_from_slice(headers);
    if let Some(s) = &c.session {
        signed.push(("x-amz-security-token", s.as_str()));
    }
    let auth = aws_sig::authorization(
        &c.access,
        &c.secret,
        region,
        service,
        &date,
        &aws_sig::Request {
            method: "POST",
            path: "/",
            query: "",
            headers: &signed,
            body,
        },
    );
    let mut req = agent().post(&url).set("Authorization", &auth);
    for (k, v) in &signed {
        if *k != "host" && *k != "content-type" {
            req = req.set(k, v);
        }
    }
    send_bytes(req, content_type, body)
}

/// One call to a JSON-protocol service (Secrets Manager, SSM).
fn call(c: &Creds, region: &str, service: &str, target: &str, body: &[u8]) -> Result<Resp> {
    post(
        c,
        region,
        service,
        &format!("{service}.{region}.amazonaws.com"),
        &[("x-amz-target", target)],
        "application/x-amz-json-1.1",
        body,
    )
}

fn error_type(r: &Resp) -> &str {
    r.body
        .get("__type")
        .and_then(|v| v.as_str())
        .map(|t| t.rsplit('#').next().unwrap_or(t))
        .unwrap_or("")
}

fn aws_error(service: &str, r: &Resp) -> Error {
    let msg = r
        .body
        .get("message")
        .or_else(|| r.body.get("Message"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let ty = error_type(r);
    Error::Remote(format!(
        "{service} answered HTTP {}{}{}",
        r.status,
        if ty.is_empty() {
            String::new()
        } else {
            format!(" {ty}")
        },
        if msg.is_empty() {
            String::new()
        } else {
            format!(": {msg}")
        }
    ))
}

// --- Secrets Manager -------------------------------------------------------

enum Layout<'a> {
    /// One secret holding the channel as a JSON object.
    Json(&'a str),
    /// One secret per key, named prefix + KEY.
    Keys(&'a str),
}

fn layout<'a>(ctx: &'a Ctx) -> Result<Layout<'a>> {
    match (ctx.opt("secret_id"), ctx.opt("prefix")) {
        (Some(id), None) => Ok(Layout::Json(id)),
        (None, Some(p)) => Ok(Layout::Keys(p)),
        _ => Err(Error::Invalid(format!(
            "destination {} needs exactly one of `secret_id` (one JSON secret for the channel) or `prefix` (one secret per key)",
            ctx.dest_name
        ))),
    }
}

pub fn secrets_address(cfg: &BTreeMap<String, String>) -> String {
    let g = |k: &str| cfg.get(k).cloned().unwrap_or_default();
    match cfg.get("secret_id").filter(|s| !s.is_empty()) {
        Some(id) => format!("aws-secrets:{}/{id}", g("region")),
        None => format!("aws-secrets:{}/{}*", g("region"), g("prefix")),
    }
}

/// Set one secret's value, creating the secret if it does not exist yet.
fn put_secret(c: &Creds, region: &str, name: &str, value: &str, kms: Option<&str>) -> Result<()> {
    let body = json_body(&BTreeMap::from([
        ("SecretId", name),
        ("SecretString", value),
    ]))?;
    let r = call(
        c,
        region,
        "secretsmanager",
        "secretsmanager.PutSecretValue",
        &body,
    )?;
    if r.status == 200 {
        return Ok(());
    }
    if error_type(&r) != "ResourceNotFoundException" {
        return Err(aws_error("Secrets Manager", &r));
    }
    let mut create = BTreeMap::from([("Name", name), ("SecretString", value)]);
    if let Some(k) = kms {
        create.insert("KmsKeyId", k);
    }
    let r = call(
        c,
        region,
        "secretsmanager",
        "secretsmanager.CreateSecret",
        &json_body(&create)?,
    )?;
    if r.status != 200 {
        return Err(aws_error("Secrets Manager", &r));
    }
    Ok(())
}

pub fn push_secrets(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let region = region(ctx)?;
    let layout = layout(ctx)?;
    let mut rep = Report {
        address: secrets_address(&ctx.config),
        ..Default::default()
    };
    for it in items {
        it.text()?;
    }
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let c = creds(ctx)?;
    let kms = ctx.opt("kms_key_id");
    match layout {
        Layout::Json(id) => {
            let mut doc: BTreeMap<&str, &str> = BTreeMap::new();
            for it in items {
                doc.insert(&it.name, it.text()?);
            }
            let doc = json_body(&doc)?;
            let doc = std::str::from_utf8(&doc).expect("serde_json writes UTF-8");
            put_secret(&c, region, id, doc, kms)?;
            rep.sent = items.iter().map(|i| i.name.clone()).collect();
            rep.notes.push(format!(
                "{id} now holds exactly these keys; keys only it held are gone."
            ));
        }
        Layout::Keys(prefix) => {
            for it in items {
                put_secret(&c, region, &format!("{prefix}{}", it.name), it.text()?, kms).map_err(
                    |e| {
                        Error::Remote(format!(
                            "{e} (while setting {}; {} set before it)",
                            it.name,
                            rep.sent.len()
                        ))
                    },
                )?;
                rep.sent.push(it.name.clone());
            }
        }
    }
    Ok(rep)
}

/// Names under the prefix, from secret metadata (ListSecrets returns no values). A JSON secret's
/// keys cannot be listed without reading its value, so that layout has no diff.
pub fn secrets_names(ctx: &Ctx) -> Result<Option<Vec<String>>> {
    let region = region(ctx)?;
    let prefix = match layout(ctx)? {
        Layout::Json(_) => return Ok(None),
        Layout::Keys(p) => p,
    };
    let c = creds(ctx)?;
    let mut out = vec![];
    let mut next: Option<String> = None;
    loop {
        let mut body = json!({"Filters": [{"Key": "name", "Values": [prefix]}], "MaxResults": 100});
        if let Some(n) = &next {
            body["NextToken"] = json!(n);
        }
        let r = call(
            &c,
            region,
            "secretsmanager",
            "secretsmanager.ListSecrets",
            &serde_json::to_vec(&body)?,
        )?;
        if r.status != 200 {
            return Err(aws_error("Secrets Manager", &r));
        }
        for s in r
            .body
            .get("SecretList")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            if let Some(n) = s
                .get("Name")
                .and_then(|v| v.as_str())
                .and_then(|n| n.strip_prefix(prefix))
            {
                out.push(n.to_string());
            }
        }
        next = r
            .body
            .get("NextToken")
            .and_then(|v| v.as_str())
            .map(String::from);
        if next.is_none() {
            break;
        }
    }
    out.sort();
    Ok(Some(out))
}

// --- SSM Parameter Store ---------------------------------------------------

fn ssm_path(ctx: &Ctx) -> Result<String> {
    let p = ctx.req("path")?;
    if !p.starts_with('/') {
        return Err(Error::Invalid(format!(
            "destination {}: `path` must start with / (like /myapp/production/)",
            ctx.dest_name
        )));
    }
    Ok(if p.ends_with('/') {
        p.to_string()
    } else {
        format!("{p}/")
    })
}

pub fn ssm_address(cfg: &BTreeMap<String, String>) -> String {
    let g = |k: &str| cfg.get(k).cloned().unwrap_or_default();
    format!("aws-ssm:{}{}", g("region"), g("path"))
}

#[derive(serde::Serialize)]
#[serde(rename_all = "PascalCase")]
struct PutParameter<'a> {
    name: &'a str,
    value: &'a str,
    r#type: &'static str,
    overwrite: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<&'a str>,
}

pub fn push_ssm(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let region = region(ctx)?;
    let path = ssm_path(ctx)?;
    let mut rep = Report {
        address: ssm_address(&ctx.config),
        ..Default::default()
    };
    for it in items {
        it.text()?;
    }
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    let c = creds(ctx)?;
    for it in items {
        let name = format!("{path}{}", it.name);
        let body = json_body(&PutParameter {
            name: &name,
            value: it.text()?,
            r#type: "SecureString",
            overwrite: true,
            key_id: ctx.opt("kms_key_id"),
        })?;
        let r = call(&c, region, "ssm", "AmazonSSM.PutParameter", &body)?;
        if r.status != 200 {
            return Err(Error::Remote(format!(
                "{} (while setting {}; {} set before it)",
                aws_error("SSM", &r),
                it.name,
                rep.sent.len()
            )));
        }
        rep.sent.push(it.name.clone());
    }
    rep.notes
        .push(format!("Stored as SecureString parameters under {path}."));
    Ok(rep)
}

/// Parameter names one level under the path, from DescribeParameters (metadata only, no values).
pub fn ssm_names(ctx: &Ctx) -> Result<Vec<String>> {
    let region = region(ctx)?;
    let path = ssm_path(ctx)?;
    let c = creds(ctx)?;
    let filter = if path == "/" {
        "/"
    } else {
        path.trim_end_matches('/')
    };
    let mut out = vec![];
    let mut next: Option<String> = None;
    loop {
        let mut body = json!({
            "ParameterFilters": [{"Key": "Path", "Option": "OneLevel", "Values": [filter]}],
            "MaxResults": 50,
        });
        if let Some(n) = &next {
            body["NextToken"] = json!(n);
        }
        let r = call(
            &c,
            region,
            "ssm",
            "AmazonSSM.DescribeParameters",
            &serde_json::to_vec(&body)?,
        )?;
        if r.status != 200 {
            return Err(aws_error("SSM", &r));
        }
        for p in r
            .body
            .get("Parameters")
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
        {
            if let Some(n) = p
                .get("Name")
                .and_then(|v| v.as_str())
                .and_then(|n| n.strip_prefix(path.as_str()))
            {
                out.push(n.to_string());
            }
        }
        next = r
            .body
            .get("NextToken")
            .and_then(|v| v.as_str())
            .map(String::from);
        if next.is_none() {
            break;
        }
    }
    out.sort();
    Ok(out)
}

// --- connections -----------------------------------------------------------

/// The identity the credentials belong to (STS GetCallerIdentity).
pub fn whoami(token: &str) -> Result<String> {
    let c = parse_creds(token)?;
    let r = post(
        &c,
        "us-east-1",
        "sts",
        "sts.amazonaws.com",
        &[("accept", "application/json")],
        "application/x-www-form-urlencoded; charset=utf-8",
        b"Action=GetCallerIdentity&Version=2011-06-15",
    )?;
    if r.status != 200 {
        return Err(super::http::error_at(
            "AWS STS",
            &r,
            &["/Error/Message", "/message"],
        ));
    }
    Ok(r.body
        .pointer("/GetCallerIdentityResponse/GetCallerIdentityResult/Arn")
        .and_then(|v| v.as_str())
        .unwrap_or("?")
        .to_string())
}

/// Borrow the AWS CLI's current credentials (`aws configure export-credentials`).
pub fn cli_credentials(cfg: &BTreeMap<String, String>) -> Result<Zeroizing<String>> {
    let mut c = Command::new("aws");
    c.args(["configure", "export-credentials", "--format", "process"])
        .env("PATH", crate::paths::tool_path())
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    if let Some(p) = cfg.get("profile").filter(|s| !s.is_empty()) {
        c.args(["--profile", p]);
    }
    let out = c
        .output()
        .map_err(|_| Error::Invalid("the aws CLI is not installed (brew install awscli)".into()))?;
    let stdout = Zeroizing::new(out.stdout);
    if !out.status.success() {
        return Err(Error::Invalid(
            "the aws CLI has no credentials to share — run `aws configure` or `aws sso login`"
                .into(),
        ));
    }
    Ok(Zeroizing::new(
        String::from_utf8_lossy(&stdout).trim().to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_formats() {
        let c = parse_creds("AKIAIOSFODNN7EXAMPLE:wJalr/K7+MDENG\n").unwrap();
        assert_eq!(c.access, "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(c.secret.as_str(), "wJalr/K7+MDENG");
        assert!(c.session.is_none());
        let c = parse_creds("AKIAIOSFODNN7EXAMPLE:abc:tok/en=").unwrap();
        assert_eq!(c.session.as_deref().map(|s| s.as_str()), Some("tok/en="));
        let c = parse_creds(r#"{"Version":1,"AccessKeyId":"ASIAIOSFODNN7EXAMPLE","SecretAccessKey":"s","SessionToken":"t","Expiration":"x"}"#).unwrap();
        assert_eq!(c.access, "ASIAIOSFODNN7EXAMPLE");
        assert_eq!(c.session.as_deref().map(|s| s.as_str()), Some("t"));
        assert!(parse_creds("just-a-token").is_err());
        assert!(parse_creds("AKIAIOSFODNN7EXAMPLE:").is_err());
    }
}
