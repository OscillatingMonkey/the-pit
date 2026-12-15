//! Kubernetes Secrets: `kubectl apply --server-side -f -` with the manifest on standard input,
//! using kubectl's own configuration (kubeconfig, contexts, cloud sign-ins).

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use super::{Ctx, Item, Report};
use crate::crypto::b64e;
use crate::error::{Error, Result};

fn kubectl(context: Option<&str>) -> Command {
    let mut c = Command::new("kubectl");
    c.env("PATH", crate::paths::tool_path());
    if let Some(ctx) = context {
        c.args(["--context", ctx]);
    }
    c
}

fn not_installed() -> Error {
    Error::Invalid("kubectl is not installed (brew install kubectl)".into())
}

fn dns_name(what: &str, s: &str, max: usize, dots: bool) -> Result<()> {
    let ok = !s.is_empty()
        && s.len() <= max
        && s.chars().all(|c| {
            c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || (dots && c == '.')
        })
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
        && s.ends_with(|c: char| c.is_ascii_alphanumeric());
    if ok {
        Ok(())
    } else {
        Err(Error::Invalid(format!(
            "kubernetes {what} `{s}` is not valid: lowercase letters, digits and -{}, starting and ending with a letter or digit",
            if dots { " ." } else { "" }
        )))
    }
}

struct Target<'a> {
    namespace: &'a str,
    name: &'a str,
    context: Option<&'a str>,
}

fn target<'a>(ctx: &'a Ctx) -> Result<Target<'a>> {
    let t = Target {
        namespace: ctx.req("namespace")?,
        name: ctx.req("name")?,
        context: ctx.opt("context"),
    };
    dns_name("namespace", t.namespace, 63, false)?;
    dns_name("secret name", t.name, 253, true)?;
    Ok(t)
}

#[derive(serde::Serialize)]
struct Meta<'a> {
    name: &'a str,
    namespace: &'a str,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Manifest<'a> {
    api_version: &'static str,
    kind: &'static str,
    metadata: Meta<'a>,
    r#type: &'static str,
    data: BTreeMap<&'a str, &'a str>,
}

pub fn push(ctx: &Ctx, items: &[Item]) -> Result<Report> {
    let t = target(ctx)?;
    for it in items {
        if !it
            .name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(Error::Invalid(format!(
                "{} is not a valid key for a Kubernetes Secret (letters, digits, - _ .)",
                it.name
            )));
        }
    }
    let mut rep = Report {
        address: super::address("kubernetes", &ctx.config),
        ..Default::default()
    };
    if ctx.dry_run {
        rep.sent = items.iter().map(|i| i.name.clone()).collect();
        return Ok(rep);
    }
    // Secret data is base64, so file secrets go as they are.
    let encoded: Vec<(&str, Zeroizing<String>)> = items
        .iter()
        .map(|it| (it.name.as_str(), Zeroizing::new(b64e(&it.value))))
        .collect();
    let manifest = super::http::json_body(&Manifest {
        api_version: "v1",
        kind: "Secret",
        metadata: Meta {
            name: t.name,
            namespace: t.namespace,
        },
        r#type: "Opaque",
        data: encoded.iter().map(|(k, v)| (*k, v.as_str())).collect(),
    })?;
    // ADR-0003: server-side apply keeps the values out of the last-applied annotation that
    // client-side apply would write, and owns only the keys The Pit sends.
    let mut child = kubectl(t.context)
        .args([
            "apply",
            "--server-side",
            "--field-manager=the-pit",
            "--force-conflicts",
            "-f",
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| not_installed())?;
    child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(&manifest)?;
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        let first = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        return Err(Error::Remote(format!("kubectl refused: {first}")));
    }
    rep.sent = items.iter().map(|i| i.name.clone()).collect();
    rep.notes.push(format!(
        "Pods read new values when they restart (`kubectl rollout restart` in {}).",
        t.namespace
    ));
    Ok(rep)
}

/// The Secret's data keys. The template prints keys only, so values never leave kubectl.
pub fn names(ctx: &Ctx) -> Result<Vec<String>> {
    let t = target(ctx)?;
    let out = kubectl(t.context)
        .args([
            "get",
            "secret",
            t.name,
            "--namespace",
            t.namespace,
            "--output",
            "go-template={{range $k, $v := .data}}{{$k}}{{\"\\n\"}}{{end}}",
        ])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| not_installed())?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr);
        if err.contains("NotFound") {
            return Ok(vec![]);
        }
        let first = err.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
        return Err(Error::Remote(format!("kubectl: {first}")));
    }
    let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect();
    names.sort();
    Ok(names)
}

/// kubectl's current context (a destination's `context` setting overrides it).
pub fn whoami() -> Result<String> {
    let out = kubectl(None)
        .args(["config", "current-context"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|_| not_installed())?;
    if !out.status.success() {
        return Err(Error::Invalid(
            "kubectl has no current context — run `kubectl config use-context NAME`".into(),
        ));
    }
    Ok(format!(
        "context {}",
        String::from_utf8_lossy(&out.stdout).trim()
    ))
}
