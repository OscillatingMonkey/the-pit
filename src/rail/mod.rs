//! The integration rail: one adapter per kind of place secrets can go.
//!
//! Every adapter receives already-selected values and delivers them over an
//! encrypted channel (HTTPS, or the vendor CLI's own TLS), or to a local file
//! written owner-only. Values never appear in argv, URLs or logs.

use std::collections::BTreeMap;

use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub mod aws;
pub mod aws_sig;
pub mod cloudflare;
pub mod command;
pub mod fly;
pub mod github;
pub mod http;
pub mod kubernetes;
pub mod local;
pub mod netlify;
pub mod railway;
pub mod render;
pub mod supabase;
pub mod vercel;

pub struct Item {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
    pub filename: Option<String>,
}

impl Item {
    pub fn text(&self) -> Result<&str> {
        std::str::from_utf8(&self.value).map_err(|_| {
            Error::Invalid(format!(
                "{} is binary; only file destinations can take it",
                self.name
            ))
        })
    }
}

/// Fails before anything is sent if a binary secret is selected for a text-only service.
pub fn all_text(items: &[Item]) -> Result<()> {
    items.iter().try_for_each(|i| i.text().map(|_| ()))
}

pub struct Ctx<'a> {
    pub project: &'a str,
    pub channel: &'a str,
    pub protected: bool,
    pub dest_name: &'a str,
    pub config: BTreeMap<String, String>,
    pub token: Option<Zeroizing<String>>,
    pub dry_run: bool,
    pub force: bool,
}

impl Ctx<'_> {
    pub fn req(&self, k: &str) -> Result<&str> {
        self.config
            .get(k)
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::Invalid(format!("destination {} needs `{k}`", self.dest_name)))
    }
    pub fn opt(&self, k: &str) -> Option<&str> {
        self.config
            .get(k)
            .map(|s| s.as_str())
            .filter(|s| !s.is_empty())
    }
    pub fn token(&self) -> Result<&str> {
        self.token.as_deref().map(|s| s.as_str()).ok_or_else(|| {
            Error::Invalid(format!(
                "destination {} has no connection — run `pit connect`",
                self.dest_name
            ))
        })
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub address: String,
    pub sent: Vec<String>,
    pub notes: Vec<String>,
}

pub struct KindInfo {
    pub kind: &'static str,
    pub summary: &'static str,
    pub config: &'static [(&'static str, &'static str)],
    pub needs_connection: bool,
}

pub const KINDS: &[KindInfo] = &[
    KindInfo {
        kind: "fly",
        summary: "Fly.io app secrets (staged; they apply on the next deploy)",
        config: &[
            ("app", "the Fly app name"),
            (
                "stage",
                "true (default) to stage, false to deploy immediately",
            ),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "vercel",
        summary: "Vercel project environment variables",
        config: &[
            ("project", "project name or id"),
            (
                "target",
                "production | preview | development (comma-separated for several)",
            ),
            ("team", "team id, if the project belongs to a team"),
            ("type", "encrypted (default) | sensitive"),
            ("git_branch", "preview only: limit to one branch"),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "github",
        summary: "GitHub Actions secrets (repository or environment)",
        config: &[
            ("repo", "owner/name"),
            (
                "environment",
                "environment name; omit for repository secrets",
            ),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "aws-secrets",
        summary: "AWS Secrets Manager (one JSON secret for the channel, or one secret per key)",
        config: &[
            ("region", "the AWS region, like us-east-1"),
            (
                "secret_id",
                "one secret holding the channel as JSON (name or ARN)",
            ),
            ("prefix", "or: one secret per key, named PREFIX + KEY"),
            (
                "kms_key_id",
                "KMS key for secrets The Pit creates (default: aws/secretsmanager)",
            ),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "aws-ssm",
        summary: "AWS Systems Manager Parameter Store (SecureString parameters)",
        config: &[
            ("region", "the AWS region, like us-east-1"),
            ("path", "parameter path, like /myapp/production/"),
            ("kms_key_id", "KMS key (default: aws/ssm)"),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "cloudflare",
        summary: "Cloudflare Workers secrets",
        config: &[
            ("account", "the Cloudflare account id"),
            ("script", "the Worker's name"),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "netlify",
        summary: "Netlify site environment variables",
        config: &[
            ("site_id", "the site's id (Site configuration → General)"),
            (
                "context",
                "all (default) | production | deploy-preview | branch-deploy | dev",
            ),
            (
                "account",
                "the team's account id (default: looked up from the site)",
            ),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "railway",
        summary: "Railway service variables (or an environment's shared variables)",
        config: &[
            ("project", "project id"),
            ("environment", "environment id"),
            ("service", "service id; omit for shared variables"),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "render",
        summary: "Render service environment variables",
        config: &[("service", "service id (srv-…)")],
        needs_connection: true,
    },
    KindInfo {
        kind: "supabase",
        summary: "Supabase Edge Function secrets",
        config: &[("project", "the project ref")],
        needs_connection: true,
    },
    KindInfo {
        kind: "kubernetes",
        summary: "a Kubernetes Secret, applied with kubectl",
        config: &[
            ("namespace", "the namespace"),
            ("name", "the Secret's name"),
            ("context", "kubectl context (default: the current one)"),
        ],
        needs_connection: true,
    },
    KindInfo {
        kind: "dotenv",
        summary: "a .env file on this machine, written owner-only",
        config: &[
            ("path", "where to write it"),
            ("format", "dotenv (default) | export | json"),
            ("quote", "auto (default) | always | never"),
        ],
        needs_connection: false,
    },
    KindInfo {
        kind: "files",
        summary: "each secret as its own file in a folder (keys, certificates, JSON credentials)",
        config: &[("dir", "the folder to write into")],
        needs_connection: false,
    },
    KindInfo {
        kind: "command",
        summary: "pipe the secrets to a program on stdin (anything without a native adapter)",
        config: &[
            ("run", "the command line"),
            ("input", "dotenv (default) | json"),
            ("cwd", "working directory"),
        ],
        needs_connection: false,
    },
    KindInfo {
        kind: "deploy",
        summary: "an encrypted bundle for one server or CI job's deploy key (`pit run --bundle` opens it there)",
        config: &[
            ("id", "the deploy key's identity, PIT-ID-… (from `pit deploy-key new` on the server)"),
            ("path", "where to write the bundle on this machine, for you to copy or sync to the server"),
        ],
        needs_connection: false,
    },
];

pub fn kind_info(kind: &str) -> Result<&'static KindInfo> {
    KINDS.iter().find(|k| k.kind == kind).ok_or_else(|| {
        Error::Invalid(format!(
            "unknown destination kind {kind} ({})",
            KINDS.iter().map(|k| k.kind).collect::<Vec<_>>().join(", ")
        ))
    })
}

/// Where a destination points, for logs and status.
pub fn address(kind: &str, cfg: &BTreeMap<String, String>) -> String {
    let g = |k: &str| cfg.get(k).cloned().unwrap_or_default();
    match kind {
        "fly" => format!("fly:{}", g("app")),
        "vercel" => format!("vercel:{}@{}", g("project"), g("target")),
        "github" => match cfg.get("environment").filter(|s| !s.is_empty()) {
            Some(e) => format!("github:{}#{}", github::normalize_repo(&g("repo")), e),
            None => format!("github:{}", github::normalize_repo(&g("repo"))),
        },
        "aws-secrets" => aws::secrets_address(cfg),
        "aws-ssm" => aws::ssm_address(cfg),
        "cloudflare" => format!("cloudflare:{}/{}", g("account"), g("script")),
        "netlify" => format!(
            "netlify:{}@{}",
            g("site_id"),
            cfg.get("context").map(|s| s.as_str()).unwrap_or("all")
        ),
        "railway" => format!(
            "railway:{}/{}/{}",
            g("project"),
            g("environment"),
            cfg.get("service").map(|s| s.as_str()).unwrap_or("shared")
        ),
        "render" => format!("render:{}", g("service")),
        "supabase" => format!("supabase:{}", g("project")),
        "kubernetes" => format!(
            "kubernetes:{}{}/{}",
            cfg.get("context")
                .filter(|s| !s.is_empty())
                .map(|c| format!("{c}:"))
                .unwrap_or_default(),
            g("namespace"),
            g("name")
        ),
        "dotenv" => format!("file:{}", g("path")),
        "files" => format!("dir:{}", g("dir")),
        "command" => format!(
            "command:{}",
            g("run").split_whitespace().next().unwrap_or("")
        ),
        "deploy" => format!("deploy:{}", g("path")),
        _ => kind.to_string(),
    }
}

pub fn push(kind: &str, ctx: &Ctx, items: &[Item]) -> Result<Report> {
    match kind {
        "fly" => fly::push(ctx, items),
        "vercel" => vercel::push(ctx, items),
        "github" => github::push(ctx, items),
        "aws-secrets" => aws::push_secrets(ctx, items),
        "aws-ssm" => aws::push_ssm(ctx, items),
        "cloudflare" => cloudflare::push(ctx, items),
        "netlify" => netlify::push(ctx, items),
        "railway" => railway::push(ctx, items),
        "render" => render::push(ctx, items),
        "supabase" => supabase::push(ctx, items),
        "kubernetes" => kubernetes::push(ctx, items),
        "dotenv" => local::push_dotenv(ctx, items),
        "files" => local::push_files(ctx, items),
        "command" => command::push(ctx, items),
        // Sealed to the destination's identity by the agent (`team::push_deploy`).
        "deploy" => Err(Error::Invalid(
            "deploy bundles are written by `pit push`".into(),
        )),
        _ => Err(Error::Invalid(format!("unknown destination kind {kind}"))),
    }
}

/// Names currently set at the destination, where the service can list them without sending
/// values (Netlify, Railway and Render list values with names, so they are not asked).
pub fn remote_names(kind: &str, ctx: &Ctx) -> Result<Option<Vec<String>>> {
    match kind {
        "aws-secrets" => aws::secrets_names(ctx),
        "aws-ssm" => aws::ssm_names(ctx).map(Some),
        "cloudflare" => cloudflare::names(ctx).map(Some),
        "supabase" => supabase::names(ctx).map(Some),
        "kubernetes" => kubernetes::names(ctx).map(Some),
        "fly" => fly::names(ctx).map(Some),
        "vercel" => vercel::names(ctx).map(Some),
        "github" => github::names(ctx).map(Some),
        "dotenv" => local::dotenv_names(ctx).map(Some),
        _ => Ok(None),
    }
}

/// Check a connection's credential with its issuer. Returns the account it belongs to.
pub fn verify_connection(
    kind: &str,
    token: Option<&str>,
    cfg: &BTreeMap<String, String>,
) -> Result<String> {
    let need = |k: &str| token.ok_or_else(|| Error::Invalid(format!("{k} needs a token")));
    match kind {
        "vercel" => vercel::whoami(
            token.ok_or_else(|| Error::Invalid("vercel needs a token".into()))?,
            cfg,
        ),
        "github" => {
            github::whoami(token.ok_or_else(|| Error::Invalid("github needs a token".into()))?)
        }
        "fly" => fly::whoami(token),
        "aws" => aws::whoami(need("aws")?),
        "cloudflare" => cloudflare::whoami(need("cloudflare")?),
        "netlify" => netlify::whoami(need("netlify")?),
        "railway" => railway::whoami(need("railway")?),
        "render" => render::whoami(need("render")?),
        "supabase" => supabase::whoami(need("supabase")?),
        "kubernetes" if token.is_some() => Err(Error::Invalid(
            "kubernetes uses kubectl's own configuration — run `pit connect kubernetes --use-cli`"
                .into(),
        )),
        "kubernetes" => kubernetes::whoami(),
        _ => Err(Error::Invalid(format!("{kind} does not use connections"))),
    }
}

/// The connection kind a destination kind uses: both AWS rails share one `aws` connection.
pub fn connection_kind(kind: &str) -> &str {
    match kind {
        "aws-secrets" | "aws-ssm" => "aws",
        k => k,
    }
}

/// Destination kinds that fall back to their vendor CLI's own sign-in when no connection exists.
pub fn cli_fallback(kind: &str) -> bool {
    matches!(kind, "fly" | "kubernetes")
}

/// Borrow a vendor CLI's current sign-in (connection mode `cli`).
pub fn cli_token(kind: &str, cfg: &BTreeMap<String, String>) -> Result<Option<Zeroizing<String>>> {
    match kind {
        "github" => {
            let out = std::process::Command::new("gh")
                .args(["auth", "token"])
                .env("PATH", crate::paths::tool_path())
                .output()
                .map_err(|_| Error::Invalid("the gh CLI is not installed".into()))?;
            if !out.status.success() {
                return Err(Error::Invalid(
                    "gh is not signed in — run `gh auth login`".into(),
                ));
            }
            Ok(Some(Zeroizing::new(
                String::from_utf8_lossy(&out.stdout).trim().to_string(),
            )))
        }
        // flyctl and kubectl use their own sessions when no token is given.
        "fly" | "kubernetes" => Ok(None),
        "aws" => aws::cli_credentials(cfg).map(Some),
        _ => Err(Error::Invalid(format!(
            "{kind} cannot borrow a CLI sign-in; give it a token"
        ))),
    }
}
