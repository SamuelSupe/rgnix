use super::{Scope, one, syntax::Directive};
use crate::{
    identity::{self, AccessRule},
    traffic::{Concurrency, Key, Rate},
};
use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeMap;

pub(super) fn apply(
    s: &mut Scope,
    n: &Directive,
    base: &std::path::Path,
    assets: Option<&BTreeMap<String, Vec<u8>>>,
) -> Result<bool> {
    match n.name.as_str() {
        "rgnix_log_query" | "rgnix_log_client" | "rgnix_log_referer" => {
            one(n)?;
            let value = switch(&n.args[0])?;
            match n.name.as_str() {
                "rgnix_log_query" => s.settings.log_policy.query = value,
                "rgnix_log_client" => s.settings.log_policy.client = value,
                _ => s.settings.log_policy.referer = value,
            }
        }
        "rgnix_log_redact" | "rgnix_log_fields" => {
            if n.name == "rgnix_log_redact" {
                s.settings.log_policy.redact = n.args.clone();
            } else {
                s.settings.log_policy.fields = n.args.clone();
            }
            s.settings.log_policy.validate_fields()?;
        }
        "gzip" | "brotli" => {
            one(n)?;
            let enabled = switch(&n.args[0])?;
            if n.name == "gzip" {
                s.settings.compression.gzip = if enabled {
                    s.gzip_level.unwrap_or(1)
                } else {
                    0
                };
            } else {
                s.settings.compression.brotli = if enabled {
                    s.brotli_level.unwrap_or(4)
                } else {
                    0
                };
            }
        }
        "gzip_comp_level" | "brotli_comp_level" => {
            one(n)?;
            let level: u32 = n.args[0].parse()?;
            if n.name == "gzip_comp_level" {
                ensure!(
                    (1..=9).contains(&level),
                    "gzip compression level must be 1..9"
                );
                s.gzip_level = Some(level);
                if s.settings.compression.gzip > 0 {
                    s.settings.compression.gzip = level;
                }
            } else {
                ensure!(
                    (1..=11).contains(&level),
                    "brotli compression level must be 1..11"
                );
                s.brotli_level = Some(level);
                if s.settings.compression.brotli > 0 {
                    s.settings.compression.brotli = level;
                }
            }
        }
        "gzip_min_length" => {
            one(n)?;
            s.settings.compression.min_length = super::size(&n.args[0])?;
        }
        "gzip_types" => {
            ensure!(!n.args.is_empty(), "gzip_types expects MIME types");
            s.settings.compression.types = n.args.clone();
            if !s
                .settings
                .compression
                .types
                .iter()
                .any(|t| t == "text/html")
            {
                s.settings.compression.types.push("text/html".into());
            }
        }
        "set_real_ip_from" => {
            one(n)?;
            s.settings
                .identity
                .trusted
                .push(identity::network(&n.args[0])?);
        }
        "real_ip_header" => {
            one(n)?;
            http::header::HeaderName::from_bytes(n.args[0].as_bytes())?;
            s.settings.identity.header = n.args[0].to_ascii_lowercase();
        }
        "real_ip_recursive" => {
            one(n)?;
            s.settings.identity.recursive = switch(&n.args[0])?;
        }
        "allow" | "deny" => {
            one(n)?;
            s.settings.identity.access.push(AccessRule {
                network: if n.args[0] == "all" {
                    None
                } else {
                    Some(identity::network(&n.args[0])?)
                },
                allow: n.name == "allow",
            });
        }
        "rgnix_cors" => {
            s.settings.cors = crate::cors::CorsPolicy::parse_directive(&n.args)?;
        }
        "rgnix_limit_rate" => {
            s.settings.traffic.rate = if n.args == ["off"] {
                None
            } else {
                ensure!(
                    (1..=4).contains(&n.args.len()),
                    "rgnix_limit_rate expects requests-per-second [burst=N] [key=ip|route|header:NAME|cookie:NAME|jwt:CLAIM] [scope=local|gossip]"
                );
                let per_second = n.args[0].parse()?;
                let mut rate = Rate {
                    per_second,
                    burst: per_second,
                    key: Key::Ip,
                    scope: crate::traffic::RateScope::Local,
                };
                for arg in &n.args[1..] {
                    if let Some(v) = arg.strip_prefix("burst=") {
                        rate.burst = v.parse()?;
                    } else if let Some(v) = arg.strip_prefix("key=") {
                        rate.key = Key::parse(v)?;
                    } else if let Some(v) = arg.strip_prefix("scope=") {
                        rate.scope = crate::traffic::RateScope::parse(v)?;
                    } else {
                        bail!("unsupported rate option {arg}");
                    }
                }
                Some(rate)
            };
        }
        "rgnix_limit_conn" => {
            s.settings.traffic.concurrency = if n.args == ["off"] {
                None
            } else {
                ensure!(
                    (1..=2).contains(&n.args.len()),
                    "rgnix_limit_conn expects maximum [key=...]"
                );
                let key = n
                    .args
                    .get(1)
                    .map(|v| {
                        v.strip_prefix("key=")
                            .ok_or_else(|| anyhow::anyhow!("expected key=..."))
                            .and_then(Key::parse)
                    })
                    .transpose()?
                    .unwrap_or(Key::Ip);
                Some(Concurrency {
                    limit: n.args[0].parse()?,
                    key,
                })
            };
        }
        "rgnix_external_rate_limit" => {
            s.settings.traffic.external_rate = if n.args == ["off"] {
                None
            } else if let Some(map) = assets {
                let mut filtered: Vec<&str> = Vec::with_capacity(n.args.len());
                let mut ca_pem: Option<String> = None;
                for arg in &n.args {
                    if let Some(asset_name) = arg.strip_prefix("ca_file=") {
                        let bytes = map.get(asset_name).with_context(|| {
                            format!("missing external rate-limit CA asset {asset_name}")
                        })?;
                        ensure!(
                            bytes.len() <= 1024 * 1024,
                            "external rate-limit CA file exceeds 1 MiB"
                        );
                        let pem = String::from_utf8(bytes.clone()).map_err(|_| {
                            anyhow::anyhow!("external rate-limit CA file must be UTF-8 PEM")
                        })?;
                        ca_pem = Some(pem);
                    } else {
                        filtered.push(arg.as_str());
                    }
                }
                let mut ext =
                    crate::traffic::ExternalRateLimit::parse_args_with_base(&filtered, Some(base))?;
                if let Some(pem) = ca_pem {
                    ext.ca_pem = Some(pem);
                    ext.validate()?;
                }
                Some(ext)
            } else {
                let refs: Vec<&str> = n.args.iter().map(String::as_str).collect();
                Some(crate::traffic::ExternalRateLimit::parse_args_with_base(
                    &refs,
                    Some(base),
                )?)
            };
        }
        _ => return Ok(false),
    }
    s.settings.traffic.validate()?;
    s.settings.identity.validate()?;
    Ok(true)
}

pub(crate) fn switch(value: &str) -> Result<bool> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => bail!("expected on/off"),
    }
}
