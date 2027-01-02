use super::{block, duration, leaf, one, syntax::Directive};
use crate::{
    backend::{Backend, Balance, HealthCheck, Origin},
    traffic::Key,
};
use anyhow::{Context, Result, bail, ensure};
use std::time::Duration;

pub(super) fn load(n: &Directive) -> Result<Backend> {
    one(n)?;
    let mut origins = Vec::new();
    let mut options = crate::backend::Options::default();
    for node in block(n)? {
        let result = (|| -> Result<()> {
            leaf(node)?;
            match node.name.as_str() {
                "server" => {
                    ensure!(
                        (1..=2).contains(&node.args.len()),
                        "server expects address [weight=N]"
                    );
                    let weight = node
                        .args
                        .get(1)
                        .map(|w| -> Result<u32> {
                            Ok(w.strip_prefix("weight=")
                                .context("only weight=N is supported")?
                                .parse()?)
                        })
                        .transpose()?
                        .unwrap_or(1);
                    ensure!((1..=65535).contains(&weight), "invalid weight");
                    let parsed = url::Url::parse(&format!("http://{}", node.args[0]))?;
                    ensure!(
                        parsed.path() == "/"
                            && parsed.query().is_none()
                            && parsed.fragment().is_none()
                            && parsed.username().is_empty()
                            && parsed.password().is_none(),
                        "server expects a host and optional port"
                    );
                    let host = parsed
                        .host_str()
                        .context("missing upstream host")?
                        .trim_matches(['[', ']'])
                        .to_owned();
                    origins.push(Origin {
                        host,
                        port: parsed.port_or_known_default().unwrap(),
                        weight,
                    });
                }
                "least_conn" | "ip_hash" => {
                    ensure!(node.args.is_empty(), "{} takes no arguments", node.name);
                    options.balance = if node.name == "least_conn" {
                        Balance::LeastConnections
                    } else {
                        Balance::Hash(Key::Ip)
                    };
                }
                "rgnix_balance" => {
                    let args: Vec<&str> = node.args.iter().map(String::as_str).collect();
                    options.balance = match args.as_slice() {
                        ["round_robin"] => Balance::RoundRobin,
                        ["least_conn"] => Balance::LeastConnections,
                        ["hash", key] => Balance::Hash(Key::parse(key)?),
                        ["sticky", cookie, rest @ ..] => {
                            http::header::HeaderName::from_bytes(cookie.as_bytes())?;
                            ensure!(cookie.len() <= 64, "affinity cookie name exceeds 64 bytes");
                            if !rest.is_empty() {
                                let mut opts = crate::backend::StickyCookieOptions::default();
                                for kv in rest {
                                    if let Some(v) = kv.strip_prefix("path=") {
                                        opts.path = v.to_owned();
                                    } else if let Some(v) = kv.strip_prefix("max_age=") {
                                        opts.max_age_secs = if v.eq_ignore_ascii_case("session") {
                                            None
                                        } else {
                                            Some(duration(v)?.as_secs())
                                        };
                                    } else if let Some(v) = kv.strip_prefix("samesite=") {
                                        opts.same_site = match v.to_ascii_lowercase().as_str() {
                                            "lax" => "Lax".into(),
                                            "strict" => "Strict".into(),
                                            "none" => "None".into(),
                                            _ => bail!("samesite must be Lax, Strict, or None"),
                                        };
                                    } else if let Some(v) = kv.strip_prefix("domain=") {
                                        opts.domain = (!v.is_empty()).then(|| v.to_owned());
                                    } else if let Some(v) = kv.strip_prefix("httponly=") {
                                        opts.http_only = match v {
                                            "on" | "true" => true,
                                            "off" | "false" => false,
                                            _ => bail!("httponly must be on or off"),
                                        };
                                    } else if let Some(v) = kv.strip_prefix("secure=") {
                                        opts.secure = match v {
                                            "auto" => None,
                                            "on" | "true" => Some(true),
                                            "off" | "false" => Some(false),
                                            _ => bail!("secure must be auto, on, or off"),
                                        };
                                    } else {
                                        bail!("unknown sticky cookie option {kv}");
                                    }
                                }
                                opts.validate()?;
                                options.sticky_cookie = Some(opts);
                            }
                            Balance::Sticky((*cookie).into())
                        }
                        _ => bail!(
                            "rgnix_balance expects round_robin, least_conn, hash key or sticky cookie [path=...] [max_age=...] [samesite=...] [domain=...] [httponly=...] [secure=...]"
                        ),
                    };
                }
                "rgnix_max_inflight" => {
                    one(node)?;
                    options.max_inflight = node.args[0].parse()?;
                }
                "rgnix_health_check" => {
                    ensure!(
                        (1..=24).contains(&node.args.len()),
                        "health check expects path [interval=10s] [timeout=1s] [status=200] [rise=1] [fall=1] [method=GET] [tcp=off] [header=Name:Value]..."
                    );
                    let mut check = HealthCheck {
                        path: node.args[0].clone(),
                        interval: Duration::from_secs(10),
                        timeout: Duration::from_secs(1),
                        status: 200,
                        ..Default::default()
                    };
                    for option in &node.args[1..] {
                        if let Some(v) = option.strip_prefix("interval=") {
                            check.interval = duration(v)?;
                        } else if let Some(v) = option.strip_prefix("timeout=") {
                            check.timeout = duration(v)?;
                        } else if let Some(v) = option.strip_prefix("status=") {
                            check.status = v.parse()?;
                        } else if let Some(v) = option.strip_prefix("rise=") {
                            check.rise = v.parse()?;
                        } else if let Some(v) = option.strip_prefix("fall=") {
                            check.fall = v.parse()?;
                        } else if let Some(v) = option.strip_prefix("method=") {
                            check.method = Some(v.to_ascii_uppercase());
                        } else if let Some(v) = option.strip_prefix("tcp=") {
                            check.tcp = match v {
                                "on" | "true" => true,
                                "off" | "false" => false,
                                _ => bail!("tcp must be on or off"),
                            };
                        } else if let Some(v) = option.strip_prefix("header=") {
                            let (hk, hv) = v
                                .split_once(':')
                                .context("health check header must be header=Name:Value")?;
                            let hk = hk.trim();
                            let hv = hv.trim();
                            ensure!(!hk.is_empty(), "health check header name cannot be empty");
                            check.headers.insert(hk.to_owned(), hv.to_owned());
                        } else {
                            bail!("unknown health option {option}");
                        }
                    }
                    options.health = Some(check);
                }
                _ => bail!("unsupported upstream directive {}", node.name),
            }
            Ok(())
        })();
        result.with_context(|| node.source.clone())?;
    }
    options.validate()?;
    ensure!(
        !origins.is_empty() && origins.len() <= 1024,
        "upstream requires 1..1024 servers"
    );
    let name = n.args[0].clone();
    let mut backend = Backend::resolve_origins(origins, false, name.clone(), name)?;
    backend.options = options;
    Ok(backend)
}
