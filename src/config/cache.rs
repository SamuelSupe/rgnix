use super::{Scope, one, syntax::Directive};
use crate::cache::ZoneConfig;
use anyhow::{Result, bail, ensure};
use std::{path::Path, time::Duration};

pub(super) fn apply(
    scope: &mut Scope,
    node: &Directive,
    base: &Path,
    context: &str,
) -> Result<bool> {
    let policy = &mut scope.settings.proxy;
    match node.name.as_str() {
        "proxy_cache_path" => {
            ensure!(
                context == "http" && node.args.len() >= 2,
                "proxy_cache_path requires path keys_zone=NAME:SIZE in http"
            );
            ensure!(
                !node.args[0].contains('$'),
                "cache path variables are unsupported"
            );
            let path = base.join(&node.args[0]);
            let mut config = ZoneConfig {
                name: String::new(),
                path,
                keys_size: 0,
                max_size: 1024 * 1024 * 1024,
                inactive: Duration::from_secs(600),
                levels: vec![],
            };
            let mut seen = std::collections::BTreeSet::new();
            for option in &node.args[1..] {
                let Some((key, value)) = option.split_once('=') else {
                    bail!("invalid cache path option {option}");
                };
                ensure!(seen.insert(key), "duplicate cache path option {key}");
                match key {
                    "keys_zone" => {
                        let (name, size) = value
                            .split_once(':')
                            .ok_or_else(|| anyhow::anyhow!("keys_zone requires NAME:SIZE"))?;
                        ensure!(
                            !name.is_empty()
                                && name.len() <= 128
                                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                            "invalid cache zone name"
                        );
                        config.name = name.into();
                        config.keys_size = super::size(size)?;
                        ensure!(
                            (8192..=256 * 1024 * 1024).contains(&config.keys_size),
                            "keys_zone size must be 8k..256m"
                        );
                    }
                    "max_size" => {
                        config.max_size = super::size(value)?;
                        ensure!(
                            config.max_size >= 128 * 1024,
                            "cache max_size must be at least 128k"
                        );
                    }
                    "inactive" => {
                        config.inactive = super::duration(value)?;
                        ensure!(
                            !config.inactive.is_zero(),
                            "cache inactive must be positive"
                        );
                    }
                    "levels" => {
                        config.levels = value
                            .split(':')
                            .map(str::parse)
                            .collect::<std::result::Result<_, _>>()?;
                        ensure!(
                            (1..=3).contains(&config.levels.len())
                                && config.levels.iter().all(|v| [1, 2].contains(v)),
                            "levels expects 1..3 levels of 1 or 2"
                        );
                    }
                    "use_temp_path" => ensure!(
                        value == "off",
                        "cache fills use their cache directory; only use_temp_path=off is supported"
                    ),
                    _ => bail!("unsupported proxy_cache_path option {key}"),
                }
            }
            ensure!(
                !config.name.is_empty(),
                "proxy_cache_path requires keys_zone"
            );
            ensure!(
                !scope.cache_zones.contains_key(&config.name),
                "duplicate cache zone {}",
                config.name
            );
            ensure!(
                !scope.cache_zones.values().any(|c| c.path == config.path),
                "cache zones must use distinct directories"
            );
            scope.cache_zones.insert(config.name.clone(), config);
        }
        "proxy_buffering" => {
            one(node)?;
            policy.buffering = super::policy::switch(&node.args[0])?;
        }
        "proxy_buffers" => {
            ensure!(node.args.len() == 2, "proxy_buffers expects NUMBER SIZE");
            policy.buffers = node.args[0].parse()?;
            policy.buffer_size = usize::try_from(super::size(&node.args[1])?)?;
            ensure!(
                (2..=1024).contains(&policy.buffers)
                    && (1024..=1024 * 1024).contains(&policy.buffer_size)
                    && policy.buffers * policy.buffer_size <= 64 * 1024 * 1024,
                "proxy_buffers requires 2..1024 buffers, size 1k..1m, total at most 64m"
            );
        }
        "proxy_max_temp_file_size" => {
            one(node)?;
            policy.max_temp_file_size = super::size(&node.args[0])?;
            ensure!(
                policy.max_temp_file_size <= 1024 * 1024 * 1024,
                "proxy_max_temp_file_size must be 0..1g"
            );
        }
        "proxy_temp_path" => {
            one(node)?;
            ensure!(
                !node.args[0].contains('$'),
                "proxy_temp_path variables are unsupported"
            );
            policy.temp_path = base.join(&node.args[0]);
        }
        "proxy_cache" => {
            one(node)?;
            ensure!(
                !node.args[0].contains('$'),
                "dynamic cache zone names are unsupported"
            );
            policy.cache = (node.args[0] != "off").then(|| node.args[0].clone());
        }
        "proxy_cache_key" => {
            one(node)?;
            validate_key(&node.args[0], 8192)?;
            policy.key = node.args[0].clone();
        }
        "proxy_cache_valid" => {
            ensure!(
                !node.args.is_empty(),
                "proxy_cache_valid requires [STATUS ...] TIME"
            );
            let duration = super::duration(node.args.last().unwrap())?;
            let statuses = if node.args.len() == 1 {
                vec![200, 301, 302]
            } else {
                node.args[..node.args.len() - 1]
                    .iter()
                    .map(|s| {
                        if s == "any" {
                            return Ok(0);
                        }
                        let status: u16 = s.parse()?;
                        ensure!(
                            (200..=599).contains(&status),
                            "cache status must be 200..599 or any"
                        );
                        Ok(status)
                    })
                    .collect::<Result<Vec<_>>>()?
            };
            for status in statuses {
                policy.valid.insert(status, duration);
            }
        }
        "proxy_cache_bypass" | "proxy_no_cache" => {
            ensure!(
                !node.args.is_empty() && node.args.len() <= 16,
                "cache condition expects 1..16 values"
            );
            for value in &node.args {
                validate_condition(value, node.name == "proxy_no_cache")?;
            }
            if node.name == "proxy_cache_bypass" {
                policy.bypass.extend(node.args.clone());
            } else {
                policy.no_cache.extend(node.args.clone());
            }
        }
        "proxy_cache_lock" => {
            one(node)?;
            policy.lock = super::policy::switch(&node.args[0])?;
        }
        "proxy_cache_lock_timeout" => {
            one(node)?;
            policy.lock_timeout = validate_lock_timeout(&node.args[0])?;
        }
        "proxy_cache_use_stale" => {
            ensure!(
                !node.args.is_empty(),
                "proxy_cache_use_stale requires conditions or off"
            );
            if node.args == ["off"] {
                policy.stale.clear();
            } else {
                for value in &node.args {
                    validate_stale(value)?;
                }
                policy.stale = node.args.clone();
            }
        }
        _ => return Ok(false),
    }
    policy.configured = true;
    Ok(true)
}
pub(crate) fn validate_key(value: &str, max_len: usize) -> Result<()> {
    ensure!(
        !value.is_empty() && value.len() <= max_len && !value.chars().any(char::is_control),
        "invalid cache key template"
    );
    super::validate_variables(value)
}

pub(crate) fn validate_lock_timeout(raw: &str) -> Result<Duration> {
    let d = super::duration(raw)?;
    ensure!(
        d <= Duration::from_secs(60),
        "cache lock timeout must be 0..60s"
    );
    Ok(d)
}

pub(crate) fn validate_stale(cond: &str) -> Result<()> {
    ensure!(
        [
            "error", "timeout", "http_500", "http_502", "http_503", "http_504", "http_403",
            "http_404", "http_429",
        ]
        .contains(&cond),
        "unsupported cache stale condition {cond}"
    );
    Ok(())
}

pub(crate) fn validate_condition(value: &str, upstream: bool) -> Result<()> {
    let mut value = value.to_owned();
    if upstream {
        for name in value
            .split('$')
            .skip(1)
            .map(|s| {
                s.chars()
                    .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
        {
            if let Some(header) = name.strip_prefix("upstream_http_") {
                http::HeaderName::from_bytes(header.replace('_', "-").as_bytes())?;
                value = value.replace(&format!("${name}"), "");
            }
        }
    }
    super::validate_variables(&value)
}
pub(super) fn resolve(scope: &mut Scope) -> Result<()> {
    scope.settings.proxy.zone = scope
        .settings
        .proxy
        .cache
        .as_ref()
        .map(|name| {
            scope
                .cache_zones
                .get(name)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("unknown proxy_cache zone {name}"))
        })
        .transpose()?;
    Ok(())
}
