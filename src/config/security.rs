use super::{
    Scope, duration, one, read_asset_bytes, read_asset_string, resolve_asset_path,
    syntax::Directive,
};
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, path::Path, sync::Arc, time::Duration};

pub(super) fn apply(
    s: &mut Scope,
    n: &Directive,
    base: &Path,
    assets: Option<&BTreeMap<String, Vec<u8>>>,
    context: &str,
) -> Result<bool> {
    match n.name.as_str() {
        "ssl_client_certificate" => {
            one(n)?;
            ensure!(context != "location", "client TLS belongs in http/server");
            let path = resolve_asset_path(assets, base, &n.args[0]);
            s.settings
                .security
                .mtls
                .set_ca(read_asset_string(assets, &path)?)?;
        }
        "ssl_verify_client" => {
            one(n)?;
            ensure!(context != "location", "client TLS belongs in http/server");
            s.settings.security.mtls.mode = match n.args[0].as_str() {
                "off" => crate::security::mtls::Mode::Off,
                "optional" => crate::security::mtls::Mode::Optional,
                "on" => crate::security::mtls::Mode::Required,
                _ => bail!("ssl_verify_client expects on/off/optional"),
            };
        }
        "rgnix_jwt" => {
            if n.args == ["off"] {
                s.settings.security.jwt = None;
            } else {
                let mut spec = crate::security::jwt::Spec {
                    source: String::new(),
                    issuer: String::new(),
                    audience: String::new(),
                    algorithm: "RS256".into(),
                };
                let mut local_jwks_asset: Option<String> = None;
                let mut ca_pem: Option<String> = None;
                for arg in &n.args {
                    let (key, value) = arg.split_once('=').context(
                        "rgnix_jwt expects jwks=FILE_OR_HTTPS_URL issuer=... audience=... [algorithm=...] [ca_file=...]",
                    )?;
                    match key {
                        "jwks" => {
                            if value.starts_with("https://") {
                                spec.source = value.into();
                            } else if assets.is_some() {
                                spec.source = value.into();
                                local_jwks_asset = Some(value.into());
                            } else {
                                spec.source = base.join(value).to_string_lossy().into();
                            }
                        }
                        "issuer" => spec.issuer = value.into(),
                        "audience" => spec.audience = value.into(),
                        "algorithm" => spec.algorithm = value.into(),
                        "ca_file" => {
                            let path = resolve_asset_path(assets, base, value);
                            ca_pem = Some(read_asset_string(assets, &path)?);
                        }
                        _ => bail!("unknown JWT option {key}"),
                    };
                }
                s.settings.security.jwt = Some(if let Some(asset_key) = local_jwks_asset {
                    let bytes = read_asset_bytes(assets, Path::new(&asset_key))?;
                    crate::security::jwt::Jwt::from_bytes(spec, &bytes)?
                } else {
                    crate::security::jwt::Jwt::load_with_ca(spec, ca_pem)?
                });
            }
        }
        "rgnix_auth_request" => {
            if n.args == ["off"] {
                s.settings.security.external = None;
            } else {
                ensure!(
                    (1..=7).contains(&n.args.len()),
                    "auth request expects URL [timeout=3s] [headers=x-user,x-tenant] [method=GET|POST|HEAD] [forward_headers=x-api-key] [ca_file=ca.pem] [server_name=auth.internal]"
                );
                let mut auth = crate::security::External {
                    url: n.args[0].clone(),
                    timeout: Duration::from_secs(3),
                    response_headers: vec![],
                    ..Default::default()
                };
                for arg in &n.args[1..] {
                    if let Some(v) = arg.strip_prefix("timeout=") {
                        auth.timeout = duration(v)?;
                    } else if let Some(v) = arg.strip_prefix("headers=") {
                        auth.response_headers = v
                            .split(',')
                            .map(|h| h.trim().to_ascii_lowercase())
                            .filter(|h| !h.is_empty())
                            .collect();
                    } else if let Some(v) = arg.strip_prefix("method=") {
                        auth.method = Some(v.to_ascii_uppercase());
                    } else if let Some(v) = arg.strip_prefix("forward_headers=") {
                        auth.forward_headers = v
                            .split(',')
                            .map(|h| h.trim().to_ascii_lowercase())
                            .filter(|h| !h.is_empty())
                            .collect();
                    } else if let Some(v) = arg.strip_prefix("ca_file=") {
                        let ca_path = resolve_asset_path(assets, base, v);
                        auth.ca_pem = Some(read_asset_string(assets, &ca_path)?);
                    } else if let Some(v) = arg.strip_prefix("server_name=") {
                        ensure!(
                            !v.is_empty() && !v.chars().any(char::is_control),
                            "invalid auth server_name"
                        );
                        auth.server_name = Some(v.to_owned());
                    } else {
                        bail!("unknown auth option {arg}");
                    }
                }
                auth.validate()?;
                s.settings.security.external = Some(auth);
            }
        }
        "rgnix_defense_policy" => {
            one(n)?;
            if n.args[0] == "off" {
                anyhow::ensure!(
                    !s.defense_policy.as_ref().is_some_and(|p| p.locked),
                    "PolicyLocked: cannot disable locked parent defense policy"
                );
                s.defense_policy = None;
            } else {
                let (parsed, _) = if assets.is_some() {
                    let raw = read_asset_string(assets, Path::new(&n.args[0]))?;
                    crate::defense::cli::parse_policy_document(&raw)
                        .with_context(|| format!("parse rgnix_defense_policy {}", n.args[0]))?
                } else {
                    let path = base.join(&n.args[0]);
                    let parsed = crate::defense::cli::load_policy_file(&path)
                        .with_context(|| format!("load rgnix_defense_policy {}", path.display()))?;
                    s.defense_policy_paths.push(path);
                    parsed
                };
                parsed
                    .validate()
                    .with_context(|| format!("validate {}", n.args[0]))?;
                let effective = match &s.defense_policy {
                    Some(parent) => {
                        crate::defense::DefensePolicy::merge_gateway_and_route(parent, &parsed)?
                    }
                    None => parsed,
                };
                s.defense_policy = Some(Arc::new(effective));
            }
        }
        "rgnix_defense_mode" => {
            one(n)?;
            let mode = crate::defense::DefenseMode::parse(&n.args[0])?;
            anyhow::ensure!(
                !s.defense_policy
                    .as_ref()
                    .is_some_and(|p| p.locked && mode < p.mode),
                "PolicyLocked: cannot downgrade locked parent defense mode to {}",
                mode.as_str()
            );
            let policy = s.defense_policy.get_or_insert_with(Default::default);
            Arc::make_mut(policy).mode = mode;
        }
        _ => return Ok(false),
    }
    Ok(true)
}
