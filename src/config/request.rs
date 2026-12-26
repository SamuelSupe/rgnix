use super::{Scope, one, syntax::Directive};
use anyhow::{Result, ensure};
use std::path::Path;

pub(crate) fn validate_buffer_size(raw: &str) -> Result<usize> {
    let bytes = usize::try_from(super::size(raw)?)?;
    ensure!(
        bytes <= 64 * 1024 * 1024,
        "client_body_buffer_size must be 0..64m"
    );
    Ok(bytes)
}

pub(crate) fn validate_retry_tries(tries: usize) -> Result<usize> {
    ensure!(tries <= 1024, "proxy_next_upstream_tries must be 0..1024");
    Ok(tries)
}

pub(crate) fn validate_next_upstream(cond: &str) -> Result<()> {
    ensure!(
        [
            "error",
            "timeout",
            "invalid_header",
            "non_idempotent",
            "http_500",
            "http_502",
            "http_503",
            "http_504",
            "http_403",
            "http_404",
            "http_429",
        ]
        .contains(&cond),
        "unsupported retry condition {cond}"
    );
    Ok(())
}

pub(super) fn apply(scope: &mut Scope, node: &Directive, base: &Path) -> Result<bool> {
    let policy = &mut scope.settings.proxy_request;
    match node.name.as_str() {
        "proxy_request_buffering" => {
            one(node)?;
            policy.buffering = super::policy::switch(&node.args[0])?;
        }
        "client_body_buffer_size" => {
            one(node)?;
            policy.buffer_size = validate_buffer_size(&node.args[0])?;
        }
        "client_body_temp_path" => {
            one(node)?;
            ensure!(
                !node.args[0].contains('$'),
                "client body path variables are unsupported"
            );
            policy.temp_path = base.join(&node.args[0]);
        }
        "proxy_next_upstream" => {
            ensure!(
                !node.args.is_empty(),
                "proxy_next_upstream requires conditions"
            );
            ensure!(
                !node.args.iter().any(|v| v == "off") || node.args.len() == 1,
                "off cannot be combined with retry conditions"
            );
            policy.next.clear();
            for value in &node.args {
                if value != "off" {
                    validate_next_upstream(value)?;
                    policy.next.insert(value.clone());
                }
            }
        }
        "proxy_next_upstream_tries" => {
            one(node)?;
            policy.tries = validate_retry_tries(node.args[0].parse()?)?;
        }
        "proxy_next_upstream_timeout" => {
            one(node)?;
            policy.timeout = super::duration(&node.args[0])?;
        }
        _ => return Ok(false),
    }
    policy.configured = true;
    Ok(true)
}
