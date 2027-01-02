use crate::config::syntax::Directive;
use anyhow::Result;
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

const PROCESS: &[&str] = &[
    "user",
    "worker_processes",
    "worker_connections",
    "pid",
    "daemon",
    "master_process",
    "worker_rlimit_nofile",
    "multi_accept",
    "use",
];

fn walk(
    nodes: &mut Vec<Directive>,
    context: &str,
    accept: bool,
    inventory: &mut BTreeMap<String, usize>,
    findings: &mut Vec<Value>,
    base: &Path,
) {
    nodes.retain_mut(|node| {
        *inventory.entry(node.name.clone()).or_default() += 1;
        let is_process = PROCESS.contains(&node.name.as_str()) && (context == "main" || context == "events");
        if is_process {
            findings.push(json!({"severity":if accept {"warning"} else {"blocker"},"source":node.source,"directive":node.name,"message":"NGINX process model has no configuration equivalent; use rgnix CLI and container resource limits"}));
            return !accept;
        }
        if context != "types" && !crate::config::SUPPORTED_DIRECTIVES.contains(&node.name.as_str()) {
            findings.push(json!({"severity":"blocker","source":node.source,"directive":node.name,"message":"Directive is not in the migration compatibility inventory; manual review required"}));
        }
        if node.name == "location" && (node.args.first().is_some_and(|s| s.starts_with('@')) || context == "location") {
            findings.push(json!({"severity":"blocker","source":node.source,"directive":node.name,"message":"Named (@) and nested locations cannot be converted automatically"}));
        }
        if node.name == "rewrite" {
            findings.push(json!({"severity":"review","source":node.source,"directive":node.name,"message":"Rewrite uses bounded linear-time RE2 semantics (max 4 last-hops); verify capture behavior with rgnix migrate compare"}));
        }
        if ["proxy_pass", "proxy_set_header", "add_header", "location", "root", "try_files"].contains(&node.name.as_str()) {
            findings.push(json!({"severity":"review","source":node.source,"directive":node.name,"message":"Validate URI, header inheritance and file semantics with request fixtures; syntax acceptance does not prove NGINX equivalence"}));
        }
        if [
            "root",
            "alias",
            "ssl_certificate",
            "ssl_certificate_key",
            "rgnix_script",
            "rgnix_defense_policy",
            "rgnix_acme_storage",
            "rgnix_acme_ca_certificate",
            "rgnix_acme_dns_command",
            "rgnix_acme_dns_webhook_token_file",
            "rgnix_acme_eab_hmac_key_file",
            "proxy_ssl_certificate",
            "proxy_ssl_certificate_key",
            "proxy_ssl_trusted_certificate",
            "ssl_client_certificate",
            "access_log",
            "error_log",
            "proxy_cache_path",
            "proxy_temp_path",
            "client_body_temp_path",
        ]
        .contains(&node.name.as_str())
            && let Some(path) = node.args.first_mut()
            && !["off", "stderr"].contains(&path.as_str())
            && !path.contains('$')
        {
            *path = base.join(&*path).to_string_lossy().into_owned();
        }
        if node.name == "rgnix_script_config"
            && let Some(arg) = node.args.first_mut()
            && arg != "off"
            && !arg.starts_with('{')
            && !arg.starts_with('[')
        {
            *arg = base.join(&*arg).to_string_lossy().into_owned();
        }
        if let Some(children) = &mut node.children { walk(children, &node.name, accept, inventory, findings, base); }
        if node.name == "rgnix_jwt" {
            for argument in &mut node.args {
                if let Some(path) = argument.strip_prefix("jwks=") && !path.starts_with("https://") {
                    *argument = format!("jwks={}", base.join(path).display());
                } else if let Some(path) = argument.strip_prefix("ca_file=") {
                    *argument = format!("ca_file={}", base.join(path).display());
                }
            }
        }
        if matches!(node.name.as_str(), "rgnix_external_rate_limit" | "rgnix_auth_request") {
            for argument in &mut node.args {
                if let Some(path) = argument.strip_prefix("ca_file=") {
                    *argument = format!("ca_file={}", base.join(path).display());
                }
            }
        }
        true
    });
}
fn render(nodes: &[Directive], depth: usize, output: &mut String) {
    for node in nodes {
        output.push_str(&"    ".repeat(depth));
        output.push_str(&node.name);
        for argument in &node.args {
            output.push_str(" \"");
            output.push_str(
                &argument
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
                    .replace('\r', "\\r")
                    .replace('\t', "\\t"),
            );
            output.push('"');
        }
        if let Some(children) = &node.children {
            output.push_str(" {\n");
            render(children, depth + 1, output);
            output.push_str(&"    ".repeat(depth));
            output.push_str("}\n");
        } else {
            output.push_str(";\n");
        }
    }
}
pub(super) fn assess(path: &Path, output: Option<&Path>, accept: bool) -> Result<Value> {
    let path = path.canonicalize()?;
    let mut nodes = crate::config::syntax::load(&path)?;
    if let Some(http) = nodes.iter_mut().find(|n| n.name == "http")
        && let Some(children) = &mut http.children
    {
        children.insert(
            0,
            Directive {
                name: "root".into(),
                args: vec![
                    path.parent()
                        .unwrap()
                        .join("html")
                        .to_string_lossy()
                        .into_owned(),
                ],
                children: None,
                source: "migration: explicit original default root".into(),
            },
        );
    }
    let mut inventory = BTreeMap::new();
    let mut findings = vec![];
    walk(
        &mut nodes,
        "main",
        accept,
        &mut inventory,
        &mut findings,
        path.parent().unwrap(),
    );
    let mut candidate = String::new();
    render(&nodes, 0, &mut candidate);
    let mut compatible = !findings.iter().any(|f| f["severity"] == "blocker");
    if compatible
        && let Err(error) = crate::config::load_nodes(
            &nodes,
            path.parent().unwrap(),
            &crate::script::Compiler::new()?,
            1,
        )
    {
        compatible = false;
        findings.push(json!({"severity":"blocker","source":path,"message":format!("Candidate validation: {error:#}")}));
    }
    if compatible && let Some(output) = output {
        super::write_new(output, candidate.as_bytes())?;
    }
    Ok(
        json!({"kind":"nginx-migration","compatible":compatible,"inventory":inventory,"findings":findings,"output":if compatible {output} else {None},"scope":"Static assessment and rgnix validation; run NGINX differential tests before cutover"}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_migration_accepts_all_implemented_config_directives() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key, _) =
            crate::certificates::test_self_signed("mig.test", &["mig.test"], &[], 1);
        std::fs::write(dir.path().join("cert.pem"), cert.to_pem().unwrap()).unwrap();
        std::fs::write(
            dir.path().join("key.pem"),
            key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap();
        std::fs::write(
            dir.path().join("defense.json"),
            serde_json::to_vec(&crate::defense::DefensePolicy::default()).unwrap(),
        )
        .unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            r#"
events {}
http {
    client_header_timeout 15s;
    client_body_timeout 20s;
    send_timeout 30s;
    upstream api {
        server 127.0.0.1:8443;
    }
    server {
        listen 127.0.0.1:18448 ssl;
        server_name mig.test;
        ssl_certificate cert.pem;
        ssl_certificate_key key.pem;
        ssl_pqc preferred;
        ssl_ecdh_curve X25519MLKEM768:X25519;
        rgnix_defense_policy defense.json;
        rgnix_defense_mode observe;
        location / {
            proxy_ssl_pqc preferred;
            proxy_ssl_groups X25519:P-256;
            rgnix_connect off;
            rgnix_script_config '{"enabled":true}';
            rgnix_script_fuel 50000;
            rgnix_script_metrics reqs;
            proxy_pass https://api;
        }
    }
}
"#,
        )
        .unwrap();
        let report = assess(&conf, None, false).unwrap();
        assert_eq!(report["compatible"], true, "report: {report}");
    }
}
