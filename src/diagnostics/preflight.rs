use super::*;
use sha2::{Digest, Sha256};

pub fn diff(before: &RuntimeSnapshot, after: &RuntimeSnapshot) -> Value {
    type GatewayMatchMap<'a> =
        BTreeMap<SocketAddr, BTreeMap<&'a str, BTreeMap<&'a str, Vec<Value>>>>;

    enum EntrySource<'a> {
        Rewrites(&'a [crate::model::RewriteRule]),
        Route {
            route: &'a crate::model::Route,
            gateway_match: Option<&'a [Value]>,
        },
    }

    impl EntrySource<'_> {
        fn materialize(&self) -> Value {
            match self {
                Self::Rewrites(rewrites) => json!({"rewrites": rewrites}),
                Self::Route {
                    route,
                    gateway_match,
                } => {
                    let mut diag = super::route(route);
                    if let Some(gateway_match) = gateway_match {
                        diag["gateway_match"] = json!(gateway_match);
                    }
                    diag
                }
            }
        }
    }

    fn build_gateway_matches(snapshot: &RuntimeSnapshot) -> GatewayMatchMap<'_> {
        let mut gateway_matches: GatewayMatchMap<'_> = BTreeMap::new();
        if let Some(gateway) = &snapshot.gateway {
            for listener in &gateway.listeners {
                let by_host = gateway_matches.entry(listener.address).or_default();
                for entry in &listener.entries {
                    by_host
                        .entry(entry.hostname.as_str())
                        .or_default()
                        .entry(entry.route_id.as_str())
                        .or_default()
                        .push(json!({
                            "matcher": entry.matcher,
                            "grpc": entry.grpc,
                            "order": entry.order,
                        }));
                }
            }
        }
        gateway_matches
    }

    fn hash_stream(f: impl FnOnce(&mut std::io::BufWriter<crate::model::HashWriter>)) -> [u8; 32] {
        use std::io::Write;
        let mut out =
            std::io::BufWriter::with_capacity(4096, crate::model::HashWriter(Sha256::new()));
        f(&mut out);
        let _ = out.flush();
        out.into_inner().unwrap().0.finalize().into()
    }

    fn entries<'a>(
        snapshot: &'a RuntimeSnapshot,
        gateway_matches: &'a GatewayMatchMap<'a>,
    ) -> BTreeMap<String, ([u8; 32], EntrySource<'a>)> {
        let mut out = BTreeMap::new();
        for host in &snapshot.hosts {
            let host_names = host.names.join(",");
            if !host.rewrites.is_empty() {
                let key = format!("{}|{}|#rewrites", host.listener, host_names);
                let hash = hash_stream(|w| {
                    let _ = serde_json::to_writer(w, &host.rewrites);
                });
                out.insert(key, (hash, EntrySource::Rewrites(&host.rewrites)));
            }
            let listener_gw = gateway_matches
                .get(&host.listener)
                .and_then(|by_host| by_host.get(host_names.as_str()));
            for route in &host.routes {
                let key = format!("{}|{}|{}", host.listener, host_names, route.id);
                let gateway_match = listener_gw
                    .and_then(|by_id| by_id.get(route.id.as_str()))
                    .map(Vec::as_slice);
                // Stream canonical route fields directly into SHA-256 without allocating a DOM
                // Value or diagnostic JSON for unchanged routes.
                let hash = hash_stream(|w| {
                    let _ = serde_json::to_writer(
                        w,
                        &(
                            &route.matcher,
                            gateway_match,
                            &route.settings,
                            &route.action,
                            route.script.as_ref().map(|s| &s.digest),
                            route.plugin_config.as_ref().map(|c| &c.digest),
                            &route.allowed_backends,
                            route.rollout.as_ref().map(|r| &r.policy),
                            route.tenant.as_ref().map(|t| t.quota.load_full()),
                            host.default,
                        ),
                    );
                });
                out.insert(
                    key,
                    (
                        hash,
                        EntrySource::Route {
                            route,
                            gateway_match,
                        },
                    ),
                );
            }
        }
        out
    }

    let before_gw = build_gateway_matches(before);
    let after_gw = build_gateway_matches(after);
    let previous = entries(before, &before_gw);
    let next = entries(after, &after_gw);
    let added: Vec<_> = next
        .iter()
        .filter(|(id, _)| !previous.contains_key(*id))
        .map(|(id, (_, src))| json!({"id":id,"after":src.materialize()}))
        .collect();
    let removed: Vec<_> = previous
        .iter()
        .filter(|(id, _)| !next.contains_key(*id))
        .map(|(id, (_, src))| json!({"id":id,"before":src.materialize()}))
        .collect();
    let changed: Vec<_> = next
        .iter()
        .filter_map(|(id, (hash, src))| {
            previous
                .get(id)
                .filter(|(old_hash, _)| old_hash != hash)
                .map(|(_, old_src)| {
                    json!({"id":id,"before":old_src.materialize(),"after":src.materialize()})
                })
        })
        .collect();
    let backend_names: std::collections::BTreeSet<_> = before
        .backends
        .keys()
        .chain(after.backends.keys())
        .collect();
    let backend_changes: Vec<_> = backend_names
        .into_iter()
        .filter(
            |name| match (before.backends.get(*name), after.backends.get(*name)) {
                (Some(a), Some(b)) => !a.same_config(b),
                _ => true,
            },
        )
        .map(|name| {
            json!({
                "backend": name,
                "before": before.backends.get(name).map(|b| b.diagnostic()),
                "after": after.backends.get(name).map(|b| b.diagnostic()),
            })
        })
        .collect();
    json!({"backend_changes":backend_changes,"added":added,"removed":removed,"changed":changed,"restart_required":!crate::model::Listener::same_bindings(&before.listeners,&after.listeners),"certificate_changes":certificate_ids(before)!=certificate_ids(after)})
}
fn certificate_ids(snapshot: &RuntimeSnapshot) -> Vec<(String, String)> {
    snapshot
        .certificates
        .iter()
        .map(|c| {
            (
                format!("{}|{}", c.listener, c.name),
                c.certificate.as_ref().map_or(String::new(), |c| {
                    c.leaf_sha256().iter().map(|b| format!("{b:02x}")).collect()
                }),
            )
        })
        .collect()
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRequest {
    pub config_path: PathBuf,
    pub expected_version: u64,
}
impl Admin {
    pub(super) async fn validate(
        &self,
        session: &mut ServerSession,
        principal: &auth::Principal,
    ) -> (u16, Value) {
        let Ok(_permit) = self.shared.simulations.try_acquire() else {
            return (429, json!({"error":"preflight budget exhausted"}));
        };
        #[cfg(feature = "kubernetes")]
        async fn run_namespaced<T, F>(
            session: &mut ServerSession,
            principal: &auth::Principal,
            shared: &Arc<Shared>,
            extra: impl FnOnce(&T) -> Option<(u16, Value)>,
            wrap_err: impl FnOnce(anyhow::Error) -> Value,
            validate: F,
        ) -> (u16, Value)
        where
            T: serde::de::DeserializeOwned + kube::Resource + Send + 'static,
            F: FnOnce(&Shared, T) -> Result<Value> + Send + 'static,
        {
            let candidate: T = match read_json(session).await {
                Ok(v) => v,
                Err(e) => return e,
            };
            if !candidate
                .meta()
                .namespace
                .as_deref()
                .is_some_and(|ns| principal.allows(ns))
            {
                return (403, json!({"error":"namespace outside identity scope"}));
            }
            if let Some(err) = extra(&candidate) {
                return err;
            }
            let shared = shared.clone();
            match tokio::task::spawn_blocking(move || validate(&shared, candidate)).await {
                Ok(Ok(result)) => (200, result),
                Ok(Err(error)) => (400, wrap_err(error)),
                Err(_) => (500, json!({"error":"preflight task failed"})),
            }
        }
        if session.req_header().uri.path() == "/v1/validate-gateway" {
            #[cfg(not(feature = "kubernetes"))]
            return (
                501,
                json!({"error":"Gateway preflight requires building with --features kubernetes"}),
            );
            #[cfg(feature = "kubernetes")]
            return run_namespaced(
                session,
                principal,
                &self.shared,
                |candidate: &kube::core::DynamicObject| {
                    (candidate
                        .types
                        .as_ref()
                        .is_some_and(|t| t.kind == "Gateway")
                        && !(principal.global() && principal.writer()))
                    .then(|| {
                        (
                            403,
                            json!({"error":"Gateway preflight requires a global writer"}),
                        )
                    })
                },
                |e| json!({"valid":false,"error":e.to_string()}),
                crate::gateway::validate,
            )
            .await;
        }
        if session.req_header().uri.path() == "/v1/validate-ingress" {
            #[cfg(not(feature = "kubernetes"))]
            return (
                501,
                json!({"error":"Ingress preflight requires building with --features kubernetes"}),
            );
            #[cfg(feature = "kubernetes")]
            return run_namespaced(
                session,
                principal,
                &self.shared,
                |_: &k8s_openapi::api::networking::v1::Ingress| None,
                |e| json!({"error":e.to_string()}),
                crate::ingress::validate,
            )
            .await;
        }
        if !self.shared.file_mode || !principal.global() || !principal.writer() {
            return (
                403,
                json!({"error":"file preflight requires a global writer in standalone mode"}),
            );
        }
        let request: FileRequest = match read_json(session).await {
            Ok(v) => v,
            Err(e) => return e,
        };
        let Some(allowed_dir) = &self.shared.config_dir else {
            return (
                403,
                json!({"valid":false,"error":"file preflight requires an active configuration directory"}),
            );
        };
        let Ok(canonical) = request.config_path.canonicalize() else {
            return (
                403,
                json!({"valid":false,"error":"config_path must reside inside the active configuration directory"}),
            );
        };
        if !canonical.starts_with(allowed_dir) {
            return (
                403,
                json!({"valid":false,"error":"config_path must reside inside the active configuration directory"}),
            );
        }
        let current = self.shared.snapshot.load_full();
        if request.expected_version != current.version {
            return (409, json!({"error":"configuration version changed"}));
        }
        let compiler = self.shared.compiler.clone();
        let base_version = current.version;
        match tokio::task::spawn_blocking(move || {
            crate::config::bundle::Bundle::load(&canonical, &compiler, current.version).map(
                |next| {
                    json!({
                        "valid": true,
                        "base_version": current.version,
                        "diff": diff(&current, &next),
                    })
                },
            )
        })
        .await
        {
            Ok(Ok(_)) if self.shared.snapshot.load().version != base_version => (
                409,
                json!({"error":"configuration changed during preflight; retry"}),
            ),
            Ok(Ok(value)) => (200, value),
            Ok(Err(_)) => (
                400,
                json!({"valid":false,"error":"configuration validation failed"}),
            ),
            Err(_) => (500, json!({"error":"preflight task failed"})),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Route, VirtualHost};

    #[test]
    fn diff_detects_server_rewrite_and_gateway_header_matcher_changes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let before_path = dir.path().join("before.conf");
        let after_path = dir.path().join("after.conf");
        let render = |target: &str| {
            format!(
                r#"
events {{}}
http {{
    server {{
        listen 127.0.0.1:18082;
        rewrite ^/legacy$ {target} last;
        location /blue {{ return 200 blue; }}
        location /green {{ return 200 green; }}
    }}
}}
"#
            )
        };
        std::fs::write(&before_path, render("/blue"))?;
        std::fs::write(&after_path, render("/green"))?;
        let compiler = crate::script::Compiler::new()?;
        let before = crate::config::load(&before_path, &compiler, 1)?;
        let after = crate::config::load(&after_path, &compiler, 2)?;
        let d = diff(&before, &after);
        let changed = d["changed"].as_array().unwrap();
        assert!(
            !changed.is_empty(),
            "expected server rewrite change in diff: {d}"
        );
        assert!(
            changed.iter().any(|entry| entry["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#rewrites"))),
            "expected #rewrites diff entry: {d}"
        );

        // Gateway HTTPRoute header match value swap must also appear in changed.
        let addr: SocketAddr = "127.0.0.1:18083".parse()?;
        let build_gw_snap = |hdr_a: &str, hdr_b: &str| {
            let mut snap = RuntimeSnapshot::empty(vec![]);
            let route_a = Arc::new(Route::for_test(
                "default/demo:gateway:HTTPRoute:0:0:0",
                crate::model::PathMatch::IngressPrefix("/".into()),
            ));
            let route_b = Arc::new(Route::for_test(
                "default/demo:gateway:HTTPRoute:0:1:0",
                crate::model::PathMatch::IngressPrefix("/".into()),
            ));
            let entry = |hdr: &str, idx: usize, route: Arc<Route>| crate::gateway::routes::Entry {
                hostname: "demo.test".into(),
                matcher: crate::gateway::spec::Match {
                    headers: vec![crate::gateway::spec::NamedMatch {
                        type_: "Exact".into(),
                        name: "X-Tier".into(),
                        value: hdr.into(),
                    }],
                    ..Default::default()
                },
                grpc: false,
                order: (
                    "2026-01-01T00:00:00Z".into(),
                    "default".into(),
                    "demo".into(),
                    idx,
                    0,
                ),
                route_id: route.id.clone(),
                route,
            };
            let mut routing = crate::gateway::routes::Routing::default();
            routing.listeners = vec![crate::gateway::routes::ListenerRoutes {
                address: addr,
                hostname: "demo.test".into(),
                entries: vec![
                    entry(hdr_a, 0, route_a.clone()),
                    entry(hdr_b, 1, route_b.clone()),
                ],
            }];
            snap.gateway = Some(routing);
            snap.hosts.push(VirtualHost {
                listener: addr,
                names: vec!["demo.test".into()],
                default: false,
                ingress: false,
                routes: vec![route_a],
                rewrites: vec![],
            });
            snap.hosts.push(VirtualHost {
                listener: addr,
                names: vec!["demo.test".into()],
                default: false,
                ingress: false,
                routes: vec![route_b],
                rewrites: vec![],
            });
            snap
        };
        let gw_before = build_gw_snap("alpha", "beta");
        let gw_after = build_gw_snap("beta", "alpha");
        let gw_diff = diff(&gw_before, &gw_after);
        assert_eq!(
            gw_diff["changed"].as_array().unwrap().len(),
            2,
            "expected both gateway routes in changed diff: {gw_diff}"
        );
        Ok(())
    }
}
