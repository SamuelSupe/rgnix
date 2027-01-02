use super::*;
use crate::rollout::Progress;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const PROGRESS: &str = "rgnix.io/rollout-state";
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Pause,
    Resume,
    Approve,
    Rollback,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub owner: String,
    pub kind: Option<String>,
    pub revision: String,
    pub operation: Operation,
    pub stage: Option<usize>,
}
fn initial(state: &crate::rollout::State) -> Progress {
    Progress {
        revision: state.policy.revision.clone(),
        policy_hash: state.policy_hash(),
        started_at: k8s_openapi::chrono::Utc::now().timestamp(),
        ..Default::default()
    }
}
pub async fn command(shared: &Shared, command: Command) -> Result<()> {
    crate::tls_policy::init_crypto_provider();
    let client = Client::try_default().await?;
    command_with_client(client, shared, command).await
}

fn published_rollouts(snapshot: &RuntimeSnapshot) -> Vec<Arc<crate::rollout::State>> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for state in snapshot
        .hosts
        .iter()
        .flat_map(|host| &host.routes)
        .filter(|route| {
            route.settings.gateway.is_some() || !matches!(route.action, Action::Unavailable)
        })
        .filter_map(|route| route.rollout.as_ref())
    {
        if seen.insert(Arc::as_ptr(state) as usize) {
            out.push(state.clone());
        }
    }
    out
}

async fn live_route_policy_traffic(
    client: &Client,
    namespace: &str,
    kind: &str,
    name: &str,
) -> Result<Option<crate::rollout::Policy>> {
    let api_timeout = crate::ingress::k8s::k8s_api_timeout();
    let list_version = |version: &'static str| {
        let client = client.clone();
        async move {
            let ar = crate::gateway::controller::resource_with_policy_version(
                crate::gateway::route_policy::POLICY_KIND,
                version,
            );
            let api: Api<kube::core::DynamicObject> = Api::namespaced_with(client, namespace, &ar);
            tokio::time::timeout(api_timeout, api.list(&Default::default())).await
        }
    };
    let items = match list_version(crate::gateway::route_policy::POLICY_VERSION).await {
        Ok(Ok(list)) => list.items,
        Ok(Err(kube::Error::Api(api))) if api.code == 404 => {
            match list_version(crate::gateway::route_policy::LEGACY_POLICY_VERSION).await {
                Ok(Ok(list)) => list.items,
                Ok(Err(kube::Error::Api(api))) if api.code == 404 => {
                    return Ok(None);
                }
                Ok(Err(error)) => return Err(error.into()),
                Err(_) => anyhow::bail!("timed out listing RoutePolicy"),
            }
        }
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => anyhow::bail!("timed out listing RoutePolicy"),
    };
    crate::gateway::route_policy::effective_traffic_policy(&items, namespace, kind, name)
}

async fn command_with_client(client: Client, shared: &Shared, command: Command) -> Result<()> {
    let states: Vec<_> = published_rollouts(&shared.snapshot.load())
        .into_iter()
        .filter(|s| {
            s.owner == command.owner
                && s.policy.revision == command.revision
                && command.kind.as_ref().is_none_or(|kind| kind == &s.kind)
        })
        .collect();
    ensure!(
        states.len() == 1,
        "rollout revision not found or ambiguous; specify kind"
    );
    let state = &states[0];
    let (namespace, name) = command
        .owner
        .split_once('/')
        .context("owner must be namespace/name")?;
    let api_timeout = crate::ingress::k8s::k8s_api_timeout();
    let (api, current) = match api_with_version(client.clone(), namespace, &state.kind, "v1") {
        Ok(v1_api) => match tokio::time::timeout(api_timeout, v1_api.get(name)).await? {
            Ok(obj) => (v1_api, obj),
            Err(kube::Error::Api(err)) if err.code == 404 && state.kind == "GRPCRoute" => {
                let fallback =
                    api_with_version(client.clone(), namespace, &state.kind, "v1alpha2")?;
                let obj = tokio::time::timeout(api_timeout, fallback.get(name)).await??;
                (fallback, obj)
            }
            Err(err) => return Err(err.into()),
        },
        Err(err) => return Err(err),
    };
    ensure!(
        current.uid().as_deref() == Some(&state.uid),
        "rollout owner changed"
    );
    let annotation_policy = current
        .annotations()
        .get("rgnix.io/traffic-policy")
        .map(|v| crate::rollout::Policy::parse(v))
        .transpose()?;
    let live_policy = if matches!(state.kind.as_str(), "HTTPRoute" | "GRPCRoute") {
        let route_policy = live_route_policy_traffic(&client, namespace, &state.kind, name).await?;
        match (annotation_policy, route_policy) {
            (Some(_), Some(_)) => anyhow::bail!(
                "RoutePolicy traffic cannot be combined with rgnix.io/traffic-policy annotation on the same route"
            ),
            (Some(p), None) | (None, Some(p)) => Some(p),
            (None, None) => None,
        }
    } else {
        annotation_policy
    };
    let policy = live_policy.context("traffic policy removed")?;
    ensure!(
        serde_json::to_value(&policy)? == serde_json::to_value(&state.policy)?,
        "traffic policy changed; refresh diagnostics"
    );
    let mut progress = match current.annotations().get(PROGRESS).map(String::as_str) {
        Some(raw) => state
            .parse_progress(Some(raw))?
            .unwrap_or_else(|| initial(state)),
        None => initial(state),
    };
    let (key, value) = match command.operation {
        Operation::Rollback => {
            ensure!(
                state.policy.rollback.is_some(),
                "rollback fallback is not configured"
            );
            (
                "rgnix.io/rolled-back-revision",
                state.policy.revision.clone(),
            )
        }
        operation => {
            ensure!(
                !state.policy.steps.is_empty() && !progress.promoted,
                "rollout has no active stages"
            );
            match operation {
                Operation::Pause => progress.paused = true,
                Operation::Resume => {
                    progress.paused = false;
                    progress.started_at = k8s_openapi::chrono::Utc::now()
                        .timestamp()
                        .max(progress.started_at.saturating_add(1));
                }
                Operation::Approve => {
                    ensure!(
                        command.stage == Some(progress.stage),
                        "approval requires the current stage number"
                    );
                    progress.approved_stage = Some(progress.stage);
                }
                Operation::Rollback => unreachable!(),
            }
            (PROGRESS, serde_json::to_string(&progress)?)
        }
    };
    let patch = serde_json::json!({"metadata":{"resourceVersion":current.resource_version(),"annotations":{key:value}}});
    let params = kube::api::PatchParams {
        field_manager: Some(effective_rollout_field_manager(None)),
        ..Default::default()
    };
    tokio::time::timeout(
        api_timeout,
        api.patch(name, &params, &kube::api::Patch::Merge(&patch)),
    )
    .await??;
    Ok(())
}

fn api_with_version(
    client: Client,
    namespace: &str,
    kind: &str,
    version: &str,
) -> Result<Api<kube::core::DynamicObject>> {
    let group = match kind {
        "Ingress" => "networking.k8s.io",
        "HTTPRoute" | "GRPCRoute" => "gateway.networking.k8s.io",
        _ => anyhow::bail!("unsupported rollout resource kind"),
    };
    let resource =
        kube::core::ApiResource::from_gvk(&kube::core::GroupVersionKind::gvk(group, version, kind));
    Ok(Api::namespaced_with(client, namespace, &resource))
}

fn effective_rollout_field_manager(configured: Option<&str>) -> String {
    if let Some(fm) = configured.map(str::trim).filter(|s| !s.is_empty()) {
        return fm.to_owned();
    }
    if let Ok(env_fm) = std::env::var("RGNIX_FIELD_MANAGER") {
        let trimmed = env_fm.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "rgnix-rollout".to_owned()
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn reconcile_object_with_field_manager(
    client: &Client,
    shared: &Shared,
    kind: &str,
    version: &str,
    current: &kube::core::DynamicObject,
    route_policies: &[Arc<kube::core::DynamicObject>],
    leader: bool,
    field_manager: Option<&str>,
) -> Result<()> {
    let namespace = current.namespace().unwrap_or_default();
    let name = current.name_any();
    let annotation_policy = current
        .annotations()
        .get("rgnix.io/traffic-policy")
        .and_then(|v| crate::rollout::Policy::parse(v).ok());
    let route_policy = if matches!(kind, "HTTPRoute" | "GRPCRoute") {
        crate::gateway::route_policy::effective_traffic_policy(
            route_policies.iter().map(Arc::as_ref),
            &namespace,
            kind,
            &name,
        )
        .ok()
        .flatten()
    } else {
        None
    };
    let policy = match (annotation_policy, route_policy) {
        (Some(p), None) | (None, Some(p)) => p,
        _ => return Ok(()),
    };
    let states = published_rollouts(&shared.snapshot.load());
    reconcile_with_states(
        client,
        shared,
        kind,
        version,
        current,
        &policy,
        leader,
        field_manager,
        states.iter().map(Arc::as_ref),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn reconcile_with_states<'a>(
    client: &Client,
    shared: &Shared,
    kind: &str,
    version: &str,
    current: &kube::core::DynamicObject,
    policy: &crate::rollout::Policy,
    leader: bool,
    field_manager: Option<&str>,
    mut states: impl Iterator<Item = &'a crate::rollout::State>,
) -> Result<()> {
    if shared.publication_failed() {
        return Ok(());
    }
    let namespace = current.namespace().unwrap_or_default();
    let name = current.name_any();
    let owner = format!("{namespace}/{name}");
    let Some(state) = states.find(|state| {
        state.kind == kind
            && state.owner == owner
            && current.uid().as_deref() == Some(&state.uid)
            && serde_json::to_value(&state.policy).ok() == serde_json::to_value(policy).ok()
    }) else {
        return Ok(());
    };
    let (key, value, outcome) = if state.rolled_back() {
        if current.annotations().get("rgnix.io/rolled-back-revision") == Some(&policy.revision) {
            return Ok(());
        }
        (
            "rgnix.io/rolled-back-revision",
            policy.revision.clone(),
            "rolled-back",
        )
    } else {
        if !leader || policy.steps.is_empty() {
            return Ok(());
        }
        let progress = state
            .parse_progress(current.annotations().get(PROGRESS).map(String::as_str))?
            .unwrap_or_default();
        // A delayed watch object must never rewind request routing or its sample window.
        if progress != state.progress() {
            return Ok(());
        }
        let controls = shared.controls.active.load_full();
        let gates_pass = {
            let results = shared
                .metric_results
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            policy.metric_gates.iter().all(|name| {
                results
                    .get(name)
                    .is_some_and(|r| r.passed(&controls.digest))
            })
        };
        let active_sha = shared.snapshot.load().content_hash.clone();
        let samples =
            shared
                .fleet
                .rollout_samples_for(state, &progress, &active_sha, &controls.digest);
        let Some(next) = state.next_progress(
            progress,
            k8s_openapi::chrono::Utc::now().timestamp(),
            gates_pass,
            samples,
        ) else {
            return Ok(());
        };
        (
            PROGRESS,
            serde_json::to_string(&next)?,
            if next.promoted {
                "promoted"
            } else {
                "stage-published"
            },
        )
    };
    let patch = serde_json::json!({"metadata":{"resourceVersion":current.resource_version(),"annotations":{key:value}}});
    let pp = kube::api::PatchParams {
        field_manager: Some(effective_rollout_field_manager(field_manager)),
        ..Default::default()
    };
    tokio::time::timeout(
        super::k8s::k8s_api_timeout(),
        api_with_version(client.clone(), &namespace, kind, version)?.patch(
            &name,
            &pp,
            &kube::api::Patch::Merge(&patch),
        ),
    )
    .await??;
    let audit = shared.audit.clone();
    let operation = format!("rollout/{kind}/{}", state.owner);
    let version = shared.snapshot.load().version;
    let _ =
        tokio::task::spawn_blocking(move || audit.record("control", &operation, version, outcome))
            .await;
    Ok(())
}

pub(super) async fn run(
    client: Client,
    shared: Arc<Shared>,
    options: Options,
    mut reports: watch::Receiver<super::status::Report>,
    mut shutdown: crate::runtime::ShutdownWatch,
) {
    let reporter = super::status::Reporter::new(client.clone(), options, shared.telemetry.clone());
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = ticker.tick() => {}
        }
        if reports.has_changed().is_err() {
            break;
        }
        let ingresses = reports.borrow_and_update().1.clone();
        tokio::select! {
            biased;
            _ = shutdown.changed() => break,
            _ = reconcile(&client, &shared, &reporter, &ingresses) => {}
        }
    }
}

fn published_ingress_rollouts(
    snapshot: &RuntimeSnapshot,
) -> impl Iterator<Item = &Arc<crate::rollout::State>> {
    snapshot
        .hosts
        .iter()
        .flat_map(|host| &host.routes)
        .filter(|route| !matches!(route.action, Action::Unavailable))
        .filter_map(|route| route.rollout.as_ref())
        .filter(|state| state.kind == "Ingress")
}

async fn reconcile(
    client: &Client,
    shared: &Shared,
    reporter: &super::status::Reporter,
    ingresses: &[Arc<Ingress>],
) {
    if ingresses.is_empty() || shared.publication_failed() {
        return;
    }
    let (version, published) = {
        let snapshot = shared.snapshot.load();
        let mut published = BTreeMap::new();
        for state in published_ingress_rollouts(&snapshot) {
            if !published.contains_key(&state.owner) {
                published.insert(state.owner.clone(), state.clone());
            }
        }
        (snapshot.version, published)
    };
    if published.is_empty() {
        return;
    }
    let api_timeout = super::k8s::k8s_api_timeout();
    let renew_interval = super::k8s::lease_renew_interval();
    let mut leader = matches!(reporter.leader(api_timeout).await, Ok(true));
    let mut renewed = std::time::Instant::now();
    for ingress in ingresses {
        if leader && renewed.elapsed() >= renew_interval {
            if !matches!(reporter.leader(api_timeout).await, Ok(true)) {
                leader = false;
            }
            renewed = std::time::Instant::now();
        }
        let owner = format!(
            "{}/{}",
            ingress.namespace().unwrap_or_default(),
            ingress.name_any()
        );
        let Some(state) = published.get(&owner) else {
            continue;
        };
        {
            let current = shared.snapshot.load();
            if current.version != version
                && !published_ingress_rollouts(&current).any(|active| Arc::ptr_eq(active, state))
            {
                continue;
            }
        }
        let current: Result<kube::core::DynamicObject, _> =
            serde_json::to_value(ingress).and_then(serde_json::from_value);
        if let Ok(current) = current
            && let Some(policy) = current
                .annotations()
                .get("rgnix.io/traffic-policy")
                .and_then(|v| crate::rollout::Policy::parse(v).ok())
            && let Err(error) = reconcile_with_states(
                client,
                shared,
                "Ingress",
                "v1",
                &current,
                &policy,
                leader,
                reporter.field_manager(),
                std::iter::once(state.as_ref()),
            )
            .await
        {
            log::warn!(
                "rollout progress {} was not published: {error:#}",
                ingress.name_any()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn gateway_route_policy_rollout_advances_and_supports_manual_commands() {
        let patches: Arc<std::sync::Mutex<Vec<serde_json::Value>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let policy_present = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let http_route_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "HTTPRoute",
            "metadata": {
                "name": "shop",
                "namespace": "app",
                "uid": "route-uid-1",
                "resourceVersion": "10"
            },
            "spec": {}
        });
        let route_policy_json = serde_json::json!({
            "apiVersion": "rgnix.io/v1beta1",
            "kind": "RoutePolicy",
            "metadata": {
                "name": "shop-rollout",
                "namespace": "app",
                "uid": "pol-uid-1"
            },
            "spec": {
                "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "shop"}],
                "traffic": {
                    "revision": "rev-1",
                    "backends": [
                        {"service": "stable:80", "weight": 80},
                        {"service": "canary:80", "weight": 20}
                    ],
                    "rollback": {
                        "fallback": "stable:80",
                        "minRequests": 10,
                        "errorPercent": 50,
                        "windowSeconds": 60
                    },
                    "steps": [
                        {
                            "weights": {"stable:80": 80, "canary:80": 20},
                            "durationSeconds": 60,
                            "minRequests": 10
                        }
                    ]
                }
            }
        });

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let patches_srv = patches.clone();
        let present_srv = policy_present.clone();
        let hr_srv = http_route_json.clone();
        let rp_srv = route_policy_json.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let patches_srv = patches_srv.clone();
                let present_srv = present_srv.clone();
                let hr_srv = hr_srv.clone();
                let rp_srv = rp_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let mut parts = first_line.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let body = req.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let resp_body = if method == "PATCH" && path.contains("/httproutes/shop") {
                        let parsed: serde_json::Value = serde_json::from_str(body).unwrap();
                        patches_srv.lock().unwrap().push(parsed);
                        hr_srv.to_string()
                    } else if method == "GET" && path.contains("/httproutes/shop") {
                        hr_srv.to_string()
                    } else if method == "GET" && path.contains("/routepolicies") {
                        let items = if present_srv.load(std::sync::atomic::Ordering::SeqCst) {
                            vec![rp_srv.clone()]
                        } else {
                            vec![]
                        };
                        serde_json::json!({
                            "apiVersion": "rgnix.io/v1beta1",
                            "kind": "RoutePolicyList",
                            "metadata": {"resourceVersion": "1"},
                            "items": items
                        })
                        .to_string()
                    } else {
                        serde_json::json!({"kind": "Status", "status": "Failure", "code": 404})
                            .to_string()
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let http_route: kube::core::DynamicObject =
            serde_json::from_value(http_route_json).unwrap();
        let route_policy: Arc<kube::core::DynamicObject> =
            Arc::new(serde_json::from_value(route_policy_json).unwrap());
        let policy = crate::gateway::route_policy::effective_traffic_policy(
            std::iter::once(route_policy.as_ref()),
            "app",
            "HTTPRoute",
            "shop",
        )
        .unwrap()
        .expect("RoutePolicy traffic must resolve");

        let listen_addr: std::net::SocketAddr = "127.0.0.1:18310".parse().unwrap();
        let mut snapshot = RuntimeSnapshot::empty(vec![crate::model::Listener {
            address: listen_addr,
            tls: false,
            http2: false,
            proxy_protocol: false,
            proxy_trusted: vec![],
            tls_policy: Default::default(),
        }]);
        let shared = Shared::for_test(snapshot.clone());
        let state = shared.rollouts.get_for(
            "HTTPRoute",
            "app/shop",
            "route-uid-1",
            policy,
            BTreeMap::from([
                ("stable:80".into(), "svc-stable".into()),
                ("canary:80".into(), "svc-canary".into()),
            ]),
        );
        let settings = crate::model::Settings {
            gateway: Some(crate::gateway::routes::Policy::default()),
            ..Default::default()
        };
        let route = Arc::new(crate::model::Route {
            metrics: Default::default(),
            id: "app/shop:0".into(),
            namespace: None,
            tenant: None,
            rollout: Some(state),
            matcher: crate::model::PathMatch::IngressPrefix("/".into()),
            action: Action::Unavailable,
            settings,
            script: None,
            plugin_config: None,
            allowed_backends: Default::default(),
        });
        // Attach the same rollout across two hosts to verify deduplication in published_rollouts.
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec!["a.example".into()],
            default: false,
            ingress: false,
            routes: vec![route.clone()],
            rewrites: vec![],
        });
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec!["b.example".into()],
            default: false,
            ingress: false,
            routes: vec![route],
            rewrites: vec![],
        });
        snapshot.reindex();
        shared.publish(snapshot).unwrap();

        let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = kube::Client::try_from(config).unwrap();

        // 1. Automatic reconciliation writes initial stage 0 rollout-state onto HTTPRoute.
        reconcile_object_with_field_manager(
            &client,
            &shared,
            "HTTPRoute",
            "v1",
            &http_route,
            std::slice::from_ref(&route_policy),
            true,
            None,
        )
        .await
        .unwrap();
        {
            let recorded = patches.lock().unwrap();
            assert_eq!(recorded.len(), 1);
            let raw_state = recorded[0]["metadata"]["annotations"][PROGRESS]
                .as_str()
                .expect("initial stage rollout-state annotation");
            let progress: Progress = serde_json::from_str(raw_state).unwrap();
            assert_eq!(progress.revision, "rev-1");
            assert_eq!(progress.stage, 0);
        }

        // 2. Manual rollback via command_with_client succeeds and patches rolled-back-revision.
        command_with_client(
            client.clone(),
            &shared,
            Command {
                owner: "app/shop".into(),
                kind: Some("HTTPRoute".into()),
                revision: "rev-1".into(),
                operation: Operation::Rollback,
                stage: None,
            },
        )
        .await
        .unwrap();
        {
            let recorded = patches.lock().unwrap();
            assert_eq!(recorded.len(), 2);
            assert_eq!(
                recorded[1]["metadata"]["annotations"]["rgnix.io/rolled-back-revision"],
                "rev-1"
            );
        }

        // 3. Manual pause via command_with_client also succeeds.
        command_with_client(
            client.clone(),
            &shared,
            Command {
                owner: "app/shop".into(),
                kind: Some("HTTPRoute".into()),
                revision: "rev-1".into(),
                operation: Operation::Pause,
                stage: None,
            },
        )
        .await
        .unwrap();
        {
            let recorded = patches.lock().unwrap();
            assert_eq!(recorded.len(), 3);
            let raw_state = recorded[2]["metadata"]["annotations"][PROGRESS]
                .as_str()
                .unwrap();
            let progress: Progress = serde_json::from_str(raw_state).unwrap();
            assert!(progress.paused);
        }

        // 4. Once RoutePolicy is removed on API server, manual rollback fails closed.
        policy_present.store(false, std::sync::atomic::Ordering::SeqCst);
        let err = command_with_client(
            client,
            &shared,
            Command {
                owner: "app/shop".into(),
                kind: Some("HTTPRoute".into()),
                revision: "rev-1".into(),
                operation: Operation::Rollback,
                stage: None,
            },
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains("traffic policy removed"),
            "unexpected error: {err:#}"
        );

        server.abort();
    }

    #[tokio::test]
    async fn grpc_route_v1alpha2_rollout_reconcile_and_manual_rollback_fallback() {
        let patches: Arc<std::sync::Mutex<Vec<(String, serde_json::Value)>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let policy_json = serde_json::json!({
            "revision": "grpc-rev-1",
            "backends": [{"service": "stable:80", "weight": 80}, {"service": "canary:80", "weight": 20}],
            "rollback": {"fallback": "stable:80", "min_requests": 10, "error_percent": 50, "window_seconds": 60},
            "steps": [{"weights": {"stable:80": 80, "canary:80": 20}, "duration_seconds": 60, "min_requests": 10}]
        });
        let grpc_obj_json = serde_json::json!({
            "apiVersion": "gateway.networking.k8s.io/v1alpha2",
            "kind": "GRPCRoute",
            "metadata": {
                "name": "rpc",
                "namespace": "app",
                "uid": "grpc-uid-1",
                "resourceVersion": "5",
                "annotations": {"rgnix.io/traffic-policy": policy_json.to_string()}
            },
            "spec": {}
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let patches_srv = patches.clone();
        let grpc_srv = grpc_obj_json.clone();
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let patches_srv = patches_srv.clone();
                let grpc_srv = grpc_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 16384];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut parts = req.lines().next().unwrap_or("").split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let body = req.split_once("\r\n\r\n").map_or("", |(_, b)| b);
                    let (status, resp_body) = if path
                        .contains("/v1alpha2/namespaces/app/grpcroutes/rpc")
                    {
                        if method == "PATCH" {
                            patches_srv
                                .lock()
                                .unwrap()
                                .push((path.to_owned(), serde_json::from_str(body).unwrap()));
                        }
                        ("200 OK", grpc_srv.to_string())
                    } else {
                        (
                            "404 Not Found",
                            serde_json::json!({"kind": "Status", "apiVersion": "v1", "status": "Failure", "reason": "NotFound", "code": 404}).to_string(),
                        )
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                });
            }
        });

        let policy = crate::rollout::Policy::parse(&policy_json.to_string()).unwrap();
        let listen_addr: std::net::SocketAddr = "127.0.0.1:18311".parse().unwrap();
        let mut snapshot = RuntimeSnapshot::empty(vec![crate::model::Listener::for_test(
            "127.0.0.1:18311",
            false,
        )]);
        let shared = Shared::for_test(snapshot.clone());
        let state = shared.rollouts.get_for(
            "GRPCRoute",
            "app/rpc",
            "grpc-uid-1",
            policy,
            BTreeMap::from([
                ("stable:80".into(), "svc-stable".into()),
                ("canary:80".into(), "svc-canary".into()),
            ]),
        );
        let mut route = crate::model::Route::for_test(
            "app/rpc:0",
            crate::model::PathMatch::IngressPrefix("/".into()),
        );
        route.rollout = Some(state);
        route.settings.gateway = Some(crate::gateway::routes::Policy::default());
        snapshot.hosts.push(crate::model::VirtualHost {
            listener: listen_addr,
            names: vec!["rpc.example".into()],
            default: false,
            ingress: false,
            routes: vec![Arc::new(route)],
            rewrites: vec![],
        });
        snapshot.reindex();
        shared.publish(snapshot).unwrap();

        let client =
            kube::Client::try_from(kube::Config::new(format!("http://{addr}").parse().unwrap()))
                .unwrap();
        let grpc_obj: kube::core::DynamicObject = serde_json::from_value(grpc_obj_json).unwrap();
        reconcile_object_with_field_manager(
            &client,
            &shared,
            "GRPCRoute",
            "v1alpha2",
            &grpc_obj,
            &[],
            true,
            None,
        )
        .await
        .unwrap();
        command_with_client(
            client,
            &shared,
            Command {
                owner: "app/rpc".into(),
                kind: Some("GRPCRoute".into()),
                revision: "grpc-rev-1".into(),
                operation: Operation::Rollback,
                stage: None,
            },
        )
        .await
        .unwrap();
        let recorded = patches.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(recorded.iter().all(|(p, _)| p.contains("/v1alpha2/")));
        assert_eq!(
            recorded[1].1["metadata"]["annotations"]["rgnix.io/rolled-back-revision"],
            "grpc-rev-1"
        );
        server.abort();
    }
}
