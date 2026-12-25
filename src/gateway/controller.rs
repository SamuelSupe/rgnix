use super::{
    GROUP, build, checkpoint, route_policy::POLICY_KIND, security_policy::SECURITY_POLICY_KIND,
    status,
};
use crate::runtime::Shared;
use crate::runtime::ShutdownWatch;
use anyhow::Result;
use futures::StreamExt;
use kube::{
    Api, Client, ResourceExt,
    core::{ApiResource, DynamicObject, GroupVersionKind, TypeMeta},
    runtime::{WatchStreamExt, watcher},
};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

#[derive(Clone)]
pub struct Options {
    pub namespace: String,
    pub name: String,
    pub namespaces: Vec<String>,
    pub publish_namespace: String,
    pub publish_service: String,
    pub identity: String,
    pub http_port: u16,
    pub https_port: u16,
    pub identity_policy: crate::identity::IdentityPolicy,
    pub cache_zone: Option<crate::cache::ZoneConfig>,
    pub upload_temp_dir: Option<std::path::PathBuf>,
    pub artifact_policy: crate::script::artifact::ArtifactPolicy,
}

pub(super) fn resource(kind: &str) -> ApiResource {
    resource_with_policy_version(kind, super::route_policy::POLICY_VERSION)
}

pub(crate) fn resource_with_policy_version(kind: &str, policy_version: &str) -> ApiResource {
    let (group, version) = match kind {
        "Service" | "Secret" | "ConfigMap" | "Namespace" => ("", "v1"),
        "EndpointSlice" => ("discovery.k8s.io", "v1"),
        super::route_policy::POLICY_KIND => (super::route_policy::POLICY_GROUP, policy_version),
        super::security_policy::SECURITY_POLICY_KIND => (
            super::security_policy::SECURITY_POLICY_GROUP,
            super::security_policy::SECURITY_POLICY_VERSION,
        ),
        _ => (GROUP, "v1"),
    };
    ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind))
}
#[derive(Clone, Default)]
pub(crate) struct Resources {
    lists: BTreeMap<String, Vec<Arc<DynamicObject>>>,
    // kind -> namespace -> name -> object (allows zero-allocation O(1) lookups).
    by_key: BTreeMap<String, HashMap<String, HashMap<String, Arc<DynamicObject>>>>,
    grants_by_ns: HashMap<String, Vec<Arc<DynamicObject>>>,
}
impl serde::Serialize for Resources {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        self.lists.serialize(serializer)
    }
}
impl Resources {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    #[cfg(test)]
    pub(crate) fn insert(&mut self, kind: String, items: Vec<Arc<DynamicObject>>) {
        let mut index: HashMap<String, HashMap<String, Arc<DynamicObject>>> = HashMap::new();
        if kind == "ReferenceGrant" {
            self.grants_by_ns.clear();
        }
        for item in &items {
            let ns = item.namespace().unwrap_or_default();
            let name = item.name_any();
            if kind == "ReferenceGrant" {
                self.grants_by_ns
                    .entry(ns.clone())
                    .or_default()
                    .push(item.clone());
            }
            index.entry(ns).or_default().insert(name, item.clone());
        }
        self.by_key.insert(kind.clone(), index);
        self.lists.insert(kind, items);
    }
    pub(crate) fn push(&mut self, kind: &str, item: Arc<DynamicObject>) {
        let ns = item.namespace().unwrap_or_default();
        let name = item.name_any();
        if kind == "ReferenceGrant" {
            self.grants_by_ns
                .entry(ns.clone())
                .or_default()
                .push(item.clone());
        }
        self.by_key
            .entry(kind.to_owned())
            .or_default()
            .entry(ns)
            .or_default()
            .insert(name, item.clone());
        self.lists.entry(kind.to_owned()).or_default().push(item);
    }
    pub(crate) fn upsert(&mut self, kind: &str, item: Arc<DynamicObject>) {
        let ns = item.namespace().unwrap_or_default();
        let name = item.name_any();
        let items = self.lists.entry(kind.to_owned()).or_default();
        items.retain(|o| o.namespace().as_deref().unwrap_or("") != ns || o.name_any() != name);
        items.push(item.clone());
        if kind == "ReferenceGrant" {
            let grants = self.grants_by_ns.entry(ns.clone()).or_default();
            grants.retain(|o| o.name_any() != name);
            grants.push(item.clone());
        }
        self.by_key
            .entry(kind.to_owned())
            .or_default()
            .entry(ns)
            .or_default()
            .insert(name, item);
    }
    #[inline]
    pub(crate) fn objects(&self, kind: &str) -> &[Arc<DynamicObject>] {
        self.lists.get(kind).map(Vec::as_slice).unwrap_or(&[])
    }
    #[inline]
    pub(crate) fn find(&self, kind: &str, ns: &str, name: &str) -> Option<&Arc<DynamicObject>> {
        self.by_key.get(kind)?.get(ns)?.get(name)
    }
    #[inline]
    pub(crate) fn grants_in(&self, ns: &str) -> &[Arc<DynamicObject>] {
        self.grants_by_ns.get(ns).map(Vec::as_slice).unwrap_or(&[])
    }
}
impl<'a> IntoIterator for &'a Resources {
    type Item = (&'a String, &'a Vec<Arc<DynamicObject>>);
    type IntoIter = std::collections::btree_map::Iter<'a, String, Vec<Arc<DynamicObject>>>;
    fn into_iter(self) -> Self::IntoIter {
        self.lists.iter()
    }
}
#[derive(Default)]
struct Cache {
    ready: bool,
    objects: BTreeMap<(String, String), Arc<DynamicObject>>,
}
fn key(object: &DynamicObject) -> (String, String) {
    (object.namespace().unwrap_or_default(), object.name_any())
}

fn cached_object(mut object: DynamicObject, resource: &ApiResource) -> Arc<DynamicObject> {
    // Built-in resources may omit type metadata in LIST but include it in WATCH.
    // A newly started replica must hash the same desired state as existing peers.
    object.types.get_or_insert_with(|| TypeMeta {
        api_version: resource.api_version.clone(),
        kind: resource.kind.clone(),
    });
    Arc::new(object)
}

struct WatchContext {
    client: Client,
    changed: watch::Sender<()>,
    generation: Arc<AtomicU64>,
    shutdown: ShutdownWatch,
    shared: Arc<Shared>,
}

fn observe(
    ctx: &WatchContext,
    kind: &str,
    policy_version: &str,
    namespace: Option<&str>,
) -> Arc<Mutex<Cache>> {
    let resource = resource_with_policy_version(kind, policy_version);
    let api = namespace.map_or_else(
        || Api::all_with(ctx.client.clone(), &resource),
        |ns| Api::namespaced_with(ctx.client.clone(), ns, &resource),
    );
    let cache = Arc::new(Mutex::new(Cache::default()));
    let output = cache.clone();
    let kind = kind.to_owned();
    let changed = ctx.changed.clone();
    let generation = ctx.generation.clone();
    let mut shutdown = ctx.shutdown.clone();
    let shared = ctx.shared.clone();
    tokio::spawn(async move {
        let events = watcher(api, watcher::Config::default()).default_backoff();
        tokio::pin!(events);
        let mut staging = BTreeMap::new();
        let mut status = shared.telemetry.controller.watch(&kind);
        loop {
            tokio::select! {
                _=shutdown.changed()=>break,
                event=events.next()=>match event {
                    Some(Ok(event)) => {
                        status.healthy(true);
                        let mut cache = output.lock().unwrap_or_else(|e| e.into_inner());
                        let name = match event {
                            watcher::Event::Init => { staging.clear(); status.synchronized(false); "init" },
                            watcher::Event::InitApply(o) => { staging.insert(key(&o), cached_object(o, &resource)); "init_apply" },
                            watcher::Event::InitDone => { cache.objects = std::mem::take(&mut staging); cache.ready = true; status.synchronized(true); "init_done" },
                            watcher::Event::Apply(o) => { cache.objects.insert(key(&o), cached_object(o, &resource)); "apply" },
                            watcher::Event::Delete(o) => { cache.objects.remove(&key(&o)); "delete" },
                        };
                        shared.telemetry.controller.watch_events.with_label_values(&[kind.as_str(), name]).inc();
                        shared.telemetry.controller.watch_last_event.with_label_values(&[&kind]).set(k8s_openapi::chrono::Utc::now().timestamp());
                        if matches!(name, "init_done" | "apply" | "delete") {
                            generation.fetch_add(1, Ordering::Release);
                            let _ = changed.send(());
                        }
                    },
                    Some(Err(error)) => {
                        status.healthy(false);
                        shared.telemetry.controller.watch_errors.with_label_values(&[&kind]).inc();
                        log::warn!("Gateway watch {kind}: {error}");
                    },
                    None => break,
                }
            }
        }
    });
    cache
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PolicyProbeOutcome {
    Found,
    Unavailable,
}

fn is_policy_unavailable_error(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(api) if api.code == 404 || api.code == 403)
}

async fn probe_policy_version(
    client: &Client,
    namespace: &str,
    kind: &str,
    version: &str,
) -> std::result::Result<PolicyProbeOutcome, String> {
    let api: Api<DynamicObject> = Api::namespaced_with(
        client.clone(),
        namespace,
        &resource_with_policy_version(kind, version),
    );
    let params = kube::api::ListParams::default().limit(1);
    match tokio::time::timeout(Duration::from_secs(5), api.list(&params)).await {
        Ok(Ok(_)) => Ok(PolicyProbeOutcome::Found),
        Ok(Err(error)) if is_policy_unavailable_error(&error) => {
            Ok(PolicyProbeOutcome::Unavailable)
        }
        Ok(Err(error)) => Err(error.to_string()),
        Err(_) => Err("timed out after 5s".to_owned()),
    }
}

async fn discover_policy_version_with<F, Fut>(
    kind: &'static str,
    mut probe: F,
    mut shutdown: ShutdownWatch,
    shared: &Shared,
    initial_backoff: Duration,
    max_backoff: Duration,
) -> Option<Option<&'static str>>
where
    F: FnMut(&'static str) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<PolicyProbeOutcome, String>>,
{
    let versions: &[&'static str] = match kind {
        SECURITY_POLICY_KIND => &[super::security_policy::SECURITY_POLICY_VERSION],
        _ => &[
            super::route_policy::POLICY_VERSION,
            super::route_policy::LEGACY_POLICY_VERSION,
        ],
    };
    for &version in versions {
        let mut backoff = initial_backoff;
        loop {
            if *shutdown.borrow() {
                return None;
            }
            match tokio::select! {
                _ = shutdown.changed() => return None,
                result = probe(version) => result,
            } {
                Ok(PolicyProbeOutcome::Found) => {
                    if version == super::route_policy::LEGACY_POLICY_VERSION {
                        log::warn!(
                            "RoutePolicy CRD is still on deprecated rgnix.io/v1alpha1; apply charts/rgnix/crds/rgnix.io_routepolicies.yaml to upgrade to rgnix.io/v1beta1"
                        );
                    }
                    return Some(Some(version));
                }
                Ok(PolicyProbeOutcome::Unavailable) => break,
                Err(error) => {
                    shared
                        .telemetry
                        .controller
                        .watch_errors
                        .with_label_values(&[kind])
                        .inc();
                    log::warn!(
                        "Gateway {kind} ({version}) discovery failed (retrying in {backoff:?}): {error}"
                    );
                }
            }
            tokio::select! {
                _ = shutdown.changed() => return None,
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = backoff.saturating_mul(2).min(max_backoff);
        }
    }
    log::info!("{kind} CRD not installed or inaccessible; continuing without {kind} watch");
    Some(None)
}

pub async fn run(shared: Arc<Shared>, options: Options, mut shutdown: ShutdownWatch) -> Result<()> {
    crate::tls_policy::init_crypto_provider();
    let client = Client::try_default().await?;
    crate::fleet::start(
        shared.clone(),
        client.clone(),
        options.publish_namespace.clone(),
        options.publish_service.clone(),
        options.identity.clone(),
        format!("gateway:{}/{}", options.namespace, options.name),
        shutdown.clone(),
    );
    let (changed, mut changes) = watch::channel(());
    let watch_generation = Arc::new(AtomicU64::new(0));
    let watch_ctx = WatchContext {
        client: client.clone(),
        changed,
        generation: watch_generation.clone(),
        shutdown: shutdown.clone(),
        shared: shared.clone(),
    };
    let mut stores = vec![];
    for kind in ["GatewayClass", "Namespace"] {
        stores.push((
            kind,
            observe(&watch_ctx, kind, super::route_policy::POLICY_VERSION, None),
        ));
    }
    stores.push((
        "Gateway",
        observe(
            &watch_ctx,
            "Gateway",
            super::route_policy::POLICY_VERSION,
            Some(&options.namespace),
        ),
    ));
    let mut kinds = vec![
        "HTTPRoute",
        "GRPCRoute",
        "ReferenceGrant",
        "BackendTLSPolicy",
        "Service",
        "EndpointSlice",
        "Secret",
        "ConfigMap",
    ];
    // Prefer RoutePolicy rgnix.io/v1beta1; fall back transparently to rgnix.io/v1alpha1
    // during rolling upgrades before the dual-served CRD is applied, or skip cleanly only
    // when the API server definitively reports both versions absent/inaccessible (404/403).
    // Transient API errors (e.g. 503 during startup) retry with backoff before readiness.
    let mut active_policy_version = super::route_policy::POLICY_VERSION;
    for kind in [POLICY_KIND, SECURITY_POLICY_KIND] {
        let Some(discovered) = discover_policy_version_with(
            kind,
            |version| probe_policy_version(&client, &options.namespace, kind, version),
            shutdown.clone(),
            &shared,
            Duration::from_millis(250),
            Duration::from_secs(5),
        )
        .await
        else {
            shared.telemetry.ready.store(false, Ordering::Release);
            return Ok(());
        };
        if let Some(version) = discovered {
            kinds.push(kind);
            if kind == POLICY_KIND {
                active_policy_version = version;
            }
        }
    }
    for kind in kinds {
        if options.namespaces.is_empty() {
            stores.push((kind, observe(&watch_ctx, kind, active_policy_version, None)));
        } else {
            let mut namespaces = options.namespaces.clone();
            namespaces.push(options.namespace.clone());
            namespaces.push(options.publish_namespace.clone());
            namespaces.sort();
            namespaces.dedup();
            for ns in namespaces {
                stores.push((
                    kind,
                    observe(&watch_ctx, kind, active_policy_version, Some(&ns)),
                ));
            }
        }
    }
    let (reports, report_rx) = watch::channel(Vec::new());
    let (checkpoints, checkpoint_rx) = watch::channel(BTreeMap::new());
    tokio::spawn(checkpoint::run(
        client.clone(),
        options.clone(),
        checkpoint_rx,
        shared.clone(),
        shutdown.clone(),
    ));
    tokio::spawn(status::run(
        client.clone(),
        options.clone(),
        active_policy_version,
        report_rx,
        shared.clone(),
        shutdown.clone(),
    ));
    let mut history = Arc::new(build::History::default());
    let mut previous_diagnostics = std::collections::BTreeSet::new();
    let mut checkpoint_state_sent = false;
    let mut initialized = false;
    let mut last_watch_gen = 0u64;
    let mut last_controls_digest = String::new();
    let mut last_compiler_gen = 0u64;
    let mut last_rollbacks = 0u64;
    let mut last_snapshot_version = 0u64;
    let mut last_full_reconcile = std::time::Instant::now();
    let mut last_base_updates: Vec<status::Update> = Vec::new();
    let mut last_confirmed_replicas = usize::MAX;
    let mut ticker = tokio::time::interval(Duration::from_secs(5));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _=shutdown.changed()=>break,
            _=changes.changed()=>{},
            _=shared.compiler.changed.notified()=>{},
            _=ticker.tick()=>{},
        }
        let current_watch_gen = watch_generation.load(Ordering::Acquire);
        let current_controls_digest = shared.controls.active.load().digest.clone();
        let current_compiler_gen = shared.compiler.generation.load(Ordering::Acquire);
        let current_rollbacks = shared.telemetry.rollbacks.get();
        let current_snapshot = shared.snapshot.load();
        if initialized
            && current_watch_gen == last_watch_gen
            && current_controls_digest == last_controls_digest
            && current_compiler_gen == last_compiler_gen
            && current_rollbacks == last_rollbacks
            && current_snapshot.version == last_snapshot_version
            && current_snapshot.ready
            && shared.telemetry.is_ready()
            && shared.telemetry.config_degraded.get() == 0
            && !shared.publication_failed()
            && last_full_reconcile.elapsed() < Duration::from_secs(60)
        {
            // Inputs are unchanged; only refresh replica convergence count for status reporting
            // instead of cloning the cluster cache and recompiling every route/policy every 5s.
            let replicas = shared
                .fleet
                .confirmed_replicas(&current_snapshot.content_hash, &current_controls_digest);
            if replicas != last_confirmed_replicas {
                let mut updates = last_base_updates.clone();
                status::record_publication(&mut updates, replicas);
                let _ = reports.send(updates);
                last_confirmed_replicas = replicas;
            }
            continue;
        }
        let mut resources = Resources::new();
        let mut ready = true;
        for (kind, store) in &stores {
            let cache = store.lock().unwrap_or_else(|e| e.into_inner());
            ready &= cache.ready;
            for object in cache.objects.values() {
                resources.push(kind, object.clone());
            }
        }
        if !ready {
            continue;
        }
        for (kind, resources) in &resources {
            shared
                .telemetry
                .controller
                .resources
                .with_label_values(&[kind])
                .set(resources.len() as i64);
        }
        let started = std::time::Instant::now();
        // Record desired digest both when --report-replicas is enabled and whenever
        // staged rollouts are active (auto-activating fleet reporting) or present.
        if shared.fleet.enabled
            || !shared.rollouts.active().is_empty()
            || resources
                .lists
                .get(super::route_policy::POLICY_KIND)
                .is_some_and(|list| !list.is_empty())
            || resources
                .lists
                .get("HTTPRoute")
                .into_iter()
                .flatten()
                .chain(resources.lists.get("GRPCRoute").into_iter().flatten())
                .any(|o| {
                    o.metadata
                        .annotations
                        .as_ref()
                        .is_some_and(|a| a.contains_key("rgnix.io/traffic-policy"))
                })
        {
            shared.fleet.begin(crate::fleet::source_digest(
                &resources,
                &current_controls_digest,
            )?);
        }
        *shared
            .gateway_preview
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(super::preflight::PreviewInput {
            resources: resources.clone(),
            options: options.clone(),
            history: history.clone(),
        });
        let state = shared.clone();
        let opts = options.clone();
        let candidate_history = (*history).clone();
        let (built, next_history) = tokio::task::spawn_blocking(move || {
            build::build(&resources, &opts, &state, candidate_history)
        })
        .await?;
        let mut diagnostics = std::collections::BTreeSet::new();
        for update in &built.updates {
            collect_diagnostics(
                &update.status,
                &format!(
                    "{} {}/{} generation {}",
                    update.kind,
                    update.object.namespace().unwrap_or_default(),
                    update.object.name_any(),
                    update.object.metadata.generation.unwrap_or_default()
                ),
                &mut diagnostics,
            );
        }
        shared
            .telemetry
            .config_degraded
            .set(diagnostics.len() as i64);
        for diagnostic in diagnostics.difference(&previous_diagnostics) {
            shared.telemetry.reload_errors.inc();
            shared.rejected_update(diagnostic);
            log::warn!("Gateway configuration: {diagnostic}");
        }
        previous_diagnostics = diagnostics;
        let state = shared.clone();
        let publication = tokio::task::spawn_blocking(move || -> Result<bool> {
            let snapshot = built.snapshot;
            let current = state.snapshot.load();
            if current.content_hash == snapshot.fingerprint()? && current.ready == snapshot.ready {
                state.finish_publication(current.ready);
                return Ok(false);
            }
            state.publish(snapshot)?;
            Ok(true)
        })
        .await?;
        let observe_update = |outcome| {
            shared
                .telemetry
                .config_update_seconds
                .with_label_values(&["gateway", outcome])
                .observe(started.elapsed().as_secs_f64());
        };
        match publication {
            Ok(true) => observe_update("published"),
            Ok(false) => {}
            Err(error) => {
                shared.reject_controller_publication("Gateway", &error);
                observe_update("error");
                continue;
            }
        }
        history = Arc::new(next_history);
        checkpoint::notify(
            &checkpoints,
            history.checkpoints(),
            &mut checkpoint_state_sent,
        );
        shared
            .fleet
            .complete(previous_diagnostics.iter().next().cloned());
        let snapshot = shared.snapshot.load();
        let replicas = if snapshot.ready && shared.telemetry.is_ready() {
            shared.fleet.confirmed_replicas(
                &snapshot.content_hash,
                &shared.controls.active.load().digest,
            )
        } else {
            0
        };
        last_base_updates = built.updates.clone();
        last_confirmed_replicas = replicas;
        last_watch_gen = current_watch_gen;
        last_controls_digest = current_controls_digest;
        last_compiler_gen = current_compiler_gen;
        last_rollbacks = current_rollbacks;
        last_snapshot_version = snapshot.version;
        last_full_reconcile = std::time::Instant::now();
        initialized = true;
        let mut updates = built.updates;
        status::record_publication(&mut updates, replicas);
        let _ = reports.send(updates);
    }
    shared.telemetry.ready.store(false, Ordering::Release);
    Ok(())
}

fn collect_diagnostics(
    value: &serde_json::Value,
    resource: &str,
    output: &mut std::collections::BTreeSet<String>,
) {
    if let Some(object) = value.as_object() {
        if object.get("status").is_some_and(|s| s == "False")
            || object
                .get("reason")
                .is_some_and(|r| r == "UsingLastValidConfiguration")
        {
            output.insert(format!(
                "{resource}: {} {}",
                value["reason"].as_str().unwrap_or_default(),
                value["message"].as_str().unwrap_or_default()
            ));
        }
        for child in object.values() {
            collect_diagnostics(child, resource, output);
        }
    } else if let Some(array) = value.as_array() {
        for child in array {
            collect_diagnostics(child, resource, output);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn joining_replica_hashes_listed_resources_like_watched_updates() {
        let digest = |value| {
            let mut resources = Resources::new();
            let secret = serde_json::from_value(value).unwrap();
            resources.push("Secret", cached_object(secret, &resource("Secret")));
            crate::fleet::source_digest(&resources, "").unwrap()
        };
        let listed = serde_json::json!({
            "metadata": {"name":"policy", "namespace":"edge", "resourceVersion":"8"},
            "data": {"policy.json":"e30="}
        });
        let mut watched = listed.clone();
        watched["apiVersion"] = "v1".into();
        watched["kind"] = "Secret".into();
        watched["metadata"]["resourceVersion"] = "9".into();
        let expected = digest(listed);
        assert_eq!(expected, digest(watched.clone()));
        watched["data"]["policy.json"] = "W10=".into();
        assert_ne!(expected, digest(watched));
    }

    #[tokio::test]
    async fn route_policy_discovery_retries_transient_503_before_becoming_ready() {
        let mut initial = crate::model::RuntimeSnapshot::empty(vec![]);
        initial.reindex();
        let shared = Shared::for_test(initial);
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen_versions = Arc::new(Mutex::new(Vec::new()));

        let calls_probe = calls.clone();
        let versions_probe = seen_versions.clone();
        let discovered = discover_policy_version_with(
            POLICY_KIND,
            move |version| {
                let calls_probe = calls_probe.clone();
                let versions_probe = versions_probe.clone();
                async move {
                    versions_probe.lock().unwrap().push(version);
                    let attempt = calls_probe.fetch_add(1, Ordering::SeqCst);
                    if attempt < 2 {
                        Err("503 Service Unavailable".into())
                    } else {
                        Ok(PolicyProbeOutcome::Found)
                    }
                }
            },
            rx,
            &shared,
            Duration::from_millis(5),
            Duration::from_millis(20),
        )
        .await;

        assert_eq!(
            discovered,
            Some(Some(super::super::route_policy::POLICY_VERSION))
        );
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(
            *seen_versions.lock().unwrap(),
            vec![
                super::super::route_policy::POLICY_VERSION,
                super::super::route_policy::POLICY_VERSION,
                super::super::route_policy::POLICY_VERSION,
            ],
            "transient v1beta1 errors must retry v1beta1 rather than downgrading or skipping"
        );
    }

    #[tokio::test]
    async fn route_policy_discovery_falls_back_to_v1alpha1_only_on_unavailable_and_retries_transient()
     {
        let mut initial = crate::model::RuntimeSnapshot::empty(vec![]);
        initial.reindex();
        let shared = Shared::for_test(initial);
        let (_tx, rx) = tokio::sync::watch::channel(false);
        let v1alpha1_calls = Arc::new(AtomicUsize::new(0));
        let probe_calls = v1alpha1_calls.clone();

        let discovered = discover_policy_version_with(
            POLICY_KIND,
            move |version| {
                let probe_calls = probe_calls.clone();
                async move {
                    if version == super::super::route_policy::POLICY_VERSION {
                        Ok(PolicyProbeOutcome::Unavailable)
                    } else if probe_calls.fetch_add(1, Ordering::SeqCst) == 0 {
                        Err("503 Service Unavailable".into())
                    } else {
                        Ok(PolicyProbeOutcome::Found)
                    }
                }
            },
            rx,
            &shared,
            Duration::from_millis(5),
            Duration::from_millis(20),
        )
        .await;

        assert_eq!(
            discovered,
            Some(Some(super::super::route_policy::LEGACY_POLICY_VERSION))
        );
        assert_eq!(v1alpha1_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn route_policy_discovery_skips_when_both_versions_absent_and_respects_shutdown() {
        let mut initial = crate::model::RuntimeSnapshot::empty(vec![]);
        initial.reindex();
        let shared = Shared::for_test(initial);

        let (_tx, rx) = tokio::sync::watch::channel(false);
        let absent = discover_policy_version_with(
            POLICY_KIND,
            |_| async { Ok(PolicyProbeOutcome::Unavailable) },
            rx,
            &shared,
            Duration::from_millis(5),
            Duration::from_millis(20),
        )
        .await;
        assert_eq!(absent, Some(None));

        let (tx, rx) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            discover_policy_version_with(
                POLICY_KIND,
                |_| async { Err("503 Service Unavailable".into()) },
                rx,
                &shared,
                Duration::from_millis(20),
                Duration::from_millis(50),
            )
            .await
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let _ = tx.send(true);
        assert_eq!(task.await.unwrap(), None);
    }

    #[tokio::test]
    async fn probe_policy_version_distinguishes_http_503_from_404_over_kube_client() {
        for kind in [POLICY_KIND, SECURITY_POLICY_KIND] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let requests = Arc::new(AtomicUsize::new(0));
            let reqs_srv = requests.clone();
            tokio::spawn(async move {
                for _ in 0..4 {
                    let Ok((mut stream, _)) = listener.accept().await else {
                        break;
                    };
                    let n = reqs_srv.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 2048];
                    let len = stream.read(&mut buf).await.unwrap();
                    let request = String::from_utf8_lossy(&buf[..len]);
                    let resource = if kind == SECURITY_POLICY_KIND {
                        "securitypolicies"
                    } else {
                        "routepolicies"
                    };
                    assert!(request.starts_with(&format!(
                        "GET /apis/rgnix.io/v1beta1/namespaces/default/{resource}?"
                    )));
                    let (status, body) = match n {
                        0 | 1 => (
                            "503 Service Unavailable",
                            r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"apiserver unavailable","reason":"ServiceUnavailable","code":503}"#,
                        ),
                        2 => (
                            "200 OK",
                            r#"{"apiVersion":"rgnix.io/v1beta1","kind":"RoutePolicyList","metadata":{"resourceVersion":"1"},"items":[]}"#,
                        ),
                        _ => (
                            "404 Not Found",
                            r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"not found","reason":"NotFound","code":404}"#,
                        ),
                    };
                    let body = body.replace("RoutePolicyList", &format!("{kind}List"));
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });

            let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
            let client = kube::Client::try_from(config).unwrap();
            let mut initial = crate::model::RuntimeSnapshot::empty(vec![]);
            initial.reindex();
            let shared = Shared::for_test(initial);
            let (_tx, rx) = tokio::sync::watch::channel(false);

            let discovered = discover_policy_version_with(
                kind,
                |version| probe_policy_version(&client, "default", kind, version),
                rx,
                &shared,
                Duration::from_millis(10),
                Duration::from_millis(20),
            )
            .await;
            assert_eq!(
                discovered,
                Some(Some(super::super::route_policy::POLICY_VERSION))
            );
            assert_eq!(requests.load(Ordering::SeqCst), 3);

            // 404 is definitively classified as Unavailable (not transient Err).
            let not_found = probe_policy_version(&client, "default", kind, "v1beta1").await;
            assert_eq!(not_found, Ok(PolicyProbeOutcome::Unavailable));
        }
    }
}
