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
    pub secret_label_selector: Option<String>,
    /// Optional explicit Secret names to fetch via individual `GET` calls instead of
    /// collection `LIST`/`WATCH` (compatible with Kubernetes RBAC `resourceNames` Roles).
    pub allowed_secret_names: Vec<String>,
    /// Optional GatewayClass `spec.controllerName` override (defaults to `rgnix.io/gateway-controller`).
    pub controller_name: Option<String>,
    /// Optional Server-Side Apply / patch `fieldManager` override.
    pub field_manager: Option<String>,
    /// Whether this Gateway controller should publish `GatewayClass.status` conditions.
    /// Set to `false` on Operator-provisioned data-plane Pods so only the Operator owns
    /// `GatewayClass.status`.
    pub manage_gateway_class_status: bool,
}

pub fn validate_controller_name(name: &str) -> Result<()> {
    let trimmed = name.trim();
    anyhow::ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 253
            && trimmed.contains('/')
            && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()),
        "controller-name must be a valid domain/path identifier (e.g. example.io/gateway-controller)"
    );
    Ok(())
}

pub fn validate_secret_label_selector(selector: &str) -> Result<()> {
    let trimmed = selector.trim();
    anyhow::ensure!(
        !trimmed.is_empty() && trimmed.len() <= 256 && !trimmed.chars().any(char::is_control),
        "secret-label-selector must be 1..=256 non-control characters"
    );
    Ok(())
}

impl Options {
    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            namespace: "edge".into(),
            name: "edge".into(),
            namespaces: vec!["app".into()],
            publish_namespace: "edge".into(),
            publish_service: "edge".into(),
            identity: "test".into(),
            http_port: 80,
            https_port: 443,
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            artifact_policy: Default::default(),
            secret_label_selector: None,
            allowed_secret_names: vec![],
            controller_name: None,
            field_manager: None,
            manage_gateway_class_status: true,
        }
    }

    pub fn effective_controller_name(&self) -> &str {
        self.controller_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(super::CONTROLLER)
    }

    pub fn effective_field_manager(&self) -> &str {
        self.field_manager
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("rgnix-gateway")
    }

    /// Returns true if `namespace` is in this Gateway controller's effective watch scope
    /// (aligned with `controller.rs` and Helm `ValidatingWebhookConfiguration`, which always
    /// include `options.namespace` alongside explicit `watchNamespaces`).
    pub(crate) fn watches_namespace(&self, namespace: &str) -> bool {
        self.namespaces.is_empty()
            || namespace == self.namespace
            || self.namespaces.iter().any(|ns| ns == namespace)
    }
}

pub(crate) type SharedVersions = Arc<Mutex<BTreeMap<String, &'static str>>>;

pub(crate) fn version_for(versions: &SharedVersions, kind: &str) -> &'static str {
    versions
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(kind)
        .copied()
        .unwrap_or(match kind {
            POLICY_KIND => super::route_policy::POLICY_VERSION,
            SECURITY_POLICY_KIND => super::security_policy::SECURITY_POLICY_VERSION,
            _ => "v1",
        })
}

pub(super) fn resource(kind: &str) -> ApiResource {
    resource_with_policy_version(kind, super::route_policy::POLICY_VERSION)
}

pub(crate) fn resource_with_version(kind: &str, version: &str) -> ApiResource {
    let group = match kind {
        "Service" | "Secret" | "ConfigMap" | "Namespace" => "",
        "EndpointSlice" => "discovery.k8s.io",
        super::route_policy::POLICY_KIND => super::route_policy::POLICY_GROUP,
        super::security_policy::SECURITY_POLICY_KIND => {
            super::security_policy::SECURITY_POLICY_GROUP
        }
        super::proxy_config::PROXY_CONFIG_KIND => super::proxy_config::PROXY_CONFIG_GROUP,
        _ => GROUP,
    };
    ApiResource::from_gvk(&GroupVersionKind::gvk(group, version, kind))
}

pub(crate) fn resource_with_policy_version(kind: &str, policy_version: &str) -> ApiResource {
    let version = match kind {
        "Service" | "Secret" | "ConfigMap" | "Namespace" | "EndpointSlice" => "v1",
        super::route_policy::POLICY_KIND => policy_version,
        super::security_policy::SECURITY_POLICY_KIND => {
            super::security_policy::SECURITY_POLICY_VERSION
        }
        super::proxy_config::PROXY_CONFIG_KIND => super::proxy_config::PROXY_CONFIG_VERSION,
        _ => "v1",
    };
    resource_with_version(kind, version)
}

const OPTIONAL_DISCOVERED_KINDS: &[&str] = &[
    "GRPCRoute",
    "TLSRoute",
    "TCPRoute",
    "ReferenceGrant",
    "BackendTLSPolicy",
    POLICY_KIND,
    SECURITY_POLICY_KIND,
];

fn candidate_versions(kind: &str) -> &'static [&'static str] {
    match kind {
        POLICY_KIND => &[
            super::route_policy::POLICY_VERSION,
            super::route_policy::LEGACY_POLICY_VERSION,
        ],
        SECURITY_POLICY_KIND => &[super::security_policy::SECURITY_POLICY_VERSION],
        "GRPCRoute" => &["v1", "v1alpha2"],
        "TLSRoute" => &["v1", "v1alpha3", "v1alpha2"],
        "TCPRoute" => &["v1", "v1alpha2"],
        "ReferenceGrant" => &["v1", "v1beta1"],
        "BackendTLSPolicy" => &["v1", "v1alpha3"],
        _ => &["v1"],
    }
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

fn observe_named_secrets(
    ctx: &WatchContext,
    static_namespaces: &[String],
    dynamic_ns_cache: Option<Arc<Mutex<Cache>>>,
    names: &[String],
) -> Arc<Mutex<Cache>> {
    use futures::StreamExt as _;
    let resource = resource_with_version("Secret", "v1");
    let cache = Arc::new(Mutex::new(Cache::default()));
    let output = cache.clone();
    let changed = ctx.changed.clone();
    let generation = ctx.generation.clone();
    let mut shutdown = ctx.shutdown.clone();
    let shared = ctx.shared.clone();
    let client = ctx.client.clone();
    let static_namespaces: Vec<String> = static_namespaces.to_vec();
    let names: Vec<String> = names.to_vec();
    tokio::spawn(async move {
        let poll_secs =
            crate::runtime::env_parse_clamped("RGNIX_SECRET_POLL_INTERVAL_SECS", 10u64, 2, 300);
        // If watching cluster-wide, wait briefly for the Namespace watch cache to populate
        // so the initial poll covers all active namespaces instead of only the Gateway namespace.
        if let Some(ns_cache) = &dynamic_ns_cache {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            while tokio::time::Instant::now() < deadline {
                if ns_cache.lock().unwrap_or_else(|e| e.into_inner()).ready {
                    break;
                }
                tokio::select! {
                    _ = shutdown.changed() => return,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        }
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut status = shared.telemetry.controller.watch("Secret");
        let mut prev_rv: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tick.tick() => {
                    let mut target_ns: std::collections::BTreeSet<String> =
                        static_namespaces.iter().cloned().collect();
                    if let Some(ns_cache) = &dynamic_ns_cache {
                        let guard = ns_cache.lock().unwrap_or_else(|e| e.into_inner());
                        for obj in guard.objects.values() {
                            let n = obj.name_any();
                            if !n.is_empty() {
                                target_ns.insert(n);
                            }
                        }
                    }
                    let timeout = crate::ingress::k8s::k8s_api_timeout();
                    let pairs: Vec<(String, String)> = target_ns
                        .into_iter()
                        .flat_map(|ns| names.iter().map(move |nm| (ns.clone(), nm.clone())))
                        .collect();
                    let results = futures::stream::iter(pairs)
                        .map(|(ns, nm)| {
                            let client = client.clone();
                            let resource = resource.clone();
                            async move {
                                let api: Api<DynamicObject> =
                                    Api::namespaced_with(client, &ns, &resource);
                                let res = tokio::time::timeout(timeout, api.get_opt(&nm)).await;
                                (ns, nm, res)
                            }
                        })
                        .buffer_unordered(8)
                        .collect::<Vec<_>>()
                        .await;
                    let mut next_objects = BTreeMap::new();
                    let mut next_rv = BTreeMap::new();
                    let mut any_err = false;
                    let mut failed_keys = std::collections::BTreeSet::new();
                    for (ns, nm, outcome) in results {
                        match outcome {
                            Ok(Ok(Some(obj))) => {
                                let rv = obj.metadata.resource_version.clone();
                                let k = (ns, nm);
                                next_rv.insert(k.clone(), rv);
                                next_objects.insert(k, cached_object(obj, &resource));
                            }
                            Ok(Ok(None)) => {}
                            Ok(Err(err)) => {
                                any_err = true;
                                failed_keys.insert((ns.clone(), nm.clone()));
                                shared.telemetry.controller.watch_errors.with_label_values(&["Secret"]).inc();
                                log::warn!("Gateway named Secret GET {ns}/{nm}: {err}");
                            }
                            Err(_) => {
                                any_err = true;
                                failed_keys.insert((ns.clone(), nm.clone()));
                                shared.telemetry.controller.watch_errors.with_label_values(&["Secret"]).inc();
                                log::warn!("Gateway named Secret GET {ns}/{nm} timed out");
                            }
                        }
                    }
                    status.healthy(!any_err);
                    status.synchronized(true);
                    let mut c = output.lock().unwrap_or_else(|e| e.into_inner());
                    // Isolate per-namespace errors/403s: retain only previously cached Secrets
                    // for failed keys while publishing fresh updates for all healthy namespaces.
                    for fk in &failed_keys {
                        if let Some(prev_obj) = c.objects.get(fk) {
                            next_rv.insert(fk.clone(), prev_obj.metadata.resource_version.clone());
                            next_objects.insert(fk.clone(), prev_obj.clone());
                        }
                    }
                    let first_ready = !c.ready;
                    c.objects = next_objects;
                    c.ready = true;
                    if first_ready || next_rv != prev_rv {
                        prev_rv = next_rv;
                        generation.fetch_add(1, Ordering::Release);
                        let _ = changed.send(());
                    }
                }
            }
        }
    });
    cache
}

fn observe(
    ctx: &WatchContext,
    kind: &str,
    version: &str,
    namespace: Option<&str>,
    label_selector: Option<&str>,
) -> Arc<Mutex<Cache>> {
    let resource = resource_with_version(kind, version);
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
    let selector = label_selector.map(str::to_owned);
    tokio::spawn(async move {
        let mut cfg = watcher::Config::default();
        if let Some(sel) = selector.as_deref() {
            cfg = cfg.labels(sel);
        }
        let events = watcher(api, cfg).default_backoff();
        tokio::pin!(events);
        let mut staging = BTreeMap::new();
        let mut status = shared.telemetry.controller.watch(&kind);
        let mut age_tick = tokio::time::interval(Duration::from_secs(5));
        age_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _=shutdown.changed()=>break,
                _=age_tick.tick()=>{ status.tick_unhealthy_age(); },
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

#[derive(Debug, Clone, PartialEq, Eq)]
enum PolicyProbeOutcome {
    Found,
    Unavailable,
    Forbidden(String),
}

fn is_policy_unavailable_error(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(api) if api.code == 404)
}

fn is_policy_forbidden_error(error: &kube::Error) -> bool {
    matches!(error, kube::Error::Api(api) if api.code == 403)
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
        &resource_with_version(kind, version),
    );
    let params = kube::api::ListParams::default().limit(1);
    match tokio::time::timeout(Duration::from_secs(5), api.list(&params)).await {
        Ok(Ok(_)) => Ok(PolicyProbeOutcome::Found),
        Ok(Err(error)) if is_policy_unavailable_error(&error) => {
            Ok(PolicyProbeOutcome::Unavailable)
        }
        Ok(Err(error)) if is_policy_forbidden_error(&error) => {
            Ok(PolicyProbeOutcome::Forbidden(error.to_string()))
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
    let versions = candidate_versions(kind);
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
                    if kind == POLICY_KIND && version == super::route_policy::LEGACY_POLICY_VERSION
                    {
                        log::warn!(
                            "RoutePolicy CRD is still on deprecated rgnix.io/v1alpha1; apply charts/rgnix/crds/rgnix.io_routepolicies.yaml to upgrade to rgnix.io/v1beta1"
                        );
                    } else if version != "v1" && kind != POLICY_KIND && kind != SECURITY_POLICY_KIND
                    {
                        log::info!("Gateway discovered {kind} at served version {GROUP}/{version}");
                    }
                    return Some(Some(version));
                }
                Ok(PolicyProbeOutcome::Unavailable) => break,
                Ok(PolicyProbeOutcome::Forbidden(error)) => {
                    let message = format!(
                        "Gateway {kind} ({version}) RBAC forbidden (403); grant get/list/watch RBAC permissions: {error}"
                    );
                    shared
                        .telemetry
                        .controller
                        .watch_errors
                        .with_label_values(&[kind])
                        .inc();
                    shared
                        .telemetry
                        .config_degraded
                        .set(shared.telemetry.config_degraded.get().max(1));
                    shared.rejected_update(&message);
                    log::error!("{message} (retrying in {backoff:?})");
                }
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
    log::info!(
        "{kind} CRD not installed (404); continuing without {kind} watch and re-probing periodically"
    );
    Some(None)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReprobeOutcome {
    Attached(&'static str),
    StillAbsent,
    Forbidden(String),
    TransientError(String),
}

async fn probe_absent_kind_once<F, Fut>(kind: &'static str, mut probe: F) -> ReprobeOutcome
where
    F: FnMut(&'static str) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<PolicyProbeOutcome, String>>,
{
    for &version in candidate_versions(kind) {
        match probe(version).await {
            Ok(PolicyProbeOutcome::Found) => return ReprobeOutcome::Attached(version),
            Ok(PolicyProbeOutcome::Unavailable) => continue,
            Ok(PolicyProbeOutcome::Forbidden(err)) => {
                return ReprobeOutcome::Forbidden(format!(
                    "{kind} ({version}) RBAC forbidden (403): {err}"
                ));
            }
            Err(err) => {
                return ReprobeOutcome::TransientError(format!("{kind} ({version}): {err}"));
            }
        }
    }
    ReprobeOutcome::StillAbsent
}

fn attach_kind_watches(
    watch_ctx: &WatchContext,
    options: &Options,
    kind: &'static str,
    version: &'static str,
    stores: &mut Vec<(&'static str, Arc<Mutex<Cache>>)>,
) {
    let sel = (kind == "Secret")
        .then_some(options.secret_label_selector.as_deref())
        .flatten();
    if options.namespaces.is_empty() {
        stores.push((kind, observe(watch_ctx, kind, version, None, sel)));
    } else {
        let mut namespaces = options.namespaces.clone();
        namespaces.push(options.namespace.clone());
        namespaces.push(options.publish_namespace.clone());
        namespaces.sort();
        namespaces.dedup();
        for ns in namespaces {
            stores.push((kind, observe(watch_ctx, kind, version, Some(&ns), sel)));
        }
    }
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
    stores.push((
        "GatewayClass",
        observe(&watch_ctx, "GatewayClass", "v1", None, None),
    ));
    let ns_cache = observe(&watch_ctx, "Namespace", "v1", None, None);
    stores.push(("Namespace", ns_cache.clone()));
    stores.push((
        "Gateway",
        observe(&watch_ctx, "Gateway", "v1", Some(&options.namespace), None),
    ));
    let shared_versions: SharedVersions = Arc::new(Mutex::new(BTreeMap::new()));
    let mut active_kinds: Vec<(&'static str, &'static str)> = vec![
        ("HTTPRoute", "v1"),
        ("Service", "v1"),
        ("EndpointSlice", "v1"),
        ("ConfigMap", "v1"),
    ];
    if options.allowed_secret_names.is_empty() {
        active_kinds.push(("Secret", "v1"));
    } else {
        let mut secret_ns = options.namespaces.clone();
        if !secret_ns.contains(&options.namespace) {
            secret_ns.push(options.namespace.clone());
        }
        if !secret_ns.contains(&options.publish_namespace) {
            secret_ns.push(options.publish_namespace.clone());
        }
        let dynamic_ns = options.namespaces.is_empty().then(|| ns_cache.clone());
        stores.push((
            "Secret",
            observe_named_secrets(
                &watch_ctx,
                &secret_ns,
                dynamic_ns,
                &options.allowed_secret_names,
            ),
        ));
    }
    let mut absent_kinds: Vec<&'static str> = Vec::new();
    // Dynamically discover served versions for optional / multi-version Gateway API & rgnix CRDs:
    // - GRPCRoute (`v1` -> `v1alpha2` -> skip if absent)
    // - ReferenceGrant (`v1` -> `v1beta1` -> skip if absent)
    // - BackendTLSPolicy (`v1` -> `v1alpha3` -> skip if absent)
    // - RoutePolicy (`v1beta1` -> `v1alpha1` -> skip if absent)
    // - SecurityPolicy (`v1beta1` -> skip if absent)
    // HTTP 404 skips cleanly (with periodic re-probe); HTTP 403 surfaces degraded RBAC error
    // and retries instead of silently disabling WAF/policies.
    for &kind in OPTIONAL_DISCOVERED_KINDS {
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
            shared_versions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(kind.to_owned(), version);
            active_kinds.push((kind, version));
        } else {
            absent_kinds.push(kind);
        }
    }
    for (kind, version) in active_kinds {
        attach_kind_watches(&watch_ctx, &options, kind, version, &mut stores);
    }
    let (reports, report_rx) = watch::channel(Vec::new());
    let (checkpoints, checkpoint_rx) = watch::channel(BTreeMap::new());
    tokio::spawn(checkpoint::run(
        client.clone(),
        options.clone(),
        shared_versions.clone(),
        checkpoint_rx,
        shared.clone(),
        shutdown.clone(),
    ));
    tokio::spawn(status::run(
        client.clone(),
        options.clone(),
        shared_versions.clone(),
        report_rx,
        shared.clone(),
        shutdown.clone(),
    ));
    let mut history = Arc::new(build::History::default());
    let mut previous_diagnostics = std::collections::BTreeSet::new();
    let mut forbidden_diagnostics: BTreeMap<&'static str, String> = BTreeMap::new();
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
    let reprobe_period = Duration::from_secs(30);
    let mut reprobe_ticker =
        tokio::time::interval_at(tokio::time::Instant::now() + reprobe_period, reprobe_period);
    reprobe_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let mut reprobe_triggered = false;
        tokio::select! {
            _=shutdown.changed()=>break,
            _=changes.changed()=>{},
            _=shared.compiler.changed.notified()=>{},
            _=ticker.tick()=>{},
            _=reprobe_ticker.tick(), if !absent_kinds.is_empty() => {
                reprobe_triggered = true;
            }
        }
        let mut reprobe_changed = false;
        if reprobe_triggered && !absent_kinds.is_empty() {
            let mut still_absent = Vec::with_capacity(absent_kinds.len());
            for kind in std::mem::take(&mut absent_kinds) {
                match probe_absent_kind_once(kind, |v| {
                    probe_policy_version(&client, &options.namespace, kind, v)
                })
                .await
                {
                    ReprobeOutcome::Attached(version) => {
                        log::info!(
                            "Gateway dynamically attached {kind} ({version}) watch after CRD installation"
                        );
                        shared_versions
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(kind.to_owned(), version);
                        attach_kind_watches(&watch_ctx, &options, kind, version, &mut stores);
                        if forbidden_diagnostics.remove(kind).is_some() {
                            reprobe_changed = true;
                        }
                    }
                    ReprobeOutcome::StillAbsent => {
                        if forbidden_diagnostics.remove(kind).is_some() {
                            reprobe_changed = true;
                        }
                        still_absent.push(kind);
                    }
                    ReprobeOutcome::Forbidden(msg) => {
                        shared
                            .telemetry
                            .controller
                            .watch_errors
                            .with_label_values(&[kind])
                            .inc();
                        log::error!("Gateway dynamic CRD probe forbidden: {msg}");
                        let changed_entry = forbidden_diagnostics.get(kind) != Some(&msg);
                        forbidden_diagnostics.insert(kind, msg);
                        reprobe_changed |= changed_entry;
                        still_absent.push(kind);
                    }
                    ReprobeOutcome::TransientError(err) => {
                        shared
                            .telemetry
                            .controller
                            .watch_errors
                            .with_label_values(&[kind])
                            .inc();
                        log::warn!("Gateway dynamic CRD probe failed: {err}");
                        still_absent.push(kind);
                    }
                }
            }
            absent_kinds = still_absent;
        }
        let current_watch_gen = watch_generation.load(Ordering::Acquire);
        let current_controls_digest = shared.controls.active.load().digest.clone();
        let current_compiler_gen = shared.compiler.generation.load(Ordering::Acquire);
        let current_rollbacks = shared.telemetry.rollbacks.get();
        let current_snapshot = shared.snapshot.load();
        if initialized
            && !reprobe_changed
            && forbidden_diagnostics.is_empty()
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
        let mut ns_cache_ready = true;
        for (kind, store) in &stores {
            let cache = store.lock().unwrap_or_else(|e| e.into_inner());
            if *kind == "Namespace" {
                ns_cache_ready = cache.ready;
            } else {
                ready &= cache.ready;
            }
            for object in cache.objects.values() {
                resources.push(kind, object.clone());
            }
        }
        // When explicit `watchNamespaces` are configured, a cluster-wide `Namespace` watch
        // is only required to block readiness if a Gateway listener uses `namespaces.from: Selector`.
        let needs_namespace_watch = options.namespaces.is_empty()
            || resources.objects("Gateway").iter().any(|gw| {
                gw.namespace().as_deref() == Some(options.namespace.as_str())
                    && gw.name_any() == options.name
                    && gw.data["spec"]["listeners"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|l| {
                            l["allowedRoutes"]["namespaces"]["from"].as_str() == Some("Selector")
                        })
            });
        if needs_namespace_watch {
            ready &= ns_cache_ready;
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
            shared.fleet.begin(crate::fleet::source_digest_gateway(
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
        let target_gw = resources.find("Gateway", &options.namespace, &options.name);
        let gw_found = target_gw.is_some();
        let target_gw_gen = target_gw.and_then(|g| g.metadata.generation).unwrap_or(0);
        shared
            .telemetry
            .controller
            .gateway_target_generation
            .set(target_gw_gen);
        let state = shared.clone();
        let opts = options.clone();
        let candidate_history = (*history).clone();
        let (built, next_history) = tokio::task::spawn_blocking(move || {
            build::build(&resources, &opts, &state, candidate_history)
        })
        .await?;
        let mut diagnostics = std::collections::BTreeSet::new();
        for msg in forbidden_diagnostics.values() {
            diagnostics.insert(msg.clone());
        }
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
            Ok(true) => {
                shared
                    .telemetry
                    .controller
                    .record_gateway_generations(target_gw_gen, target_gw_gen);
                shared
                    .telemetry
                    .controller_synced
                    .store(gw_found && next_history.is_synced(), Ordering::Release);
                observe_update("published");
            }
            Ok(false) => {
                shared
                    .telemetry
                    .controller
                    .record_gateway_generations(target_gw_gen, target_gw_gen);
                shared
                    .telemetry
                    .controller_synced
                    .store(gw_found && next_history.is_synced(), Ordering::Release);
            }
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
    shared
        .telemetry
        .controller_synced
        .store(false, Ordering::Release);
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

    fn empty_shared() -> Arc<Shared> {
        let mut initial = crate::model::RuntimeSnapshot::empty(vec![]);
        initial.reindex();
        Shared::for_test(initial)
    }

    async fn discover_fast<F, Fut>(
        kind: &'static str,
        probe: F,
        shared: &Shared,
    ) -> Option<Option<&'static str>>
    where
        F: FnMut(&'static str) -> Fut,
        Fut: std::future::Future<Output = std::result::Result<PolicyProbeOutcome, String>>,
    {
        let (_tx, rx) = tokio::sync::watch::channel(false);
        discover_policy_version_with(
            kind,
            probe,
            rx,
            shared,
            Duration::from_millis(5),
            Duration::from_millis(20),
        )
        .await
    }

    #[tokio::test]
    async fn route_policy_discovery_retries_transient_503_before_becoming_ready() {
        let shared = empty_shared();
        let calls = Arc::new(AtomicUsize::new(0));
        let seen_versions = Arc::new(Mutex::new(Vec::new()));

        let calls_probe = calls.clone();
        let versions_probe = seen_versions.clone();
        let discovered = discover_fast(
            POLICY_KIND,
            move |version| {
                let calls_probe = calls_probe.clone();
                let versions_probe = versions_probe.clone();
                async move {
                    versions_probe.lock().unwrap().push(version);
                    if calls_probe.fetch_add(1, Ordering::SeqCst) < 2 {
                        Err("503 Service Unavailable".into())
                    } else {
                        Ok(PolicyProbeOutcome::Found)
                    }
                }
            },
            &shared,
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
        let shared = empty_shared();
        let v1alpha1_calls = Arc::new(AtomicUsize::new(0));
        let probe_calls = v1alpha1_calls.clone();

        let discovered = discover_fast(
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
            &shared,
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
        let shared = empty_shared();
        let absent = discover_fast(
            POLICY_KIND,
            |_| async { Ok(PolicyProbeOutcome::Unavailable) },
            &shared,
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
            let shared = empty_shared();
            let discovered = discover_fast(
                kind,
                |version| probe_policy_version(&client, "default", kind, version),
                &shared,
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

    #[tokio::test]
    async fn gateway_api_version_discovery_handles_v1_0_to_v1_3_clusters_and_403_rbac_errors() {
        let shared = empty_shared();

        // BackendTLSPolicy: v1 -> 404, v1alpha3 -> 200 (Gateway API v1.2/v1.3 experimental).
        // ReferenceGrant: v1 -> 404, v1beta1 -> 200; GRPCRoute: v1 -> 404, v1alpha2 -> 200.
        for (kind, found_ver, expected) in [
            ("BackendTLSPolicy", Some("v1alpha3"), Some(Some("v1alpha3"))),
            ("BackendTLSPolicy", None, Some(None)),
            ("ReferenceGrant", Some("v1beta1"), Some(Some("v1beta1"))),
            ("GRPCRoute", Some("v1alpha2"), Some(Some("v1alpha2"))),
        ] {
            let discovered = discover_fast(
                kind,
                |version| async move {
                    if Some(version) == found_ver {
                        Ok(PolicyProbeOutcome::Found)
                    } else {
                        Ok(PolicyProbeOutcome::Unavailable)
                    }
                },
                &shared,
            )
            .await;
            assert_eq!(discovered, expected, "kind={kind} found={found_ver:?}");
        }

        // 403 Forbidden MUST NOT be conflated with 404 NotFound: it surfaces degraded error and retries.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let body = r#"{"kind":"Status","apiVersion":"v1","status":"Failure","message":"securitypolicies is forbidden","reason":"Forbidden","code":403}"#;
                let resp = format!(
                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let config = kube::Config::new(format!("http://{addr}").parse().unwrap());
        let client = kube::Client::try_from(config).unwrap();
        let outcome =
            probe_policy_version(&client, "default", SECURITY_POLICY_KIND, "v1beta1").await;
        assert!(
            matches!(outcome, Ok(PolicyProbeOutcome::Forbidden(_))),
            "403 must be classified as Forbidden, not Unavailable: {outcome:?}"
        );

        // Dynamic re-probe attaches CRDs installed after boot and surfaces 403 as Forbidden.
        assert_eq!(
            probe_absent_kind_once(SECURITY_POLICY_KIND, |_| async {
                Ok(PolicyProbeOutcome::Unavailable)
            })
            .await,
            ReprobeOutcome::StillAbsent
        );
        assert_eq!(
            probe_absent_kind_once(SECURITY_POLICY_KIND, |_| async {
                Ok(PolicyProbeOutcome::Found)
            })
            .await,
            ReprobeOutcome::Attached(super::super::security_policy::SECURITY_POLICY_VERSION)
        );
        assert!(matches!(
            probe_absent_kind_once(SECURITY_POLICY_KIND, |v| probe_policy_version(
                &client,
                "default",
                SECURITY_POLICY_KIND,
                v
            ))
            .await,
            ReprobeOutcome::Forbidden(_)
        ));
        srv.abort();
    }

    #[test]
    fn test_e2e_regression_tcproute_discovers_v1_before_v1alpha2() {
        assert_eq!(candidate_versions("TCPRoute"), &["v1", "v1alpha2"]);
        assert_eq!(
            candidate_versions("TLSRoute"),
            &["v1", "v1alpha3", "v1alpha2"]
        );
    }
}
