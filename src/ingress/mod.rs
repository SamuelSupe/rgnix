mod preflight;
pub(crate) use preflight::{PreviewInput, managed, validate};
pub(crate) mod checkpoint;
pub(crate) mod k8s;
pub(crate) mod policy;
pub(crate) mod release;
mod resources;
pub(crate) use resources::BackendResources;
mod status;
use crate::{model::*, runtime::Shared, script::CompiledScript};
use anyhow::{Context, Result, ensure};
use futures::StreamExt;
use k8s_openapi::api::{
    core::v1::{ConfigMap, Secret, Service},
    discovery::v1::EndpointSlice,
    networking::v1::{Ingress, IngressClass, IngressServiceBackend, IngressSpec},
};
use kube::{
    Api, Client, Resource, ResourceExt,
    runtime::{
        WatchStreamExt,
        reflector::{self, Store},
        watcher,
    },
};
use serde::de::DeserializeOwned;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
    sync::{Arc, atomic::Ordering},
    time::Duration,
};
use tokio::sync::watch;

pub const CONTROLLER: &str = "rgnix.io/ingress-controller";
#[derive(Clone)]
pub struct Options {
    pub class: String,
    pub namespaces: Vec<String>,
    pub publish_namespace: String,
    pub publish_service: String,
    pub identity: String,
    pub identity_policy: crate::identity::IdentityPolicy,
    pub cache_zone: Option<crate::cache::ZoneConfig>,
    pub upload_temp_dir: Option<std::path::PathBuf>,
    pub secret_label_selector: Option<String>,
    /// Optional explicit Secret names to fetch via individual `GET` calls instead of
    /// collection `LIST`/`WATCH` (compatible with Kubernetes RBAC `resourceNames` Roles).
    pub allowed_secret_names: Vec<String>,
    /// Optional IngressClass `spec.controller` override (defaults to `rgnix.io/ingress-controller`).
    pub controller_name: Option<String>,
    /// Optional Server-Side Apply / patch `fieldManager` override.
    pub field_manager: Option<String>,
}

impl Options {
    pub fn effective_controller_name(&self) -> &str {
        self.controller_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or(CONTROLLER)
    }

    pub fn effective_field_manager(&self) -> &str {
        self.field_manager
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or("rgnix-ingress")
    }
}

#[cfg(test)]
impl Options {
    pub(crate) fn for_test() -> Self {
        Self {
            class: "rgnix".into(),
            namespaces: vec![],
            publish_namespace: "edge".into(),
            publish_service: "rgnix".into(),
            identity: "pod-0".into(),
            identity_policy: Default::default(),
            cache_zone: None,
            upload_temp_dir: None,
            secret_label_selector: None,
            allowed_secret_names: vec![],
            controller_name: None,
            field_manager: None,
        }
    }
}
struct Stores {
    ingresses: Vec<Store<Ingress>>,
    classes: Store<IngressClass>,
    services: Vec<Store<Service>>,
    slices: Vec<Store<EndpointSlice>>,
    secrets: Vec<Store<Secret>>,
    named_secrets: Option<Arc<std::sync::Mutex<Vec<Arc<Secret>>>>>,
    named_secrets_ready: Option<watch::Receiver<bool>>,
    maps: Vec<Store<ConfigMap>>,
}
#[derive(Clone)]
pub(crate) struct Resources {
    pub(crate) ingresses: Vec<Arc<Ingress>>,
    pub(crate) classes: Vec<Arc<IngressClass>>,
    pub(crate) services: Vec<Arc<Service>>,
    pub(crate) slices: Vec<Arc<EndpointSlice>>,
    pub(crate) secrets: Vec<Arc<Secret>>,
    pub(crate) maps: Vec<Arc<ConfigMap>>,
}
#[derive(Default, Clone)]
struct History {
    scripts: BTreeMap<String, Arc<CompiledScript>>,
    routes: BTreeMap<String, IngressSpec>,
    accepted: BTreeMap<String, checkpoint::Accepted>,
    proposals: BTreeMap<String, (checkpoint::Accepted, Arc<CompiledScript>)>,
    revoked: BTreeSet<String>,
}
#[cfg(test)]
pub(crate) fn preview_build_for_test(
    shared: &Shared,
    options: &Options,
    resources: Resources,
) -> Result<(RuntimeSnapshot, Vec<(&'static str, String)>)> {
    let (built, _) = build(shared, options, resources, History::default(), true);
    let (snap, diags, _) = built?;
    let summary = diags.into_iter().map(|d| (d.reason, d.message)).collect();
    Ok((snap, summary))
}

#[derive(Clone)]
pub(super) struct Diagnostic {
    pub ingress: Arc<Ingress>,
    pub reason: &'static str,
    pub message: String,
}

fn observe<K>(
    api: Api<K>,
    changed: watch::Sender<()>,
    mut shutdown: crate::runtime::ShutdownWatch,
    telemetry: Arc<crate::telemetry::Telemetry>,
    label_selector: Option<String>,
) -> Store<K>
where
    K: Clone + Debug + DeserializeOwned + Resource<DynamicType = ()> + Send + Sync + 'static,
{
    let (store, writer) = reflector::store::<K>();
    tokio::spawn(async move {
        let kind = K::kind(&());
        let mut status = telemetry.controller.watch(&kind);
        telemetry
            .controller
            .watch_errors
            .with_label_values(&[&kind]);
        let mut cfg = watcher::Config::default();
        if let Some(sel) = label_selector.as_deref() {
            cfg = cfg.labels(sel);
        }
        let events = watcher(api, cfg).default_backoff();
        let events = reflector::reflector(writer, events);
        tokio::pin!(events);
        loop {
            tokio::select! {
                _=shutdown.changed()=>break,
                event=events.next()=>match event {
                    Some(Ok(event)) => {
                        status.healthy(true);
                        let event_kind = match &event {
                            watcher::Event::Apply(_) => "apply",
                            watcher::Event::Delete(_) => "delete",
                            watcher::Event::Init => { status.synchronized(false); "init" },
                            watcher::Event::InitApply(_) => "init_apply",
                            watcher::Event::InitDone => { status.synchronized(true); "init_done" },
                        };
                        telemetry.controller.watch_events.with_label_values(&[kind.as_ref(), event_kind]).inc();
                        telemetry.controller.watch_last_event.with_label_values(&[&kind]).set(k8s_openapi::chrono::Utc::now().timestamp());
                        if matches!(event, watcher::Event::Apply(_)|watcher::Event::Delete(_)|watcher::Event::InitDone) {
                            let _ = changed.send(());
                        }
                    },
                    Some(Err(e)) => {
                        status.healthy(false);
                        telemetry.controller.watch_errors.with_label_values(&[&kind]).inc();
                        log::warn!("Kubernetes watch {kind}: {e}");
                    },
                    None => break,
                }
            }
        }
    });
    store
}
struct WatchScope {
    client: Client,
    changed: watch::Sender<()>,
    shutdown: crate::runtime::ShutdownWatch,
    telemetry: Arc<crate::telemetry::Telemetry>,
}
impl WatchScope {
    fn watch_all<K>(&self) -> Store<K>
    where
        K: Clone + Debug + DeserializeOwned + Resource<DynamicType = ()> + Send + Sync + 'static,
    {
        self.watch_all_with_selector(None)
    }
    fn watch_all_with_selector<K>(&self, label_selector: Option<&str>) -> Store<K>
    where
        K: Clone + Debug + DeserializeOwned + Resource<DynamicType = ()> + Send + Sync + 'static,
    {
        observe(
            Api::all(self.client.clone()),
            self.changed.clone(),
            self.shutdown.clone(),
            self.telemetry.clone(),
            label_selector.map(str::to_owned),
        )
    }
    fn watch_ns<K>(&self, namespaces: &[String]) -> Vec<Store<K>>
    where
        K: Clone
            + Debug
            + DeserializeOwned
            + Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
            + Send
            + Sync
            + 'static,
    {
        self.watch_ns_with_selector(namespaces, None)
    }
    fn watch_ns_with_selector<K>(
        &self,
        namespaces: &[String],
        label_selector: Option<&str>,
    ) -> Vec<Store<K>>
    where
        K: Clone
            + Debug
            + DeserializeOwned
            + Resource<DynamicType = (), Scope = k8s_openapi::NamespaceResourceScope>
            + Send
            + Sync
            + 'static,
    {
        if namespaces.is_empty() {
            return vec![self.watch_all_with_selector(label_selector)];
        }
        namespaces
            .iter()
            .map(|ns| {
                observe(
                    Api::namespaced(self.client.clone(), ns),
                    self.changed.clone(),
                    self.shutdown.clone(),
                    self.telemetry.clone(),
                    label_selector.map(str::to_owned),
                )
            })
            .collect()
    }
}
impl Stores {
    async fn ready(&self) -> Result<()> {
        tokio::try_join!(
            futures::future::try_join_all(self.ingresses.iter().map(|s| s.wait_until_ready())),
            self.classes.wait_until_ready(),
            futures::future::try_join_all(self.services.iter().map(|s| s.wait_until_ready())),
            futures::future::try_join_all(self.slices.iter().map(|s| s.wait_until_ready())),
            futures::future::try_join_all(self.secrets.iter().map(|s| s.wait_until_ready())),
            futures::future::try_join_all(self.maps.iter().map(|s| s.wait_until_ready()))
        )?;
        if let Some(rx) = &self.named_secrets_ready {
            let mut rx = rx.clone();
            while !*rx.borrow() {
                if rx.changed().await.is_err() {
                    break;
                }
            }
        }
        Ok(())
    }
    fn snapshot(&self) -> Resources {
        let secrets = if let Some(named) = &self.named_secrets {
            named.lock().unwrap_or_else(|e| e.into_inner()).clone()
        } else {
            self.secrets.iter().flat_map(|s| s.state()).collect()
        };
        Resources {
            ingresses: self.ingresses.iter().flat_map(|s| s.state()).collect(),
            classes: self.classes.state(),
            services: self.services.iter().flat_map(|s| s.state()).collect(),
            slices: self.slices.iter().flat_map(|s| s.state()).collect(),
            secrets,
            maps: self.maps.iter().flat_map(|s| s.state()).collect(),
        }
    }
}

type NamedSecretCache = Arc<std::sync::Mutex<Vec<Arc<Secret>>>>;

fn spawn_named_secret_poller(
    client: Client,
    static_namespaces: Vec<String>,
    dynamic_ingresses: Option<Vec<Store<Ingress>>>,
    names: Vec<String>,
    changed: watch::Sender<()>,
    mut shutdown: crate::runtime::ShutdownWatch,
    telemetry: Arc<crate::telemetry::Telemetry>,
) -> (NamedSecretCache, watch::Receiver<bool>) {
    use futures::StreamExt as _;
    let store: NamedSecretCache = Arc::new(std::sync::Mutex::new(Vec::new()));
    let output = store.clone();
    let (ready_tx, ready_rx) = watch::channel(false);
    tokio::spawn(async move {
        let poll_secs =
            crate::runtime::env_parse_clamped("RGNIX_SECRET_POLL_INTERVAL_SECS", 10u64, 2, 300);
        if let Some(stores) = &dynamic_ingresses {
            let ready_all =
                futures::future::try_join_all(stores.iter().map(|s| s.wait_until_ready()));
            tokio::select! {
                _ = shutdown.changed() => return,
                _ = tokio::time::timeout(Duration::from_secs(5), ready_all) => {}
            }
        }
        let mut tick = tokio::time::interval(Duration::from_secs(poll_secs));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut status = telemetry.controller.watch("Secret");
        let mut prev_rv: BTreeMap<(String, String), Option<String>> = BTreeMap::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = tick.tick() => {
                    let mut target_ns: BTreeSet<String> = static_namespaces.iter().cloned().collect();
                    if let Some(stores) = &dynamic_ingresses {
                        for ing in stores.iter().flat_map(|s| s.state()) {
                            if let Some(ns) = ing.namespace()
                                && !ns.is_empty()
                            {
                                target_ns.insert(ns);
                            }
                        }
                    }
                    let timeout = k8s::k8s_api_timeout();
                    let pairs: Vec<(String, String)> = target_ns
                        .into_iter()
                        .flat_map(|ns| names.iter().map(move |nm| (ns.clone(), nm.clone())))
                        .collect();
                    let results = futures::stream::iter(pairs)
                        .map(|(ns, nm)| {
                            let client = client.clone();
                            async move {
                                let api: Api<Secret> = Api::namespaced(client, &ns);
                                let res = tokio::time::timeout(timeout, api.get_opt(&nm)).await;
                                (ns, nm, res)
                            }
                        })
                        .buffer_unordered(8)
                        .collect::<Vec<_>>()
                        .await;
                    let mut next = Vec::new();
                    let mut next_rv = BTreeMap::new();
                    let mut any_err = false;
                    let mut failed_keys = BTreeSet::new();
                    for (ns, nm, outcome) in results {
                        match outcome {
                            Ok(Ok(Some(sec))) => {
                                next_rv.insert((ns, nm), sec.metadata.resource_version.clone());
                                next.push(Arc::new(sec));
                            }
                            Ok(Ok(None)) => {}
                            Ok(Err(e)) => {
                                any_err = true;
                                failed_keys.insert((ns.clone(), nm.clone()));
                                telemetry.controller.watch_errors.with_label_values(&["Secret"]).inc();
                                log::warn!("Ingress named Secret GET {ns}/{nm}: {e}");
                            }
                            Err(_) => {
                                any_err = true;
                                failed_keys.insert((ns.clone(), nm.clone()));
                                telemetry.controller.watch_errors.with_label_values(&["Secret"]).inc();
                                log::warn!("Ingress named Secret GET {ns}/{nm} timed out");
                            }
                        }
                    }
                    status.healthy(!any_err);
                    status.synchronized(true);
                    let first = !*ready_tx.borrow();
                    let mut guard = output.lock().unwrap_or_else(|e| e.into_inner());
                    // Isolate per-namespace errors/403s: retain cached Secrets for failed keys
                    // while still publishing fresh updates for all healthy namespaces.
                    if !failed_keys.is_empty() {
                        for prev_sec in guard.iter() {
                            let k = (prev_sec.namespace().unwrap_or_default(), prev_sec.name_any());
                            if failed_keys.contains(&k) {
                                next_rv.insert(k, prev_sec.metadata.resource_version.clone());
                                next.push(prev_sec.clone());
                            }
                        }
                    }
                    *guard = next;
                    drop(guard);
                    if first {
                        let _ = ready_tx.send(true);
                    }
                    if first || next_rv != prev_rv {
                        prev_rv = next_rv;
                        let _ = changed.send(());
                    }
                }
            }
        }
    });
    (store, ready_rx)
}

pub async fn run(
    shared: Arc<Shared>,
    options: Options,
    mut shutdown: crate::runtime::ShutdownWatch,
) -> Result<()> {
    crate::tls_policy::init_crypto_provider();
    let client = Client::try_default().await?;
    crate::fleet::start(
        shared.clone(),
        client.clone(),
        options.publish_namespace.clone(),
        options.publish_service.clone(),
        options.identity.clone(),
        format!("ingress:{}", options.class),
        shutdown.clone(),
    );
    let (tx, mut changed) = watch::channel(());
    let mut with_controller = options.namespaces.clone();
    if !with_controller.is_empty() && !with_controller.contains(&options.publish_namespace) {
        with_controller.push(options.publish_namespace.clone());
    }
    let scope = WatchScope {
        client: client.clone(),
        changed: tx,
        shutdown: shutdown.clone(),
        telemetry: shared.telemetry.clone(),
    };
    let ingresses = scope.watch_ns(&options.namespaces);
    let (secrets, named_secrets, named_secrets_ready) = if options.allowed_secret_names.is_empty() {
        (
            scope.watch_ns_with_selector(
                &options.namespaces,
                options.secret_label_selector.as_deref(),
            ),
            None,
            None,
        )
    } else {
        let mut secret_ns = options.namespaces.clone();
        if !secret_ns.contains(&options.publish_namespace) {
            secret_ns.push(options.publish_namespace.clone());
        }
        let dynamic_ing = options.namespaces.is_empty().then(|| ingresses.clone());
        let (st, rx) = spawn_named_secret_poller(
            client.clone(),
            secret_ns,
            dynamic_ing,
            options.allowed_secret_names.clone(),
            scope.changed.clone(),
            shutdown.clone(),
            shared.telemetry.clone(),
        );
        (vec![], Some(st), Some(rx))
    };
    let stores = Stores {
        ingresses,
        classes: scope.watch_all(),
        services: scope.watch_ns(&with_controller),
        slices: scope.watch_ns(&options.namespaces),
        secrets,
        named_secrets,
        named_secrets_ready,
        maps: scope.watch_ns(&with_controller),
    };
    tokio::select! {_=shutdown.changed()=>return Ok(()),ready=stores.ready()=>ready?}
    let mut history = Arc::new(History::default());
    let (report_tx, report_rx) = watch::channel((vec![], vec![]));
    tokio::spawn(release::run(
        client.clone(),
        shared.clone(),
        options.clone(),
        report_rx.clone(),
        shutdown.clone(),
    ));
    tokio::spawn(status::run(
        client.clone(),
        options.clone(),
        report_rx,
        shared.telemetry.clone(),
        shutdown.clone(),
    ));
    let (accepted_tx, accepted_rx) = watch::channel(BTreeMap::new());
    tokio::spawn(checkpoint::run(
        client.clone(),
        options.clone(),
        accepted_rx,
        shared.clone(),
        shutdown.clone(),
    ));
    let mut bootstrapped = false;
    let mut checkpoint_state_sent = false;
    let mut previous_input = None;
    let mut compiled_generation = 0;
    let mut compilation_retry = std::time::Instant::now();
    loop {
        let mut resources = stores.snapshot();
        for (kind, count) in [
            ("Ingress", resources.ingresses.len()),
            ("IngressClass", resources.classes.len()),
            ("Service", resources.services.len()),
            ("EndpointSlice", resources.slices.len()),
            ("Secret", resources.secrets.len()),
            ("ConfigMap", resources.maps.len()),
        ] {
            shared
                .telemetry
                .controller
                .resources
                .with_label_values(&[kind])
                .set(count as i64);
        }
        *shared
            .ingress_preview
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(PreviewInput {
            options: options.clone(),
            resources: resources.clone(),
            history: history.clone(),
        });
        let input = (
            resources.prepare(&options, &history),
            shared.controls.active.load().digest.clone(),
        );
        if shared.fleet.enabled
            || !shared.rollouts.active().is_empty()
            || resources.ingresses.iter().any(|i| {
                i.metadata
                    .annotations
                    .as_ref()
                    .is_some_and(|a| a.contains_key("rgnix.io/traffic-policy"))
            })
        {
            shared.fleet.begin(crate::fleet::source_digest(&input, "")?);
        }
        shared
            .telemetry
            .controller
            .selected
            .set(resources.ingresses.len() as i64);
        let generation = shared.compiler.generation.load(Ordering::Acquire);
        let retry_interval = Duration::from_secs(crate::runtime::env_parse_clamped(
            "RGNIX_INGRESS_RETRY_SECS",
            5u64,
            1,
            300,
        ));
        let poll_interval = Duration::from_millis(crate::runtime::env_parse_clamped(
            "RGNIX_INGRESS_POLL_MS",
            1000u64,
            100,
            30_000,
        ));
        if previous_input.as_ref() == Some(&input)
            && compiled_generation == generation
            && ((shared.telemetry.config_degraded.get() == 0 && !shared.publication_failed())
                || compilation_retry.elapsed() < retry_interval)
        {
            // Labels and status change resourceVersion without changing the routing
            // input. Keep the rollout writer's optimistic concurrency token current.
            let rollouts: std::collections::HashMap<_, _> = resources
                .ingresses
                .iter()
                .filter(|i| i.annotations().contains_key("rgnix.io/traffic-policy"))
                .filter_map(|i| Some((i.metadata.uid.as_deref()?, i)))
                .collect();
            if !rollouts.is_empty() && !shared.publication_failed() {
                report_tx.send_if_modified(|(_, selected)| {
                    let mut changed = false;
                    for ingress in selected {
                        if let Some(latest) = ingress
                            .metadata
                            .uid
                            .as_deref()
                            .and_then(|uid| rollouts.get(uid))
                            && latest.metadata.resource_version != ingress.metadata.resource_version
                        {
                            *ingress = Arc::clone(latest);
                            changed = true;
                        }
                    }
                    changed
                });
            }
            tokio::select! { _=shutdown.changed()=>return Ok(()), _=changed.changed()=>{}, _=shared.compiler.changed.notified()=>{}, _=tokio::time::sleep(poll_interval)=>{} }
            continue;
        }
        previous_input = Some(input);
        compiled_generation = generation;
        compilation_retry = std::time::Instant::now();
        let options_copy = options.clone();
        let state = shared.clone();
        let candidate_history = (*history).clone();
        let started = std::time::Instant::now();
        let update_metric = |result| {
            shared
                .telemetry
                .config_update_seconds
                .with_label_values(&["ingress", result])
                .observe(started.elapsed().as_secs_f64());
        };
        let (built, candidate_history) = tokio::task::spawn_blocking(move || {
            build(&state, &options_copy, resources, candidate_history, false)
        })
        .await
        .inspect_err(|_| update_metric("error"))?;
        let (mut snapshot, diagnostics, selected) =
            built.inspect_err(|_| update_metric("error"))?;
        let cold_invalid = diagnostics
            .iter()
            .any(|d| d.reason == "UnrecoverablePlugin");
        let pending_restore = diagnostics.iter().any(|d| d.reason == "PendingRestore");
        let has_accepted_route = snapshot
            .hosts
            .iter()
            .flat_map(|h| &h.routes)
            .any(|r| !matches!(r.action, Action::Unavailable));
        let next_ready =
            bootstrapped || (!pending_restore && (!cold_invalid || has_accepted_route));
        snapshot.ready = next_ready;
        shared
            .telemetry
            .config_degraded
            .set(diagnostics.len() as i64);
        let state = shared.clone();
        let publication = tokio::task::spawn_blocking(move || state.publish(snapshot))
            .await
            .inspect_err(|_| update_metric("error"))?;
        if let Err(error) = publication {
            update_metric("error");
            shared.reject_controller_publication("Ingress", &error);
            compilation_retry = std::time::Instant::now();
            continue;
        }
        bootstrapped = next_ready;
        history = Arc::new(candidate_history);
        update_metric("success");
        shared.fleet.complete(diagnostics.first().map(|diagnostic| {
            format!(
                "{}/{} {}: {}",
                diagnostic.ingress.namespace().unwrap_or_default(),
                diagnostic.ingress.name_any(),
                diagnostic.reason,
                diagnostic.message
            )
        }));
        let _ = report_tx.send((diagnostics, selected));
        let mut desired = history.accepted.clone();
        for (uid, (proposal, _)) in &history.proposals {
            desired.insert(uid.clone(), proposal.clone());
        }
        accepted_tx.send_if_modified(|current| {
            if checkpoint_state_sent && *current == desired {
                false
            } else {
                *current = desired;
                checkpoint_state_sent = true;
                true
            }
        });
        tokio::select! {
            _=shutdown.changed()=>{
                shared.telemetry.ready.store(false, Ordering::Release);
                return Ok(());
            },
            _=changed.changed()=>{tokio::time::sleep(Duration::from_millis(100)).await;},
            _=shared.compiler.changed.notified()=>{},
            _=tokio::time::sleep(Duration::from_secs(1))=>{},
        }
    }
}

fn push_diag(
    out: &mut Vec<Diagnostic>,
    ingress: &Arc<Ingress>,
    reason: &'static str,
    message: impl Into<String>,
) {
    out.push(Diagnostic {
        ingress: ingress.clone(),
        reason,
        message: message.into(),
    });
}

type Built = Result<(RuntimeSnapshot, Vec<Diagnostic>, Vec<Arc<Ingress>>)>;
fn build(
    shared: &Shared,
    options: &Options,
    mut resources: Resources,
    mut history: History,
    preview: bool,
) -> (Built, History) {
    let result = (|| -> Built {
        let listeners = Listener::controller_bindings(&shared.snapshot.load().listeners);
        let control_policy = shared.controls.active.load_full();
        let tenant_policy = control_policy.tenant_policy.as_ref();
        let mut domain_owners = BTreeMap::new();
        let mut snapshot = RuntimeSnapshot::empty(listeners.clone());
        let mut diagnostics = vec![];
        let mut selected = vec![];
        let Some(class) = resources.classes.iter().find(|c| {
            c.name_any() == options.class
                && c.spec.as_ref().is_some_and(|s| {
                    s.controller.as_deref() == Some(options.effective_controller_name())
                })
        }) else {
            history.scripts.clear();
            history.routes.clear();
            history.accepted.clear();
            history.proposals.clear();
            return Ok((snapshot, diagnostics, selected));
        };
        let default = class
            .annotations()
            .get("ingressclass.kubernetes.io/is-default-class")
            .is_some_and(|s| s == "true");
        resources::sort_ingresses(&mut resources.ingresses);
        let mut groups: BTreeMap<(std::net::SocketAddr, String), Vec<Arc<Route>>> = BTreeMap::new();
        let mut group_matchers: std::collections::HashMap<
            (std::net::SocketAddr, String),
            std::collections::HashSet<(u8, String)>,
        > = std::collections::HashMap::new();
        let secrets_by_key: std::collections::HashMap<(Option<String>, String), &Arc<Secret>> =
            resources
                .secrets
                .iter()
                .map(|s| ((s.namespace(), s.name_any()), s))
                .collect();
        let maps_by_key: std::collections::HashMap<(String, String), &Arc<ConfigMap>> = resources
            .maps
            .iter()
            .map(|m| ((m.namespace().unwrap_or_default(), m.name_any()), m))
            .collect();
        let mut cert_names = BTreeSet::new();
        let mut uids = BTreeSet::new();
        let mut resolved = BTreeMap::new();
        let backends = BackendResources::new(&resources.services, &resources.slices)
            .with_secrets(&resources.secrets);
        let mut namespace_counts = BTreeMap::<String, (usize, usize, BTreeSet<String>)>::new();
        let mut listener_tls_policy: Option<crate::tls_policy::TlsPolicy> = None;
        for ingress in &resources.ingresses {
            let Some(spec) = &ingress.spec else { continue };
            if !spec
                .ingress_class_name
                .as_ref()
                .map_or(default, |c| c == &options.class)
            {
                continue;
            }
            selected.push(ingress.clone());
            let ns = ingress.namespace().unwrap_or_default();
            let quota = tenant_policy.and_then(|p| p.quota(&ns));
            if tenant_policy.is_some() && quota.is_none() {
                push_diag(
                    &mut diagnostics,
                    ingress,
                    "NamespaceDenied",
                    "namespace is not admitted by administrator policy",
                );
                continue;
            }
            if let Some(quota) = quota {
                let resource_uid = ingress.uid().unwrap_or_default();
                let restored = {
                    let plugin_uid = ingress
                        .annotations()
                        .get("rgnix.io/script")
                        .and_then(|v| v.split_once('/'))
                        .and_then(|(name, _)| {
                            maps_by_key.get(&(ns.clone(), name.to_owned())).copied()
                        })
                        .and_then(|m| m.uid())
                        .unwrap_or_else(|| "builtin".into());
                    checkpoint::restore_indexed(&maps_by_key, options, &resource_uid, &plugin_uid)
                };
                let retained = history
                    .routes
                    .get(&resource_uid)
                    .or_else(|| restored.as_ref().map(|a| &a.spec));
                let counts = namespace_counts.entry(ns.clone()).or_default();
                let references: Vec<_> = resources::ingress_backends(spec).collect();
                let retained_references: Vec<_> = retained
                    .into_iter()
                    .flat_map(resources::ingress_backends)
                    .collect();
                let route_count = references.len().max(retained_references.len());
                let mut new_backends = BTreeSet::new();
                for service in retained_references
                    .iter()
                    .filter_map(|b| b.service.as_ref())
                {
                    new_backends.insert(backend_alias(service));
                }
                for service in references.iter().filter_map(|b| b.service.as_ref()) {
                    new_backends.insert(backend_alias(service));
                }
                let policy_values = policy::annotations(ingress.annotations());
                for policy_values in std::iter::once(&policy_values).chain(
                    history
                        .accepted
                        .get(&resource_uid)
                        .or(restored.as_ref())
                        .map(|a| &a.policy),
                ) {
                    if let Some(traffic) = policy_values
                        .get("rgnix.io/traffic-policy")
                        .and_then(|v| crate::rollout::Policy::parse(v).ok())
                    {
                        for service in traffic.services() {
                            new_backends.insert(service.into());
                        }
                    }
                    if let Some(auth) = policy_values
                        .get("rgnix.io/auth-service")
                        .and_then(|v| policy::auth_service_with_scheme(v).ok())
                    {
                        new_backends.insert(backend_alias(&auth.0));
                    }
                }
                let added_backends = new_backends
                    .iter()
                    .filter(|b| !counts.2.contains(*b))
                    .count();
                let script_limit_exceeded = ingress
                    .annotations()
                    .get("rgnix.io/script")
                    .and_then(|v| v.split_once('/'))
                    .and_then(|(name, key)| {
                        maps_by_key
                            .get(&(ns.clone(), name.to_owned()))
                            .copied()
                            .map(|m| {
                                m.binary_data
                                    .as_ref()
                                    .and_then(|d| d.get(key))
                                    .map(|b| b.0.len() > quota.max_wasm_bytes)
                                    .unwrap_or_else(|| {
                                        m.data
                                            .as_ref()
                                            .and_then(|d| d.get(key))
                                            .is_some_and(|s| s.len() > quota.max_script_bytes)
                                    })
                            })
                    })
                    .unwrap_or(false);
                if counts.0 >= quota.max_ingresses
                    || counts.1 + route_count > quota.max_routes
                    || counts.2.len() + added_backends > quota.max_backends
                    || (ingress.annotations().contains_key("rgnix.io/script")
                        && !quota.allow_scripts)
                    || script_limit_exceeded
                {
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "NamespaceQuota",
                        "namespace ingress/route/backend/script ceiling exceeded",
                    );
                    continue;
                }
                counts.0 += 1;
                counts.1 += route_count;
                counts.2.extend(new_backends);
            }
            let uid = ingress
                .uid()
                .unwrap_or_else(|| format!("{ns}/{}", ingress.name_any()));
            uids.insert(uid.clone());
            let mut invalid = false;
            let mut reuse_routes = false;
            let policy_values = policy::annotations(ingress.annotations());
            let route_policy = policy::parse(&policy_values).and_then(|(mut settings, _, _)| {
                if let Some(value) = policy_values.get("rgnix.io/traffic-policy") {
                    let traffic = crate::rollout::Policy::parse(value)?;
                    anyhow::ensure!(
                        traffic
                            .metric_gates
                            .iter()
                            .all(|name| shared.has_metric_gate(&control_policy, name)),
                        "traffic policy references an unconfigured metric gate"
                    );
                }

                if let Some(ext) = &mut settings.traffic.external_rate {
                    ext.validate_kubernetes_namespace(&ns)?;
                    ext.validate_kubernetes_services(|tns, svc| {
                        backends.service(tns, svc).is_some_and(|s| {
                            s.spec.as_ref().and_then(|sp| sp.type_.as_deref())
                                == Some("ExternalName")
                        })
                    })?;
                    ext.normalize_kubernetes_endpoints()?;
                }
                policy::apply_resources(&mut settings, &policy_values, &resources, &backends, &ns)?;
                Ok(settings.body_policy)
            });
            let reference = ingress
                .annotations()
                .get("rgnix.io/script")
                .cloned()
                .or_else(|| {
                    (!policy_values.is_empty() || history.accepted.contains_key(&uid))
                        .then(String::new)
                });
            let reject_plugin = |history: &mut History,
                                 diagnostics: &mut Vec<Diagnostic>,
                                 reuse_routes: &mut bool,
                                 invalid: &mut bool,
                                 reason: &'static str,
                                 count_error: bool,
                                 message: String|
             -> Option<Arc<CompiledScript>> {
                history.proposals.remove(&uid);
                if !preview && count_error {
                    shared.telemetry.reload_errors.inc();
                }
                push_diag(diagnostics, ingress, reason, message);
                let previous = history.scripts.get(&uid).cloned();
                *reuse_routes = previous.is_some();
                if previous.is_none() {
                    *invalid = true;
                    push_diag(
                        diagnostics,
                        ingress,
                        "UnrecoverablePlugin",
                        "no accepted plugin version; route disabled",
                    );
                }
                previous
            };
            let script = if let Some(reference) = reference {
                let script_source = if reference.is_empty() {
                    Some(Ok((
                        policy::PASS.as_bytes().to_vec(),
                        crate::script::PluginFormat::Rgl,
                        "builtin".to_owned(),
                    )))
                } else {
                    reference.split_once('/').and_then(|(name, key)| {
                        maps_by_key
                            .get(&(ns.clone(), name.to_owned()))
                            .copied()
                            .and_then(|m| {
                                let uid = m.uid().unwrap_or_default();
                                let text =
                                    m.data.as_ref().and_then(|d| d.get(key)).map(String::as_str);
                                let bin = m
                                    .binary_data
                                    .as_ref()
                                    .and_then(|d| d.get(key))
                                    .map(|b| b.0.as_slice());
                                (text.is_some() || bin.is_some()).then(|| {
                                    k8s::read_plugin_parts(text, bin, None, key)
                                        .map(|(bytes, fmt)| (bytes, fmt, uid))
                                })
                            })
                    })
                };
                match script_source {
                    Some(Ok((source, format, plugin_uid))) => {
                        if history
                            .accepted
                            .get(&uid)
                            .is_some_and(|a| a.plugin_uid != plugin_uid)
                        {
                            history.scripts.remove(&uid);
                            history.routes.remove(&uid);
                            history.accepted.remove(&uid);
                            history.proposals.remove(&uid);
                            history.revoked.insert(uid.clone());
                        }
                        let durable =
                            checkpoint::restore_indexed(&maps_by_key, options, &uid, &plugin_uid)
                                .filter(|a| a.namespace == ns && a.name == ingress.name_any());
                        if !history.revoked.contains(&uid)
                            && let Some(accepted) = durable.as_ref()
                            && history.accepted.get(&uid) != Some(accepted)
                            && let Ok(accepted_bytes) = accepted.decode_bytes()
                        {
                            match shared.compiler.for_tenant(
                                &ns,
                                &accepted_bytes,
                                accepted.format,
                                quota.as_ref().map_or(60, |q| q.max_compilations_per_minute),
                                preview,
                            ) {
                                Ok(script) => {
                                    history.scripts.insert(uid.clone(), script);
                                    history.routes.insert(uid.clone(), accepted.spec.clone());
                                    history.accepted.insert(uid.clone(), accepted.clone());
                                }
                                Err(error)
                                    if error.is::<crate::script::PendingCompilation>()
                                        && !history.scripts.contains_key(&uid) =>
                                {
                                    push_diag(
                                        &mut diagnostics,
                                        ingress,
                                        "PendingRestore",
                                        "waiting for the accepted plugin before initial readiness",
                                    );
                                }
                                Err(_) => {}
                            }
                        }
                        match route_policy
                            .as_ref()
                            .map_err(|e| anyhow::anyhow!("{e:#}"))
                            .and_then(|_| {
                                shared.compiler.for_tenant(
                                    &ns,
                                    &source,
                                    format,
                                    quota.as_ref().map_or(60, |q| q.max_compilations_per_minute),
                                    preview,
                                )
                            }) {
                            Ok(script) => {
                                let (source_text, source_b64) = if format.is_wasm() {
                                    (String::new(), crate::script::encode_base64(&source))
                                } else {
                                    (String::from_utf8_lossy(&source).into_owned(), String::new())
                                };
                                let candidate = checkpoint::Accepted {
                                    schema: 2,
                                    class: options.class.clone(),
                                    uid: uid.clone(),
                                    namespace: ns.clone(),
                                    name: ingress.name_any(),
                                    reference: reference.clone(),
                                    plugin_uid,
                                    source: source_text,
                                    format,
                                    source_b64,
                                    config_json: None,
                                    spec: spec.clone(),
                                    body_policy: *route_policy.as_ref().unwrap(),
                                    policy: policy_values.clone(),
                                };
                                // Enforce checkpoint ConfigMap capacity during both preview and
                                // live reconciliation for new/changed plugins (skipping re-gzip
                                // when the candidate already matches the durable checkpoint).
                                let size_check = if durable.as_ref() == Some(&candidate) {
                                    Ok(())
                                } else {
                                    candidate.check_size()
                                };
                                if let Err(size_err) = size_check {
                                    reject_plugin(
                                        &mut history,
                                        &mut diagnostics,
                                        &mut reuse_routes,
                                        &mut invalid,
                                        "InvalidPlugin",
                                        true,
                                        format!("plugin rejected: {size_err:#}"),
                                    )
                                } else if preview || durable.as_ref() == Some(&candidate) {
                                    history.scripts.insert(uid.clone(), script.clone());
                                    history.accepted.insert(uid.clone(), candidate);
                                    history.proposals.remove(&uid);
                                    history.revoked.remove(&uid);
                                    Some(script)
                                } else {
                                    history.proposals.insert(uid.clone(), (candidate, script));
                                    let previous = history.scripts.get(&uid).cloned();
                                    reuse_routes = previous.is_some();
                                    invalid = previous.is_none();
                                    push_diag(
                                        &mut diagnostics,
                                        ingress,
                                        if invalid {
                                            "UnrecoverablePlugin"
                                        } else {
                                            "PendingCheckpoint"
                                        },
                                        "waiting for durable plugin checkpoint before publication",
                                    );
                                    previous
                                }
                            }
                            Err(e) => {
                                let pending = e.is::<crate::script::PendingCompilation>();
                                reject_plugin(
                                    &mut history,
                                    &mut diagnostics,
                                    &mut reuse_routes,
                                    &mut invalid,
                                    if pending {
                                        "PendingCompilation"
                                    } else {
                                        "InvalidPlugin"
                                    },
                                    !pending,
                                    format!("plugin rejected: {e:#}"),
                                )
                            }
                        }
                    }
                    Some(Err(err)) => reject_plugin(
                        &mut history,
                        &mut diagnostics,
                        &mut reuse_routes,
                        &mut invalid,
                        "InvalidPlugin",
                        true,
                        format!("plugin rejected: {err:#}"),
                    ),
                    None => {
                        invalid = true;
                        history.scripts.remove(&uid);
                        history.accepted.remove(&uid);
                        history.proposals.remove(&uid);
                        history.revoked.insert(uid.clone());
                        push_diag(
                            &mut diagnostics,
                            ingress,
                            "UnrecoverablePlugin",
                            "plugin withdrawn; route disabled",
                        );
                        push_diag(
                            &mut diagnostics,
                            ingress,
                            "MissingPlugin",
                            "plugin ConfigMap/key missing; routes disabled",
                        );
                        None
                    }
                }
            } else {
                history.scripts.remove(&uid);
                history.accepted.remove(&uid);
                history.proposals.remove(&uid);
                history.revoked.insert(uid.clone());
                None
            };
            let script = script.filter(|_| {
                history
                    .accepted
                    .get(&uid)
                    .is_none_or(|a| !a.reference.is_empty())
            });
            let effective_policy = history
                .accepted
                .get(&uid)
                .map(|a| &a.policy)
                .unwrap_or(&policy_values);
            let (mut settings, backend_options, backend_tls) =
                policy::parse(effective_policy).unwrap_or_default();
            if let Some(accepted) = history.accepted.get(&uid) {
                settings.body_policy = accepted.body_policy;
            }
            if let Some(ext) = &mut settings.traffic.external_rate
                && let Err(error) = ext
                    .validate_kubernetes_namespace(&ns)
                    .and_then(|_| {
                        ext.validate_kubernetes_services(|tns, svc| {
                            backends.service(tns, svc).is_some_and(|s| {
                                s.spec.as_ref().and_then(|sp| sp.type_.as_deref())
                                    == Some("ExternalName")
                            })
                        })
                    })
                    .and_then(|_| ext.normalize_kubernetes_endpoints())
            {
                invalid = true;
                push_diag(
                    &mut diagnostics,
                    ingress,
                    "UnavailablePolicyResource",
                    format!("route disabled: {error:#}"),
                );
            }
            if let Err(error) =
                policy::apply_resources(&mut settings, effective_policy, &resources, &backends, &ns)
            {
                invalid = true;
                push_diag(
                    &mut diagnostics,
                    ingress,
                    "UnavailablePolicyResource",
                    format!("route disabled: {error:#}"),
                );
            }
            if let Some(quota) = quota {
                quota.constrain(&mut settings);
                if history.accepted.get(&uid).is_some_and(|a| {
                    let limit = if a.format.is_wasm() {
                        quota.max_wasm_bytes
                    } else {
                        quota.max_script_bytes
                    };
                    a.source_len() > limit || (!a.reference.is_empty() && !quota.allow_scripts)
                }) {
                    invalid = true;
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "NamespaceQuota",
                        "retained plugin exceeds administrator ceiling",
                    );
                }
            }
            let tenant = quota.map(|q| shared.tenants.tenant(&ns, q));
            if let Err(error) = policy::bind_controller_storage(
                &mut settings,
                options.cache_zone.as_ref(),
                options.upload_temp_dir.as_deref(),
            ) {
                invalid = true;
                push_diag(
                    &mut diagnostics,
                    ingress,
                    "InvalidCachePolicy",
                    error.to_string(),
                );
            }
            settings.identity.trusted = options.identity_policy.trusted.clone();
            settings.identity.header = options.identity_policy.header.clone();
            settings.identity.recursive = options.identity_policy.recursive;
            settings.request_headers = vec![
                ("Host".into(), "$host".into()),
                ("X-Forwarded-For".into(), "$remote_addr".into()),
                ("X-Forwarded-Proto".into(), "$scheme".into()),
                ("X-Real-IP".into(), "$remote_addr".into()),
            ];
            let routing = if reuse_routes {
                history
                    .routes
                    .get(&uid)
                    .cloned()
                    .unwrap_or_else(|| spec.clone())
            } else {
                spec.clone()
            };
            let mut domain_spec = routing.clone();
            domain_spec.tls = spec.tls.clone();
            if let Err(error) = crate::tenancy::domains::claim(
                &ns,
                &domain_spec,
                tenant_policy.and_then(|p| p.domains.as_ref()),
                &mut domain_owners,
            ) {
                push_diag(&mut diagnostics, ingress, "DomainDenied", error.to_string());
                continue;
            }
            let traffic = effective_policy
                .get("rgnix.io/traffic-policy")
                .map(|value| {
                    let policy = crate::rollout::Policy::parse(value)?;
                    let services = policy
                        .services()
                        .map(|service| policy::auth_service(&format!("{service}/")).map(|(s, _)| s))
                        .collect::<Result<Vec<_>>>()?;
                    Ok::<_, anyhow::Error>((policy, services))
                })
                .transpose();
            let (traffic_policy, traffic_services) = match traffic {
                Ok(Some((policy, services))) => (Some(policy), services),
                Ok(None) => (None, Vec::new()),
                Err(error) => {
                    invalid = true;
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "InvalidPolicy",
                        format!("traffic policy rejected: {error:#}"),
                    );
                    (None, Vec::new())
                }
            };
            let has_traffic_mirror = traffic_policy.as_ref().is_some_and(|p| p.has_mirrors());
            let has_script_mirror =
                script.is_some() && settings.script_policy.capabilities.allow_mirror;
            if has_traffic_mirror {
                if quota.is_some_and(|q| !q.allow_mirroring) {
                    invalid = true;
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "NamespaceQuota",
                        "administrator policy forbids mirroring",
                    );
                } else if let Some(mp) = tenant_policy.and_then(|p| p.mirror_policy.as_ref())
                    && let Some(pol) = &traffic_policy
                {
                    for m in pol.all_mirrors() {
                        let target_key = format!("{ns}/{}", m.service);
                        if !mp.allows_target(&target_key) {
                            invalid = true;
                            push_diag(
                                &mut diagnostics,
                                ingress,
                                "PolicyLocked",
                                format!(
                                    "PolicyLocked: traffic mirror target {target_key} is not allowed by platform mirror policy"
                                ),
                            );
                        }
                    }
                }
            }
            if !invalid
                && (has_traffic_mirror || has_script_mirror)
                && let Some(mp) = tenant_policy.and_then(|p| p.mirror_policy.as_ref())
            {
                match mp.apply_to_guard(settings.experiment.mirror_guard.take()) {
                    Ok(g) => settings.experiment.mirror_guard = Some(g),
                    Err(err) => {
                        invalid = true;
                        push_diag(
                            &mut diagnostics,
                            ingress,
                            "PolicyLocked",
                            format!("{err:#}"),
                        );
                    }
                }
            }
            if !invalid {
                match policy::parse_listener_tls_policy(effective_policy) {
                    Ok(Some(tls_policy)) => {
                        if tenant_policy.is_some() {
                            invalid = true;
                            push_diag(
                                &mut diagnostics,
                                ingress,
                                "InvalidTLSPolicy",
                                "tenant Ingress cannot override cluster-wide listener TLS/PQC policy",
                            );
                        } else if let Err(error) = tls_policy.validate(false) {
                            invalid = true;
                            push_diag(
                                &mut diagnostics,
                                ingress,
                                "InvalidTLSPolicy",
                                format!("route disabled: {error:#}"),
                            );
                        } else {
                            match &listener_tls_policy {
                                Some(existing) if existing != &tls_policy => {
                                    invalid = true;
                                    push_diag(
                                        &mut diagnostics,
                                        ingress,
                                        "TLSPolicyConflict",
                                        "conflicting rgnix.io/ssl-pqc or rgnix.io/ssl-groups listener policy owned by an earlier Ingress",
                                    );
                                }
                                None => listener_tls_policy = Some(tls_policy),
                                Some(_) => {}
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(error) => {
                        invalid = true;
                        push_diag(
                            &mut diagnostics,
                            ingress,
                            "InvalidTLSPolicy",
                            format!("route disabled: {error:#}"),
                        );
                    }
                }
            }
            if invalid {
                history.routes.remove(&uid);
            } else {
                history.routes.insert(uid.clone(), routing.clone());
            }
            let mut declared = vec![];
            if let Some(backend) = &routing.default_backend {
                if let Some(service) = &backend.service {
                    declared.push(service.clone())
                } else {
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "UnsupportedBackend",
                        "resource backends are unsupported",
                    );
                }
            }
            for rule in routing.rules.iter().flatten() {
                for path in rule.http.iter().flat_map(|h| &h.paths) {
                    if let Some(service) = &path.backend.service {
                        declared.push(service.clone());
                    }
                }
            }
            declared.extend(traffic_services);
            let mut allowed = BTreeMap::new();
            for service in &declared {
                let alias = backend_alias(service);
                let key = if effective_policy.is_empty() {
                    format!("{ns}/{alias}")
                } else {
                    format!("{ns}/{}/{}", ingress.name_any(), alias)
                };
                let (backend, warning) = resolved.entry(key.clone()).or_insert_with(|| {
                    let (mut backend, warning) = backends.resolve(&ns, service);
                    backend.tls = backend_tls;
                    backend.options = backend_options.clone();
                    if let Some(name) = &settings.upstream.server_name {
                        backend.hostname = name.clone();
                    }
                    backend.ca_pem = settings.upstream.ca_pem.clone();
                    backend.profile = settings.upstream.clone();
                    (Arc::new(backend), warning)
                });
                if let Some(message) = warning {
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "UnavailableBackend",
                        message.clone(),
                    );
                }
                snapshot.backends.insert(key.clone(), backend.clone());
                allowed.insert(alias, key);
            }
            let rollout = if invalid {
                None
            } else {
                traffic_policy.map(|policy| {
                    shared.rollouts.get(
                        &format!("{ns}/{}", ingress.name_any()),
                        &uid,
                        policy,
                        allowed.clone(),
                    )
                })
            };
            if let Some(rollout) = &rollout
                && let Err(error) = rollout.sync_progress(
                    ingress
                        .annotations()
                        .get(release::PROGRESS)
                        .map(String::as_str),
                )
            {
                push_diag(
                    &mut diagnostics,
                    ingress,
                    "InvalidRolloutProgress",
                    error.to_string(),
                );
            }
            if let Some(rollout) = &rollout
                && ingress
                    .annotations()
                    .get("rgnix.io/rolled-back-revision")
                    .is_some_and(|r| r == &rollout.policy.revision)
            {
                rollout.force_rollback();
                push_diag(
                    &mut diagnostics,
                    ingress,
                    "TrafficRolledBack",
                    format!(
                        "traffic revision {} uses its fallback backend",
                        rollout.policy.revision
                    ),
                );
            }
            let mut route_specs = vec![];
            if let Some(backend) = &routing.default_backend {
                route_specs.push((
                    String::new(),
                    PathMatch::IngressDefault,
                    backend.service.as_ref(),
                ));
            }
            for rule in routing.rules.iter().flatten() {
                let host = rule
                    .host
                    .as_deref()
                    .unwrap_or("")
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                for path in rule.http.iter().flat_map(|h| &h.paths) {
                    let value = path.path.clone().unwrap_or_else(|| "/".into());
                    let matcher = match path.path_type.as_str() {
                        "Exact" => PathMatch::Exact(value),
                        "Prefix" | "ImplementationSpecific" => PathMatch::IngressPrefix(
                            value.trim_end_matches('/').to_string()
                                + if value.trim_end_matches('/').is_empty() {
                                    "/"
                                } else {
                                    ""
                                },
                        ),
                        _ => {
                            push_diag(
                                &mut diagnostics,
                                ingress,
                                "UnsupportedPath",
                                format!("unsupported path type {}", path.path_type),
                            );
                            continue;
                        }
                    };
                    route_specs.push((host.clone(), matcher, path.backend.service.as_ref()));
                }
            }
            for (host, matcher, service) in route_specs {
                let action = if invalid {
                    Action::Unavailable
                } else {
                    service
                        .and_then(|s| allowed.get(&backend_alias(s)))
                        .map(|key| Action::Proxy {
                            backend: key.clone(),
                            uri: None,
                        })
                        .unwrap_or(Action::Unavailable)
                };
                let route = Arc::new(Route {
                    metrics: Default::default(),
                    id: format!(
                        "{ns}/{}:{}:{}",
                        ingress.name_any(),
                        host,
                        if matches!(matcher, PathMatch::IngressDefault) {
                            "default"
                        } else {
                            matcher.path()
                        }
                    ),
                    namespace: Some(ns.clone()),
                    tenant: tenant.clone(),
                    rollout: rollout.clone(),
                    matcher: matcher.clone(),
                    action,
                    settings: settings.clone(),
                    script: if invalid { None } else { script.clone() },
                    plugin_config: None,
                    allowed_backends: if invalid {
                        BTreeMap::new()
                    } else {
                        allowed.clone()
                    },
                });
                for listener in &listeners {
                    let key = (listener.address, host.clone());
                    let seen = group_matchers.entry(key.clone()).or_default();
                    if !seen.insert(matcher.identity_key()) {
                        let msg = if matches!(matcher, PathMatch::IngressDefault) {
                            "default backend is owned by an earlier Ingress".into()
                        } else {
                            format!(
                                "route {host}{} is owned by an earlier Ingress",
                                matcher.path()
                            )
                        };
                        push_diag(&mut diagnostics, ingress, "RouteConflict", msg);
                    } else {
                        groups.entry(key).or_default().push(route.clone());
                    }
                }
            }
            for tls in spec.tls.iter().flatten() {
                let mut valid_hosts = Vec::new();
                for name in tls.hosts.iter().flatten() {
                    let normalized = name.trim_end_matches('.').to_ascii_lowercase();
                    if normalized.is_empty() || !crate::gateway::routes::valid_hostname(&normalized)
                    {
                        push_diag(
                            &mut diagnostics,
                            ingress,
                            "InvalidTLS",
                            format!("invalid TLS host {name:?} ignored"),
                        );
                    } else {
                        valid_hosts.push(normalized);
                    }
                }
                let claims: Vec<_> = valid_hosts
                    .into_iter()
                    .flat_map(|normalized| {
                        listeners
                            .iter()
                            .filter(|l| l.tls)
                            .map(move |l| (l.address, normalized.clone()))
                    })
                    .filter(|(listener, name)| {
                        if cert_names.insert((*listener, name.clone())) {
                            true
                        } else {
                            push_diag(
                                &mut diagnostics,
                                ingress,
                                "TLSConflict",
                                format!(
                                    "TLS host {name} is owned by an earlier Ingress declaration"
                                ),
                            );
                            false
                        }
                    })
                    .collect();
                if claims.is_empty() {
                    continue;
                }
                let cert = tls
                    .secret_name
                    .as_ref()
                    .and_then(|secret_name| {
                        secrets_by_key
                            .get(&(Some(ns.clone()), secret_name.clone()))
                            .copied()
                    })
                    .and_then(|s| s.data.as_ref())
                    .and_then(|data| Some((&data.get("tls.crt")?.0, &data.get("tls.key")?.0)))
                    .context("TLS Secret or key missing")
                    .and_then(|(cert, key)| {
                        let certificate = Certificate::parse(cert, key)?;
                        for (_, name) in &claims {
                            certificate.validate_name(name)?;
                        }
                        Ok(certificate)
                    });
                let certificate = if invalid {
                    // Fail closed on TLS when Ingress policy annotations are invalid so
                    // an invalid mTLS configuration cannot silently downgrade to Mode::Off.
                    push_diag(
                        &mut diagnostics,
                        ingress,
                        "InvalidTLS",
                        "TLS host disabled because Ingress policy annotations are invalid",
                    );
                    None
                } else {
                    match cert {
                        Ok(cert) => Some(Arc::new(cert)),
                        Err(e) => {
                            push_diag(
                                &mut diagnostics,
                                ingress,
                                "InvalidTLS",
                                format!("TLS host disabled: {e:#}"),
                            );
                            None
                        }
                    }
                };
                for (listener, name) in claims {
                    snapshot.certificates.push(TlsHost {
                        listener,
                        name,
                        ingress: true,
                        default: false,
                        certificate: certificate.clone(),
                        client_auth: settings.security.mtls.clone(),
                    });
                }
            }
        }
        shared
            .tenants
            .retain(&namespace_counts.keys().cloned().collect());
        shared.rollouts.retain_live();
        history.scripts.retain(|uid, _| uids.contains(uid));
        history.routes.retain(|uid, _| uids.contains(uid));
        history.accepted.retain(|uid, _| uids.contains(uid));
        history.proposals.retain(|uid, _| uids.contains(uid));
        history.revoked.retain(|uid| uids.contains(uid));
        if let Some(policy) = listener_tls_policy {
            for l in snapshot.listeners.iter_mut().filter(|l| l.tls) {
                l.tls_policy = policy.clone();
            }
        }
        snapshot.hosts = groups
            .into_iter()
            .map(|((listener, name), routes)| VirtualHost {
                listener,
                names: vec![name.clone()],
                default: name.is_empty(),
                ingress: true,
                routes,
                rewrites: vec![],
            })
            .collect();
        Ok((snapshot, diagnostics, selected))
    })();
    (result, history)
}

fn backend_alias(service: &IngressServiceBackend) -> String {
    let port = service
        .port
        .as_ref()
        .and_then(|p| p.name.clone().or_else(|| p.number.map(|n| n.to_string())))
        .unwrap_or_default();
    format!("{}:{port}", service.name)
}
pub(crate) fn service_backend(
    service: Option<&Service>,
    slices: &[&EndpointSlice],
    namespace: &str,
    reference: &IngressServiceBackend,
) -> (Backend, Option<String>) {
    let mut endpoints = vec![];
    let mut service_port = reference
        .port
        .as_ref()
        .and_then(|p| p.number)
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| *n > 0);
    let result = (|| -> Result<()> {
        let service = service.context("Service missing")?;
        let spec = service.spec.as_ref().context("Service spec missing")?;
        ensure!(
            spec.type_.as_deref() != Some("ExternalName"),
            "ExternalName Services are unsupported"
        );
        let port_ref = reference.port.as_ref().context("Service port missing")?;
        let matching: Vec<_> = spec
            .ports
            .as_ref()
            .context("Service has no ports")?
            .iter()
            .filter(|p| {
                port_ref.number == Some(p.port)
                    || port_ref
                        .name
                        .as_ref()
                        .is_some_and(|name| p.name.as_ref() == Some(name))
            })
            .collect();
        ensure!(!matching.is_empty(), "Service port not found");
        let port = matching
            .into_iter()
            .find(|p| p.protocol.as_deref().unwrap_or("TCP") == "TCP")
            .context("only TCP Services are supported")?;
        service_port = u16::try_from(port.port).ok().filter(|n| *n > 0);
        let mut unique = BTreeSet::new();
        for slice in slices {
            if !["IPv4", "IPv6"].contains(&slice.address_type.as_str())
                || slice.owner_references().iter().any(|owner| {
                    owner.api_version == "v1"
                        && owner.kind == "Service"
                        && (owner.name != reference.name
                            || service.metadata.uid.as_deref() != Some(owner.uid.as_str()))
                })
            {
                continue;
            }
            for endpoint_port in slice.ports.iter().flatten().filter(|p| {
                p.name.as_deref().unwrap_or("") == port.name.as_deref().unwrap_or("")
                    && p.protocol.as_deref().unwrap_or("TCP") == "TCP"
            }) {
                let Some(number) = endpoint_port
                    .port
                    .and_then(|n| u16::try_from(n).ok())
                    .filter(|n| *n > 0)
                else {
                    continue;
                };
                for endpoint in &slice.endpoints {
                    if endpoint
                        .conditions
                        .as_ref()
                        .is_some_and(|c| c.ready == Some(false) || c.terminating == Some(true))
                    {
                        continue;
                    }
                    for address in &endpoint.addresses {
                        if let Ok(ip) = address.parse::<std::net::IpAddr>() {
                            unique.insert(std::net::SocketAddr::new(ip, number));
                        }
                    }
                }
            }
        }
        endpoints = unique
            .into_iter()
            .map(|address| Endpoint { address, weight: 1 })
            .collect();
        Ok(())
    })();
    let hostname = format!("{}.{namespace}.svc", reference.name);
    let host_header = match service_port {
        Some(port) => format!("{hostname}:{port}"),
        None => hostname.clone(),
    };
    (
        Backend::new(endpoints, false, hostname, host_header),
        result
            .err()
            .map(|e| format!("{}: {e:#}", backend_alias(reference))),
    )
}

#[cfg(test)]
mod security_tests {
    use super::*;
    use serde_json::json;

    fn test_ingress_resources(ns: &str, annotations: serde_json::Value) -> Resources {
        let class: IngressClass = serde_json::from_value(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "IngressClass",
            "metadata": {"name": "rgnix"},
            "spec": {"controller": CONTROLLER}
        }))
        .unwrap();
        let ing: Ingress = serde_json::from_value(json!({
            "apiVersion": "networking.k8s.io/v1",
            "kind": "Ingress",
            "metadata": {"name": "web", "namespace": ns, "uid": "ing-1", "annotations": annotations},
            "spec": {
                "ingressClassName": "rgnix",
                "rules": [{
                    "host": "web.example.test",
                    "http": {
                        "paths": [{
                            "path": "/",
                            "pathType": "Prefix",
                            "backend": {"service": {"name": "app", "port": {"number": 80}}}
                        }]
                    }
                }]
            }
        }))
        .unwrap();
        let svc: Service = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "app", "namespace": ns, "uid": "svc-1"},
            "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
        }))
        .unwrap();
        let shadow_svc: Service = serde_json::from_value(json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "shadow", "namespace": ns, "uid": "svc-2"},
            "spec": {"ports": [{"port": 80, "targetPort": 8080}]}
        }))
        .unwrap();
        let slice: EndpointSlice = serde_json::from_value(json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {"name": "app-1", "namespace": ns, "labels": {"kubernetes.io/service-name": "app"}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["10.0.0.10"], "conditions": {"ready": true}}],
            "ports": [{"port": 8080, "protocol": "TCP"}]
        }))
        .unwrap();
        let shadow_slice: EndpointSlice = serde_json::from_value(json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {"name": "shadow-1", "namespace": ns, "labels": {"kubernetes.io/service-name": "shadow"}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["10.0.0.11"], "conditions": {"ready": true}}],
            "ports": [{"port": 8080, "protocol": "TCP"}]
        }))
        .unwrap();
        Resources {
            ingresses: vec![Arc::new(ing)],
            classes: vec![Arc::new(class)],
            services: vec![Arc::new(svc), Arc::new(shadow_svc)],
            slices: vec![Arc::new(slice), Arc::new(shadow_slice)],
            secrets: vec![],
            maps: vec![],
        }
    }

    #[test]
    fn ingress_forbids_plural_mirrors_when_allow_mirroring_false() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener::for_test(
            "127.0.0.1:18080",
            false,
        )]));
        let mut tp = crate::tenancy::Policy::default();
        tp.namespaces.insert(
            "app".into(),
            crate::tenancy::Quota {
                allow_mirroring: false,
                ..Default::default()
            },
        );
        shared
            .controls
            .active
            .store(Arc::new(crate::controls::State {
                credentials: Default::default(),
                tenant_policy: Some(tp),
                digest: "no-mirror".into(),
                metrics: Default::default(),
            }));
        let res = test_ingress_resources(
            "app",
            json!({
                "rgnix.io/traffic-policy": r#"{"revision":"v1","backends":[{"service":"app:80","weight":100}],"mirrors":[{"service":"shadow:80","percent":50,"max_body_bytes":4096,"timeout_ms":500}]}"#
            }),
        );
        let (_, diags) = preview_build_for_test(&shared, &Options::for_test(), res).unwrap();
        assert!(
            diags
                .iter()
                .any(|(r, m)| *r == "NamespaceQuota" && m.contains("mirroring")),
            "plural mirrors must be rejected when allow_mirroring=false: {diags:?}"
        );
    }

    #[test]
    fn ingress_external_rate_limit_enforces_same_namespace_and_strict_dns_without_tenant_policy() {
        let shared = Shared::for_test(RuntimeSnapshot::empty(vec![Listener::for_test(
            "127.0.0.1:18080",
            false,
        )]));
        // Cross-namespace target rejected even when tenant_policy is None.
        let cross_res = test_ingress_resources(
            "app",
            json!({"rgnix.io/external-rate-limit": "http://rls.other.svc:8081 domain=api"}),
        );
        let (_, diags_cross) =
            preview_build_for_test(&shared, &Options::for_test(), cross_res).unwrap();
        assert!(
            !diags_cross.is_empty(),
            "cross-namespace external-rate-limit must be rejected on Ingress"
        );

        // External spoofed DNS target rejected.
        let ext_res = test_ingress_resources(
            "app",
            json!({"rgnix.io/external-rate-limit": "http://evil.app.svc.attacker.com:8081 domain=api"}),
        );
        let (_, diags_ext) =
            preview_build_for_test(&shared, &Options::for_test(), ext_res).unwrap();
        assert!(
            !diags_ext.is_empty(),
            "spoofed external DNS external-rate-limit must be rejected on Ingress"
        );

        // Same-namespace K8s Service DNS accepted.
        let ok_res = test_ingress_resources(
            "app",
            json!({"rgnix.io/external-rate-limit": "http://rls.app.svc.cluster.local:8081 domain=api"}),
        );
        let (_, diags_ok) = preview_build_for_test(&shared, &Options::for_test(), ok_res).unwrap();
        assert!(
            diags_ok.is_empty(),
            "same-namespace K8s Service DNS must be accepted: {diags_ok:?}"
        );
    }
}
