use super::{Diagnostic, Options};
use crate::telemetry::Telemetry;
use anyhow::Result;
use futures::{StreamExt, stream};
use k8s_openapi::{
    api::{
        core::v1::{Event, EventSource, ObjectReference, Service},
        networking::v1::{Ingress, IngressLoadBalancerIngress, IngressPortStatus},
    },
    apimachinery::pkg::apis::meta::v1::{ObjectMeta, Time},
    chrono::Utc,
};
use kube::{
    Api, Client, ResourceExt,
    api::{Patch, PatchParams, PostParams},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

pub(super) type Report = (Vec<Diagnostic>, Vec<Arc<Ingress>>);

pub(super) async fn run(
    client: Client,
    options: Options,
    mut changed: tokio::sync::watch::Receiver<Report>,
    telemetry: Arc<Telemetry>,
    mut shutdown: crate::runtime::ShutdownWatch,
) {
    let reporter = Reporter::new(client, options, telemetry.clone());
    let mut published_events = BTreeSet::new();
    let mut ticker = tokio::time::interval(super::k8s::lease_renew_interval());
    loop {
        tokio::select! {
            _=shutdown.changed()=>break,
            result=changed.changed()=>if result.is_err(){break;},
            _=ticker.tick()=>{},
        }
        let (diagnostics, ingresses) = changed.borrow_and_update().clone();
        let timeout = super::k8s::k8s_api_timeout();
        let (events, status) = tokio::select! {
            _ = shutdown.changed() => break,
            result = async {
                tokio::join!(
                    tokio::time::timeout(
                        timeout,
                        reporter.events(diagnostics, &mut published_events),
                    ),
                    reporter.update_status(&ingresses),
                )
            } => result,
        };
        if let Err(e) = events {
            telemetry.report_errors.inc();
            log::warn!("Ingress Event reporting timed out: {e}");
        }
        if let Err(error) = status {
            telemetry.report_errors.inc();
            log::warn!("Ingress status reporting: {error:#}");
        }
    }
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct EventKey {
    namespace: String,
    name: String,
    uid: Option<String>,
    reason: &'static str,
    message: String,
}

pub(super) struct Reporter {
    client: Client,
    options: Options,
    telemetry: Arc<Telemetry>,
}
impl Reporter {
    pub(super) fn new(client: Client, options: Options, telemetry: Arc<Telemetry>) -> Self {
        Self {
            client,
            options,
            telemetry,
        }
    }
    async fn events(&self, diagnostics: Vec<Diagnostic>, published: &mut BTreeSet<EventKey>) {
        let mut active = BTreeMap::new();
        for d in diagnostics {
            let key = EventKey {
                namespace: d.ingress.namespace().unwrap_or_default(),
                name: d.ingress.name_any(),
                uid: d.ingress.uid(),
                reason: d.reason,
                message: d.message.clone(),
            };
            active.insert(key, d);
        }
        published.retain(|key| active.contains_key(key));
        for (key, d) in active {
            if !published.contains(&key) {
                let namespace = &key.namespace;
                log::warn!(
                    "Ingress {namespace}/{}:{}: {}",
                    key.name,
                    d.reason,
                    d.message
                );
                let now = Time(Utc::now());
                let event = Event {
                    metadata: ObjectMeta {
                        generate_name: Some("rgnix-".into()),
                        namespace: Some(namespace.clone()),
                        ..Default::default()
                    },
                    involved_object: ObjectReference {
                        api_version: Some("networking.k8s.io/v1".into()),
                        kind: Some("Ingress".into()),
                        namespace: Some(namespace.clone()),
                        name: Some(d.ingress.name_any()),
                        uid: d.ingress.uid(),
                        ..Default::default()
                    },
                    message: Some(d.message.chars().take(1000).collect()),
                    reason: Some(d.reason.into()),
                    type_: Some("Warning".into()),
                    source: Some(EventSource {
                        component: Some("rgnix".into()),
                        host: Some(self.options.identity.clone()),
                    }),
                    first_timestamp: Some(now.clone()),
                    last_timestamp: Some(now),
                    count: Some(1),
                    ..Default::default()
                };
                match Api::<Event>::namespaced(self.client.clone(), namespace)
                    .create(&PostParams::default(), &event)
                    .await
                {
                    Ok(_) => {
                        // Retain each acknowledgement even if a later write times out.
                        published.insert(key);
                    }
                    Err(e) => {
                        self.telemetry.report_errors.inc();
                        log::warn!("publish Event: {e}");
                    }
                }
            }
        }
    }
    pub(super) async fn leader(&self, timeout: Duration) -> Result<bool> {
        let name = format!("{}-leader", self.options.class);
        super::k8s::claim_lease(
            &self.client,
            &self.options.publish_namespace,
            &name,
            &self.options.identity,
            &self.telemetry,
            timeout,
        )
        .await
    }
    async fn update_status(&self, ingresses: &[Arc<Ingress>]) -> Result<()> {
        let timeout = super::k8s::k8s_api_timeout();
        if !self.leader(timeout).await? {
            return Ok(());
        }
        let services =
            Api::<Service>::namespaced(self.client.clone(), &self.options.publish_namespace);
        let service =
            tokio::time::timeout(timeout, services.get(&self.options.publish_service)).await??;
        // Service may supply ipMode, which the API server drops from Ingress
        // status. Compare and publish the same Ingress representation.
        let desired: Vec<_> = service
            .status
            .and_then(|s| s.load_balancer)
            .and_then(|lb| lb.ingress)
            .unwrap_or_default()
            .into_iter()
            .map(|address| IngressLoadBalancerIngress {
                ip: address.ip,
                hostname: address.hostname,
                ports: address.ports.filter(|p| !p.is_empty()).map(|ports| {
                    ports
                        .into_iter()
                        .map(|p| IngressPortStatus {
                            port: p.port,
                            protocol: p.protocol,
                            error: p.error,
                        })
                        .collect()
                }),
            })
            .collect();
        let updates: Vec<_> = ingresses
            .iter()
            .map(|ingress| {
                let desired = &desired;
                async move {
                    let result =
                        tokio::time::timeout(timeout, self.update_ingress(ingress, desired)).await;
                    if !matches!(result, Ok(Ok(()))) {
                        self.telemetry.report_errors.inc();
                        log::warn!(
                            "Ingress status {}/{}: {result:?}",
                            ingress.namespace().unwrap_or_default(),
                            ingress.name_any()
                        );
                    }
                }
            })
            .collect();
        let mut updates = stream::iter(updates).buffer_unordered(super::k8s::status_concurrency());
        let period = super::k8s::lease_renew_interval();
        let mut renew = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        loop {
            tokio::select! {
                // A large batch must keep renewing its Lease; losing it cancels pending writes.
                _ = renew.tick() => {
                    if !self.leader(timeout).await? {
                        return Ok(());
                    }
                },
                result = updates.next() => if result.is_none() { break; },
            }
        }
        Ok(())
    }

    async fn update_ingress(
        &self,
        ingress: &Ingress,
        desired: &[IngressLoadBalancerIngress],
    ) -> Result<()> {
        let namespace = ingress.namespace().unwrap_or_default();
        let api = Api::<Ingress>::namespaced(self.client.clone(), &namespace);
        let Some(current) = api.get_opt(&ingress.name_any()).await? else {
            return Ok(());
        };
        if current.uid() != ingress.uid()
            || current
                .spec
                .as_ref()
                .and_then(|s| s.ingress_class_name.as_ref())
                != ingress
                    .spec
                    .as_ref()
                    .and_then(|s| s.ingress_class_name.as_ref())
        {
            return Ok(());
        }
        let published = current
            .status
            .as_ref()
            .and_then(|s| s.load_balancer.as_ref())
            .and_then(|lb| lb.ingress.as_deref())
            .unwrap_or_default();
        if published == desired {
            return Ok(());
        }
        // Merge-patch needs an explicit null to withdraw a previously published address.
        let patch = serde_json::json!({
            "metadata": {"resourceVersion": current.resource_version()},
            "status": {"loadBalancer": {"ingress": (!desired.is_empty()).then_some(desired)}}
        });
        match api
            .patch_status(
                &ingress.name_any(),
                &PatchParams::default(),
                &Patch::Merge(&patch),
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(kube::Error::Api(e)) if e.code == 409 || e.code == 404 => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}
