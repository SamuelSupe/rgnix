use super::*;
use bytes::{Bytes, BytesMut};

pub(crate) struct MirrorRequest {
    route: Arc<Route>,
    snapshot: Arc<RuntimeSnapshot>,
    telemetry: Arc<crate::telemetry::Telemetry>,
    backend: String,
    timeout: std::time::Duration,
    preserve_host: bool,
    header: RequestHeader,
    body: BytesMut,
    limit: usize,
    trace: Option<crate::otlp::trace::ClientSpan>,
    _global: tokio::sync::OwnedSemaphorePermit,
    _tenant: Option<crate::tenancy::Permit>,
}
impl Proxy {
    pub(super) fn prepare_mirror_headers(
        &self,
        header: &RequestHeader,
        ctx: &mut Context,
        upgraded: bool,
        empty: bool,
    ) {
        let Some(route) = &ctx.route else {
            return;
        };
        let (backend, numerator, denominator, limit, timeout, preserve_host) = if let Some(policy) =
            route
                .settings
                .gateway
                .as_ref()
                .and_then(|p| p.mirror.as_ref())
        {
            let Some(backend) = &policy.backend else {
                return;
            };
            (
                backend.clone(),
                policy.numerator,
                policy.denominator,
                64 * 1024,
                std::time::Duration::from_millis(500),
                true,
            )
        } else if let Some(rollout) = &route.rollout {
            let Some(policy) = &rollout.policy.mirror else {
                return;
            };
            let Some(backend) = rollout.backends.get(&policy.service) else {
                return;
            };
            (
                backend.clone(),
                policy.percent,
                100,
                policy.max_body_bytes,
                std::time::Duration::from_millis(policy.timeout_ms),
                false,
            )
        } else {
            return;
        };
        use rand::Rng;
        if rand::thread_rng().gen_range(0..denominator) >= numerator {
            return;
        }
        let skip = upgraded
            || header.headers.contains_key("upgrade")
            || header.headers.contains_key("x-rgnix-mirror")
            || ctx
                .request
                .headers
                .get("content-type")
                .is_some_and(|v| crate::headers::has_grpc_prefix(v.as_bytes()))
            || header
                .headers
                .get("content-length")
                .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
                .is_some_and(|n| n > limit);
        let global = self.shared.mirrors.clone().try_acquire_owned();
        let tenant = route
            .tenant
            .as_ref()
            .map(|t| t.acquire(crate::tenancy::Resource::Mirror))
            .transpose();
        if skip || global.is_err() || tenant.is_err() {
            if !skip
                && let Some(namespace) = &route.tenant
                && tenant.is_err()
            {
                self.shared
                    .telemetry
                    .namespace_rejected(&namespace.name, "mirror");
            }
            self.shared
                .telemetry
                .mirror_results
                .with_label_values(&["skipped"])
                .inc();
            return;
        }
        ctx.mirror = Some(Box::new(MirrorRequest {
            route: route.clone(),
            snapshot: ctx.snapshot.as_ref().unwrap().clone(),
            telemetry: self.shared.telemetry.clone(),
            backend: backend.clone(),
            timeout,
            preserve_host,
            header: header.clone(),
            body: BytesMut::new(),
            limit,
            trace: ctx
                .trace
                .as_ref()
                .map(|t| t.client(ctx.request.method.as_str(), &backend, "mirror")),
            _global: global.unwrap(),
            _tenant: tenant.unwrap(),
        }));
        if empty {
            self.send_mirror(ctx);
        }
    }
    fn send_mirror(&self, ctx: &mut Context) {
        if let Some(mirror) = ctx.mirror.take() {
            mirror.send();
        }
    }
}

pub(super) fn feed(mirror: &mut Option<Box<MirrorRequest>>, body: Option<&Bytes>, end: bool) {
    let Some(active) = mirror else {
        return;
    };
    if let Some(bytes) = body {
        if active.body.len() + bytes.len() > active.limit {
            active
                .telemetry
                .mirror_results
                .with_label_values(&["skipped"])
                .inc();
            *mirror = None;
            return;
        }
        active.body.extend_from_slice(bytes);
    }
    if end && let Some(mirror) = mirror.take() {
        mirror.send();
    }
}
impl MirrorRequest {
    fn send(self: Box<Self>) {
        let route = self.route.clone();
        let snapshot = self.snapshot.clone();
        let telemetry = self.telemetry.clone();
        let mut mirror = self;
        tokio::spawn(async move {
            let result = async {
                let backend = snapshot
                    .backends
                    .get(&mirror.backend)
                    .ok_or_else(|| anyhow::anyhow!("mirror backend withdrawn"))?;
                let transport = if route.settings.gateway.is_some() {
                    &backend.profile
                } else {
                    &route.settings.upstream
                };
                let lease = backend
                    .select("")
                    .ok_or_else(|| anyhow::anyhow!("mirror unavailable"))?;
                let uri = mirror
                    .header
                    .uri
                    .path_and_query()
                    .map_or("/", |p| p.as_str());
                let mut builder = transport
                    .client_builder_for(backend.tls)?
                    .timeout(mirror.timeout)
                    .pool_max_idle_per_host(0);
                let url = if backend.tls {
                    let name = transport
                        .server_name
                        .as_deref()
                        .unwrap_or(&backend.hostname);
                    let host = match name.parse::<std::net::IpAddr>() {
                        Ok(ip) => {
                            anyhow::ensure!(
                                ip == lease.address.ip(),
                                "mirror TLS server_name IP mismatches target endpoint"
                            );
                            match ip {
                                std::net::IpAddr::V6(v6) => format!("[{v6}]"),
                                std::net::IpAddr::V4(v4) => v4.to_string(),
                            }
                        }
                        Err(_) => {
                            crate::upstream::validate_server_name(name)?;
                            builder = builder.resolve(name, lease.address);
                            name.to_owned()
                        }
                    };
                    let formatted = format!("https://{host}:{}{uri}", lease.address.port());
                    let parsed = url::Url::parse(&formatted)?;
                    anyhow::ensure!(
                        parsed.username().is_empty() && parsed.password().is_none(),
                        "mirror URL must not contain userinfo"
                    );
                    formatted
                } else {
                    // Plain HTTP dials the selected endpoint SocketAddr directly, never
                    // interpolating untrusted `server_name` into the URL authority.
                    format!("http://{}{uri}", lease.address)
                };
                if transport.protocol == crate::upstream::Protocol::Http2 {
                    builder = builder.http2_prior_knowledge();
                }
                let client = builder.build()?;
                let mut headers = mirror.header.headers.clone();
                let host_header = match (mirror.preserve_host, headers.get("host")) {
                    (true, Some(host)) => host.clone(),
                    _ => http::HeaderValue::from_str(&backend.host_header)?,
                };
                for name in [
                    "host",
                    "content-length",
                    "transfer-encoding",
                    "connection",
                    "upgrade",
                    "expect",
                    "trailer",
                    "te",
                ] {
                    headers.remove(name);
                }
                if let Some(span) = &mirror.trace {
                    span.inject(&mut headers);
                }
                let mut req = client
                    .request(mirror.header.method.clone(), url)
                    .headers(headers)
                    .header("x-rgnix-mirror", "true");
                // Avoid emitting a conflicting Host header alongside :authority on HTTP/2.
                if transport.protocol != crate::upstream::Protocol::Http2 {
                    req = req.header("Host", host_header);
                }
                if !mirror.body.is_empty() {
                    req = req.body(mirror.body.to_vec());
                }
                let response = req.send().await?;
                if let Some(span) = &mut mirror.trace {
                    span.status = Some(response.status().as_u16());
                }
                anyhow::Ok(())
            }
            .await;
            if let (Some(span), Some(exporter)) = (&mirror.trace, &telemetry.traces) {
                span.export(exporter, result.is_err().then_some("mirror_request"), None);
            }
            telemetry
                .mirror_results
                .with_label_values(&[if result.is_ok() { "sent" } else { "error" }])
                .inc();
            drop(mirror);
        });
    }
}
