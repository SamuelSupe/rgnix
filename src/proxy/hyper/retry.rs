use super::{
    Listener,
    body::{RequestBody, RequestGuard},
    prepared::PreparedTarget,
    request::{FailurePhase, upstream_error},
    upload::Replay,
};
use crate::proxy::error;
use hyper::{Request, Response, body::Incoming};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};

#[inline]
pub(super) fn status_condition(status: u16, buf: &mut [u8; 8]) -> &str {
    let s = status.min(999);
    buf[5] = b'0' + (s / 100) as u8;
    buf[6] = b'0' + ((s / 10) % 10) as u8;
    buf[7] = b'0' + (s % 10) as u8;
    std::str::from_utf8(buf).unwrap()
}

pub(super) async fn send(
    request: Request<RequestBody>,
    replay: &Replay,
    target: &PreparedTarget,
    listener: &Listener,
    guard: &mut RequestGuard,
    informational: Arc<AtomicBool>,
) -> crate::error::Result<Response<Incoming>> {
    let route = guard.ctx.route.as_ref().unwrap().clone();
    let policy = &route.settings.proxy_request;
    let deadline = guard.response_deadline();
    let first = guard.ctx.upstream_started.unwrap();
    let retry_until = (!policy.timeout.is_zero())
        .then(|| first.checked_add(policy.timeout))
        .flatten();
    let gateway_retry = route
        .settings
        .gateway
        .as_ref()
        .is_some_and(|p| p.native_retry);
    let maximum = if gateway_retry {
        policy.tries
    } else {
        let distinct_endpoints = target.backend.backend.endpoint_count().min(1024);
        if policy.tries == 0 {
            distinct_endpoints
        } else {
            distinct_endpoints.min(policy.tries)
        }
    };
    let upgrade = request.method() == http::Method::CONNECT
        || request.headers().contains_key(http::header::UPGRADE);
    let may_retry = !upgrade
        && policy.retries()
        && maximum > 1
        && replay.can_retry()
        && !informational.load(Ordering::Relaxed);
    if !may_retry {
        // Fast path: send the request directly without cloning HeaderMap/Extensions/URI.
        let future = if upgrade {
            target.websocket_client(listener.worker)
        } else {
            target.client(listener.worker)
        }
        .request(request);
        let result = match deadline {
            Some(at) => tokio::time::timeout_at(at.into(), future)
                .await
                .map_err(|_| error(504, "backend request deadline exceeded"))?,
            None => future.await,
        };
        match result {
            Ok(response) => {
                guard.ctx.upstream_attempt_failed =
                    !gateway_retry && policy.failed_status(response.status().as_u16());
                return Ok(response);
            }
            Err(failure) => {
                if let Some(error) = guard.counts.upstream_request_error() {
                    return Err(error);
                }
                guard.ctx.upstream_attempt_failed = true;
                return Err(upstream_error(
                    &failure,
                    if failure.is_connect() {
                        FailurePhase::Connect
                    } else {
                        FailurePhase::Request
                    },
                ));
            }
        }
    }
    let non_idempotent = !matches!(
        request.method().as_str(),
        "GET" | "HEAD" | "OPTIONS" | "PUT" | "DELETE" | "TRACE"
    );
    let (parts, body) = request.into_parts();
    let template = Request::from_parts(parts, ());
    let mut next_body = Some(body);
    let mut attempted = vec![guard.ctx.upstream_address.unwrap()];
    let mut first_attempt = true;
    loop {
        let mut request = Request::new(next_body.take().unwrap());
        *request.method_mut() = template.method().clone();
        *request.uri_mut() = template.uri().clone();
        *request.version_mut() = template.version();
        *request.headers_mut() = template.headers().clone();
        *request.extensions_mut() = template.extensions().clone();
        if !first_attempt {
            let address = guard.ctx.upstream_address.unwrap();
            *request.uri_mut() = http::Uri::builder()
                .scheme(template.uri().scheme().cloned().unwrap())
                .authority(
                    target
                        .backend
                        .authority(address)
                        .map_err(|_| error(500, "invalid retry authority"))?,
                )
                .path_and_query(template.uri().path_and_query().cloned().unwrap())
                .build()
                .map_err(|_| error(500, "invalid retry URI"))?;
        }
        first_attempt = false;
        let future = target.client(listener.worker).request(request);
        let result = match deadline {
            Some(at) => tokio::time::timeout_at(at.into(), future)
                .await
                .map_err(|_| error(504, "backend request deadline exceeded"))?,
            None => future.await,
        };
        let mut status_buf = *b"http_000";
        let (condition, sent, failed) = match &result {
            Ok(response) => {
                let code = response.status().as_u16();
                let condition = status_condition(code, &mut status_buf);
                // Gateway retry codes select responses to replay without sidelining a reachable peer.
                let failed = !gateway_retry && policy.failed_status(code);
                (condition, true, failed)
            }
            Err(failure) => {
                if let Some(error) = guard.counts.upstream_request_error() {
                    return Err(error);
                }
                let mapped = upstream_error(
                    failure,
                    if failure.is_connect() {
                        FailurePhase::Connect
                    } else {
                        FailurePhase::Request
                    },
                );
                let timeout = matches!(
                    mapped.etype(),
                    crate::error::ErrorType::ConnectTimedout
                        | crate::error::ErrorType::Custom("UpstreamTimedout")
                );
                let mut source: Option<&(dyn std::error::Error + 'static)> = Some(failure);
                let mut invalid = false;
                while let Some(error) = source {
                    invalid |= error
                        .downcast_ref::<hyper::Error>()
                        .is_some_and(hyper::Error::is_parse);
                    source = error.source();
                }
                (
                    if timeout {
                        "timeout"
                    } else if invalid {
                        "invalid_header"
                    } else {
                        "error"
                    },
                    !failure.is_connect(),
                    true,
                )
            }
        };
        guard.ctx.upstream_attempt_failed = failed;
        let now = Instant::now();
        let next_attempt_at = now.checked_add(policy.backoff);
        let eligible = policy.retries()
            && policy.next.contains(condition)
            && (!non_idempotent || !sent || policy.next.contains("non_idempotent"))
            && !informational.load(Ordering::Relaxed)
            && attempted.len() < maximum
            && retry_until.is_none_or(|at| next_attempt_at.is_some_and(|next| next < at))
            && deadline.is_none_or(|at| next_attempt_at.is_some_and(|next| next < at));
        if eligible {
            // Atomically transfer the lease to another eligible endpoint (preserving
            // max_inflight=1 and keeping the existing lease live if no peer is ready).
            let previous_address = guard.ctx.upstream_address.unwrap();
            let previous_started = guard.ctx.upstream_attempt_started;
            let chosen = replay.retry(|| {
                let chosen = guard
                    .proxy
                    .select_endpoint_excluding(&mut guard.ctx, &attempted);
                // Only native Gateway status retries may reuse a previously tried peer.
                if chosen.is_err() && gateway_retry && result.is_ok() {
                    guard.proxy.select_endpoint(&mut guard.ctx).ok()
                } else {
                    chosen.ok()
                }
            });
            if let Some((backend, body)) = chosen {
                if backend.record_result(
                    previous_address,
                    failed,
                    listener.shared.upstream_max_fails,
                    listener.shared.upstream_fail_timeout,
                ) {
                    listener.shared.telemetry.upstream_ejections.inc();
                }
                if let Some(at) = previous_started
                    && let Some(backend_name) = guard.ctx.backend.as_deref()
                {
                    let elapsed = at.elapsed();
                    match target
                        .backend
                        .metrics(&listener.shared.telemetry, backend_name)
                    {
                        Some(metrics) => metrics
                            .duration
                            .observe_duration_at(listener.worker, elapsed),
                        None => {
                            let label = listener.shared.telemetry.label("backend", backend_name);
                            listener
                                .shared
                                .telemetry
                                .traffic
                                .upstream_duration
                                .observe_with_label_values(&[label], elapsed.as_secs_f64());
                        }
                    }
                }
                if result.is_err() {
                    listener.shared.telemetry.upstream_errors.inc();
                }
                drop(result);
                guard.ctx.upstream_attempt_failed = false;
                if !policy.backoff.is_zero() {
                    tokio::time::sleep(policy.backoff).await;
                    let after = Instant::now();
                    if deadline.is_some_and(|at| after >= at) {
                        guard.ctx.upstream_lease = None;
                        guard.ctx.upstream_address = None;
                        guard.ctx.upstream_attempt_started = None;
                        return Err(error(504, "backend request deadline exceeded"));
                    }
                    if retry_until.is_some_and(|at| after >= at) {
                        guard.ctx.upstream_lease = None;
                        guard.ctx.upstream_address = None;
                        guard.ctx.upstream_attempt_started = None;
                        return Err(error(504, "upstream retry window exceeded"));
                    }
                }
                attempted.push(guard.ctx.upstream_address.unwrap());
                guard.ctx.upstream_attempt_started = Some(Instant::now());
                next_body = Some(body);
                continue;
            }
        }
        return result.map_err(|failure| {
            upstream_error(
                &failure,
                if failure.is_connect() {
                    FailurePhase::Connect
                } else {
                    FailurePhase::Request
                },
            )
        });
    }
}
