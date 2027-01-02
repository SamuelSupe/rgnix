mod config;
pub(crate) mod propagation;
mod record;
pub mod trace;
pub use config::Options;
pub use record::AccessRecord;

use anyhow::{Context, Result};
use arc_swap::ArcSwapOption;
use bytes::Bytes;
use opentelemetry_proto::tonic::{
    collector::{
        logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse},
        trace::v1::ExportTraceServiceRequest,
    },
    common::v1::InstrumentationScope,
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs},
    trace::v1::{ResourceSpans, ScopeSpans, Span},
};
use prometheus::Registry;
use prost::Message;
use std::{
    sync::{Arc, Mutex},
    thread::JoinHandle,
    time::{Duration, SystemTime},
};
use tokio::sync::{mpsc, oneshot};

const DEFAULT_MAX_RECORD_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_BATCH_BYTES: usize = 1024 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024;

fn max_record_bytes() -> usize {
    static VAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_OTLP_MAX_RECORD_BYTES",
            DEFAULT_MAX_RECORD_BYTES,
            4 * 1024,
            1024 * 1024,
        )
    })
}

fn max_batch_bytes() -> usize {
    static VAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_OTLP_MAX_BATCH_BYTES",
            DEFAULT_MAX_BATCH_BYTES,
            64 * 1024,
            16 * 1024 * 1024,
        )
    })
}

fn max_response_bytes() -> usize {
    static VAL: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped(
            "RGNIX_OTLP_MAX_RESPONSE_BYTES",
            DEFAULT_MAX_RESPONSE_BYTES,
            4 * 1024,
            4 * 1024 * 1024,
        )
    })
}

fn shutdown_timeout() -> Duration {
    static VAL: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    Duration::from_secs(*VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_OTLP_SHUTDOWN_TIMEOUT_SECS", 5u64, 1, 120)
    }))
}

fn max_retries() -> u32 {
    static VAL: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| crate::runtime::env_parse_clamped("RGNIX_OTLP_MAX_RETRIES", 2u32, 0, 10))
}

fn retry_base_ms() -> u64 {
    static VAL: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *VAL.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_OTLP_RETRY_BASE_MS", 200u64, 10, 10_000)
    })
}

crate::telemetry::define_metrics! {
    #[derive(Clone)]
    struct Metrics(r, _w, name: &str) {
        metrics {
            exported: counter(&format!("rgnix_otlp_{name}_exported_total"), "Records accepted by the OTLP receiver"),
            dropped: counter_vec(&format!("rgnix_otlp_{name}_dropped_total"), "Records lost before or during OTLP export", &["reason"]),
            errors: counter(&format!("rgnix_otlp_{name}_export_errors_total"), "Failed OTLP attempts and export deadlines"),
            retries: counter(&format!("rgnix_otlp_{name}_retries_total"), "OTLP export retries"),
            partial: counter(&format!("rgnix_otlp_{name}_partial_success_total"), "OTLP responses with partial success or warnings"),
            pending: gauge(&format!("rgnix_otlp_{name}_pending"), "OTLP records queued or being exported"),
        }
    }
}
impl Metrics {
    fn register(registry: &Registry, signal: config::Signal) -> Result<Self> {
        Self::register_metrics(registry, 1, signal.name())
    }
    fn drop_records(&self, count: usize, reason: &str) {
        self.dropped
            .with_label_values(&[reason])
            .inc_by(count as u64);
    }
}

enum Record {
    Log(LogRecord),
    Span(Span),
}
impl Record {
    fn encoded_len(&self) -> usize {
        match self {
            Self::Log(record) => record.encoded_len(),
            Self::Span(record) => record.encoded_len(),
        }
    }
}
pub struct Exporter {
    sender: ArcSwapOption<mpsc::Sender<(Record, usize)>>,
    metrics: Metrics,
    worker: Mutex<Option<(oneshot::Sender<()>, JoinHandle<()>)>>,
}
impl Exporter {
    pub fn start(options: Options, registry: &Registry) -> Result<Option<Self>> {
        Self::start_signal(options, registry, config::Signal::Logs, "rgnix.access")
    }
    pub fn start_traces(options: Options, registry: &Registry) -> Result<Option<Self>> {
        Self::start_signal(options, registry, config::Signal::Traces, "rgnix.proxy")
    }
    pub(crate) fn start_network(options: Options, registry: &Registry) -> Result<Option<Self>> {
        Self::start_signal(options, registry, config::Signal::Logs, "rgnix.xdp")
    }
    pub(crate) fn network_log(&self, record: LogRecord) {
        self.record(Record::Log(record));
    }
    fn start_signal(
        options: Options,
        registry: &Registry,
        signal: config::Signal,
        scope: &'static str,
    ) -> Result<Option<Self>> {
        let Some(config) = options.configure(signal)? else {
            return Ok(None);
        };
        let metrics = Metrics::register(registry, signal)?;
        let (sender, receiver) = mpsc::channel(config.capacity);
        let (stop, stopping) = oneshot::channel();
        let worker_metrics = metrics.clone();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let signal_name = signal.name();
        let worker = std::thread::Builder::new()
            .name(format!("otlp-{signal_name}"))
            .spawn(move || {
                runtime.block_on(async {
                    let work = run(config, receiver, &worker_metrics, scope);
                    tokio::pin!(work);
                    tokio::select! {
                        _ = &mut work => {},
                        _ = stopping => {
                            if tokio::time::timeout(shutdown_timeout(), &mut work).await.is_err() {
                                let remaining = worker_metrics.pending.get().max(0) as usize;
                                worker_metrics.drop_records(remaining, "shutdown");
                                worker_metrics.pending.set(0);
                                log::warn!(
                                    "OTLP {signal_name} shutdown deadline: discarded {remaining} records"
                                );
                            }
                        }
                    }
                });
                // DNS resolution may use Tokio's blocking pool; it must not extend process shutdown.
                runtime.shutdown_timeout(Duration::from_millis(100));
            })
            .with_context(|| format!("cannot start OTLP {signal_name} worker"))?;
        Ok(Some(Self {
            sender: ArcSwapOption::from(Some(Arc::new(sender))),
            metrics,
            worker: Mutex::new(Some((stop, worker))),
        }))
    }

    pub fn access(&self, record: AccessRecord<'_>) {
        self.record(Record::Log(record.into_log()));
    }
    pub fn raw_log(&self, record: LogRecord) {
        self.record(Record::Log(record));
    }
    pub fn span(&self, span: Span) {
        self.record(Record::Span(span));
    }
    fn record(&self, record: Record) {
        let encoded_len = record.encoded_len();
        if encoded_len > max_record_bytes() {
            self.metrics.drop_records(1, "record_too_large");
            return;
        }
        if let Some(sender) = self.sender.load().as_ref() {
            self.metrics.pending.inc();
            if let Err(err) = sender.try_send((record, encoded_len)) {
                self.metrics.pending.dec();
                let reason = match err {
                    mpsc::error::TrySendError::Full(_) => "queue_full",
                    mpsc::error::TrySendError::Closed(_) => "shutdown",
                };
                self.metrics.drop_records(1, reason);
            }
        } else {
            self.metrics.drop_records(1, "shutdown");
        }
    }

    /// Called after the runtime finishes draining requests, with a five-second export deadline.
    pub fn shutdown(&self) {
        self.sender.store(None);
        if let Some((stop, worker)) = self.worker.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = stop.send(());
            if worker.join().is_err() {
                log::error!("OTLP access log worker panicked");
            }
        }
    }
}
impl Drop for Exporter {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub(crate) fn retry_backoff_cap(per_attempt: Duration) -> Duration {
    (per_attempt / 4).max(Duration::from_millis(25))
}

pub(crate) fn retry_backoff_with_jitter(
    attempt: u32,
    per_attempt: Duration,
    jitter_ms: u8,
) -> Duration {
    let shift = attempt.min(16);
    let factor = 1u64.checked_shl(shift).unwrap_or(u64::MAX);
    let raw = Duration::from_millis(
        retry_base_ms()
            .saturating_mul(factor)
            .saturating_add(u64::from(jitter_ms)),
    );
    raw.min(retry_backoff_cap(per_attempt))
}

pub(crate) fn batch_export_budget(per_attempt: Duration) -> Duration {
    let retries = max_retries();
    let mut exact_slack = Duration::from_millis(50);
    for attempt in 0..retries {
        exact_slack =
            exact_slack.saturating_add(retry_backoff_with_jitter(attempt, per_attempt, u8::MAX));
    }
    let backoff_slack = if per_attempt >= Duration::from_secs(1) {
        Duration::from_millis(1500).max(exact_slack)
    } else {
        exact_slack
    };
    per_attempt
        .saturating_mul(retries.saturating_add(1))
        .saturating_add(backoff_slack)
}

fn retry_backoff(attempt: u32, per_attempt: Duration) -> Duration {
    retry_backoff_with_jitter(attempt, per_attempt, rand::random::<u8>())
}

async fn run(
    config: config::Config,
    mut receiver: mpsc::Receiver<(Record, usize)>,
    metrics: &Metrics,
    scope_name: &'static str,
) {
    let mut next_allowed_export: Option<tokio::time::Instant> = None;
    while let Some((first, mut size)) = receiver.recv().await {
        let mut records = Vec::with_capacity(config.batch_size.min(64));
        records.push(first);
        let deadline = tokio::time::Instant::now() + config.interval;
        let batch_budget = max_batch_bytes()
            .saturating_sub(max_record_bytes())
            .saturating_sub(65536)
            .max(16 * 1024);
        // Leave space for a maximum-sized record, Resource and Scope protobuf envelopes.
        while records.len() < config.batch_size && size < batch_budget {
            match tokio::time::timeout_at(deadline, receiver.recv()).await {
                Ok(Some((record, len))) => {
                    size += len;
                    records.push(record);
                }
                _ => break,
            }
        }
        let count = records.len();
        let scope = Some(InstrumentationScope {
            name: scope_name.into(),
            version: env!("CARGO_PKG_VERSION").into(),
            ..Default::default()
        });
        let payload = Bytes::from(match config.signal {
            config::Signal::Logs => ExportLogsServiceRequest {
                resource_logs: vec![ResourceLogs {
                    resource: Some(config.resource.clone()),
                    scope_logs: vec![ScopeLogs {
                        scope,
                        log_records: records
                            .into_iter()
                            .filter_map(|r| {
                                if let Record::Log(r) = r {
                                    Some(r)
                                } else {
                                    None
                                }
                            })
                            .collect(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec(),
            config::Signal::Traces => ExportTraceServiceRequest {
                resource_spans: vec![ResourceSpans {
                    resource: Some(config.resource.clone()),
                    scope_spans: vec![ScopeSpans {
                        scope,
                        spans: records
                            .into_iter()
                            .filter_map(|r| {
                                if let Record::Span(r) = r {
                                    Some(r)
                                } else {
                                    None
                                }
                            })
                            .collect(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec(),
        });
        if let Some(until) = next_allowed_export {
            if tokio::time::Instant::now() < until {
                tokio::time::sleep_until(until).await;
            }
            next_allowed_export = None;
        }
        let result = export(&config, payload, count, metrics, &mut next_allowed_export).await;
        match result {
            Some(rejected) => {
                metrics.exported.inc_by((count - rejected) as u64);
                if rejected != 0 {
                    metrics.drop_records(rejected, "remote_rejected");
                }
            }
            None => {
                metrics.drop_records(count, "export_failed");
            }
        }
        metrics.pending.sub(count as i64);
    }
}

enum Attempt {
    Accepted { rejected: usize, partial: bool },
    Retry(Option<Duration>),
    Failed,
}

async fn export(
    config: &config::Config,
    payload: Bytes,
    count: usize,
    metrics: &Metrics,
    next_allowed_export: &mut Option<tokio::time::Instant>,
) -> Option<usize> {
    if let Some(until) = *next_allowed_export {
        if tokio::time::Instant::now() < until {
            tokio::time::sleep_until(until).await;
        }
        *next_allowed_export = None;
    }
    let retries = max_retries();
    let batch_deadline = tokio::time::Instant::now() + batch_export_budget(config.timeout);
    for attempt in 0..=retries {
        let now = tokio::time::Instant::now();
        let remaining = batch_deadline.saturating_duration_since(now);
        if remaining.is_zero() {
            metrics.errors.inc();
            return None;
        }
        let attempt_timeout = config.timeout.min(remaining);
        let result = match tokio::time::timeout(
            attempt_timeout,
            send(config, payload.clone(), count, attempt_timeout),
        )
        .await
        {
            Ok(attempt_result) => attempt_result,
            Err(_) => Attempt::Retry(None),
        };
        match result {
            Attempt::Accepted { rejected, partial } => {
                if partial {
                    metrics.partial.inc();
                }
                return Some(rejected);
            }
            Attempt::Retry(retry_after) => {
                metrics.errors.inc();
                let now = tokio::time::Instant::now();
                if let Some(delay) = retry_after {
                    let until = now + delay;
                    *next_allowed_export =
                        Some(next_allowed_export.map_or(until, |prev| prev.max(until)));
                }
                if attempt >= retries {
                    return None;
                }
                let backoff = retry_after.unwrap_or_else(|| retry_backoff(attempt, config.timeout));
                let enforced_delay = next_allowed_export
                    .map(|u| u.saturating_duration_since(now))
                    .unwrap_or(Duration::ZERO)
                    .max(backoff);
                let remaining = batch_deadline.saturating_duration_since(now);
                if enforced_delay >= remaining {
                    return None;
                }
                tokio::time::sleep(enforced_delay).await;
                if next_allowed_export.is_some_and(|u| tokio::time::Instant::now() >= u) {
                    *next_allowed_export = None;
                }
                metrics.retries.inc();
            }
            Attempt::Failed => {
                metrics.errors.inc();
                return None;
            }
        }
    }
    None
}

fn is_accepted_otlp_content_type(content_type: Option<&str>) -> bool {
    match content_type {
        Some(ct) => {
            ct.eq_ignore_ascii_case("application/x-protobuf")
                || ct.eq_ignore_ascii_case("application/protobuf")
        }
        None => true,
    }
}

async fn send(
    config: &config::Config,
    payload: Bytes,
    count: usize,
    attempt_timeout: Duration,
) -> Attempt {
    let response = config
        .client
        .post(config.endpoint.clone())
        .timeout(attempt_timeout)
        .header("Content-Type", "application/x-protobuf")
        .header("Accept", "application/x-protobuf")
        .body(payload)
        .send()
        .await;
    let mut response = match response {
        Ok(response) => response,
        // Never log client errors: they may contain endpoint query credentials.
        Err(_) => return Attempt::Retry(None),
    };
    if matches!(response.status().as_u16(), 429 | 502 | 503 | 504) {
        let delay = response
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| {
                let v = v.trim();
                v.parse::<u64>()
                    .ok()
                    .map(|secs| Duration::from_secs(secs.min(3600)))
                    .or_else(|| {
                        httpdate::parse_http_date(v).ok().map(|t| {
                            t.duration_since(SystemTime::now())
                                .unwrap_or_default()
                                .min(Duration::from_secs(3600))
                        })
                    })
            });
        return Attempt::Retry(delay);
    }
    let status = response.status().as_u16();
    let content_type = response
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or("").trim().to_owned());
    let max_resp = max_response_bytes();
    if !matches!(status, 200 | 202 | 204)
        || !is_accepted_otlp_content_type(content_type.as_deref())
        || response
            .content_length()
            .is_some_and(|len| len > max_resp as u64)
    {
        return Attempt::Failed;
    }
    let mut body = Vec::new();
    if status != 204 {
        loop {
            match response.chunk().await {
                Ok(Some(chunk)) if body.len() + chunk.len() <= max_resp => {
                    body.extend_from_slice(&chunk)
                }
                Ok(None) => break,
                Ok(Some(_)) => return Attempt::Failed,
                Err(_) => return Attempt::Retry(None),
            }
        }
    }
    if content_type.is_none() && !body.is_empty() {
        return Attempt::Failed;
    }
    if body.is_empty() {
        return Attempt::Accepted {
            rejected: 0,
            partial: false,
        };
    }
    // OTLP logs and traces share the partial-success wire shape: field 1 is
    // rejected records/spans, field 2 is an optional error message.
    match ExportLogsServiceResponse::decode(body.as_slice()) {
        Ok(response) => {
            let partial = response.partial_success.is_some();
            let rejected = response
                .partial_success
                .map_or(0, |p| p.rejected_log_records);
            if rejected < 0 || rejected as u64 > count as u64 {
                return Attempt::Failed;
            }
            Attempt::Accepted {
                rejected: rejected as usize,
                partial,
            }
        }
        Err(_) => Attempt::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn start_mock_otlp_server(
        responses: Vec<(Duration, String)>,
    ) -> (
        crate::http_client::Url,
        Arc<AtomicUsize>,
        Arc<Mutex<Vec<std::time::Instant>>>,
        tokio::task::JoinHandle<()>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let timestamps = Arc::new(Mutex::new(Vec::new()));
        let hits_bg = hits.clone();
        let ts_bg = timestamps.clone();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let idx = hits_bg.fetch_add(1, Ordering::SeqCst);
                ts_bg.lock().unwrap().push(std::time::Instant::now());
                let (delay, reply) = responses
                    .get(idx)
                    .or_else(|| responses.last())
                    .cloned()
                    .unwrap_or((
                        Duration::ZERO,
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".into(),
                    ));
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    if !delay.is_zero() {
                        tokio::time::sleep(delay).await;
                    }
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (
            crate::http_client::Url::parse(&format!("http://{addr}/v1/logs")).unwrap(),
            hits,
            timestamps,
            handle,
        )
    }

    fn test_config(endpoint: crate::http_client::Url, timeout: Duration) -> config::Config {
        crate::tls_policy::init_crypto_provider();
        config::Config {
            signal: config::Signal::Logs,
            endpoint,
            client: crate::http_client::Client::builder()
                .no_proxy()
                .connect_timeout(timeout)
                .timeout(timeout)
                .build()
                .unwrap(),
            resource: Default::default(),
            capacity: 32,
            batch_size: 1,
            interval: Duration::from_millis(10),
            timeout,
        }
    }

    #[tokio::test]
    async fn otlp_retries_succeed_after_initial_attempt_timeout_and_enforces_retry_after_backoff() {
        // 1. Attempt 0 stalls beyond per-attempt timeout (150ms), attempt 1 returns 200 OK.
        let (url, hits, _, server) = start_mock_otlp_server(vec![
            (
                Duration::from_millis(500),
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
            (
                Duration::ZERO,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
        ])
        .await;
        let registry = Registry::new();
        let metrics = Metrics::register(&registry, config::Signal::Logs).unwrap();
        let cfg = test_config(url, Duration::from_millis(150));
        let mut next_allowed = None;
        let res = export(
            &cfg,
            Bytes::from_static(b""),
            1,
            &metrics,
            &mut next_allowed,
        )
        .await;
        assert_eq!(
            res,
            Some(0),
            "attempt 1 must run and succeed after attempt 0 times out"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(metrics.retries.get(), 1);
        server.abort();

        // 2. 429 with Retry-After: 1 exceeds 150ms batch budget -> batch 1 drops immediately,
        //    AND next_allowed_export delays batch 2 at the worker level before hitting collector.
        let (url, hits, timestamps, server) = start_mock_otlp_server(vec![
            (
                Duration::ZERO,
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
            (
                Duration::ZERO,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
        ])
        .await;
        let registry = Registry::new();
        let metrics = Metrics::register(&registry, config::Signal::Logs).unwrap();
        let cfg = test_config(url, Duration::from_millis(150));
        let (tx, rx) = mpsc::channel(8);
        let worker_metrics = metrics.clone();
        let worker = tokio::spawn(async move {
            run(cfg, rx, &worker_metrics, "rgnix.test").await;
        });
        tx.send((Record::Log(LogRecord::default()), 1))
            .await
            .unwrap();
        tx.send((Record::Log(LogRecord::default()), 1))
            .await
            .unwrap();
        drop(tx);
        worker.await.unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        let ts = timestamps.lock().unwrap();
        assert_eq!(ts.len(), 2);
        assert!(
            ts[1].duration_since(ts[0]) >= Duration::from_millis(850),
            "worker-level Retry-After backoff was not enforced: gap={:?}",
            ts[1].duration_since(ts[0])
        );
        assert_eq!(metrics.exported.get(), 1);
        server.abort();
    }

    #[tokio::test]
    async fn otlp_accepts_200_202_204_and_case_insensitive_protobuf_or_empty_body() {
        let cases = [
            (
                "HTTP/1.1 200 OK\r\nContent-Type: Application/X-Protobuf; charset=utf-8\r\nContent-Length: 0\r\n\r\n",
                true,
            ),
            (
                "HTTP/1.1 202 Accepted\r\nContent-Type: application/protobuf\r\nContent-Length: 0\r\n\r\n",
                true,
            ),
            ("HTTP/1.1 204 No Content\r\n\r\n", true),
            ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true),
            (
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\n\r\n",
                false,
            ),
            ("HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nblah", false),
        ];
        for (reply, expect_ok) in cases {
            let (url, _, _, server) =
                start_mock_otlp_server(vec![(Duration::ZERO, reply.into())]).await;
            let cfg = test_config(url, Duration::from_secs(2));
            let res = send(&cfg, Bytes::new(), 1, Duration::from_secs(2)).await;
            assert_eq!(
                matches!(res, Attempt::Accepted { .. }),
                expect_ok,
                "unexpected outcome for response: {reply:?}"
            );
            server.abort();
        }
    }

    #[tokio::test]
    async fn prop_otlp_subsecond_timeout_never_starves_attempt_2_and_enforces_retry_after() {
        // Z3 counterexample regression: per_attempt = 60ms (< 1s) where BOTH attempts 0 and 1
        // stall beyond per_attempt -> attempt 2 MUST still execute with full timeout and succeed!
        let (url, hits, _, server) = start_mock_otlp_server(vec![
            (
                Duration::from_millis(250),
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
            (
                Duration::from_millis(250),
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
            (
                Duration::ZERO,
                "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                    .into(),
            ),
        ])
        .await;
        let registry = Registry::new();
        let metrics = Metrics::register(&registry, config::Signal::Logs).unwrap();
        let cfg = test_config(url, Duration::from_millis(60));
        let mut next_allowed = None;
        let res = export(
            &cfg,
            Bytes::from_static(b""),
            1,
            &metrics,
            &mut next_allowed,
        )
        .await;
        assert_eq!(
            res,
            Some(0),
            "attempt 2 must not be starved under sub-second per_attempt timeout (60ms)"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 3);
        assert_eq!(metrics.retries.get(), 2);
        server.abort();

        // Direct export() entry MUST also strictly obey a pre-existing next_allowed_export deadline!
        let (url2, hits2, ts2, server2) = start_mock_otlp_server(vec![(
            Duration::ZERO,
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-protobuf\r\nContent-Length: 0\r\n\r\n"
                .into(),
        )])
        .await;
        let registry2 = Registry::new();
        let metrics2 = Metrics::register(&registry2, config::Signal::Logs).unwrap();
        let cfg2 = test_config(url2, Duration::from_millis(200));
        let t0 = std::time::Instant::now();
        let mut preset_next = Some(tokio::time::Instant::now() + Duration::from_millis(120));
        let res2 = export(
            &cfg2,
            Bytes::from_static(b""),
            1,
            &metrics2,
            &mut preset_next,
        )
        .await;
        assert_eq!(res2, Some(0));
        assert_eq!(hits2.load(Ordering::SeqCst), 1);
        assert!(preset_next.is_none());
        let received_at = ts2.lock().unwrap()[0];
        assert!(
            received_at.duration_since(t0) >= Duration::from_millis(100),
            "export() sent before next_allowed_export: elapsed={:?}",
            received_at.duration_since(t0)
        );
        server2.abort();
    }
}
