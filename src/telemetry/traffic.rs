use anyhow::Result;
use prometheus::{HistogramVec, IntCounter, IntCounterVec, Registry};

pub struct Traffic {
    pub hyper_connections: prometheus::IntGauge,
    pub hyper_pending: prometheus::IntGauge,
    pub hyper_admission_rejected: IntCounterVec,
    pub hyper_accept_errors: IntCounterVec,
    pub hyper_rejected: IntCounter,
    pub hyper_handshake_errors: IntCounter,
    pub request_bytes: super::sharded::Counter,
    pub response_bytes: super::sharded::Counter,
    pub failures: IntCounterVec,
    pub upstream_connect: super::sharded::HistogramVec,
    pub upstream_headers: super::sharded::HistogramVec,
    pub upstream_duration: super::sharded::HistogramVec,
    pub inspection: HistogramVec,
    pub inspection_bytes: IntCounterVec,
}

impl Traffic {
    pub fn with_workers(registry: &Registry, workers: usize) -> Result<Self> {
        use prometheus::*;
        let reg_counter = |name, help| -> Result<super::sharded::Counter> {
            let c = super::sharded::Counter::new(name, help, workers)?;
            registry.register(Box::new(c.clone()))?;
            Ok(c)
        };
        let reg_hist = |name, help, labels: &[&str]| -> Result<super::sharded::HistogramVec> {
            let h =
                super::sharded::HistogramVec::new(HistogramOpts::new(name, help), labels, workers)?;
            registry.register(Box::new(h.clone()))?;
            Ok(h)
        };
        Ok(Self {
            hyper_connections: register_int_gauge_with_registry!(
                "rgnix_hyper_connections",
                "Accepted Hyper connections including handshakes and tunnels",
                registry
            )?,
            hyper_pending: register_int_gauge_with_registry!(
                "rgnix_hyper_pending_connections",
                "Connections waiting for handshake or initial request headers",
                registry
            )?,
            hyper_admission_rejected: register_int_counter_vec_with_registry!(
                "rgnix_hyper_admission_rejections_total",
                "Rejected connection admission by bounded policy reason",
                &["reason"],
                registry
            )?,
            hyper_accept_errors: register_int_counter_vec_with_registry!(
                "rgnix_hyper_accept_errors_total",
                "Listener accept failures by recovery class",
                &["reason"],
                registry
            )?,
            hyper_rejected: register_int_counter_with_registry!(
                "rgnix_hyper_connection_rejections_total",
                "Hyper connections rejected by the process connection budget",
                registry
            )?,
            hyper_handshake_errors: register_int_counter_with_registry!(
                "rgnix_hyper_tls_handshake_errors_total",
                "Failed downstream TLS handshakes",
                registry
            )?,
            request_bytes: reg_counter(
                "rgnix_request_body_bytes_total",
                "Downstream body bytes read, accounted when a request finishes",
            )?,
            response_bytes: reg_counter(
                "rgnix_response_body_bytes_total",
                "Downstream body bytes sent, accounted when a request finishes",
            )?,
            failures: register_int_counter_vec_with_registry!(
                "rgnix_request_failures_total",
                "Requests ending with a proxy error, including failures after response headers",
                &["source", "reason"],
                registry
            )?,
            upstream_connect: reg_hist(
                "rgnix_upstream_connect_seconds",
                "Successful upstream connection acquisition, including TLS or pool reuse",
                &["backend", "reused"],
            )?,
            upstream_headers: reg_hist(
                "rgnix_upstream_header_seconds",
                "Time from upstream selection to response headers, including request upload",
                &["backend"],
            )?,
            upstream_duration: reg_hist(
                "rgnix_upstream_request_seconds",
                "Time from upstream selection to request completion",
                &["backend"],
            )?,
            inspection: register_histogram_vec_with_registry!(
                "rgnix_body_inspection_seconds",
                "Request body inspection duration and outcome",
                &["mode", "result"],
                registry
            )?,
            inspection_bytes: register_int_counter_vec_with_registry!(
                "rgnix_body_inspected_bytes_total",
                "Bytes exposed to successful request body inspection",
                &["mode"],
                registry
            )?,
        })
    }

    pub fn failure(&self, error: &crate::error::Error) {
        use crate::error::ErrorSource;
        let source = match error.esource() {
            ErrorSource::Upstream => "upstream",
            ErrorSource::Downstream => "downstream",
            _ => "internal",
        };
        self.failures
            .with_label_values(&[source, error_reason(error)])
            .inc();
    }
}

pub(crate) fn error_reason(error: &crate::error::Error) -> &'static str {
    use crate::error::ErrorType;
    match error.etype() {
        ErrorType::ConnectTimedout => "connect_timeout",
        ErrorType::TLSHandshakeTimedout => "tls_timeout",
        ErrorType::ReadTimedout => "read_timeout",
        ErrorType::Custom("UpstreamTimedout") => "upstream_timeout",
        ErrorType::WriteTimedout => "write_timeout",
        ErrorType::ReadError => "read",
        ErrorType::WriteError => "write",
        ErrorType::ConnectionClosed => "closed",
        ErrorType::HTTPStatus(408) => "request_timeout",
        ErrorType::HTTPStatus(413) => "body_limit",
        ErrorType::HTTPStatus(_) => "http_status",
        _ => "other",
    }
}
