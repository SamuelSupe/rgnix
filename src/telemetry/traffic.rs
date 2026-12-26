use anyhow::Result;
use prometheus::Registry;

crate::telemetry::define_metrics! {
    pub struct Traffic(r, workers) {
        metrics {
            pub hyper_connections: gauge("rgnix_hyper_connections", "Accepted Hyper connections including handshakes and tunnels"),
            pub hyper_pending: gauge("rgnix_hyper_pending_connections", "Connections waiting for handshake or initial request headers"),
            pub hyper_admission_rejected: counter_vec("rgnix_hyper_admission_rejections_total", "Rejected connection admission by bounded policy reason", &["reason"]),
            pub hyper_accept_errors: counter_vec("rgnix_hyper_accept_errors_total", "Listener accept failures by recovery class", &["reason"]),
            pub hyper_rejected: counter("rgnix_hyper_connection_rejections_total", "Hyper connections rejected by the process connection budget"),
            pub hyper_handshake_errors: counter("rgnix_hyper_tls_handshake_errors_total", "Failed downstream TLS handshakes"),
            pub request_bytes: sharded_counter("rgnix_request_body_bytes_total", "Downstream body bytes read, accounted when a request finishes"),
            pub response_bytes: sharded_counter("rgnix_response_body_bytes_total", "Downstream body bytes sent, accounted when a request finishes"),
            pub failures: counter_vec("rgnix_request_failures_total", "Requests ending with a proxy error, including failures after response headers", &["source", "reason"]),
            pub upstream_connect: sharded_histogram_vec("rgnix_upstream_connect_seconds", "Successful upstream connection acquisition, including TLS or pool reuse", &["backend", "reused"]),
            pub upstream_headers: sharded_histogram_vec("rgnix_upstream_header_seconds", "Time from upstream selection to response headers, including request upload", &["backend"]),
            pub upstream_duration: sharded_histogram_vec("rgnix_upstream_request_seconds", "Time from upstream selection to request completion", &["backend"]),
            pub inspection: histogram_vec("rgnix_body_inspection_seconds", "Request body inspection duration and outcome", &["mode", "result"]),
            pub inspection_bytes: counter_vec("rgnix_body_inspected_bytes_total", "Bytes exposed to successful request body inspection", &["mode"]),
        }
    }
}

impl Traffic {
    pub fn with_workers(registry: &Registry, workers: usize) -> Result<Self> {
        Self::register_metrics(registry, workers)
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
