#[cfg(feature = "otlp")]
mod config;
#[cfg(feature = "otlp")]
mod exporter;
pub(crate) mod propagation;
#[cfg(feature = "otlp")]
mod record;
pub mod trace;

#[cfg(feature = "otlp")]
pub use config::Options;
#[cfg(feature = "otlp")]
pub use exporter::Exporter;
#[cfg(all(test, feature = "otlp"))]
pub(crate) use exporter::{batch_export_budget, retry_backoff_with_jitter};
#[cfg(feature = "otlp")]
pub use record::AccessRecord;

#[cfg(not(feature = "otlp"))]
mod stub {
    use anyhow::{Result, bail};
    use prometheus::Registry;
    use std::time::Duration;

    #[derive(Clone, clap::Args)]
    pub struct Options {
        /// Export access logs to this complete OTLP/HTTP protobuf URL (requires `--features otlp`).
        #[arg(long, env = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", hide_env_values = true)]
        pub otlp_logs_endpoint: Option<String>,
        /// Export proxy spans to this complete OTLP/HTTP protobuf URL (requires `--features otlp`).
        #[arg(
            long,
            env = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
            hide_env_values = true
        )]
        pub otlp_traces_endpoint: Option<String>,
        #[arg(long, env = "RGNIX_TRACE_SAMPLE_RATIO", default_value_t = 0.1)]
        pub trace_sample_ratio: f64,
    }

    pub struct AccessRecord<'a> {
        pub method: &'a str,
        pub path: &'a str,
        pub host: &'a str,
        pub client: &'a str,
        pub protocol_version: &'a str,
        pub tls: bool,
        pub status: u16,
        pub response_bytes: usize,
        pub duration: Duration,
        pub route: &'a str,
        pub backend: Option<&'a str>,
        pub upstream: Option<std::net::SocketAddr>,
        pub config_hash: &'a str,
        pub config_version: u64,
        pub error_source: Option<&'a str>,
        pub trace: Option<&'a super::trace::Trace>,
        pub experiment_attrs: &'a [(String, String)],
    }

    pub struct Exporter;

    impl Exporter {
        pub fn start(options: Options, _registry: &Registry) -> Result<Option<Self>> {
            if options
                .otlp_logs_endpoint
                .as_deref()
                .is_some_and(|v| !v.is_empty())
            {
                bail!("OTLP logs export requires building rgnix with `--features otlp`");
            }
            Ok(None)
        }
        pub fn start_traces(options: Options, _registry: &Registry) -> Result<Option<Self>> {
            if options
                .otlp_traces_endpoint
                .as_deref()
                .is_some_and(|v| !v.is_empty())
            {
                bail!("OTLP trace export requires building rgnix with `--features otlp`");
            }
            Ok(None)
        }
        pub fn access(&self, _record: AccessRecord<'_>) {}
        pub fn shutdown(&self) {}
    }
}
#[cfg(not(feature = "otlp"))]
pub use stub::{AccessRecord, Exporter, Options};
