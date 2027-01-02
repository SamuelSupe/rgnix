use crate::http_client::{
    Client, Url,
    header::{HeaderMap, HeaderName, HeaderValue},
};
use anyhow::{Context, Result, ensure};
use opentelemetry_proto::tonic::resource::v1::Resource;
use std::{collections::BTreeMap, env, time::Duration};

#[derive(Clone, clap::Args)]
pub struct Options {
    /// Export access logs to this complete OTLP/HTTP protobuf URL (including /v1/logs).
    #[arg(long, env = "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", hide_env_values = true)]
    pub otlp_logs_endpoint: Option<String>,
    /// Export proxy spans to this complete OTLP/HTTP protobuf URL (including /v1/traces).
    #[arg(
        long,
        env = "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT",
        hide_env_values = true
    )]
    pub otlp_traces_endpoint: Option<String>,
    #[arg(long, env = "RGNIX_TRACE_SAMPLE_RATIO", default_value_t = 0.1)]
    pub trace_sample_ratio: f64,
}

#[derive(Clone, Copy)]
pub(super) enum Signal {
    Logs,
    Traces,
}
impl Signal {
    pub fn name(self) -> &'static str {
        match self {
            Self::Logs => "logs",
            Self::Traces => "traces",
        }
    }
}
pub(super) struct Config {
    pub signal: Signal,
    pub endpoint: Url,
    pub client: Client,
    pub resource: Resource,
    pub capacity: usize,
    pub batch_size: usize,
    pub interval: Duration,
    pub timeout: Duration,
}

impl Options {
    pub(super) fn configure(self, signal: Signal) -> Result<Option<Config>> {
        let name = signal.name();
        let upper = name.to_ascii_uppercase();
        let signal_variable = |suffix: &str| -> Result<Option<String>> {
            variable(&format!("OTEL_EXPORTER_OTLP_{upper}_{suffix}"))?.map_or_else(
                || variable(&format!("OTEL_EXPORTER_OTLP_{suffix}")),
                |v| Ok(Some(v)),
            )
        };
        let exporter = format!("OTEL_{upper}_EXPORTER");
        let batch_prefix = if matches!(signal, Signal::Logs) {
            "OTEL_BLRP"
        } else {
            "OTEL_BSP"
        };
        let sdk_disabled = variable("OTEL_SDK_DISABLED")?;
        let exporter_val = variable(&exporter)?;
        if is_sdk_disabled(sdk_disabled.as_deref(), exporter_val.as_deref()) {
            return Ok(None);
        }
        let explicit = match signal {
            Signal::Logs => self.otlp_logs_endpoint,
            Signal::Traces => self.otlp_traces_endpoint,
        };
        if matches!(signal, Signal::Traces)
            && explicit.is_none()
            && !is_otlp_exporter(exporter_val.as_deref())
        {
            return Ok(None);
        }
        let endpoint = if let Some(endpoint) = explicit.filter(|v| !v.is_empty()) {
            endpoint_url(&endpoint)?
        } else if let Some(base) = variable("OTEL_EXPORTER_OTLP_ENDPOINT")? {
            let mut url = endpoint_url(&base)?;
            url.set_path(&format!("{}/v1/{name}", url.path().trim_end_matches('/')));
            url
        } else {
            return Ok(None);
        };
        ensure!(
            exporter_val
                .as_deref()
                .is_none_or(|v| v.trim().eq_ignore_ascii_case("otlp")),
            "{exporter} must be otlp or none"
        );
        validate_protocol(
            variable(&format!("OTEL_EXPORTER_OTLP_{upper}_PROTOCOL"))?.as_deref(),
            variable("OTEL_EXPORTER_OTLP_PROTOCOL")?.as_deref(),
            name,
        )?;
        let timeout = Duration::from_millis(number_clamped(
            signal_variable("TIMEOUT")?,
            &format!("OTEL_EXPORTER_OTLP_{upper}_TIMEOUT"),
            5000,
            1,
            300_000,
        )? as u64);
        let mut headers = HeaderMap::new();
        for (name, value) in pairs(signal_variable("HEADERS")?, "OTLP headers", 8192, 64, false)? {
            let name =
                HeaderName::from_bytes(name.as_bytes()).context("invalid OTLP header name")?;
            ensure!(
                !matches!(
                    name.as_str(),
                    "host"
                        | "content-type"
                        | "content-length"
                        | "transfer-encoding"
                        | "connection"
                        | "content-encoding"
                        | "accept-encoding"
                ),
                "OTLP headers must not override HTTP framing or encoding"
            );
            let mut value = HeaderValue::from_str(&value).context("invalid OTLP header value")?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        crate::tls_policy::init_crypto_provider();
        let mut builder = Client::builder()
            .default_headers(headers)
            .redirect(crate::http_client::redirect::Policy::none())
            .connect_timeout(timeout)
            .timeout(timeout)
            .user_agent(concat!("rgnix/", env!("CARGO_PKG_VERSION")));
        if !proxy_env_configured() {
            builder = builder.no_proxy();
        }
        if let Some(path) = signal_variable("CERTIFICATE")? {
            let mut file =
                std::fs::File::open(path).context("cannot open OTLP CA certificate file")?;
            use std::io::Read;
            let mut pem = Vec::new();
            (&mut file).take(1024 * 1024 + 1).read_to_end(&mut pem)?;
            ensure!(pem.len() <= 1024 * 1024, "OTLP CA file exceeds 1 MiB");
            let certificates = crate::http_client::Certificate::from_pem_bundle(&pem)
                .context("invalid OTLP CA certificate bundle")?;
            ensure!(
                !certificates.is_empty(),
                "OTLP CA bundle has no certificates"
            );
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let mut resource = pairs(
            variable("OTEL_RESOURCE_ATTRIBUTES")?,
            "OTEL_RESOURCE_ATTRIBUTES",
            1024,
            128,
            true,
        )?;
        resource
            .entry("service.name".into())
            .or_insert_with(|| "rgnix".into());
        resource
            .entry("service.version".into())
            .or_insert_with(|| env!("CARGO_PKG_VERSION").into());
        if let Some(name) = variable("OTEL_SERVICE_NAME")? {
            ensure!(name.len() <= 1024, "OTEL_SERVICE_NAME exceeds 1024 bytes");
            resource.insert("service.name".into(), name);
        }
        let capacity = number_clamped(
            variable(&format!("{batch_prefix}_MAX_QUEUE_SIZE"))?,
            &format!("{batch_prefix}_MAX_QUEUE_SIZE"),
            2048,
            1,
            65536,
        )?;
        let batch_size = number_clamped(
            variable(&format!("{batch_prefix}_MAX_EXPORT_BATCH_SIZE"))?,
            &format!("{batch_prefix}_MAX_EXPORT_BATCH_SIZE"),
            256,
            1,
            4096,
        )?;
        ensure!(
            batch_size <= capacity,
            "OTLP batch size must not exceed queue size"
        );
        let interval = Duration::from_millis(number_clamped(
            variable(&format!("{batch_prefix}_SCHEDULE_DELAY"))?,
            &format!("{batch_prefix}_SCHEDULE_DELAY"),
            1000,
            1,
            300_000,
        )? as u64);
        Ok(Some(Config {
            signal,
            endpoint,
            client: builder
                .build()
                .context("cannot initialize OTLP HTTPS client")?,
            resource: Resource {
                attributes: resource
                    .into_iter()
                    .map(|(k, v)| super::record::string_attribute(&k, &v))
                    .collect(),
                ..Default::default()
            },
            capacity,
            batch_size,
            interval,
            timeout,
        }))
    }
}

fn endpoint_url(value: &str) -> Result<Url> {
    let url = Url::parse(value).map_err(|_| anyhow::anyhow!("invalid OTLP endpoint URL"))?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none(),
        "OTLP endpoint requires http(s), a host, no userinfo and no fragment"
    );
    Ok(url)
}

fn proxy_env_configured() -> bool {
    if env::var("RGNIX_OTLP_NO_PROXY")
        .ok()
        .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE"))
    {
        return false;
    }
    [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ]
    .iter()
    .any(|name| env::var(name).ok().is_some_and(|v| !v.trim().is_empty()))
}

fn validate_protocol(
    signal_proto: Option<&str>,
    generic_proto: Option<&str>,
    signal_name: &str,
) -> Result<()> {
    if let Some(proto) = signal_proto {
        ensure!(
            proto.trim().eq_ignore_ascii_case("http/protobuf"),
            "OTLP {signal_name} supports only http/protobuf; use a Collector for other transports"
        );
        return Ok(());
    }
    if let Some(proto) = generic_proto {
        let trimmed = proto.trim();
        if trimmed.eq_ignore_ascii_case("http/protobuf") {
            return Ok(());
        }
        if trimmed.eq_ignore_ascii_case("grpc") {
            log::warn!(
                "OTEL_EXPORTER_OTLP_PROTOCOL=grpc is unsupported for OTLP {signal_name}; falling back to http/protobuf"
            );
            return Ok(());
        }
        anyhow::bail!(
            "OTLP {signal_name} supports only http/protobuf; use a Collector for other transports"
        );
    }
    Ok(())
}

fn is_sdk_disabled(sdk_disabled: Option<&str>, exporter: Option<&str>) -> bool {
    sdk_disabled.is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
        || exporter.is_some_and(|v| v.trim().eq_ignore_ascii_case("none"))
}

fn is_otlp_exporter(exporter: Option<&str>) -> bool {
    exporter.is_some_and(|v| v.trim().eq_ignore_ascii_case("otlp"))
}

fn variable(name: &str) -> Result<Option<String>> {
    match env::var(name) {
        Ok(value) if value.is_empty() => Ok(None),
        Ok(value) => Ok(Some(value)),
        Err(env::VarError::NotPresent) => Ok(None),
        Err(_) => anyhow::bail!("{name} must be UTF-8"),
    }
}
fn number_clamped(
    value: Option<String>,
    name: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize> {
    let value = match value {
        Some(value) => value
            .trim()
            .parse::<usize>()
            .with_context(|| format!("{name} must be an integer"))?,
        None => default,
    };
    ensure!(value >= min, "{name} must be >= {min}");
    if value > max {
        log::warn!("{name}={value} exceeds maximum {max}; clamping to {max}");
        return Ok(max);
    }
    Ok(value)
}
fn pairs(
    value: Option<String>,
    name: &str,
    max_value: usize,
    max_entries: usize,
    truncate_excess: bool,
) -> Result<BTreeMap<String, String>> {
    let mut entries = BTreeMap::new();
    if let Some(value) = value {
        ensure!(value.len() <= 32768, "{name} exceeds 32 KiB");
        for item in value.split(',') {
            let item = item.trim();
            if item.is_empty() {
                continue;
            }
            if entries.len() >= max_entries {
                if truncate_excess {
                    log::warn!("{name} exceeds {max_entries} entries; ignoring additional items");
                    break;
                }
                anyhow::bail!("{name} exceeds {max_entries} entries");
            }
            let (key, value) = item
                .split_once('=')
                .with_context(|| format!("{name} requires key=value pairs"))?;
            let key = key.trim();
            let value = percent_encoding::percent_decode_str(value.trim())
                .decode_utf8()
                .with_context(|| format!("{name} contains invalid UTF-8"))?
                .into_owned();
            ensure!(
                !key.is_empty() && key.len() <= 128 && value.len() <= max_value,
                "{name} key/value exceeds allowed length"
            );
            entries.insert(key.into(), value);
        }
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn otlp_config_tolerates_trailing_commas_many_attributes_and_clamps_operator_ranges() {
        let parsed = pairs(
            Some("k8s.pod.name=edge-0, k8s.namespace.name=prod, ,".into()),
            "OTEL_RESOURCE_ATTRIBUTES",
            1024,
            128,
            true,
        )
        .unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed["k8s.pod.name"], "edge-0");
        assert_eq!(parsed["k8s.namespace.name"], "prod");

        // Standard OTel Operator clusters routinely inject >32 resource attributes.
        let many = (0..50)
            .map(|i| format!("attr.{i}=val{i}"))
            .collect::<Vec<_>>()
            .join(",")
            + ",";
        let parsed_many = pairs(Some(many), "OTEL_RESOURCE_ATTRIBUTES", 1024, 128, true).unwrap();
        assert_eq!(parsed_many.len(), 50);

        // High OTel Operator numeric env values accept or clamp cleanly instead of crash-looping.
        assert_eq!(
            number_clamped(
                Some("60000".into()),
                "OTEL_EXPORTER_OTLP_TIMEOUT",
                5000,
                1,
                300_000
            )
            .unwrap(),
            60000
        );
        assert_eq!(
            number_clamped(
                Some("999999".into()),
                "OTEL_EXPORTER_OTLP_TIMEOUT",
                5000,
                1,
                300_000
            )
            .unwrap(),
            300_000
        );
        assert_eq!(
            number_clamped(
                Some("32768".into()),
                "OTEL_BLRP_MAX_QUEUE_SIZE",
                2048,
                1,
                65536
            )
            .unwrap(),
            32768
        );
        assert_eq!(
            number_clamped(
                Some("1024".into()),
                "OTEL_BLRP_MAX_EXPORT_BATCH_SIZE",
                256,
                1,
                4096
            )
            .unwrap(),
            1024
        );
        assert!(
            number_clamped(Some("0".into()), "OTEL_BLRP_MAX_QUEUE_SIZE", 2048, 1, 65536).is_err()
        );

        // Signal-specific grpc still fails, generic OTel Operator grpc warns & falls back.
        assert!(validate_protocol(Some("grpc"), None, "logs").is_err());
        assert!(validate_protocol(Some("HTTP/Protobuf"), None, "logs").is_ok());
        assert!(validate_protocol(None, Some("grpc"), "logs").is_ok());
        assert!(validate_protocol(None, Some("bogus"), "logs").is_err());

        // Case-insensitive OTel SDK disable and exporter selectors per OTel env spec.
        assert!(is_sdk_disabled(Some("TRUE"), None));
        assert!(is_sdk_disabled(Some(" True "), None));
        assert!(is_sdk_disabled(None, Some("NONE")));
        assert!(!is_sdk_disabled(Some("false"), Some("OTLP")));
        assert!(is_otlp_exporter(Some(" OTLP ")));
        assert!(!is_otlp_exporter(Some("none")));
    }
}
