use crate::diagnostics::auth::AuthIdentity;
use anyhow::Result;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Mutex},
};

/// Structured operational audit record passed to [`AuditSink::record_event`].
#[non_exhaustive]
#[derive(Clone, Debug)]
pub struct AuditRecord<'a> {
    pub actor: &'a str,
    pub operation: &'a str,
    pub version: u64,
    pub result: &'a str,
    pub sync: bool,
    pub identity: Option<&'a AuthIdentity>,
    pub detail: Option<&'a str>,
}

impl<'a> AuditRecord<'a> {
    pub fn new(
        actor: &'a str,
        operation: &'a str,
        version: u64,
        result: &'a str,
        sync: bool,
    ) -> Self {
        Self {
            actor,
            operation,
            version,
            result,
            sync,
            identity: None,
            detail: None,
        }
    }

    pub fn with_identity(mut self, identity: Option<&'a AuthIdentity>) -> Self {
        self.identity = identity;
        self
    }

    pub fn with_detail(mut self, detail: Option<&'a str>) -> Self {
        self.detail = detail;
        self
    }
}

/// Pluggable sink for operational audit records.
///
/// The default open-source implementation writes durable JSONL records via [`Audit::open`].
/// External distributions can provide tamper-evident or signed audit backends via [`Audit::from_sink`].
pub trait AuditSink: Send + Sync {
    fn record_with_sync(
        &self,
        actor: &str,
        operation: &str,
        version: u64,
        result: &str,
        sync: bool,
    ) -> Result<()>;

    /// Structured audit hook carrying optional [`AuthIdentity`] and failure/denial context.
    ///
    /// Defaults to forwarding to [`AuditSink::record_with_sync`] for backward compatibility.
    fn record_event(&self, event: &AuditRecord<'_>) -> Result<()> {
        self.record_with_sync(
            event.actor,
            event.operation,
            event.version,
            event.result,
            event.sync,
        )
    }

    fn record(&self, actor: &str, operation: &str, version: u64, result: &str) -> Result<()> {
        self.record_with_sync(actor, operation, version, result, true)
    }
}

enum AuditBackend {
    File { file: Mutex<File>, durable: bool },
    Custom(Arc<dyn AuditSink>),
}

pub struct Audit {
    backend: AuditBackend,
}

impl Audit {
    pub fn open(path: &Path) -> Result<Self> {
        let file = crate::logging::inherited_stdio(path).unwrap_or_else(|| {
            OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(path)
        })?;
        let durable = file.metadata()?.is_file();
        Ok(Self {
            backend: AuditBackend::File {
                file: Mutex::new(file),
                durable,
            },
        })
    }

    pub fn from_sink(sink: Arc<dyn AuditSink>) -> Self {
        Self {
            backend: AuditBackend::Custom(sink),
        }
    }

    pub fn record(&self, actor: &str, operation: &str, version: u64, result: &str) -> Result<()> {
        self.record_with_sync(actor, operation, version, result, true)
    }

    pub fn record_with_sync(
        &self,
        actor: &str,
        operation: &str,
        version: u64,
        result: &str,
        sync: bool,
    ) -> Result<()> {
        self.record_event(&AuditRecord::new(actor, operation, version, result, sync))
    }

    pub fn record_event(&self, event: &AuditRecord<'_>) -> Result<()> {
        match &self.backend {
            AuditBackend::File { file, durable } => {
                let mut obj = serde_json::Map::new();
                obj.insert(
                    "timestamp".into(),
                    serde_json::Value::String(k8s_openapi::chrono::Utc::now().to_rfc3339()),
                );
                obj.insert(
                    "actor".into(),
                    serde_json::Value::String(event.actor.into()),
                );
                obj.insert(
                    "operation".into(),
                    serde_json::Value::String(event.operation.into()),
                );
                obj.insert("version".into(), serde_json::Value::from(event.version));
                obj.insert(
                    "result".into(),
                    serde_json::Value::String(event.result.into()),
                );
                if let Some(id) = event.identity {
                    if let Some(agent_id) = &id.agent_id {
                        obj.insert(
                            "agent_id".into(),
                            serde_json::Value::String(agent_id.clone()),
                        );
                    }
                    if let Some(sponsor) = &id.human_sponsor {
                        obj.insert(
                            "human_sponsor".into(),
                            serde_json::Value::String(sponsor.clone()),
                        );
                    }
                    if let Some(method) = &id.auth_method
                        && method != "static_bearer"
                    {
                        obj.insert(
                            "auth_method".into(),
                            serde_json::Value::String(method.clone()),
                        );
                    }
                    if !id.groups.is_empty() {
                        obj.insert("groups".into(), serde_json::json!(id.groups));
                    }
                }
                if let Some(detail) = event.detail
                    && !detail.is_empty()
                {
                    let truncated: String = detail.chars().take(512).collect();
                    obj.insert("detail".into(), serde_json::Value::String(truncated));
                }
                let line = serde_json::Value::Object(obj);
                let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
                writeln!(file, "{line}")?;
                file.flush()?;
                if event.sync && *durable {
                    file.sync_data()?;
                }
                Ok(())
            }
            AuditBackend::Custom(sink) => sink.record_event(event),
        }
    }
}

impl AuditSink for Audit {
    fn record_with_sync(
        &self,
        actor: &str,
        operation: &str,
        version: u64,
        result: &str,
        sync: bool,
    ) -> Result<()> {
        Audit::record_with_sync(self, actor, operation, version, result, sync)
    }

    fn record_event(&self, event: &AuditRecord<'_>) -> Result<()> {
        Audit::record_event(self, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type AuditEntry = (String, String, u64, String, bool);
    struct MemorySink(Mutex<Vec<AuditEntry>>);
    impl AuditSink for MemorySink {
        fn record_with_sync(
            &self,
            actor: &str,
            operation: &str,
            version: u64,
            result: &str,
            sync: bool,
        ) -> Result<()> {
            self.0.lock().unwrap().push((
                actor.to_owned(),
                operation.to_owned(),
                version,
                result.to_owned(),
                sync,
            ));
            Ok(())
        }
    }

    #[test]
    fn custom_audit_sink_delegates_records() -> Result<()> {
        let mem = Arc::new(MemorySink(Mutex::new(Vec::new())));
        let audit = Audit::from_sink(mem.clone());
        audit.record("agent-1", "apply", 7, "ok")?;
        audit.record_with_sync("agent-1", "inspect", 7, "200", false)?;
        let entries = mem.0.lock().unwrap();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0],
            ("agent-1".into(), "apply".into(), 7, "ok".into(), true)
        );
        assert!(!entries[1].4);
        Ok(())
    }

    #[test]
    fn structured_audit_event_forwards_identity_and_detail_to_custom_and_file_sinks() -> Result<()>
    {
        use crate::diagnostics::auth::{Principal, Role};
        #[derive(Clone, Debug, PartialEq, Eq)]
        struct StructuredEntry {
            actor: String,
            operation: String,
            agent_id: Option<String>,
            human_sponsor: Option<String>,
            auth_method: Option<String>,
            detail: Option<String>,
        }
        struct StructuredSink(Mutex<Vec<StructuredEntry>>);
        impl AuditSink for StructuredSink {
            fn record_with_sync(
                &self,
                _actor: &str,
                _operation: &str,
                _version: u64,
                _result: &str,
                _sync: bool,
            ) -> Result<()> {
                anyhow::bail!("structured sink expects record_event");
            }
            fn record_event(&self, event: &AuditRecord<'_>) -> Result<()> {
                self.0.lock().unwrap().push(StructuredEntry {
                    actor: event.actor.to_owned(),
                    operation: event.operation.to_owned(),
                    agent_id: event.identity.and_then(|i| i.agent_id.clone()),
                    human_sponsor: event.identity.and_then(|i| i.human_sponsor.clone()),
                    auth_method: event.identity.and_then(|i| i.auth_method.clone()),
                    detail: event.detail.map(str::to_owned),
                });
                Ok(())
            }
        }

        let identity = AuthIdentity {
            principal: Principal {
                name: "oidc-agent".into(),
                role: Role::Writer,
                namespaces: None,
            },
            agent_id: Some("agt-42".into()),
            human_sponsor: Some("alice@example.com".into()),
            auth_method: Some("oidc_jwt".into()),
            groups: vec!["sre".into()],
        };

        let sink = Arc::new(StructuredSink(Mutex::new(Vec::new())));
        let audit = Audit::from_sink(sink.clone());
        let ev = AuditRecord::new("oidc-agent", "/v1/config", 3, "200", true)
            .with_identity(Some(&identity))
            .with_detail(Some("ok"));
        audit.record_event(&ev)?;
        let recorded = sink.0.lock().unwrap();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].agent_id.as_deref(), Some("agt-42"));
        assert_eq!(
            recorded[0].human_sponsor.as_deref(),
            Some("alice@example.com")
        );
        assert_eq!(recorded[0].auth_method.as_deref(), Some("oidc_jwt"));
        assert_eq!(recorded[0].detail.as_deref(), Some("ok"));

        // File sink writes structured metadata when present while omitting optional fields when absent.
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("audit.jsonl");
        let file_audit = Audit::open(&path)?;
        file_audit.record("writer", "/v1/routes", 1, "200")?;
        file_audit.record_event(&ev)?;
        let content = std::fs::read_to_string(&path)?;
        let lines: Vec<serde_json::Value> = content
            .lines()
            .map(serde_json::from_str)
            .collect::<std::result::Result<_, _>>()?;
        assert_eq!(lines.len(), 2);
        assert!(lines[0].get("agent_id").is_none());
        assert!(lines[0].get("detail").is_none());
        assert_eq!(lines[1]["agent_id"], "agt-42");
        assert_eq!(lines[1]["human_sponsor"], "alice@example.com");
        assert_eq!(lines[1]["auth_method"], "oidc_jwt");
        assert_eq!(lines[1]["groups"], serde_json::json!(["sre"]));
        assert_eq!(lines[1]["detail"], "ok");
        Ok(())
    }
}
