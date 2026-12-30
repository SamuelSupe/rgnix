use anyhow::Result;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    sync::{Arc, Mutex},
};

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
        match &self.backend {
            AuditBackend::File { file, durable } => {
                let line = serde_json::json!({
                    "timestamp": k8s_openapi::chrono::Utc::now().to_rfc3339(),
                    "actor": actor,
                    "operation": operation,
                    "version": version,
                    "result": result,
                });
                let mut file = file.lock().unwrap_or_else(|e| e.into_inner());
                writeln!(file, "{line}")?;
                file.flush()?;
                if sync && *durable {
                    file.sync_data()?;
                }
                Ok(())
            }
            AuditBackend::Custom(sink) => {
                sink.record_with_sync(actor, operation, version, result, sync)
            }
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
}
