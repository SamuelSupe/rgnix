use super::config::{self, Config, Metadata};
use anyhow::{Context, Result, ensure};
use object::{Object, ObjectSection};
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg_attr(not(any(test, target_os = "linux")), allow(dead_code))]
pub(crate) fn elf_map_names(object: &[u8]) -> BTreeSet<String> {
    use object::ObjectSymbol;
    let Ok(file) = object::File::parse(object) else {
        return BTreeSet::new();
    };
    let Some(maps_idx) = file.section_by_name(".maps").map(|s| s.index()) else {
        return BTreeSet::new();
    };
    file.symbols()
        .filter(|sym| sym.section_index() == Some(maps_idx))
        .filter_map(|sym| sym.name().ok().map(str::to_owned))
        .collect()
}

pub const BUILTIN_SOURCE_SENTINEL: &str = "builtin";

pub fn is_builtin_source(path: &Path) -> bool {
    path == Path::new(BUILTIN_SOURCE_SENTINEL)
}

#[derive(Clone)]
pub struct Candidate {
    pub object: Arc<Vec<u8>>,
    pub metadata: Metadata,
    pub builtin_program: Option<super::builtin::BuiltinProgram>,
    pub config: Config,
    pub digest: String,
    pub object_digest: String,
    pub input_digest: String,
}
pub fn metadata(object: &[u8]) -> Result<Metadata> {
    let file = object::File::parse(object)?;
    let section = file
        .section_by_name("rgnix_meta")
        .context("object lacks rgnix metadata; recompile using this rgnix version")?;
    let bytes = section.data()?;
    let value: Metadata = serde_json::from_slice(bytes.strip_suffix(&[0]).unwrap_or(bytes))?;
    ensure!(
        value.abi == config::ABI,
        "unsupported XDP object ABI {}",
        value.abi
    );
    ensure!(
        value.rules.len() <= config::MAX_RULES
            && value.sets.len() <= config::MAX_SETS
            && value.rate_ids.len() <= 64,
        "invalid XDP metadata limits"
    );
    for name in value.rules.iter().map(|r| &r.name).chain(value.sets.iter()) {
        config::valid_name(name)?;
    }
    if let Some(cfg) = &value.dispatcher_config {
        cfg.validate()
            .context("invalid embedded XDP dispatcher_config")?;
    }
    Ok(value)
}
pub struct Inputs {
    pub config: Config,
    pub path: PathBuf,
    pub bytes: Vec<u8>,
    pub builtin: bool,
    pub digest: String,
}
impl Inputs {
    pub fn read(source: &Path, config_path: Option<&Path>) -> Result<Self> {
        let config = Config::read(config_path)?;
        let path = config.source(source, config_path);
        let builtin = is_builtin_source(&path);
        let bytes = if builtin {
            Vec::new()
        } else {
            config::read_bounded(&path, 4 * 1024 * 1024)?
        };
        let mut fingerprint = serde_json::to_vec(&config)?;
        if builtin {
            fingerprint.extend_from_slice(b":builtin:");
        } else {
            fingerprint.extend_from_slice(&bytes);
        }
        let digest = config::digest(&fingerprint);
        Ok(Self {
            config,
            path,
            bytes,
            builtin,
            digest,
        })
    }
    pub fn prepare(self, clang: &Path, cached: Option<&Candidate>) -> Result<Candidate> {
        let want_syncookie = self.config.syncookie.enabled;
        let want_per_cpu = matches!(self.config.rate_mode, config::RateMode::PerCpu);
        let is_precompiled = !self.builtin && self.path.extension().is_some_and(|s| s == "o");
        let object = if self.builtin {
            let want_keyed = super::builtin::needs_keyed_rates(&self.config);
            if let Some(old) = cached.filter(|old| {
                old.metadata.builtin
                    && old.metadata.keyed_rates == want_keyed
                    && old.metadata.per_cpu_rates_compiled == want_per_cpu
                    && old.metadata.syncookie_compiled == want_syncookie
            }) {
                old.object.clone()
            } else {
                let embedded =
                    super::builtin::select_object(want_keyed, want_per_cpu, want_syncookie)?;
                Arc::new(embedded.to_vec())
            }
        } else if is_precompiled {
            Arc::new(self.bytes)
        } else {
            let input_hash = config::digest(&self.bytes);
            if let Some(old) = cached.filter(|old| {
                !old.metadata.builtin
                    && old.metadata.source_sha256 == input_hash
                    && old.metadata.syncookie_compiled == want_syncookie
                    && old.metadata.per_cpu_rates_compiled == want_per_cpu
            }) {
                old.object.clone()
            } else {
                Arc::new(
                    super::compiler::compile_with_config(
                        std::str::from_utf8(&self.bytes)?,
                        clang,
                        Some(&self.config),
                        false,
                        config::HookKind::Xdp,
                    )
                    .with_context(|| self.path.display().to_string())?,
                )
            }
        };
        let object_digest = config::digest(&object);
        if let Some(expected) = &self.config.policy_sha256 {
            ensure!(
                expected.eq_ignore_ascii_case(&object_digest),
                "object digest does not match policy_sha256"
            );
        }
        let mut metadata = metadata(&object)?;
        let mut effective_config = self.config;
        if let Some(embedded) = &metadata.dispatcher_config {
            ensure!(
                serde_json::to_value(&effective_config)?
                    == serde_json::to_value(Config::default())?
                    || serde_json::to_value(&effective_config)? == serde_json::to_value(embedded)?,
                "dispatcher configuration is immutable; recompile to change it"
            );
            effective_config = embedded.clone();
        }
        if is_precompiled && effective_config.syncookie.enabled {
            ensure!(
                metadata.syncookie_compiled,
                "precompiled XDP object was built without SYN-cookie support; recompile with --config enabling syncookie"
            );
        }
        if is_precompiled && matches!(effective_config.rate_mode, config::RateMode::PerCpu) {
            ensure!(
                metadata.per_cpu_rates_compiled,
                "precompiled XDP object was built without per_cpu rate maps; recompile with --config enabling rate_mode: per_cpu"
            );
        }
        let builtin_program = if metadata.builtin {
            let (prog, resolved_meta) =
                super::builtin::build_program(&effective_config, &metadata)?;
            metadata = resolved_meta;
            Some(prog)
        } else {
            ensure!(
                effective_config.rules.is_empty(),
                "declarative `rules` in XDP config are only supported with built-in CO-RE mode (`builtin` / `--builtin`)"
            );
            None
        };
        for set in &metadata.sets {
            ensure!(
                effective_config.sets.contains_key(set),
                "missing address set {set}"
            );
        }
        let mut semantic = effective_config.clone();
        semantic.policy = None;
        semantic.policy_sha256 = None;
        let mut fingerprint = serde_json::to_vec(&semantic)?;
        fingerprint.extend_from_slice(&object);
        Ok(Candidate {
            digest: config::digest(&fingerprint),
            object,
            metadata,
            builtin_program,
            config: effective_config,
            object_digest,
            input_digest: self.digest,
        })
    }
}
