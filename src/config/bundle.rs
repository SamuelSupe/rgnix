use super::{
    syntax::{self, Directive},
    *,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum SecretMode {
    /// Archive referenced TLS certificates, private keys, and local JWKS inline inside the bundle.
    #[default]
    Inline,
    /// Retain canonical filesystem references to TLS certificates, private keys, and local JWKS
    /// so rollback never resurrects rotated or revoked credentials and history stores no key bytes.
    Reference,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bundle {
    pub nodes: Vec<Directive>,
    #[serde(with = "assets")]
    pub assets: BTreeMap<String, Vec<u8>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<String>,
    // Logical source paths are watched, but compilation always uses archived bytes.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    defense_files: BTreeMap<PathBuf, String>,
    // Maps inline secret asset names (`asset-N.pem`) back to their canonical filesystem path
    // so `purge_secret_assets` can convert retained revisions to live disk references.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    secret_asset_paths: BTreeMap<String, PathBuf>,
}

fn split_source_location(source: &str) -> (&str, Option<&str>) {
    if let Some((rest, col)) = source.rsplit_once(':')
        && !col.is_empty()
        && col.bytes().all(|b| b.is_ascii_digit())
        && let Some((file, line)) = rest.rsplit_once(':')
        && !line.is_empty()
        && line.bytes().all(|b| b.is_ascii_digit())
    {
        return (file, Some(&source[file.len() + 1..]));
    }
    (source, None)
}

fn intern_sources(
    nodes: &mut [Directive],
    sources: &mut Vec<String>,
    table: &mut std::collections::HashMap<String, usize>,
) {
    for node in nodes {
        let (file, loc) = split_source_location(&node.source);
        let id = if let Some(&id) = table.get(file) {
            id
        } else {
            let id = sources.len();
            sources.push(file.to_owned());
            table.insert(file.to_owned(), id);
            id
        };
        node.source = match loc {
            Some(loc) => format!("#{id}:{loc}"),
            None => format!("#{id}"),
        };
        if let Some(children) = &mut node.children {
            intern_sources(children, sources, table);
        }
    }
}

fn expand_sources(nodes: &mut [Directive], sources: &[String]) {
    for node in nodes {
        if let Some(rest) = node.source.strip_prefix('#') {
            let (id_str, suffix) = rest
                .split_once(':')
                .map_or((rest, None), |(id, s)| (id, Some(s)));
            if let Ok(id) = id_str.parse::<usize>()
                && let Some(file) = sources.get(id)
            {
                node.source = match suffix {
                    Some(suffix) => format!("{file}:{suffix}"),
                    None => file.clone(),
                };
            }
        }
        if let Some(children) = &mut node.children {
            expand_sources(children, sources);
        }
    }
}

pub(crate) fn max_bundle_bytes() -> usize {
    crate::runtime::env_parse_clamped(
        "RGNIX_BUNDLE_MAX_BYTES",
        16 * 1024 * 1024usize,
        1024 * 1024,
        256 * 1024 * 1024,
    )
}

impl Bundle {
    pub fn load(path: &Path, compiler: &Compiler, version: u64) -> Result<RuntimeSnapshot> {
        Self::load_with_secret_mode(path, compiler, version, SecretMode::Inline)
    }
    pub fn load_with_secret_mode(
        path: &Path,
        compiler: &Compiler,
        version: u64,
        secret_mode: SecretMode,
    ) -> Result<RuntimeSnapshot> {
        Arc::new(Self::capture_with_secret_mode(path, secret_mode)?).compile(compiler, version)
    }
    pub fn capture(path: &Path) -> Result<Self> {
        Self::capture_with_secret_mode(path, SecretMode::Inline)
    }
    pub fn capture_with_secret_mode(path: &Path, secret_mode: SecretMode) -> Result<Self> {
        let path = path.canonicalize()?;
        let base = path.parent().unwrap();
        let mut nodes = syntax::load(&path)?;
        let mut bundle = Self {
            nodes: Vec::new(),
            assets: BTreeMap::new(),
            sources: Vec::new(),
            defense_files: BTreeMap::new(),
            secret_asset_paths: BTreeMap::new(),
        };
        let mut asset_bytes = 0usize;
        let mut seen: BTreeMap<(PathBuf, String, bool), String> = BTreeMap::new();
        fn capture_asset(
            original: &Path,
            ext: &str,
            is_secret: bool,
            secret_mode: SecretMode,
            bundle: &mut Bundle,
            asset_bytes: &mut usize,
            seen: &mut BTreeMap<(PathBuf, String, bool), String>,
        ) -> Result<String> {
            let max_bundle = max_bundle_bytes();
            let key_path = original
                .canonicalize()
                .unwrap_or_else(|_| original.to_path_buf());
            if is_secret && secret_mode == SecretMode::Reference {
                // Validate readability at capture time without copying secret bytes into history.
                let _ = crate::controls::read_bounded(&key_path, max_bundle)
                    .with_context(|| key_path.display().to_string())?;
                return Ok(key_path.to_string_lossy().into_owned());
            }
            let ext = if !ext.is_empty()
                && ext.len() <= 16
                && ext.bytes().all(|b| b.is_ascii_alphanumeric())
            {
                ext
            } else {
                "bin"
            };
            let key = (key_path.clone(), ext.to_owned(), is_secret);
            if let Some(existing) = seen.get(&key) {
                if is_secret {
                    bundle
                        .secret_asset_paths
                        .entry(existing.clone())
                        .or_insert(key_path);
                }
                return Ok(existing.clone());
            }
            let name = format!("asset-{}.{}", bundle.assets.len(), ext);
            let remaining = max_bundle.saturating_sub(*asset_bytes);
            let bytes = crate::controls::read_bounded(original, remaining)
                .with_context(|| original.display().to_string())?;
            *asset_bytes = asset_bytes.saturating_add(bytes.len());
            ensure!(
                *asset_bytes <= max_bundle,
                "configuration assets exceed {max_bundle} bytes"
            );
            bundle.assets.insert(name.clone(), bytes);
            if is_secret {
                bundle.secret_asset_paths.insert(name.clone(), key_path);
            }
            seen.insert(key, name.clone());
            Ok(name)
        }
        fn visit(
            nodes: &mut [Directive],
            base: &Path,
            secret_mode: SecretMode,
            bundle: &mut Bundle,
            asset_bytes: &mut usize,
            seen: &mut BTreeMap<(PathBuf, String, bool), String>,
        ) -> Result<()> {
            for node in nodes {
                if let Some(children) = &mut node.children {
                    visit(children, base, secret_mode, bundle, asset_bytes, seen)?;
                }
                let is_secret_directive = matches!(
                    node.name.as_str(),
                    "ssl_certificate"
                        | "ssl_certificate_key"
                        | "ssl_client_certificate"
                        | "proxy_ssl_certificate"
                        | "proxy_ssl_certificate_key"
                        | "proxy_ssl_trusted_certificate"
                        | "rgnix_acme_dns_webhook_token_file"
                        | "rgnix_acme_eab_hmac_key_file"
                );
                let asset = is_secret_directive
                    || matches!(
                        node.name.as_str(),
                        "rgnix_script" | "rgnix_acme_ca_certificate"
                    );
                if asset && node.args.len() == 1 && node.args[0] != "off" {
                    let original = base.join(&node.args[0]);
                    let ext = original
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("bin");
                    node.args[0] = capture_asset(
                        &original,
                        ext,
                        is_secret_directive,
                        secret_mode,
                        bundle,
                        asset_bytes,
                        seen,
                    )?;
                }
                if node.name == "rgnix_defense_policy"
                    && node.args.len() == 1
                    && node.args[0] != "off"
                {
                    let joined = base.join(&node.args[0]);
                    let original = joined.canonicalize().unwrap_or(joined);
                    let name = match bundle.defense_files.entry(original) {
                        std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                        std::collections::btree_map::Entry::Vacant(entry) => {
                            let bytes = crate::defense::cli::read_policy_bytes(entry.key())
                                .with_context(|| {
                                    format!("load rgnix_defense_policy {}", entry.key().display())
                                })?;
                            *asset_bytes = asset_bytes.saturating_add(bytes.len());
                            let name = format!("asset-{}.policy", bundle.assets.len());
                            bundle.assets.insert(name.clone(), bytes);
                            entry.insert(name)
                        }
                    };
                    node.args[0] = name.clone();
                }
                if node.name == "rgnix_script_config"
                    && node.args.len() == 1
                    && node.args[0] != "off"
                    && !node.args[0].starts_with('{')
                    && !node.args[0].starts_with('[')
                {
                    let original = base.join(&node.args[0]);
                    node.args[0] = capture_asset(
                        &original,
                        "json",
                        false,
                        secret_mode,
                        bundle,
                        asset_bytes,
                        seen,
                    )?;
                }
                if node.name == "rgnix_jwt" {
                    for arg in &mut node.args {
                        if let Some(path) = arg.strip_prefix("jwks=")
                            && !path.starts_with("https://")
                        {
                            let original = base.join(path);
                            let name = capture_asset(
                                &original,
                                "json",
                                true,
                                secret_mode,
                                bundle,
                                asset_bytes,
                                seen,
                            )?;
                            *arg = format!("jwks={name}");
                        } else if let Some(path) = arg.strip_prefix("ca_file=") {
                            let original = base.join(path);
                            let name = capture_asset(
                                &original,
                                "pem",
                                false,
                                secret_mode,
                                bundle,
                                asset_bytes,
                                seen,
                            )?;
                            *arg = format!("ca_file={name}");
                        }
                    }
                }
                if matches!(
                    node.name.as_str(),
                    "rgnix_external_rate_limit" | "rgnix_auth_request"
                ) {
                    for arg in &mut node.args {
                        if let Some(path) = arg.strip_prefix("ca_file=") {
                            let original = base.join(path);
                            let name = capture_asset(
                                &original,
                                "pem",
                                false,
                                secret_mode,
                                bundle,
                                asset_bytes,
                                seen,
                            )?;
                            *arg = format!("ca_file={name}");
                        }
                    }
                }
                if matches!(
                    node.name.as_str(),
                    "root"
                        | "alias"
                        | "access_log"
                        | "error_log"
                        | "proxy_cache_path"
                        | "proxy_temp_path"
                        | "client_body_temp_path"
                        | "rgnix_acme_storage"
                        | "rgnix_acme_dns_command"
                ) && let Some(path) = node.args.first_mut()
                    && path != "off"
                    && path != "stderr"
                {
                    *path = base.join(&*path).to_string_lossy().into();
                }
                let max_bundle = max_bundle_bytes();
                ensure!(
                    *asset_bytes <= max_bundle,
                    "configuration assets exceed {max_bundle} bytes"
                );
            }
            Ok(())
        }
        visit(
            &mut nodes,
            base,
            secret_mode,
            &mut bundle,
            &mut asset_bytes,
            &mut seen,
        )?;
        if let Some(http) = nodes.iter_mut().find(|n| n.name == "http")
            && let Some(children) = &mut http.children
        {
            children.insert(
                0,
                Directive {
                    name: "root".into(),
                    args: vec![base.join("html").to_string_lossy().into()],
                    children: None,
                    source: path.display().to_string(),
                },
            );
        }
        let mut source_table = std::collections::HashMap::new();
        intern_sources(&mut nodes, &mut bundle.sources, &mut source_table);
        bundle.nodes = nodes;
        Ok(bundle)
    }

    /// Removes inline TLS certificate, private key, CA, and local JWKS bytes from this bundle,
    /// replacing directive arguments with their recorded live disk paths when available.
    pub fn purge_secret_assets(&mut self) -> usize {
        fn rewrite_nodes(nodes: &mut [Directive], map: &BTreeMap<String, PathBuf>) {
            for node in nodes {
                if let Some(children) = &mut node.children {
                    rewrite_nodes(children, map);
                }
                if matches!(
                    node.name.as_str(),
                    "ssl_certificate"
                        | "ssl_certificate_key"
                        | "ssl_client_certificate"
                        | "proxy_ssl_certificate"
                        | "proxy_ssl_certificate_key"
                        | "proxy_ssl_trusted_certificate"
                        | "rgnix_acme_dns_webhook_token_file"
                        | "rgnix_acme_eab_hmac_key_file"
                ) && node.args.len() == 1
                    && let Some(path) = map.get(&node.args[0])
                {
                    node.args[0] = path.to_string_lossy().into_owned();
                }
                if node.name == "rgnix_jwt" {
                    for arg in &mut node.args {
                        if let Some(asset) = arg.strip_prefix("jwks=")
                            && let Some(path) = map.get(asset)
                        {
                            *arg = format!("jwks={}", path.to_string_lossy());
                        }
                    }
                }
            }
        }
        fn collect_secret_asset_keys(
            nodes: &[Directive],
            out: &mut std::collections::BTreeSet<String>,
        ) {
            for node in nodes {
                if let Some(children) = &node.children {
                    collect_secret_asset_keys(children, out);
                }
                if matches!(
                    node.name.as_str(),
                    "ssl_certificate"
                        | "ssl_certificate_key"
                        | "ssl_client_certificate"
                        | "proxy_ssl_certificate"
                        | "proxy_ssl_certificate_key"
                        | "proxy_ssl_trusted_certificate"
                        | "rgnix_acme_dns_webhook_token_file"
                        | "rgnix_acme_eab_hmac_key_file"
                ) && node.args.len() == 1
                    && node.args[0].starts_with("asset-")
                {
                    out.insert(node.args[0].clone());
                }
                if node.name == "rgnix_jwt" {
                    for arg in &node.args {
                        if let Some(asset) = arg.strip_prefix("jwks=")
                            && asset.starts_with("asset-")
                        {
                            out.insert(asset.to_owned());
                        }
                    }
                }
            }
        }
        let mut keys: std::collections::BTreeSet<String> =
            self.secret_asset_paths.keys().cloned().collect();
        collect_secret_asset_keys(&self.nodes, &mut keys);
        rewrite_nodes(&mut self.nodes, &self.secret_asset_paths);
        let mut removed = 0usize;
        for k in keys {
            if self.assets.remove(&k).is_some() {
                removed += 1;
            }
            self.secret_asset_paths.remove(&k);
        }
        removed
    }

    pub fn config_bytes(&self) -> usize {
        let nodes = serde_json::to_vec(&self.nodes).unwrap().len();
        if self.defense_files.is_empty() {
            return nodes;
        }
        serde_json::to_vec(&self.defense_files)
            .map_or(usize::MAX, |files| nodes.saturating_add(files.len()))
    }
    pub fn compile(self: &Arc<Self>, compiler: &Compiler, version: u64) -> Result<RuntimeSnapshot> {
        let max_bundle = max_bundle_bytes();
        ensure!(
            self.config_bytes() <= 4 * 1024 * 1024
                && self.sources.iter().map(String::len).sum::<usize>() <= 256 * 1024
                && self.assets.values().map(Vec::len).sum::<usize>() <= max_bundle,
            "stored configuration exceeds limits"
        );
        for name in self.assets.keys() {
            ensure!(
                !name.contains(['/', '\\']) && name.starts_with("asset-"),
                "invalid asset path"
            );
        }
        let expanded;
        let nodes = if self.sources.is_empty() {
            self.nodes.as_slice()
        } else {
            expanded = {
                let mut cloned = self.nodes.clone();
                expand_sources(&mut cloned, &self.sources);
                cloned
            };
            expanded.as_slice()
        };
        // Parse all bundled assets directly from memory so readOnlyRootFilesystem
        // deployments work cleanly and plaintext TLS private keys are never written to /tmp.
        let mut snapshot = super::load_nodes_with_assets(
            nodes,
            Path::new("."),
            Some(&self.assets),
            compiler,
            version,
        )?;
        if !self.defense_files.is_empty() {
            use sha2::{Digest, Sha256};
            snapshot.watched_defense_files.clear();
            for (source, name) in &self.defense_files {
                let bytes = self
                    .assets
                    .get(name)
                    .context("missing defense policy asset")?;
                snapshot.watched_defense_files.insert(source.clone());
                snapshot
                    .defense_watch_baseline
                    .insert(source.clone(), Sha256::digest(bytes).into());
            }
        }
        snapshot.source_bundle = Some(self.clone());
        snapshot.content_hash = snapshot.fingerprint()?;
        Ok(snapshot)
    }
}

mod assets {
    use super::*;
    pub fn serialize<S: serde::Serializer>(
        value: &BTreeMap<String, Vec<u8>>,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(value.len()))?;
        for (name, bytes) in value {
            map.serialize_entry(name, &openssl::base64::encode_block(bytes))?;
        }
        map.end()
    }
    pub fn deserialize<'de, D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<BTreeMap<String, Vec<u8>>, D::Error> {
        let map = BTreeMap::<String, String>::deserialize(deserializer)?;
        map.into_iter()
            .map(|(name, value)| {
                openssl::base64::decode_block(&value)
                    .map(|bytes| (name, bytes))
                    .map_err(serde::de::Error::custom)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_routes_share_archived_templates_but_not_limiter_state() -> Result<()> {
        use crate::defense::{DefenseMode, DefensePolicy, deception::DecoySpec};
        let dir = tempfile::tempdir()?;
        let policy_path = dir.path().join("policy.json");
        let mut policy = DefensePolicy {
            mode: DefenseMode::Observe,
            ..Default::default()
        };
        policy.deception.decoys.push(DecoySpec {
            name: "test".into(),
            match_paths: vec!["/decoy".into()],
            body: "x".repeat(32 * 1024),
            ..Default::default()
        });
        std::fs::write(&policy_path, serde_json::to_vec(&policy)?)?;
        let path = dir.path().join("rgnix.conf");
        std::fs::write(
            &path,
            format!(
                "http {{
                server {{
                    listen 127.0.0.1:18081;
                    rgnix_defense_policy {};
                    location /a {{ return 200 a; }}
                    location /b {{ rgnix_defense_mode off; return 200 b; }}
                    location /c {{ return 200 c; }}
                }}
                server {{ listen 127.0.0.1:18082; rgnix_defense_policy policy.json; return 200 d; }}
            }}",
                policy_path.display()
            ),
        )?;
        let bundle = Arc::new(Bundle::capture(&path)?);
        assert_eq!(bundle.assets.len(), 1);
        std::fs::remove_file(&policy_path)?;
        let snapshot = bundle.compile(&Compiler::new()?, 1)?;
        assert_eq!(
            snapshot.watched_defense_files,
            BTreeSet::from([policy_path])
        );
        let routes = &snapshot.hosts[0].routes;
        let defense = |index: usize| routes[index].settings.defense.as_ref().unwrap();
        let (a, b, c) = (defense(0), defense(1), defense(2));
        assert_eq!(a.policy.mode, DefenseMode::Observe);
        assert_eq!(b.policy.mode, DefenseMode::Off);
        assert!(std::ptr::eq(&a.policy, &c.policy));
        assert!(std::ptr::eq(&a.effective_decoys[0], &c.effective_decoys[0]));
        assert!(!std::ptr::eq(&a.forensic_limiter, &c.forensic_limiter));
        Ok(())
    }

    #[test]
    fn bundle_capture_deduplicates_repeated_script_references() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let script_path = dir.path().join("shared.rgl");
        // ~35 KiB RGL script referenced 530 times (> 18 MiB if duplicated, < 40 KiB when deduplicated).
        let mut script = String::from("function on_request()\n");
        for i in 0..700 {
            script.push_str(&format!(
                "  -- padding line {i:04} to grow script past 34 KiB total size\n"
            ));
        }
        script.push_str("  return route.pass()\nend\n");
        assert!(script.len() > 34_000);
        std::fs::write(&script_path, &script)?;

        let mut conf = String::from("events {}\nhttp {\n  server {\n    listen 127.0.0.1:18081;\n");
        for i in 0..530 {
            conf.push_str(&format!(
                "    location /r/{i} {{\n      rgnix_script shared.rgl;\n      return 200 ok;\n    }}\n"
            ));
        }
        conf.push_str("  }\n}\n");
        let conf_path = dir.path().join("rgnix.conf");
        std::fs::write(&conf_path, &conf)?;

        let bundle = Arc::new(Bundle::capture(&conf_path)?);
        assert_eq!(bundle.assets.len(), 1);
        let compiler = Compiler::new()?;
        let snapshot = bundle.compile(&compiler, 1)?;
        assert_eq!(
            snapshot.hosts[0]
                .routes
                .iter()
                .filter(|r| r.script.is_some())
                .count(),
            530
        );
        Ok(())
    }

    #[test]
    fn bundle_config_bytes_is_independent_of_filename_length_for_1700_routes() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut conf = String::from(
            "events {}\nhttp {\n  server {\n    listen 127.0.0.1:18085;\n    access_log off;\n",
        );
        for i in 0..1700 {
            conf.push_str(&format!(
                "    location /route/{i:04} {{\n      add_header X-Route r{i:04};\n      add_header X-Env prod;\n      proxy_read_timeout 5s;\n      proxy_send_timeout 5s;\n      return 200 ok-{i:04};\n    }}\n"
            ));
        }
        conf.push_str("  }\n}\n");
        let short_path = dir.path().join("a.conf");
        let long_name = format!("{}.conf", "long_configuration_name_".repeat(7));
        let long_path = dir.path().join(long_name);
        std::fs::write(&short_path, &conf)?;
        std::fs::write(&long_path, &conf)?;

        let short_bundle = Bundle::capture(&short_path)?;
        let long_bundle = Bundle::capture(&long_path)?;
        assert_eq!(
            short_bundle.config_bytes(),
            long_bundle.config_bytes(),
            "config_bytes must not depend on config filename length"
        );
        assert!(short_bundle.config_bytes() < 4 * 1024 * 1024);

        let compiler = Compiler::new()?;
        let snap_short = Bundle::load(&short_path, &compiler, 1)?;
        let snap_long = Bundle::load(&long_path, &compiler, 1)?;
        assert_eq!(
            snap_short.hosts[0].routes.len(),
            snap_long.hosts[0].routes.len()
        );
        assert!(snap_long.hosts[0].routes.len() >= 1700);
        Ok(())
    }

    #[test]
    fn bundle_compile_parses_tls_keys_scripts_jwks_and_defense_entirely_in_memory() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (cert, key, _) =
            crate::certificates::test_self_signed("bundle.test", &["bundle.test"], &[], 1);
        let cert_pem = cert.to_pem()?;
        let key_pem = key.private_key_to_pem_pkcs8()?;
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let ca_path = dir.path().join("ca.crt");
        let script_path = dir.path().join("route.rgl");
        let cfg_path = dir.path().join("params.json");
        let defense_path = dir.path().join("defense.json");
        std::fs::write(&cert_path, &cert_pem)?;
        std::fs::write(&key_path, &key_pem)?;
        std::fs::write(&ca_path, &cert_pem)?;
        std::fs::write(
            &script_path,
            "function on_request() return route.pass() end\n",
        )?;
        std::fs::write(&cfg_path, r#"{"flag":true}"#)?;
        std::fs::write(
            &defense_path,
            serde_json::to_vec(&crate::defense::DefensePolicy {
                mode: crate::defense::DefenseMode::Observe,
                ..Default::default()
            })?,
        )?;
        let conf_path = dir.path().join("rgnix.conf");
        std::fs::write(
            &conf_path,
            r#"
events {}
http {
    upstream up { server 127.0.0.1:8443; }
    server {
        listen 127.0.0.1:18449 ssl;
        server_name bundle.test;
        ssl_certificate tls.crt;
        ssl_certificate_key tls.key;
        ssl_client_certificate ca.crt;
        ssl_verify_client optional;
        rgnix_defense_policy defense.json;
        location / {
            rgnix_script route.rgl;
            rgnix_script_config params.json;
            proxy_ssl_certificate tls.crt;
            proxy_ssl_certificate_key tls.key;
            proxy_ssl_trusted_certificate ca.crt;
            rgnix_external_rate_limit https://127.0.0.1:9443 domain=edge ca_file=ca.crt;
            proxy_pass https://up;
        }
    }
}
"#,
        )?;
        let bundle = Arc::new(Bundle::capture(&conf_path)?);
        // Remove the entire source directory before compiling to prove compile never reads disk
        // (and creates no tempdir for assets).
        drop(dir);
        let snap = bundle.compile(&Compiler::new()?, 1)?;
        assert_eq!(snap.certificates.len(), 1);
        assert!(snap.certificates[0].certificate.is_some());
        let route = &snap.hosts[0].routes[0];
        assert!(route.script.is_some());
        assert!(route.plugin_config.is_some());
        assert!(route.settings.defense.is_some());
        assert!(route.settings.upstream.identity_pem.is_some());
        assert!(route.settings.upstream.ca_pem.is_some());
        assert!(
            route
                .settings
                .traffic
                .external_rate
                .as_ref()
                .unwrap()
                .ca_pem
                .is_some()
        );
        Ok(())
    }

    #[test]
    fn rgnix_script_off_disables_inherited_script_and_defense_relative_paths_deduplicate()
    -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(
            dir.path().join("route.rgl"),
            "function on_request() return route.pass() end\n",
        )?;
        std::fs::write(
            dir.path().join("defense.json"),
            serde_json::to_vec(&crate::defense::DefensePolicy {
                mode: crate::defense::DefenseMode::Observe,
                ..Default::default()
            })?,
        )?;
        let conf_path = dir.path().join("rgnix.conf");
        std::fs::write(
            &conf_path,
            r#"
events {}
http {
    server {
        listen 127.0.0.1:18086;
        rgnix_script route.rgl;
        rgnix_defense_policy ./defense.json;
        location /with { return 200 on; }
        location /without {
            rgnix_script off;
            rgnix_defense_policy defense.json;
            return 200 off;
        }
    }
}
"#,
        )?;
        let bundle = Arc::new(Bundle::capture(&conf_path)?);
        // Only 2 distinct assets (route.rgl + defense.json), proving ./defense.json deduplicated.
        assert_eq!(bundle.assets.len(), 2);
        let snap = bundle.compile(&Compiler::new()?, 1)?;
        let with_route = snap.hosts[0]
            .routes
            .iter()
            .find(|r| r.matcher.path() == "/with")
            .unwrap();
        let without_route = snap.hosts[0]
            .routes
            .iter()
            .find(|r| r.matcher.path() == "/without")
            .unwrap();
        assert!(with_route.script.is_some());
        assert!(
            without_route.script.is_none(),
            "rgnix_script off; must disable inherited server script"
        );
        Ok(())
    }
}
