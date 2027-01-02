use super::{
    Mode,
    artifact::{Candidate, Inputs},
    kernel::Loaded,
    lifecycle::Pins,
    maps::{RuleCount, RuleStats},
};
use anyhow::{Context, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::net::TcpListener;

pub struct Options {
    pub source: PathBuf,
    pub interface: String,
    pub mode: Mode,
    pub admin: SocketAddr,
    pub config: Option<PathBuf>,
    pub watch_interval: u64,
    pub pin_dir: Option<PathBuf>,
    pub lock_dir: Option<PathBuf>,
    pub persist: bool,
    pub history_dir: Option<PathBuf>,
    pub otlp: crate::otlp::Options,
    pub clang: PathBuf,
    pub ban_socket: Option<PathBuf>,
    pub ban_socket_gid: Option<u32>,
}
pub(super) struct State {
    pub loaded: Loaded,
    pub extra_loaded: Vec<Loaded>,
    pub previous: [u64; 32],
    pub previous_rules: BTreeMap<String, [RuleCount; 3]>,
    pub generation: u64,
    pub reload_failures: u64,
    pub desired: String,
    pub last_error: Option<String>,
    pub history_error: Option<String>,
    pub applied_at: u64,
    pub interface: String,
    pub interfaces: Vec<String>,
    pub mode: Mode,
    pub persistent: bool,
    pub rate_entries: usize,
    pub dynamic_ban_entries: usize,
    pub dynamic_ban_rejected: u64,
    pub registry: prometheus::Registry,
}
impl State {
    pub fn all_stats(&self) -> Result<[u64; 32]> {
        let mut total = self.loaded.all_stats()?;
        for extra in &self.extra_loaded {
            let st = extra.all_stats()?;
            for (acc, val) in total.iter_mut().zip(st) {
                *acc = acc.saturating_add(val);
            }
        }
        Ok(total)
    }
    pub fn rate_entries(&self) -> Result<usize> {
        let mut total = self.loaded.rate_entries()?;
        for extra in &self.extra_loaded {
            total = total.saturating_add(extra.rate_entries()?);
        }
        Ok(total)
    }
    pub fn prune_dynamic_bans(&mut self) -> Result<(usize, usize)> {
        let (mut max_entries, mut total_pruned) = self.loaded.prune_dynamic_bans()?;
        for extra in &mut self.extra_loaded {
            let (entries, pruned) = extra.prune_dynamic_bans()?;
            max_entries = max_entries.max(entries);
            total_pruned = total_pruned.saturating_add(pruned);
        }
        Ok((max_entries, total_pruned))
    }
    pub fn upsert_dynamic_ban(&mut self, net: ipnet::IpNet, ttl: u64) -> Result<()> {
        self.loaded.upsert_dynamic_ban(net, ttl)?;
        for extra in &mut self.extra_loaded {
            extra.upsert_dynamic_ban(net, ttl)?;
        }
        Ok(())
    }
    pub fn delete_dynamic_ban(&mut self, net: ipnet::IpNet) -> Result<()> {
        let mut deleted = false;
        let mut last_err = None;
        for inst in std::iter::once(&mut self.loaded).chain(self.extra_loaded.iter_mut()) {
            match inst.delete_dynamic_ban(net) {
                Ok(()) => deleted = true,
                Err(e) => last_err = Some(e),
            }
        }
        if deleted {
            Ok(())
        } else {
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("dynamic ban not found")))
        }
    }
    pub fn export_events(&mut self, exporter: Option<&crate::otlp::Exporter>) -> Result<()> {
        super::events::export(&mut self.loaded, exporter)?;
        for extra in &mut self.extra_loaded {
            super::events::export(extra, exporter)?;
        }
        Ok(())
    }
    pub fn rules(&self) -> Result<Vec<RuleStats>> {
        let mut rows = self.loaded.rule_stats()?;
        for extra in &self.extra_loaded {
            let erows = extra.rule_stats()?;
            for (row, erow) in rows.iter_mut().zip(erows) {
                for (value, add) in [
                    (&mut row.pass, erow.pass),
                    (&mut row.drop, erow.drop),
                    (&mut row.would_drop, erow.would_drop),
                ] {
                    value.packets = value.packets.saturating_add(add.packets);
                    value.bytes = value.bytes.saturating_add(add.bytes);
                }
            }
        }
        for row in &mut rows {
            if let Some(old) = self.previous_rules.get(&row.rule) {
                for (value, old) in [&mut row.pass, &mut row.drop, &mut row.would_drop]
                    .into_iter()
                    .zip(old)
                {
                    value.packets = value.packets.saturating_add(old.packets);
                    value.bytes = value.bytes.saturating_add(old.bytes);
                }
            }
        }
        Ok(rows)
    }
    pub fn failed(&mut self, error: anyhow::Error) {
        self.reload_failures += 1;
        self.last_error = Some(format!("{error:#}"));
        log::error!("XDP update rejected; active policy retained: {error:#}");
    }
}
#[inline]
fn now() -> u64 {
    crate::controls::now_unix_secs().max(0) as u64
}
fn verify_syncookie_sysctl_value(enabled: bool, raw: &str) -> Result<()> {
    if enabled {
        anyhow::ensure!(
            raw.trim() == "2",
            "XDP SYN-Cookie offload requires sysctl net.ipv4.tcp_syncookies=2 (found {:?}); value 1 drops valid XDP-challenged handshakes when the kernel listen queue is not full",
            raw.trim()
        );
    }
    Ok(())
}

fn verify_syncookie_sysctl(config: &super::config::Config) -> Result<()> {
    if !config.syncookie.enabled {
        return Ok(());
    }
    let val = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_syncookies").unwrap_or_default();
    verify_syncookie_sysctl_value(true, &val)
}

pub fn run_with_extensions(
    options: Options,
    extensions: crate::ext::RuntimeExtensions,
) -> Result<()> {
    let initial =
        Inputs::read(&options.source, options.config.as_deref())?.prepare(&options.clang, None)?;
    anyhow::ensure!(
        initial.metadata.dispatcher_config.is_none(),
        "dispatcher artifacts must be attached with libxdp/xdp-loader; compile without --dispatcher for rgnix run"
    );
    verify_syncookie_sysctl(&initial.config)?;
    let interfaces = super::resolve_interfaces(&options.interface)?;
    let multi = interfaces.len() > 1;
    let display_interface = interfaces.join(",");
    if multi
        && let Some(base_pin) = options.pin_dir.as_deref()
        && !base_pin.exists()
    {
        std::fs::create_dir(base_pin).with_context(|| {
            format!("create XDP multi-interface pin root {}", base_pin.display())
        })?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(base_pin, std::fs::Permissions::from_mode(0o700))?;
    }
    let mut pins_list = Vec::with_capacity(interfaces.len());
    let mut loaded_list = Vec::with_capacity(interfaces.len());
    for iface in &interfaces {
        let per_pin = if multi {
            options.pin_dir.as_ref().map(|d| d.join(iface))
        } else {
            options.pin_dir.clone()
        };
        let pins = Pins::open_with_options(
            iface,
            options.mode,
            per_pin,
            options.lock_dir.as_deref(),
            options.persist,
            false,
        )?;
        let loaded = Loaded::configured(initial.clone(), Some(&pins.path))?;
        pins_list.push(pins);
        loaded_list.push(loaded);
    }
    let mut loaded_iter = loaded_list.into_iter();
    let primary_loaded = loaded_iter.next().expect("at least one interface");
    let extra_loaded: Vec<Loaded> = loaded_iter.collect();
    let xdp_workers = crate::runtime::env_parse_clamped("RGNIX_XDP_WORKER_THREADS", 2usize, 1, 32);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(xdp_workers)
        .enable_all()
        .build()?;
    let history_cipher = extensions.history_cipher.clone();
    let audit_sink = extensions.audit_sink.clone();
    let auth_verifier = extensions.auth_verifier.clone();
    let admin_tls_source = extensions.admin_tls_source.clone();
    let bg_services = extensions.background_services;
    runtime.block_on(async move {
        let listener = TcpListener::bind(options.admin).await.context("bind XDP management listener")?;
        let ban_listener = options
            .ban_socket
            .as_deref()
            .map(|path| super::handoff::ban_server::bind(path, options.ban_socket_gid))
            .transpose()?;
        let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let registry = prometheus::Registry::new();
        let exporter = crate::otlp::Exporter::start_network(options.otlp.clone(), &registry)?
            .map(Arc::new);
        let mut state = State { desired: primary_loaded.candidate.input_digest.clone(), loaded: primary_loaded, extra_loaded, previous: [0; 32], previous_rules: BTreeMap::new(), generation: 1, reload_failures: 0,
            last_error: None, history_error: None, applied_at: now(), interface: display_interface.clone(), interfaces: interfaces.clone(), mode: options.mode, persistent: options.persist, rate_entries: 0, dynamic_ban_entries: 0, dynamic_ban_rejected: 0, registry };
        let mut attachments = Vec::with_capacity(interfaces.len());
        attachments.push(pins_list[0].attach(&mut state.loaded, &interfaces[0], options.mode, options.persist)?);
        for idx in 1..interfaces.len() {
            attachments.push(pins_list[idx].attach(&mut state.extra_loaded[idx - 1], &interfaces[idx], options.mode, options.persist)?);
        }
        save_history(&mut state, &options, history_cipher.as_deref());
        if let Some(sink) = &audit_sink {
            let detail = format!("interface={} digest={}", display_interface, state.loaded.candidate.digest);
            let rec = crate::audit::AuditRecord::new("xdp-agent", "xdp/attach", state.generation, "committed", false).with_detail(Some(&detail));
            if let Err(e) = sink.record_event(&rec) {
                log::error!("XDP attach audit: {e}");
            }
        }
        let state = Arc::new(Mutex::new(state));
        let admin_state = state.clone();
        let mut management = tokio::spawn(async move {
            super::management::serve_with_extensions(listener, admin_state, auth_verifier, admin_tls_source).await
        });
        let (bg_shut_tx, bg_shut_rx) = tokio::sync::watch::channel(false);
        let bg_handles: Vec<_> = bg_services
            .into_iter()
            .map(|(_name, svc)| {
                let rx = bg_shut_rx.clone();
                tokio::spawn(async move {
                    svc.start_with_context(crate::runtime::BackgroundContext {
                        shutdown: rx,
                        shared: None,
                    })
                    .await;
                })
            })
            .collect();
        let ban_task = ban_listener.map(|sock| {
            let ban_state = state.clone();
            let gid = options.ban_socket_gid;
            tokio::spawn(async move {
                if let Err(err) = super::handoff::ban_server::serve(sock, ban_state, gid).await {
                    log::error!("XDP dynamic ban server stopped unexpectedly: {err:#}");
                }
            })
        });
        let tick_ms = crate::runtime::env_parse_clamped("RGNIX_XDP_TICK_MS", 200u64, 50, 5000);
        let rate_scan_secs =
            crate::runtime::env_parse_clamped("RGNIX_XDP_RATE_SCAN_SECS", 30u64, 5, 600);
        let prune_every = (5000u64 / tick_ms).max(1);
        let rate_scan_every = ((rate_scan_secs * 1000) / tick_ms).max(1);
        let watch_every = ((options.watch_interval.saturating_mul(1000)) / tick_ms).max(1);
        let mut tick = tokio::time::interval(Duration::from_millis(tick_ms));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut ticks = 0u64;
        let scan_in_flight = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut attempted = state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .loaded
            .candidate
            .input_digest
            .clone();
        log::info!("XDP attached interface={} mode={:?} admin={} persistent={}", display_interface, options.mode, options.admin, options.persist);
        'agent: loop {
            let forced = tokio::select! {
                _ = term.recv() => break,
                _ = interrupt.recv() => break,
                result = &mut management => { result??; anyhow::bail!("XDP management stopped"); }
                _ = hup.recv() => true,
                _ = tick.tick() => {
                    for att in &attachments {
                        att.check()?;
                    }
                    ticks += 1;
                    let do_prune = ticks.is_multiple_of(prune_every);
                    let do_rate_entries = ticks.is_multiple_of(rate_scan_every);
                    if do_prune || do_rate_entries {
                        // Offload large BPF map scans (up to 65k/131k entries) onto the
                        // blocking pool so the 2-thread Tokio runtime stays responsive for
                        // /healthz, /readyz, and ban-socket requests.
                        if !scan_in_flight.swap(true, std::sync::atomic::Ordering::AcqRel) {
                            let bg_state = state.clone();
                            let bg_exporter = exporter.clone();
                            let bg_flag = scan_in_flight.clone();
                            tokio::task::spawn_blocking(move || {
                                struct Reset(Arc<std::sync::atomic::AtomicBool>);
                                impl Drop for Reset {
                                    fn drop(&mut self) {
                                        self.0.store(false, std::sync::atomic::Ordering::Release);
                                    }
                                }
                                let _reset = Reset(bg_flag);
                                let mut active = bg_state.lock().unwrap_or_else(|e| e.into_inner());
                                if let Err(err) = active.export_events(bg_exporter.as_deref()) {
                                    log::warn!("XDP event export failed: {err:#}");
                                }
                                if do_prune
                                    && let Ok((entries, _)) = active.prune_dynamic_bans()
                                {
                                    active.dynamic_ban_entries = entries;
                                }
                                if do_rate_entries {
                                    match active.rate_entries() {
                                        Ok(entries) => active.rate_entries = entries,
                                        Err(err) => log::warn!("XDP rate_entries scan failed: {err:#}"),
                                    }
                                }
                            });
                        }
                    } else if let Ok(mut active) = state.try_lock() {
                        active.export_events(exporter.as_deref())?;
                    }
                    if options.watch_interval == 0 || !ticks.is_multiple_of(watch_every) { continue; }
                    false
                }
            };
            let inputs = match Inputs::read(&options.source, options.config.as_deref()) {
                Ok(inputs) => inputs,
                Err(error) => {
                    let key = format!("invalid:{error:#}");
                    if forced || attempted != key {
                        attempted = key;
                        let mut active = state.lock().unwrap_or_else(|e| e.into_inner()); active.desired = "invalid".into(); active.failed(error);
                    }
                    continue;
                }
            };
            if !forced && inputs.digest == attempted { continue; }
            attempted = inputs.digest.clone();
            let old: Candidate = {
                let mut active = state.lock().unwrap_or_else(|e| e.into_inner()); active.desired = inputs.digest.clone(); active.loaded.candidate.clone()
            };
            let clang = options.clang.clone();
            let pin_paths: Vec<PathBuf> = pins_list.iter().map(|p| p.path.clone()).collect();
            let mut worker = tokio::task::spawn_blocking(move || -> Result<Vec<Loaded>> {
                let candidate = inputs.prepare(&clang, Some(&old))?;
                anyhow::ensure!(candidate.metadata.dispatcher_config.is_none(), "cannot publish a dispatcher artifact to an exclusive agent");
                verify_syncookie_sysctl(&candidate.config)?;
                pin_paths
                    .iter()
                    .map(|p| Loaded::configured(candidate.clone(), Some(p)))
                    .collect()
            });
            let result = loop {
                tokio::select! {
                    _ = term.recv() => break 'agent,
                    _ = interrupt.recv() => break 'agent,
                    _ = tick.tick() => {
                        for att in &attachments {
                            att.check()?;
                        }
                        if let Ok(mut active) = state.try_lock() {
                            active.export_events(exporter.as_deref())?;
                        }
                    }
                    result = &mut management => { result??; anyhow::bail!("XDP management stopped"); }
                    result = &mut worker => break result.unwrap_or_else(|error| Err(error.into())),
                }
            };
            let mut active = state.lock().unwrap_or_else(|e| e.into_inner());
            let result = result.and_then(|mut next_list| {
                if next_list[0].candidate.digest == active.loaded.candidate.digest {
                    let cand = next_list[0].candidate.clone();
                    active.loaded.candidate = cand.clone();
                    for extra in &mut active.extra_loaded {
                        extra.candidate = cand.clone();
                    }
                    active.last_error = None; return Ok(());
                }
                for (idx, next) in next_list.iter_mut().enumerate() {
                    next.bind_owner(pins_list[idx].owner)?;
                    next.set_rate_divisor(super::lifecycle::rate_divisor_for_interface(&interfaces[idx]))?;
                }
                let previous = active.all_stats()?;
                let rules = active.rules()?;
                if options.persist {
                    for (idx, next) in next_list.iter().enumerate() {
                        pins_list[idx].pin_program(next)?;
                    }
                }
                attachments[0].replace(&active.loaded, &next_list[0])?;
                for idx in 1..interfaces.len() {
                    attachments[idx].replace(&active.extra_loaded[idx - 1], &next_list[idx])?;
                }
                for (i, count) in previous.into_iter().enumerate() { active.previous[i] = active.previous[i].saturating_add(count); }
                active.previous_rules = rules.into_iter().filter(|row| next_list[0].candidate.metadata.rules.iter().any(|r| r.name == row.rule) || super::config::SYSTEM_RULES.contains(&row.rule.as_str())).map(|row| (row.rule, [row.pass, row.drop, row.would_drop])).collect();
                let mut next_iter = next_list.into_iter();
                active.loaded = next_iter.next().expect("primary loaded");
                active.extra_loaded = next_iter.collect();
                if options.persist {
                    if let Err(error) = pins_list[0].prune_programs(&active.loaded) { log::warn!("XDP program pin cleanup: {error:#}"); }
                    for idx in 1..interfaces.len() {
                        if let Err(error) = pins_list[idx].prune_programs(&active.extra_loaded[idx - 1]) { log::warn!("XDP program pin cleanup: {error:#}"); }
                    }
                }
                active.generation += 1; active.applied_at = now(); active.last_error = None;
                if let Err(error) = active.loaded.prune_rates() { log::warn!("XDP old limiter state cleanup: {error:#}"); }
                for extra in &mut active.extra_loaded {
                    if let Err(error) = extra.prune_rates() { log::warn!("XDP old limiter state cleanup: {error:#}"); }
                }
                save_history(&mut active, &options, history_cipher.as_deref());
                if let Some(sink) = &audit_sink {
                    let detail = format!("interface={} digest={}", display_interface, active.loaded.candidate.digest);
                    let rec = crate::audit::AuditRecord::new("xdp-agent", "xdp/reload", active.generation, "committed", false).with_detail(Some(&detail));
                    if let Err(e) = sink.record_event(&rec) {
                        log::error!("XDP reload audit: {e}");
                    }
                }
                log::info!("XDP policy published generation={} revision={}", active.generation, active.loaded.candidate.digest);
                Ok(())
            });
            if let Err(error) = result {
                if let Some(sink) = &audit_sink {
                    let detail = format!("interface={} error={error:#}", display_interface);
                    let rec = crate::audit::AuditRecord::new("xdp-agent", "xdp/reload", active.generation, "rejected", false).with_detail(Some(&detail));
                    let _ = sink.record_event(&rec);
                }
                active.failed(error);
            }
        }
        let _ = bg_shut_tx.send(true);
        for handle in bg_handles {
            let _ = tokio::time::timeout(Duration::from_secs(2), handle).await;
        }
        management.abort();
        if let Some(task) = ban_task {
            task.abort();
        }
        if let Some(path) = options.ban_socket.as_deref() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(exp) = &exporter {
            exp.shutdown();
        }
        drop(attachments);
        log::info!("XDP agent stopped; persistent={}", options.persist);
        Ok(())
    })
}
fn save_history(
    state: &mut State,
    options: &Options,
    cipher: Option<&dyn crate::history::HistoryCipher>,
) {
    if let Some(path) = &options.history_dir {
        state.history_error =
            super::history::save_with_cipher(path, &state.loaded.candidate, cipher)
                .err()
                .map(|e| format!("{e:#}"));
        if let Some(error) = &state.history_error {
            log::error!("XDP history persistence failed: {error}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn syncookie_sysctl_guard_requires_value_two() {
        assert!(verify_syncookie_sysctl_value(false, "0").is_ok());
        assert!(verify_syncookie_sysctl_value(false, "1").is_ok());
        assert!(verify_syncookie_sysctl_value(true, "2\n").is_ok());
        assert!(verify_syncookie_sysctl_value(true, "1\n").is_err());
        assert!(verify_syncookie_sysctl_value(true, "0").is_err());
        assert!(verify_syncookie_sysctl_value(true, "").is_err());
    }
}
