#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
use crate::telemetry::IoUringMetrics;
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
use anyhow::bail;
use anyhow::{Result, ensure};
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
use std::sync::Arc;

#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub(crate) mod driver;
pub(crate) mod fs;
#[cfg(all(target_os = "linux", feature = "io-uring"))]
pub(crate) mod net;
#[cfg(test)]
mod tests;

#[cfg(all(target_os = "linux", feature = "io-uring"))]
#[allow(unused_imports)]
pub(crate) use driver::{WorkerGuard, is_active, net_is_active};

#[derive(
    Clone,
    Copy,
    Debug,
    Default,
    PartialEq,
    Eq,
    clap::ValueEnum,
    serde::Serialize,
    serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Auto,
    Off,
    On,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeReport {
    pub available: bool,
    pub single_issuer: bool,
    pub coop_taskrun: bool,
    pub defer_taskrun: bool,
    pub op_read: bool,
    pub op_write: bool,
    pub op_fsync: bool,
    pub op_unlinkat: bool,
    pub op_openat: bool,
    pub op_openat2: bool,
    pub op_accept: bool,
    pub op_recv: bool,
    pub op_send: bool,
    pub op_send_zc: bool,
    pub op_poll_add: bool,
    pub op_shutdown: bool,
    pub buf_ring: bool,
    pub net_available: bool,
    pub send_zc_active: bool,
    pub reason: &'static str,
    pub net_reason: &'static str,
}

impl ProbeReport {
    pub fn unavailable_with_net(reason: &'static str, net_reason: &'static str) -> Self {
        Self {
            reason,
            net_reason,
            ..Self::default()
        }
    }
    pub fn unavailable(reason: &'static str) -> Self {
        Self::unavailable_with_net(reason, reason)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(not(all(target_os = "linux", feature = "io-uring")), allow(dead_code))]
pub(crate) struct RuntimeConfig {
    pub(crate) active: bool,
    pub(crate) required: bool,
    pub(crate) entries: u32,
    pub(crate) net_active: bool,
    pub(crate) net_required: bool,
    pub(crate) buf_ring_entries: u16,
    pub(crate) send_zc: bool,
    pub(crate) probe: ProbeReport,
}

impl RuntimeConfig {
    #[cfg(test)]
    pub(crate) fn disabled() -> Self {
        Self::from_probe(1024, 256, ProbeReport::unavailable("disabled"))
    }
    #[cfg(test)]
    pub(crate) const fn from_probe(
        entries: u32,
        buf_ring_entries: u16,
        probe: ProbeReport,
    ) -> Self {
        Self {
            active: probe.available,
            required: false,
            entries,
            net_active: probe.net_available,
            net_required: false,
            buf_ring_entries,
            send_zc: probe.send_zc_active,
            probe,
        }
    }
    pub(crate) const fn from_probe_with_modes(
        entries: u32,
        buf_ring_entries: u16,
        mode: Mode,
        net_mode: Mode,
        probe: ProbeReport,
    ) -> Self {
        Self {
            active: probe.available,
            required: matches!(mode, Mode::On),
            entries,
            net_active: probe.net_available,
            net_required: matches!(net_mode, Mode::On),
            buf_ring_entries,
            send_zc: probe.send_zc_active,
            probe,
        }
    }
}

pub fn validate_entries(entries: u32) -> Result<()> {
    ensure!(
        (64..=16384).contains(&entries) && entries.is_power_of_two(),
        "invalid io-uring-entries"
    );
    Ok(())
}

pub fn validate_buf_ring_entries(entries: u16) -> Result<()> {
    ensure!(
        (64..=4096).contains(&entries) && entries.is_power_of_two(),
        "invalid io-uring-buf-ring-entries"
    );
    Ok(())
}

pub fn probe(mode: Mode, entries: u32) -> Result<ProbeReport> {
    probe_with_net(mode, Mode::Off, entries, 256, false)
}

pub fn probe_with_net(
    mode: Mode,
    net_mode: Mode,
    entries: u32,
    buf_ring_entries: u16,
    want_send_zc: bool,
) -> Result<ProbeReport> {
    validate_entries(entries)?;
    validate_buf_ring_entries(buf_ring_entries)?;
    if mode == Mode::Off {
        ensure!(
            net_mode != Mode::On,
            "--io-uring-net on requires --io-uring enabled"
        );
        return Ok(ProbeReport::unavailable("disabled"));
    }
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    return driver::probe_kernel(mode, net_mode, entries, buf_ring_entries, want_send_zc);
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    {
        let _ = want_send_zc;
        let r = if cfg!(target_os = "linux") {
            "feature_disabled"
        } else {
            "unsupported_platform"
        };
        if mode == Mode::On || net_mode == Mode::On {
            bail!("io_uring unavailable ({r})");
        }
        Ok(ProbeReport::unavailable_with_net(
            r,
            if net_mode == Mode::Off { "disabled" } else { r },
        ))
    }
}

#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
pub(crate) fn is_active() -> bool {
    false
}
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
#[allow(dead_code)]
pub(crate) fn net_is_active() -> bool {
    false
}
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
pub(crate) struct WorkerGuard;
#[cfg(not(all(target_os = "linux", feature = "io-uring")))]
impl WorkerGuard {
    pub(crate) fn install(cfg: &RuntimeConfig, _: Arc<IoUringMetrics>) -> Result<Self> {
        validate_entries(cfg.entries)?;
        validate_buf_ring_entries(cfg.buf_ring_entries)?;
        bail!("io_uring driver unavailable")
    }
    pub(crate) async fn shutdown(self) {}
}
