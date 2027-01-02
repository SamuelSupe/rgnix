pub mod access_baseline;
#[cfg(feature = "kubernetes")]
pub(crate) mod build;
#[cfg(feature = "kubernetes")]
pub(crate) mod checkpoint;
#[cfg(feature = "kubernetes")]
pub(crate) mod controller;
#[cfg(feature = "kubernetes")]
pub mod operator;
#[cfg(feature = "kubernetes")]
mod preflight;
#[cfg(feature = "kubernetes")]
pub mod proxy_config;
#[cfg(feature = "kubernetes")]
pub(crate) mod references;
#[cfg(feature = "kubernetes")]
pub(crate) mod route_policy;
pub(crate) mod routes;
pub mod security_policy;
pub(crate) mod spec;
#[cfg(feature = "kubernetes")]
pub(crate) mod status;
pub(crate) mod timeouts;
#[cfg(feature = "kubernetes")]
pub(crate) mod tls_policy;
#[cfg(feature = "kubernetes")]
pub use controller::{Options, run, validate_secret_label_selector};
#[cfg(feature = "kubernetes")]
pub(crate) use preflight::{PreviewInput, managed, validate};
pub use routes::{Policy, Routing};
pub const CONTROLLER: &str = "rgnix.io/gateway-controller";
pub const GROUP: &str = "gateway.networking.k8s.io";

pub fn validate_controller_name(name: &str) -> anyhow::Result<()> {
    let trimmed = name.trim();
    anyhow::ensure!(
        !trimmed.is_empty()
            && trimmed.len() <= 253
            && trimmed.contains('/')
            && !trimmed.chars().any(|c| c.is_control() || c.is_whitespace()),
        "controller-name must be a valid domain/path identifier (e.g. example.io/gateway-controller)"
    );
    Ok(())
}
