#[cfg(feature = "xdp")]
pub(crate) mod artifact;
#[cfg(feature = "xdp")]
pub(crate) mod builtin;
#[cfg(feature = "xdp")]
mod cli;
#[cfg(feature = "xdp")]
pub(crate) mod compiler;
#[cfg(feature = "xdp")]
pub(crate) mod config;
#[cfg(all(target_os = "linux", feature = "xdp"))]
mod diagnostics;
#[cfg(all(target_os = "linux", feature = "xdp", feature = "otlp"))]
mod events;
pub mod handoff;
#[cfg(feature = "xdp")]
mod history;
#[cfg(all(target_os = "linux", feature = "xdp"))]
mod kernel;
#[cfg(all(target_os = "linux", feature = "xdp"))]
mod lifecycle;
#[cfg(all(target_os = "linux", feature = "xdp"))]
mod management;
#[cfg(all(target_os = "linux", feature = "xdp"))]
pub(crate) mod maps;
#[cfg(all(target_os = "linux", feature = "xdp"))]
mod service;

#[cfg(feature = "xdp")]
pub(crate) use cli::read_object;
#[cfg(all(target_os = "linux", feature = "xdp"))]
pub(crate) use cli::resolve_interfaces;
#[cfg(feature = "xdp")]
pub use cli::{Command, Mode, run, run_with_extensions};
