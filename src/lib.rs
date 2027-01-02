#![recursion_limit = "256"]

pub mod acme;
mod admission;
pub mod audit;
pub mod backend;
pub mod body;
pub mod cache;
mod certificates;
pub mod cli;
pub mod compression;
pub mod config;
pub(crate) mod controls;
pub mod cors;
pub mod defense;
pub mod diagnostics;
pub mod error;
pub mod ext;
pub mod fleet;
pub mod gateway;
mod headers;
pub mod history;
pub mod http_client;
pub mod identity;
pub mod ingress;
pub mod io_uring;
pub mod logging;
mod maintenance;
pub mod migration;
pub mod model;
pub mod otlp;
pub mod proxy;
mod proxy_protocol;
pub mod regex_util;
pub mod rollout;
mod routing;
pub mod runtime;
pub mod script;
pub mod security;
pub mod telemetry;
pub mod tenancy;
pub mod tls_policy;
pub mod traffic;
pub mod upstream;
pub mod xdp;

#[cfg(test)]
mod prop_tests;
