//! Shared pieces of the `limnium` CLI and the `limniumd` daemon:
//! the local IPC protocol, the daemon itself, daemon configuration,
//! and output helpers.

pub mod admin;
pub mod compliance;
pub mod compliance_pack;
pub mod config;
pub mod daemon;
pub mod diagnostics;
pub mod ecosystem;
pub mod fmtutil;
pub mod health;
pub mod hooks;
pub mod i18n;
pub mod ipc;
pub mod maintenance;
pub mod mcp;
pub mod metrics;
pub mod mount;
#[cfg(feature = "otel")]
pub mod otel;
#[cfg(windows)]
pub mod pipe;
pub mod policy_apply;
pub mod power;
pub mod serve;
pub mod service;
pub mod setup;
pub mod throttle;
pub mod witness_server;
