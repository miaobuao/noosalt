//! Consolidated peer-runtime TLC trace conformance suite.

#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

#[path = "cursor_conformance.rs"]
mod cursor_conformance;
#[path = "gossip_rotation_conformance.rs"]
mod gossip_rotation_conformance;
