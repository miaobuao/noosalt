//! Consolidated peer-workflows standalone TLC trace conformance suite.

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
#[path = "support/file_body.rs"]
mod file_body;
mod support;
#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

#[path = "body_check_conformance.rs"]
mod body_check_conformance;
#[path = "custody_service_conformance.rs"]
mod custody_service_conformance;
#[path = "file_protection_conformance.rs"]
mod file_protection_conformance;
#[path = "pairing_outbox_conformance.rs"]
mod pairing_outbox_conformance;
