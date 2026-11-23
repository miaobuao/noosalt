//! Consolidated replica-kernel TLC trace conformance suite.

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
#[path = "model/support.rs"]
mod support;
#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

#[path = "device_session_conformance.rs"]
mod device_session_conformance;
#[path = "key_distribution_conformance.rs"]
mod key_distribution_conformance;
#[path = "recovery_session_conformance.rs"]
mod recovery_session_conformance;
#[path = "resource_read_conformance.rs"]
mod resource_read_conformance;
#[path = "resource_seal_chain_conformance.rs"]
mod resource_seal_chain_conformance;
#[path = "retention_lease_conformance.rs"]
mod retention_lease_conformance;
#[path = "seal_conformance.rs"]
mod seal_conformance;
#[path = "signed_grants_conformance.rs"]
mod signed_grants_conformance;
#[path = "trace_replay.rs"]
mod trace_replay_tests;
#[path = "unified_policy_conformance.rs"]
mod unified_policy_conformance;
#[path = "write_policy_conformance.rs"]
mod write_policy_conformance;
