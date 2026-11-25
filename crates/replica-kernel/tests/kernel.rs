//! Consolidated replica-kernel unit & integration test suite.

#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;

#[path = "append_log.rs"]
mod append_log;
#[path = "codec.rs"]
mod codec;
#[path = "control_codec.rs"]
mod control_codec;
#[path = "file_content.rs"]
mod file_content;
#[path = "historical_recovery.rs"]
mod historical_recovery;
#[path = "object_joining.rs"]
mod object_joining;
#[path = "object_ranges.rs"]
mod object_ranges;
#[path = "object_streams.rs"]
mod object_streams;
#[path = "objects.rs"]
mod objects;
#[path = "pairing_invitation_codec.rs"]
mod pairing_invitation_codec;
#[cfg(not(target_arch = "wasm32"))]
#[path = "proptest_kernel.rs"]
mod proptest_kernel;
#[path = "public_read_replication.rs"]
mod public_read_replication;
#[path = "resource_reads.rs"]
mod resource_reads;
#[path = "sharded_key_distribution.rs"]
mod sharded_key_distribution;
