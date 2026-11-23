//! Consolidated peer-runtime end-to-end integration test suite.

#![cfg(not(target_arch = "wasm32"))]

#[path = "anti_entropy_and_forward_seal.rs"]
mod anti_entropy_and_forward_seal;
#[path = "gossip_event_driven_sync.rs"]
mod gossip_event_driven_sync;
#[path = "grants_and_sync_progress.rs"]
mod grants_and_sync_progress;
#[path = "phase5_willow_sync_and_concurrency.rs"]
mod phase5_willow_sync_and_concurrency;
#[path = "stage3_sync_custody_and_scaling.rs"]
mod stage3_sync_custody_and_scaling;
#[path = "unified_policy_sync.rs"]
mod unified_policy_sync;
