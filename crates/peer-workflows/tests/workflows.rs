//! Consolidated peer-workflows in-memory unit & workflow integration suite.

#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "support/cases.rs"]
mod cases;
#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "support/file_body.rs"]
mod file_body;
#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "startup/model.rs"]
mod model;
mod support;

#[path = "control_evidence.rs"]
mod control_evidence;
#[path = "control_persistence.rs"]
mod control_persistence;
#[path = "crypto_ready.rs"]
mod crypto_ready;
#[path = "custody.rs"]
mod custody;
#[path = "domain_index.rs"]
mod domain_index;
#[path = "domain_rotation.rs"]
mod domain_rotation;
#[path = "file_commit.rs"]
mod file_commit;
#[path = "file_edit.rs"]
mod file_edit;
#[path = "file_import.rs"]
mod file_import;
#[path = "file_protection.rs"]
mod file_protection;
#[path = "file_read.rs"]
mod file_read;
#[path = "files.rs"]
mod files;
#[path = "history_keys.rs"]
mod history_keys;
#[path = "host.rs"]
mod host;
#[path = "intent.rs"]
mod intent;
#[path = "management.rs"]
mod management;
#[path = "object_collection.rs"]
mod object_collection;
#[path = "object_persistence.rs"]
mod object_persistence;
#[path = "object_work.rs"]
mod object_work;
#[path = "persistence.rs"]
mod persistence;
#[path = "phase_secrets.rs"]
mod phase_secrets;
#[path = "private_content.rs"]
mod private_content;
#[path = "private_keys.rs"]
mod private_keys;
#[path = "product.rs"]
mod product;
#[path = "resource_persistence.rs"]
mod resource_persistence;
#[path = "resource_seal_chains.rs"]
mod resource_seal_chains;
#[path = "resource_seals.rs"]
mod resource_seals;
#[path = "session_creation.rs"]
mod session_creation;
#[path = "session_snapshot.rs"]
mod session_snapshot;
#[path = "startup.rs"]
mod startup;
#[path = "unified_policy_workflows.rs"]
mod unified_policy_workflows;
#[path = "user_setup.rs"]
mod user_setup;
