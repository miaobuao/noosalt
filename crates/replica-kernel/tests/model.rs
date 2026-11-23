#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#[path = "model/authority.rs"]
mod authority;
#[path = "model/capabilities.rs"]
mod capabilities;
#[path = "model/directory.rs"]
mod directory;
#[path = "model/facts.rs"]
mod facts;
#[path = "model/file_reads.rs"]
mod file_reads;
#[path = "model/file_writes.rs"]
mod file_writes;
#[cfg(not(target_arch = "wasm32"))]
#[path = "model/formal.rs"]
mod formal;
#[path = "model/grants.rs"]
mod grants;
#[path = "model/history.rs"]
mod history;
#[path = "model/history_keys.rs"]
mod history_keys;
#[path = "model/identity.rs"]
mod identity;
#[path = "model/keys.rs"]
mod keys;
#[path = "model/linear_history.rs"]
mod linear_history;
#[path = "model/pending.rs"]
mod pending;
#[path = "model/recovery_sessions.rs"]
mod recovery_sessions;
#[path = "model/replicas.rs"]
mod replicas;
#[path = "model/scopes.rs"]
mod scopes;
#[path = "model/sessions.rs"]
mod sessions;
#[path = "model/support.rs"]
mod support;
#[path = "model/write_policy.rs"]
mod write_policy;
