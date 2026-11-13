//! Deterministic file/directory metadata, access-control and key-distribution model,
//! without network or storage IO or application-content semantics.
//!
//! Model signing bytes describe in-memory transitions, not a frozen transport
//! format. File roots are opaque: neither body availability, payload decryption,
//! durable save nor recoverable backup is established here.

pub mod authority;
mod control;
mod error;
pub mod files;
pub mod identity;
mod journal;
mod kernel;
pub mod keys;

pub use control::{
    Appointment, ControlAction, ControlRecord, DeviceRef, Request, SignedRequest, Subject,
};
pub use error::RuleError;
pub use journal::ControlStatus;
pub use kernel::{
    Caller, Kernel, KeyPublication, PreparedAdmission, PreparedKeyDistribution, ReadHandle,
    WorkDisposition,
};
