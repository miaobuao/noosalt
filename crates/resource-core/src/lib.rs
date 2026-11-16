//! Deterministic file/directory metadata, access-control and key-distribution model,
//! without network or storage IO or application-content semantics.
//!
//! Resource metadata and control evidence share strict canonical encoding.
//! Neither is an encrypted transport protocol. File roots are opaque:
//! body/key availability, durable save and recoverable backup are not established.

pub mod authority;
mod control;
mod error;
pub mod files;
pub mod identity;
mod journal;
mod kernel;
pub mod keys;
mod lifetime;
pub mod objects;
pub mod replication;
pub mod repository;
pub mod retention;

pub use control::{Appointment, ControlAction, ControlRecord, Request, SignedRequest};
pub use error::RuleError;
pub use journal::ControlStatus;
pub use kernel::{
    Caller, ControlCheckpoint, ControlTransition, DeviceSession, DeviceSessionInvalidated,
    DeviceSessionStart, DomainControlIntakeInvalidated, DomainControlPreviewStep,
    DomainIndexHandle, FileReadHandle, FileReadRequest, FileWritePlan, HistoricalFactEvidence,
    HistoricalPhaseSecretHandle, HistoryKeyPublication, Kernel, KeyPublication, LocalWorkHandle,
    PendingDeviceSession, PhaseSecretHandle, PreparedAdmission, PreparedKeyDistribution,
    ReadHandle, RecoverySession, RecoverySessionInvalidated, RecoverySessionStart,
    ReplicaCandidateStatus, ReplicaDomainControlIntake, ReplicaDomainControlView,
    ReplicaFileIntake, ReplicaFileView, ReplicaIntake, ReplicaInvalidated, ReplicaInventoryChanged,
    ReplicaInventoryCursor, ReplicaInventoryPage, ReplicaInventorySnapshot,
    ReplicaUserControlIntake, ReplicaView, UserControlIntakeInvalidated, WorkDisposition,
};
pub use resource_types::{DeviceRef, Subject};
