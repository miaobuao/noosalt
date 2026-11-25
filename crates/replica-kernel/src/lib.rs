//! Deterministic file/directory metadata, access-control and key-distribution model,
//! without network or storage IO or application-content semantics.
//!
//! Resource metadata and control evidence share strict canonical encoding.
//! Neither is an encrypted transport protocol. File roots are opaque:
//! body/key availability, durable save and recoverable backup are not established.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod authority;
mod control;
mod control_evidence;
mod error;
pub mod files;
pub mod grants;
pub mod identity;
mod journal;
mod kernel;
pub mod keys;
mod lifetime;
pub mod objects;
mod persistent_map;
pub mod replication;
pub mod repository;
pub mod retention;

pub use control::{Appointment, ControlAction, ControlRecord, Request, SignedRequest};
pub use control_evidence::{ControlEvidence, ControlEvidenceKey, replay_user_identity};
pub use error::RuleError;
pub use grants::{
    AdmitMemberAction, GrantAction, GrantAudience, SignedGrantV1, WriteResourceAction,
};
pub use journal::ControlStatus;
pub use kernel::{
    Caller, ControlCheckpoint, ControlTransition, DeviceSession, DeviceSessionInvalidated,
    DeviceSessionStart, DirectoryWritePlan, DomainControlIntakeInvalidated,
    DomainControlPreviewStep, DomainIndexHandle, FileReadHandle, FileReadRequest, FileWritePlan,
    HistoricalFactEvidence, HistoricalFileRecoveryInput, HistoricalPhaseMaterial,
    HistoricalPhaseSecretHandle, HistoryKeyPublication, Kernel, KeyPublication, LocalWorkHandle,
    LogWritePlan, OpenedFileRecoveryBundle, PendingDeviceSession, PhaseSecretHandle,
    PlannedFileRecoveryBasis, PreparedAdmission, PreparedKeyDistribution, ReadHandle,
    RecoveryBundleBodyCheck, RecoveryBundleError, RecoveryBundleRangeReader,
    RecoveryBundleReadStep, RecoverySession, RecoverySessionInvalidated, RecoverySessionStart,
    ReplicaCandidateStatus, ReplicaDomainControlIntake, ReplicaDomainControlView,
    ReplicaDomainSealIntake, ReplicaFileIntake, ReplicaFileView, ReplicaIntake, ReplicaInvalidated,
    ReplicaInventoryChanged, ReplicaInventoryCursor, ReplicaInventoryPage,
    ReplicaInventorySnapshot, ReplicaUserControlIntake, ReplicaView, UserControlIntakeInvalidated,
    VerifiedHistoricalFileRecovery, VerifiedRecoveryBundleBody, WorkDisposition,
    open_file_recovery_bundle, seal_file_recovery_bundle, verify_historical_file_recovery,
};
pub use keys::{PhaseAccessGrant, PublicReadKeyMaterial};
pub use protocol_types::{DeviceRef, DomainVisibility, GroupId, Subject};
