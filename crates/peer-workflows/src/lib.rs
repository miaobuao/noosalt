//! Recoverable product workflows above the resource kernel. Encrypted operation
//! records are durable workflow data, never capabilities or file-save receipts.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

mod app_records;
mod control_evidence;
mod control_work;
mod conversation;
mod crypto_ready;
mod custody;
mod directories;
mod domain_index;
mod editing;
mod error;
mod facts;
mod fetch;
mod files;
mod history_grant;
mod host;
mod import;
mod intent;
mod invitation;
mod journal;
mod key_shards;
mod keyhost;
mod management;
mod notification;
mod onboarding;
mod operation;
mod outbox;
mod pairing;
mod private_keys;
pub mod product;
mod protection;
mod public_read;
mod reading;
mod recovery_target;
mod replication;
mod rotation;
mod seal_cache;
mod secrets;
mod session;
mod snapshot;
mod startup;
mod store;
mod work;
mod write_grants;

pub use control_evidence::{ControlEvidence, ControlEvidenceKey};
pub use conversation::{
    BlindDepotCursorStateV1, BlindDepotCursorV1, LocalBlindOutboxEntryV1,
    LocalBlindOutboxPayloadV1, LocalConversationLinkV1, LocalConversationReceiptStateV1,
    LocalInviteDeliveryStateV1, LocalReceiptWatermarkV1, MAX_BLIND_DEPOT_CURSORS,
    MAX_BLIND_DEPOT_SEEN_ENVELOPES, MAX_BLIND_RELAYED_OUTBOX_ENTRIES,
    MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, blind_outbox_invite_batch_entry_id,
    blind_outbox_invite_entry_id,
};
pub use crypto_ready::{CryptoReady, CryptoReadyBinding};
pub use custody::{CustodyReceiptSigner, LocalCustodyPhase, LocalCustodySpec, LocalCustodyStatus};
pub use directories::{
    DirectoryEditBasis, DirectoryIntentService, DirectoryOperationStage, DirectoryOperationStatus,
    DirectoryWriteIntent,
};
pub use domain_index::DomainIndexStatus;
pub use editing::{FileEditAssembly, FileEditResult, FileEditStatus};
pub use error::IntentError;
pub use fetch::{
    FileFetchChanged, FileFetchIntent, FileFetchPhase, FileFetchRound, FileFetchStatus,
};
pub use files::{
    FileCommitCheckpoint, FileCommitValidation, FileEditSubmission, FileIntentService,
    FileOperationStage, FileOperationStatus,
};
pub use history_grant::{HistoryKeyGrantIntent, HistoryKeyGrantStatus};
pub use host::{
    EnrolleePairingUnlockAttempt, HostError, HostLockState, ResourceHost, UnlockAttempt,
    UserSetupUnlockAttempt,
};
pub use import::{
    FileImportAppend, FileImportInput, FileImportOrigin, FileImportPhase, FileImportResult,
    FileImportStatus,
};
pub use intent::FileWriteIntent;
pub use invitation::{
    ClaimerInvitationPhase, ClaimerInvitationRecord, ClaimerInvitationStatus, DomainGrantSummary,
    InviterInvitationPhase, InviterInvitationStatus,
};
pub use keyhost::{
    KeyHostError, KeyHostInteraction, ProtectedStoreKey, StoreKeyHost, StoreKeyProtection,
};
pub use onboarding::{
    RecoveryMaterialAction, RecoveryMaterialRequest, UserSetupIdentity, UserSetupStatus,
};
pub use outbox::{OutboxExecution, OutboxIntent, OutboxPhase, OutboxStatus};
pub use pairing::{
    ApproverPairingPhase, ApproverPairingStatus, EnrolleePairingOutcome, EnrolleePairingPhase,
    EnrolleePairingStatus,
};
pub use private_keys::{PrivateKeyBinding, PrivateKeyStatus};
pub use product::{
    AcceptedConversationInvite, ConversationParentAccess, DeviceSummary,
    DomainDeltaCapsuleApplyReport, GcReport, Host, HostStatus, LeasedFileRead, LeasedFileReadPlan,
    LogSegmentSummary, ProductError, SealedWholeFile, VerifiedBlindEnvelope, VerifiedBlindScope,
    execute_leased_file_read, seal_whole_file,
};
pub use protection::{
    CustodyReplicaCheck, CustodyReplicaCheckStep, CustodyReplicaPhase, CustodyReplicaStatus,
    CustodyTaskKey, CustodyTaskKind, FileProtectionPhase, FileProtectionStatus, PendingCustodyTask,
    ProtectionChanged, RecoveryTargetPhase, RecoveryTargetSpec, RecoveryTargetStatus,
};
pub use protocol_types::replication::PublicReadAnchorV1;
pub use public_read::{
    PUBLIC_READ_MIRROR_MAGIC, PublicReadMirrorBundleV1, PublicReadMirrorManifestV1,
};
pub use reading::{
    FileBodyCheck, FilePhaseRecoveryMaterial, FileReadCheckpoint, FileReadStep, FileReadStream,
    ValidatedFileContentClosure, ValidatedFileRecoveryClosure, ValidatedFileRecoveryMaterial,
    open_file_recovery_bundle_with_phrase,
};
pub use recovery_target::{
    RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost, RecoveryMaterialReceipt,
    RecoverySetupRequest,
};
pub use replica_kernel::files::FileContentRef;
pub use replica_kernel::{
    OpenedFileRecoveryBundle, RecoveryBundleBodyCheck, RecoveryBundleError,
    RecoveryBundleRangeReader, RecoveryBundleReadStep, VerifiedHistoricalFileRecovery,
    VerifiedRecoveryBundleBody, open_file_recovery_bundle,
};
pub use replication::{
    ColdCustodyBodyInput, ColdCustodyBodyRound, ColdCustodyBodyStep, DomainBodyBatchOutcome,
    DomainBodyIntake, DomainControlDiscovery, DomainFactBatchOutcome, DomainUserControlDiscovery,
    RecoveryUserControlDiscovery, ReplicaBodyFetchStep, ReplicaBodyInput, ReplicaBodyRound,
    ReplicaBodySelection, ReplicaBodyStep, ReplicaBodyStream, ReplicaBodyTransfer, ReplicaBodyWait,
    ReplicaCustodyUploadInput, ReplicaCustodyUploadRound, ReplicaCustodyUploadStep,
    ReplicaDomainControlRound, ReplicaDomainControlRoundInput, ReplicaDomainControlStep,
    ReplicaInventoryInput, ReplicaInventoryRound, ReplicaInventoryStep, ReplicaMetadataInput,
    ReplicaMetadataRound, ReplicaMetadataSource, ReplicaMetadataStep, ReplicaResourceSealSource,
    ReplicaUserControlInput, ReplicaUserControlRound, ReplicaUserControlRoundInput,
    ReplicaUserControlStep, open_cold_custody_bundle,
};
pub use rotation::{DomainRotationIntent, DomainRotationStatus};
pub use secrets::PhaseSecretStatus;
pub use session::{
    DomainMaterialReconciliation, LocalUserKeys, ReplicaDomainSealRound,
    ReplicaDomainSealRoundInput, ReplicaDomainSealStep, ResourceSession,
};
pub use startup::{
    InstallationKeyAction, InstallationKeyRequest, InstallationStartup, InstallationStartupFailure,
    InstallationStartupState, StartupError,
};
pub use store::{SessionCreation, SessionCreationFailure, SessionCreationPlan};
pub use work::{
    ChunkWorkInput, ChunkWorkPiece, ManifestWorkInput, ManifestWorkPiece, ObjectWorkInput,
    ObjectWorkPhase, ObjectWorkStatus,
};
pub use write_grants::WriteResourceGrantSummary;
