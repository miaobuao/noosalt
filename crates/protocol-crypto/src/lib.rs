//! Purpose-separated cryptographic operations, without content interpretation,
//! resource authorization, persistence or platform randomness implementations.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

mod blind_mailbox;
mod ceremony;
mod compression;
mod conversation;
mod custody;
mod device;
mod error;
mod hpke;
mod index;
mod keyhost;
mod local;
mod metadata;
mod object;
mod ports;
mod private_keys;
mod recovery;
mod signature;

pub use blind_mailbox::{
    blind_bucket_routing_key, blind_envelope_routing_key, derive_blind_bucket_tag,
    derive_domain_blind_bucket_key, open_blind_envelope, open_group_blind_envelope,
    seal_blind_envelope, seal_group_blind_envelope, select_rendezvous_peers,
    try_open_envelope_key_slots,
};
pub use ceremony::CeremonySecret;
pub use compression::{
    ZSTD_DEFAULT_LEVEL, ZSTD_MAX_WINDOW_LOG, compress_payload_selective,
    decompress_payload_bounded, try_compress_payload,
};
pub use conversation::{open_conversation_invite, seal_conversation_invite};
pub use custody::{
    CustodianSigner, CustodianSigningKey, sign_custodian_receipt, sign_device_custody_receipt,
    verify_custody_receipt_signature,
};
pub use device::{
    DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, ManagementSigner, ManagementSigningKey,
    RecoverySigner, RecoverySigningPurpose,
};
pub use error::CryptoError;
pub use hpke::{
    HpkeReceivingKey, PhaseSecret, RecoveryBundleKey, RecoveryMaterialBinding,
    RecoveryMaterialCheck, RecoveryReceivingKey, VerifiedRecoveryMaterial,
    open_history_key_envelope, open_index_envelope, open_key_envelope, open_recovery_key_envelope,
    seal_history_key_envelope, seal_index_envelope, seal_key_envelope, seal_recovery_key_envelope,
};
pub use index::{ChunkFingerprint, DomainIndexKey};
pub use keyhost::{
    KeyHostError, KeyHostInteraction, ProtectedStoreKey, StoreKeyHost, StoreKeyProtection,
};
pub use local::{LocalStoreKey, open_local_record, seal_local_record};
pub use metadata::{
    open_fact_metadata, open_signed_fact_metadata, seal_fact_metadata, sign_fact_envelope,
    verify_fact_envelope,
};
pub use object::{
    AeadOpenedPlaintext, ObjectBinding, ObjectKey, SealedObject, open_object, seal_object,
};
pub use ports::{EntropySource, EntropyUnavailable};
pub use private_keys::ProtectablePrivateKey;
pub use recovery::{open_recovery_bundle, seal_recovery_bundle};
pub use signature::{SigningDomain, verify_ed25519_public_key, verify_ed25519_signature};
