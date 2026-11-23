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

mod ceremony;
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

pub use ceremony::CeremonySecret;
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
