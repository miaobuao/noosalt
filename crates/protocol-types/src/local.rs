//! Local installation bindings and encrypted records, not resource facts.

use crate::cipher::ObjectNonce;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::control::ControlScope;
use crate::{DeviceId, LocalRecordId, LocalStoreId, ManagementKeyId};

mod bootstrap;
pub use bootstrap::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1};

/// Public immutable installation locator, not an authenticated credential,
/// bootstrap phase, platform protection result or completed-install receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalInstallationV1 {
    pub store: LocalStoreId,
}

impl WireValue for LocalInstallationV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.bytes(b"resource-local-installation-v1");
        self.store.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != b"resource-local-installation-v1" {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(Self {
            store: LocalStoreId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalRecordPurpose {
    StoreCheck,
    FileOperation,
    SessionFrontier,
    SessionEntry,
    ObjectWork,
    FileImport,
    /// An authenticated, replayable read-progress blob, not a repository row
    /// or a durable revision receipt. Runtime authority is never included.
    FileReadCheckpoint,
    /// Durable private assembly over one fixed range-import input.
    FileEdit,
    /// Authenticated replayable body-commit progress, not a save receipt.
    FileCommitCheckpoint,
    /// Exact local management result, committed with its control evidence.
    ManagementResult,
    /// Protected material for one exact verified domain-phase distribution.
    DomainPhaseSecret,
    /// Stable material bound to the owner's exact signed domain genesis.
    DomainIndexKey,
    /// Installation-only software private keys, never recovery backups.
    SoftwarePrivateKey,
    /// Sealed personal recovery bundle persisted for retry without root keys.
    RecoveryBundle,
    /// Ciphertext recovery bundle held as custodian for an approved target.
    CustodyBundle,
    /// Persisted idempotent directory workflow state.
    DirectoryOperation,
    /// Persisted idempotent multi-step product workflow state.
    ProductOperation,
    /// Protected material bound to a zero-mnemonic device pairing ceremony.
    PairingCeremony,
    /// Protected material bound to a domain or space invitation.
    Invitation,
    /// Durable single-writer management request queue entry.
    ManagementOutbox,
    /// Approved sandboxed app directory mount grants.
    AppGrant,
    /// Pinned sandboxed app BLAKE3 source tree digest.
    AppPin,
    /// Per-(space, app) encrypted private variable storage entry.
    AppVarEntry,
    /// User-scoped encrypted Local FS storage entry (`/local`).
    LocalFsEntry,
    /// Encrypted compacted state snapshot of a local session.
    SessionSnapshot,
    /// Content-addressed sharded key distribution tree manifest, leaf shard, or verified proof.
    KeyDistributionShard,
    /// Encrypted local store of off-chain single-resource write delegation grants.
    WriteResourceGrant,
    /// Encrypted local binding between a parent collaborative Space and a private conversation domain.
    ConversationLink,
    /// Encrypted local monotonic delivery and read watermark state per private conversation.
    ConversationReceiptState,
    /// Durable local blind-depot delivery outbox and persisted custodian delivery state.
    BlindOutbox,
    /// Persisted incremental pull cursors, TTL dedup set, and management outbox relay index per `(custodian, parent_domain)`.
    BlindDepotCursor,
}

impl WireValue for LocalRecordPurpose {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::StoreCheck => 0,
            Self::FileOperation => 1,
            Self::SessionFrontier => 2,
            Self::SessionEntry => 3,
            Self::ObjectWork => 4,
            Self::FileImport => 5,
            Self::FileReadCheckpoint => 6,
            Self::FileEdit => 7,
            Self::FileCommitCheckpoint => 8,
            Self::ManagementResult => 9,
            Self::DomainPhaseSecret => 10,
            Self::DomainIndexKey => 11,
            Self::SoftwarePrivateKey => 12,
            Self::RecoveryBundle => 13,
            Self::CustodyBundle => 14,
            Self::DirectoryOperation => 15,
            Self::ProductOperation => 16,
            Self::PairingCeremony => 17,
            Self::Invitation => 18,
            Self::ManagementOutbox => 19,
            Self::AppGrant => 20,
            Self::AppPin => 21,
            Self::AppVarEntry => 22,
            Self::LocalFsEntry => 23,
            Self::SessionSnapshot => 24,
            Self::KeyDistributionShard => 25,
            Self::WriteResourceGrant => 26,
            Self::ConversationLink => 27,
            Self::ConversationReceiptState => 28,
            Self::BlindOutbox => 29,
            Self::BlindDepotCursor => 30,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::StoreCheck),
            1 => Ok(Self::FileOperation),
            2 => Ok(Self::SessionFrontier),
            3 => Ok(Self::SessionEntry),
            4 => Ok(Self::ObjectWork),
            5 => Ok(Self::FileImport),
            6 => Ok(Self::FileReadCheckpoint),
            7 => Ok(Self::FileEdit),
            8 => Ok(Self::FileCommitCheckpoint),
            9 => Ok(Self::ManagementResult),
            10 => Ok(Self::DomainPhaseSecret),
            11 => Ok(Self::DomainIndexKey),
            12 => Ok(Self::SoftwarePrivateKey),
            13 => Ok(Self::RecoveryBundle),
            14 => Ok(Self::CustodyBundle),
            15 => Ok(Self::DirectoryOperation),
            16 => Ok(Self::ProductOperation),
            17 => Ok(Self::PairingCeremony),
            18 => Ok(Self::Invitation),
            19 => Ok(Self::ManagementOutbox),
            20 => Ok(Self::AppGrant),
            21 => Ok(Self::AppPin),
            22 => Ok(Self::AppVarEntry),
            23 => Ok(Self::LocalFsEntry),
            24 => Ok(Self::SessionSnapshot),
            25 => Ok(Self::KeyDistributionShard),
            26 => Ok(Self::WriteResourceGrant),
            27 => Ok(Self::ConversationLink),
            28 => Ok(Self::ConversationReceiptState),
            29 => Ok(Self::BlindOutbox),
            30 => Ok(Self::BlindDepotCursor),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Public material identity, not a credential, appointment or key-protection
/// claim. Receiving material is identified by its actual HPKE public key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalPrivateKeyId {
    DeviceSigning(DeviceId),
    Receiving([u8; 32]),
    Management {
        scope: ControlScope,
        key: ManagementKeyId,
    },
}

impl WireValue for LocalPrivateKeyId {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::DeviceSigning(device) => {
                encoder.array(2);
                encoder.unsigned(0);
                device.encode(encoder);
            }
            Self::Receiving(public) => {
                encoder.array(2);
                encoder.unsigned(1);
                encoder.bytes(public);
            }
            Self::Management { scope, key } => {
                encoder.array(3);
                encoder.unsigned(2);
                scope.encode(encoder);
                key.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match (decoder.array_len()?, decoder.unsigned()?) {
            (2, 0) => Ok(Self::DeviceSigning(DeviceId::decode(decoder)?)),
            (2, 1) => Ok(Self::Receiving(decoder.fixed_bytes()?)),
            (3, 2) => Ok(Self::Management {
                scope: ControlScope::decode(decoder)?,
                key: ManagementKeyId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordRevision(u64);

impl RecordRevision {
    pub const FIRST: Self = Self(1);
    pub const SECOND: Self = Self(2);

    pub fn from_u64(value: u64) -> Option<Self> {
        (value != 0).then_some(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }

    pub fn next(self) -> Option<Self> {
        self.0.checked_add(1).map(Self)
    }
}

impl WireValue for RecordRevision {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Self::from_u64(decoder.unsigned()?).ok_or(DecodeError::InvalidValue)
    }
}

/// Supplied by the unlocked store session, never trusted from the ciphertext.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalRecordBinding {
    pub store: LocalStoreId,
    pub record: LocalRecordId,
    pub revision: RecordRevision,
    pub purpose: LocalRecordPurpose,
}

impl WireValue for LocalRecordBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.store.encode(encoder);
        self.record.encode(encoder);
        self.revision.encode(encoder);
        self.purpose.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            store: LocalStoreId::decode(decoder)?,
            record: LocalRecordId::decode(decoder)?,
            revision: RecordRevision::decode(decoder)?,
            purpose: LocalRecordPurpose::decode(decoder)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedLocalRecordV1 {
    pub nonce: ObjectNonce,
    /// Ciphertext followed by the 16-byte authentication tag.
    pub ciphertext: Vec<u8>,
}

impl WireValue for EncryptedLocalRecordV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.nonce.encode(encoder);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let nonce = ObjectNonce::decode(decoder)?;
        let ciphertext = decoder.bytes()?;
        if ciphertext.len() < 16 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            nonce,
            ciphertext: ciphertext.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn session_snapshot_purpose_has_canonical_tag_24() {
        assert_eq!(
            LocalRecordPurpose::SessionSnapshot.to_canonical_bytes(),
            [0x18, 24]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 24]),
            Ok(LocalRecordPurpose::SessionSnapshot)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn key_distribution_shard_purpose_has_canonical_tag_25() {
        assert_eq!(
            LocalRecordPurpose::KeyDistributionShard.to_canonical_bytes(),
            [0x18, 25]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 25]),
            Ok(LocalRecordPurpose::KeyDistributionShard)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn write_resource_grant_purpose_has_canonical_tag_26() {
        assert_eq!(
            LocalRecordPurpose::WriteResourceGrant.to_canonical_bytes(),
            [0x18, 26]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 26]),
            Ok(LocalRecordPurpose::WriteResourceGrant)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn conversation_link_purpose_has_canonical_tag_27() {
        assert_eq!(
            LocalRecordPurpose::ConversationLink.to_canonical_bytes(),
            [0x18, 27]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 27]),
            Ok(LocalRecordPurpose::ConversationLink)
        );
        assert_eq!(
            LocalRecordPurpose::ConversationReceiptState.to_canonical_bytes(),
            [0x18, 28]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 28]),
            Ok(LocalRecordPurpose::ConversationReceiptState)
        );
        assert_eq!(
            LocalRecordPurpose::BlindOutbox.to_canonical_bytes(),
            [0x18, 29]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 29]),
            Ok(LocalRecordPurpose::BlindOutbox)
        );
        assert_eq!(
            LocalRecordPurpose::BlindDepotCursor.to_canonical_bytes(),
            [0x18, 30]
        );
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&[0x18, 30]),
            Ok(LocalRecordPurpose::BlindDepotCursor)
        );
        assert!(LocalRecordPurpose::from_canonical_bytes(&[0x18, 31]).is_err());
    }
}
