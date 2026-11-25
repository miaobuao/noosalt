use std::fmt;

use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

macro_rules! ids {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {$ (
        $(#[$meta])*
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; 32]);

        impl crate::sealed::ByteOrderedId for $name {}
        impl crate::ByteOrderedId for $name {}

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}(", stringify!($name))?;
                for byte in self.0 {
                    write!(f, "{byte:02x}")?;
                }
                f.write_str(")")
            }
        }

        impl WireValue for $name {
            fn encode(&self, encoder: &mut Encoder) {
                encoder.bytes(&self.0);
            }

            fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Ok(Self(decoder.fixed_bytes()?))
            }
        }
    )+};
}

ids!(
    UserId,
    DeviceId,
    EndpointId,
    SpaceId,
    AccessDomainId,
    ResourceId,
    ObjectId,
    EntryId,
    IdentityProfileId,
    ProtocolProfileId,
    IntentNonce,
    ManagementKeyId,
    ReceivingKeyId,
    KeyContextId,
    OperationId,
    /// One immutable piece of private local work, not a shared file version.
    ObjectWorkId,
    /// One private sequential byte import, independent of a shared file fact.
    FileImportId,
    /// One installation-local acquisition intent, never a read capability.
    FileFetchId,
    /// One encrypted recovery bundle, not a live device or resource identity.
    BackupId,
    /// A user-approved recovery destination, never a file access capability.
    RecoveryTargetId,
    /// Independent ciphertext custodian verifying key, never a reader or member.
    CustodianId,
    /// Exact portable recovery card bytes, distinct from encrypted objects.
    RecoveryCardId,
    IntentDigest,
    /// Host-bound namespace for one installation's encrypted repository.
    LocalStoreId,
    /// Opaque, purpose-separated address of a local repository record.
    LocalRecordId,
    /// Exact opaque first-session plan, independent of shared objects or facts.
    LocalBootstrapPlanId,
    /// One local protection obligation, independent of a network resource ID.
    RetentionRootId,
    /// A domain-bound resource-partitioned history commitment, not an object.
    HistorySealId,
    /// A scope-bound fact inventory hash, never a signed history seal.
    ReplicaInventoryId,
    /// Public identifier of a zero-mnemonic device pairing ceremony.
    PairingCeremonyId,
    /// Public identifier of a domain or space invitation.
    InvitationId,
    /// Public identifier of a scoped roster write group within an access domain.
    GroupId,
    /// Canonical commitment over the logical events contained in one authored log segment.
    LogEventRoot,
);

impl RecoveryCardId {
    pub fn for_card(canonical_card: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-recovery-card-id-v1");
        hasher.update(canonical_card);
        Self(*hasher.finalize().as_bytes())
    }
}

impl LocalBootstrapPlanId {
    pub fn for_plan(canonical_plan: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-local-bootstrap-plan-v1");
        hasher.update(canonical_plan);
        Self(*hasher.finalize().as_bytes())
    }
}

impl ObjectId {
    fn stored_object_hasher() -> blake3::Hasher {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-object-v1");
        hasher
    }

    pub fn for_stored_object(canonical_stored_object: &[u8]) -> Self {
        let mut hasher = Self::stored_object_hasher();
        hasher.update(canonical_stored_object);
        Self(*hasher.finalize().as_bytes())
    }

    pub(crate) fn for_stored_value(value: &impl WireValue) -> Self {
        Self(*Encoder::hash(value, Self::stored_object_hasher()).as_bytes())
    }
}

impl ObjectWorkId {
    pub fn for_file_import(import: FileImportId, ordinal: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-import-object-work-v1");
        hasher.update(import.as_bytes());
        hasher.update(&ordinal.to_be_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_file_edit(import: FileImportId, ordinal: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-edit-object-work-v1");
        hasher.update(import.as_bytes());
        hasher.update(&ordinal.to_be_bytes());
        Self(*hasher.finalize().as_bytes())
    }
}

impl SpaceId {
    pub fn personal(user: UserId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-personal-space-v1");
        hasher.update(user.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn default_domain(self) -> AccessDomainId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-space-default-domain-v1");
        hasher.update(self.as_bytes());
        AccessDomainId::from_bytes(*hasher.finalize().as_bytes())
    }

    pub fn root_directory(self) -> ResourceId {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-space-root-directory-v1");
        hasher.update(self.as_bytes());
        ResourceId::from_bytes(*hasher.finalize().as_bytes())
    }

    pub fn root_ref(self) -> crate::ResourceRef {
        crate::ResourceRef {
            domain: self.default_domain(),
            resource: self.root_directory(),
        }
    }
}

impl FileImportId {
    pub fn for_workflow(operation: OperationId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-workflow-file-import-v1");
        hasher.update(operation.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }
}

impl OperationId {
    pub fn for_file_import(import: FileImportId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-import-operation-v1");
        hasher.update(import.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_file_edit(import: FileImportId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-edit-operation-v1");
        hasher.update(import.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_workflow_step(parent: OperationId, step: u64) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-workflow-step-operation-v1");
        hasher.update(parent.as_bytes());
        hasher.update(&step.to_be_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_pairing_enrollment(ceremony: PairingCeremonyId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-pairing-enrollment-operation-v1");
        hasher.update(ceremony.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_grant_admission(grant: InvitationId, claimant: UserId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-grant-admission-v1");
        hasher.update(grant.as_bytes());
        hasher.update(claimant.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_grant_revocation(domain: AccessDomainId, grant: InvitationId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-grant-revocation-v1");
        hasher.update(domain.as_bytes());
        hasher.update(grant.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_personal_space(user: UserId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"noosalt-personal-space-init-v1");
        hasher.update(user.as_bytes());
        Self(*hasher.finalize().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn personal_space_and_operation_ids_are_deterministic_and_user_scoped() {
        let alice = UserId::from_bytes([0x11; 32]);
        let bob = UserId::from_bytes([0x22; 32]);
        assert_eq!(SpaceId::personal(alice), SpaceId::personal(alice));
        assert_ne!(SpaceId::personal(alice), SpaceId::personal(bob));
        assert_eq!(
            OperationId::for_personal_space(alice),
            OperationId::for_personal_space(alice)
        );
        assert_ne!(
            OperationId::for_personal_space(alice),
            OperationId::for_personal_space(bob)
        );
        assert_ne!(
            *SpaceId::personal(alice).as_bytes(),
            *OperationId::for_personal_space(alice).as_bytes()
        );
    }
}

impl RetentionRootId {
    pub fn for_original_fact(fact: FactId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-original-root-v1");
        hasher.update(fact.object_id().as_bytes());
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_object_work(user: UserId, device: DeviceId, work: ObjectWorkId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-object-work-root-v1");
        for bytes in [user.as_bytes(), device.as_bytes(), work.as_bytes()] {
            hasher.update(bytes);
        }
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_file_edit(user: UserId, device: DeviceId, import: FileImportId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-edit-input-root-v1");
        for bytes in [user.as_bytes(), device.as_bytes(), import.as_bytes()] {
            hasher.update(bytes);
        }
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_file_commit(user: UserId, device: DeviceId, operation: OperationId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-file-commit-progress-root-v1");
        for bytes in [user.as_bytes(), device.as_bytes(), operation.as_bytes()] {
            hasher.update(bytes);
        }
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_recovery_bundle(user: UserId, backup: BackupId) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-recovery-bundle-root-v1");
        for bytes in [user.as_bytes(), backup.as_bytes()] {
            hasher.update(bytes);
        }
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_custody_bundle(
        owner: UserId,
        destination: RecoveryTargetId,
        backup: BackupId,
    ) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-custody-bundle-root-v1");
        for bytes in [owner.as_bytes(), destination.as_bytes(), backup.as_bytes()] {
            hasher.update(bytes);
        }
        Self(*hasher.finalize().as_bytes())
    }
}

impl KeyContextId {
    pub fn for_history_grant_plan(canonical_plan: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-history-key-grant-plan-v1");
        hasher.update(canonical_plan);
        Self(*hasher.finalize().as_bytes())
    }

    pub fn for_recipient_plan(canonical_plan: &[u8]) -> Self {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-key-plan-v1");
        hasher.update(canonical_plan);
        Self(*hasher.finalize().as_bytes())
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct FileVersionId(FactId);

impl crate::sealed::ByteOrderedId for FileVersionId {}
impl crate::ByteOrderedId for FileVersionId {}

impl FileVersionId {
    pub const fn from_fact_id(fact: FactId) -> Self {
        Self(fact)
    }

    pub const fn fact_id(self) -> FactId {
        self.0
    }
}

impl WireValue for FileVersionId {
    fn encode(&self, encoder: &mut Encoder) {
        self.0.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(FactId::decode(decoder)?))
    }
}

macro_rules! object_id_types {
    ($($(#[$meta:meta])* $name:ident),+ $(,)?) => {$ (
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name(ObjectId);

        impl crate::sealed::ByteOrderedId for $name {}
        impl crate::ByteOrderedId for $name {}

        impl $name {
            pub const fn from_object_id(object: ObjectId) -> Self {
                Self(object)
            }

            pub const fn object_id(self) -> ObjectId {
                self.0
            }
        }

        impl WireValue for $name {
            fn encode(&self, encoder: &mut Encoder) {
                self.0.encode(encoder);
            }

            fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Ok(Self(ObjectId::decode(decoder)?))
            }
        }
    )+};
}

object_id_types!(
    /// The complete signed content fact, not an unsigned logical operation.
    FactId,
    /// A record in one user's device-management sequence.
    UserControlId,
    /// A record in one access domain's control sequence.
    DomainControlId,
);
