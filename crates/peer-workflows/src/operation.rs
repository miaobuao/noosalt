use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{CanonicalSet, LocalRecordId, OperationId};
use replica_kernel::files::{ResourceFact, ResourceMetadata, SignedResourceFact};
use replica_kernel::repository::{Repository, StoredRecord};
use replica_kernel::{SignedGrantV1, Subject};

use crate::store::EncryptedStore;
use crate::{FileWriteIntent, IntentError};

/// Persisted workflow data, deliberately excluding kernel capabilities and
/// generations. The request and its fixed fact never change on a retry.
pub(crate) struct FileOperation {
    pub subject: Subject,
    pub id: OperationId,
    pub intent: FileWriteIntent,
    pub fact: Option<ResourceFact>,
    pub candidate: Option<SignedResourceFact>,
    pub committed: bool,
    pub write_grant: Option<Box<SignedGrantV1>>,
}

impl FileOperation {
    pub fn key(
        store: &EncryptedStore<impl Repository>,
        subject: Subject,
        id: OperationId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        subject.encode(&mut locator);
        id.encode(&mut locator);
        store.record_key(LocalRecordPurpose::FileOperation, &locator.into_bytes())
    }

    pub fn load(
        store: &EncryptedStore<impl Repository>,
        key: LocalRecordId,
        subject: Subject,
        id: OperationId,
    ) -> Result<Option<(Self, StoredRecord)>, IntentError> {
        let Some((operation, record)) =
            store.read::<Self>(key, LocalRecordPurpose::FileOperation)?
        else {
            return Ok(None);
        };
        if operation.subject != subject || operation.id != id {
            return Err(IntentError::InvalidOperation);
        }
        if operation.candidate.is_some() {
            store.check_committed_effect(key, record.revision)?;
        }
        Ok(Some((operation, record)))
    }

    pub fn persist(
        &self,
        store: &mut EncryptedStore<impl Repository>,
        key: LocalRecordId,
        expected: Option<RecordRevision>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        let write = store.prepare_write(
            key,
            LocalRecordPurpose::FileOperation,
            expected,
            self,
            entropy,
        )?;
        store.commit(vec![write])
    }

    fn consistent(&self) -> bool {
        if !self.intent.valid_binding() {
            return false;
        }
        let Some(fact) = &self.fact else {
            return self.candidate.is_none() && !self.committed;
        };
        if self.committed && self.candidate.is_none() {
            return false;
        }
        if self
            .candidate
            .as_ref()
            .is_some_and(|signed| signed.encrypted.header.context != fact.context())
        {
            return false;
        }
        let ResourceMetadata::File(version) = &fact.metadata else {
            return false;
        };
        let target = self.intent.target();
        if fact.author.subject != self.subject
            || fact.domain != target.domain
            || fact.resource != target.resource
            || version.content.domain() != target.domain
            || fact.write_grant != self.write_grant
        {
            return false;
        }
        match &self.intent {
            FileWriteIntent::Create {
                profile,
                content,
                write_policy,
                ..
            } => {
                fact.is_genesis()
                    && fact.profile == *profile
                    && version.content == *content
                    && version.adopted_from.is_none()
                    && version.write_policy == Some(*write_policy)
            }
            FileWriteIntent::Save { base, content, .. } => {
                fact.parents.as_slice() == [base.fact_id()]
                    && version.content == *content
                    && version.adopted_from.is_none()
                    && version.write_policy.is_none()
            }
            FileWriteIntent::Restore { source, .. } => {
                fact.parents.as_slice().len() == 1
                    && version.adopted_from == Some(source.fact_id())
                    && version.write_policy.is_none()
            }
            FileWriteIntent::Merge {
                parents, content, ..
            } => {
                let expected = CanonicalSet::new(
                    parents
                        .as_slice()
                        .iter()
                        .map(|parent| parent.fact_id())
                        .collect(),
                );
                !parents.as_slice().is_empty()
                    && fact.parents == expected
                    && version.content == *content
                    && version.adopted_from.is_none()
                    && version.write_policy.is_none()
            }
        }
    }
}

impl WireValue for FileOperation {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(if self.write_grant.is_some() { 8 } else { 7 });
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.id.encode(encoder);
        self.intent.encode(encoder);
        match &self.fact {
            Some(fact) => fact.encode(encoder),
            None => encoder.null(),
        }
        match &self.candidate {
            Some(fact) => fact.encode(encoder),
            None => encoder.null(),
        }
        encoder.boolean(self.committed);
        if let Some(grant) = &self.write_grant {
            grant.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        if !matches!(len, 7 | 8) {
            return Err(DecodeError::UnsupportedProfile);
        }
        SchemaVersion::decode(decoder)?;
        let operation = Self {
            subject: Subject::decode(decoder)?,
            id: OperationId::decode(decoder)?,
            intent: FileWriteIntent::decode(decoder)?,
            fact: decoder.optional()?,
            candidate: decoder.optional()?,
            committed: decoder.boolean()?,
            write_grant: if len == 8 {
                Some(Box::new(SignedGrantV1::decode(decoder)?))
            } else {
                None
            },
        };
        if !operation.consistent() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(operation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_crypto::{ObjectBinding, ObjectKey};
    use protocol_types::*;
    use replica_kernel::DeviceRef;
    use replica_kernel::files::FileContentRef;
    use replica_kernel::files::FileVersion;
    use replica_kernel::objects::ManifestDescriptor;
    use zeroize::Zeroizing;

    fn candidate(body: &ResourceFact) -> SignedResourceFact {
        use protocol_types::cipher::{CipherProfile, ObjectNonce};
        use protocol_types::fact::{EncryptedFactMetadataV1, FactCipherHeaderV1};
        // Codec data, not a signature/AEAD proof or a prepared admission.
        SignedResourceFact {
            encrypted: EncryptedFactMetadataV1 {
                header: FactCipherHeaderV1 {
                    context: body.context(),
                    cipher_profile: CipherProfile::from_canonical_bytes(&[1]).unwrap(),
                    plaintext_length: 0,
                    nonce: ObjectNonce::from_bytes([0; 24]),
                },
                ciphertext: vec![0; 16],
            },
            signature: Ed25519Signature::from_bytes([0; 64]),
        }
    }

    fn operation() -> FileOperation {
        let subject = Subject {
            user: UserId::from_bytes([1; 32]),
            device: DeviceId::from_bytes([2; 32]),
        };
        let target = ResourceRef {
            domain: AccessDomainId::from_bytes([3; 32]),
            resource: ResourceId::from_bytes([4; 32]),
        };
        let content = FileContentRef::new(
            ManifestDescriptor::new(
                ObjectBinding {
                    object_id: ObjectId::from_bytes([5; 32]),
                    domain_id: target.domain,
                    kind: protocol_types::cipher::CipherKind::ManifestBranch,
                    plaintext_length: 3,
                },
                ObjectKey::from_bytes([0x55; 32]),
                0,
                u64::MAX,
            )
            .unwrap(),
        )
        .unwrap();
        let profile = ProtocolProfileId::from_bytes([6; 32]);
        FileOperation {
            subject,
            id: OperationId::from_bytes([7; 32]),
            intent: FileWriteIntent::Create {
                target,
                profile,
                content: content.clone(),
                write_policy: ResourceWritePolicy::DomainEditors,
            },
            fact: Some(ResourceFact {
                domain: target.domain,
                resource: target.resource,
                profile,
                author: DeviceRef {
                    subject,
                    control: UserControlId::from_object_id(ObjectId::from_bytes([8; 32])),
                },
                policy: DomainControlId::from_object_id(ObjectId::from_bytes([9; 32])),
                parents: CanonicalSet::new(vec![]),
                metadata: ResourceMetadata::File(FileVersion {
                    content,
                    adopted_from: None,
                    write_policy: Some(ResourceWritePolicy::DomainEditors),
                }),
                write_grant: None,
            }),
            candidate: None,
            committed: false,
            write_grant: None,
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn workflow_codec_rejects_partial_unknown_or_request_inconsistent_records() {
        for stage in 0..4 {
            let mut operation = operation();
            if stage == 0 {
                operation.fact = None;
            } else if stage >= 2 {
                operation.candidate = Some(candidate(operation.fact.as_ref().unwrap()));
                operation.committed = stage == 3;
            }
            let bytes = Zeroizing::new(operation.to_canonical_bytes());
            let decoded = FileOperation::from_canonical_bytes(&bytes).unwrap();
            assert!(Zeroizing::new(decoded.to_canonical_bytes()) == bytes);
            for length in 0..bytes.len() {
                assert!(FileOperation::from_canonical_bytes(&bytes[..length]).is_err());
            }
            let mut unknown = bytes.clone();
            unknown[1] = 2;
            assert!(matches!(
                FileOperation::from_canonical_bytes(&unknown),
                Err(DecodeError::UnsupportedProfile)
            ));
            unknown[0] = 0x88;
            assert!(FileOperation::from_canonical_bytes(&unknown).is_err());
            let mut trailing = bytes;
            trailing.push(0);
            assert!(matches!(
                FileOperation::from_canonical_bytes(&trailing),
                Err(DecodeError::TrailingData)
            ));
        }
        for field in 0..6 {
            let mut operation = operation();
            let fact = operation.fact.as_mut().unwrap();
            match field {
                0 => fact.author.subject.user = UserId::from_bytes([10; 32]),
                1 => fact.resource = ResourceId::from_bytes([10; 32]),
                2 => {
                    fact.parents = CanonicalSet::new(vec![FactId::from_object_id(
                        ObjectId::from_bytes([10; 32]),
                    )])
                }
                3 => {
                    let ResourceMetadata::File(version) = &mut fact.metadata else {
                        unreachable!()
                    };
                    let root = version.content.root();
                    version.content = FileContentRef::new(
                        ManifestDescriptor::new(
                            root.binding(),
                            ObjectKey::from_bytes(*root.key().expose_secret()),
                            root.height(),
                            0,
                        )
                        .unwrap(),
                    )
                    .unwrap();
                }
                4 => operation.committed = true,
                _ => {
                    let mut body = fact.clone();
                    body.resource = ResourceId::from_bytes([10; 32]);
                    operation.candidate = Some(candidate(&body));
                }
            }
            assert!(matches!(
                FileOperation::from_canonical_bytes(&Zeroizing::new(
                    operation.to_canonical_bytes()
                )),
                Err(DecodeError::InvalidValue)
            ));
        }
    }
}
