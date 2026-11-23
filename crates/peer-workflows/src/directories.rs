use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::{
    CanonicalSet, EntryId, EntryName, FactId, IntentDigest, LocalRecordId, OperationId,
    ProtocolProfileId, ResourceRef, ResourceWritePolicy, SpaceId,
};
use replica_kernel::Subject;
use replica_kernel::files::{DirectoryChange, ResourceFact, ResourceMetadata, SignedResourceFact};
use replica_kernel::repository::{Repository, StoredRecord};
use replica_kernel::{Caller, Kernel, RuleError, SignedGrantV1};
use zeroize::Zeroizing;

use crate::store::EncryptedStore;
use crate::{IntentError, ResourceSession};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEditBasis {
    pub parents: CanonicalSet<FactId>,
    pub observed: CanonicalSet<FactId>,
}

impl WireValue for DirectoryEditBasis {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.parents.encode(encoder);
        self.observed.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            parents: CanonicalSet::decode(decoder)?,
            observed: CanonicalSet::decode(decoder)?,
        })
    }
}

/// Immutable user directory intent. Random entry IDs and causal bases are
/// fixed once when first planned and reused verbatim across retries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DirectoryWriteIntent {
    Initialize {
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
    },
    InitializeSpace {
        space: SpaceId,
        profile: ProtocolProfileId,
        name: EntryName,
        write_policy: ResourceWritePolicy,
    },
    RenameSpace {
        space: SpaceId,
        name: EntryName,
        observed: Option<CanonicalSet<FactId>>,
    },
    CreateEntry {
        directory: ResourceRef,
        name: EntryName,
        target: ResourceRef,
    },
    RenameEntry {
        directory: ResourceRef,
        entry: EntryId,
        name: EntryName,
        basis: Option<DirectoryEditBasis>,
    },
    RemoveEntry {
        directory: ResourceRef,
        entry: EntryId,
        basis: Option<DirectoryEditBasis>,
    },
    RestoreEntry {
        directory: ResourceRef,
        entry: EntryId,
        name: Option<EntryName>,
    },
}

impl DirectoryWriteIntent {
    pub fn target(&self) -> ResourceRef {
        match self {
            Self::Initialize { target, .. } => *target,
            Self::InitializeSpace { space, .. } | Self::RenameSpace { space, .. } => {
                space.root_ref()
            }
            Self::CreateEntry { directory, .. }
            | Self::RenameEntry { directory, .. }
            | Self::RemoveEntry { directory, .. }
            | Self::RestoreEntry { directory, .. } => *directory,
        }
    }

    pub(crate) fn valid_binding(&self) -> bool {
        match self {
            Self::RenameSpace {
                observed: Some(observed),
                ..
            } => !observed.as_slice().is_empty(),
            Self::RenameEntry {
                basis: Some(basis), ..
            }
            | Self::RemoveEntry {
                basis: Some(basis), ..
            } => !basis.parents.as_slice().is_empty() && !basis.observed.as_slice().is_empty(),
            _ => true,
        }
    }

    pub fn digest(&self) -> IntentDigest {
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"resource-directory-intent-v1");
        let bytes = Zeroizing::new(self.to_canonical_bytes());
        hasher.update(&bytes);
        IntentDigest::from_bytes(*hasher.finalize().as_bytes())
    }
}

impl WireValue for DirectoryWriteIntent {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Initialize {
                target,
                profile,
                write_policy,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                target.encode(encoder);
                profile.encode(encoder);
                write_policy.encode(encoder);
            }
            Self::InitializeSpace {
                space,
                profile,
                name,
                write_policy,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                space.encode(encoder);
                profile.encode(encoder);
                name.encode(encoder);
                write_policy.encode(encoder);
            }
            Self::RenameSpace {
                space,
                name,
                observed,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                space.encode(encoder);
                name.encode(encoder);
                match observed {
                    Some(observed) => observed.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::CreateEntry {
                directory,
                name,
                target,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                directory.encode(encoder);
                name.encode(encoder);
                target.encode(encoder);
            }
            Self::RenameEntry {
                directory,
                entry,
                name,
                basis,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                directory.encode(encoder);
                entry.encode(encoder);
                name.encode(encoder);
                match basis {
                    Some(basis) => basis.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::RemoveEntry {
                directory,
                entry,
                basis,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                directory.encode(encoder);
                entry.encode(encoder);
                match basis {
                    Some(basis) => basis.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::RestoreEntry {
                directory,
                entry,
                name,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(6);
                directory.encode(encoder);
                entry.encode(encoder);
                match name {
                    Some(name) => name.encode(encoder),
                    None => encoder.null(),
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let fields = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        let intent = match (fields, decoder.unsigned()?) {
            (5, 0) => Self::Initialize {
                target: ResourceRef::decode(decoder)?,
                profile: ProtocolProfileId::decode(decoder)?,
                write_policy: ResourceWritePolicy::decode(decoder)?,
            },
            (6, 1) => Self::InitializeSpace {
                space: SpaceId::decode(decoder)?,
                profile: ProtocolProfileId::decode(decoder)?,
                name: EntryName::decode(decoder)?,
                write_policy: ResourceWritePolicy::decode(decoder)?,
            },
            (5, 2) => Self::RenameSpace {
                space: SpaceId::decode(decoder)?,
                name: EntryName::decode(decoder)?,
                observed: decoder.optional()?,
            },
            (5, 3) => Self::CreateEntry {
                directory: ResourceRef::decode(decoder)?,
                name: EntryName::decode(decoder)?,
                target: ResourceRef::decode(decoder)?,
            },
            (6, 4) => Self::RenameEntry {
                directory: ResourceRef::decode(decoder)?,
                entry: EntryId::decode(decoder)?,
                name: EntryName::decode(decoder)?,
                basis: decoder.optional()?,
            },
            (5, 5) => Self::RemoveEntry {
                directory: ResourceRef::decode(decoder)?,
                entry: EntryId::decode(decoder)?,
                basis: decoder.optional()?,
            },
            (5, 6) => Self::RestoreEntry {
                directory: ResourceRef::decode(decoder)?,
                entry: EntryId::decode(decoder)?,
                name: decoder.optional()?,
            },
            _ => return Err(DecodeError::UnsupportedProfile),
        };
        if !intent.valid_binding() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(intent)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DirectoryOperationStage {
    Submitted,
    Planned,
    MetadataCommitted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirectoryOperationStatus {
    pub id: OperationId,
    pub request: IntentDigest,
    pub stage: DirectoryOperationStage,
    pub revision: RecordRevision,
    pub entry: Option<EntryId>,
    pub metadata: Option<FactId>,
}

pub(crate) struct DirectoryOperation {
    pub subject: Subject,
    pub id: OperationId,
    pub intent: DirectoryWriteIntent,
    pub fact: Option<ResourceFact>,
    pub candidate: Option<SignedResourceFact>,
    pub committed: bool,
    pub write_grant: Option<Box<SignedGrantV1>>,
}

impl DirectoryOperation {
    pub(crate) fn key(
        store: &EncryptedStore<impl Repository>,
        subject: Subject,
        id: OperationId,
    ) -> Result<LocalRecordId, IntentError> {
        let mut locator = Encoder::default();
        locator.array(3);
        SchemaVersion.encode(&mut locator);
        subject.encode(&mut locator);
        id.encode(&mut locator);
        store.record_key(
            LocalRecordPurpose::DirectoryOperation,
            &locator.into_bytes(),
        )
    }

    pub(crate) fn load(
        store: &EncryptedStore<impl Repository>,
        key: LocalRecordId,
        subject: Subject,
        id: OperationId,
    ) -> Result<Option<(Self, StoredRecord)>, IntentError> {
        let Some((operation, record)) =
            store.read::<Self>(key, LocalRecordPurpose::DirectoryOperation)?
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

    pub(crate) fn status(&self, revision: RecordRevision) -> DirectoryOperationStatus {
        let entry = self.fact.as_ref().and_then(|fact| match &fact.metadata {
            ResourceMetadata::Directory(
                DirectoryChange::Create { entry, .. }
                | DirectoryChange::Rename { entry, .. }
                | DirectoryChange::Remove { entry, .. },
            ) => Some(*entry),
            _ => None,
        });
        DirectoryOperationStatus {
            id: self.id,
            request: self.intent.digest(),
            stage: if self.committed {
                DirectoryOperationStage::MetadataCommitted
            } else if self.fact.is_some() {
                DirectoryOperationStage::Planned
            } else {
                DirectoryOperationStage::Submitted
            },
            revision,
            entry,
            metadata: self
                .candidate
                .as_ref()
                .filter(|_| self.committed)
                .map(|fact| fact.id()),
        }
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
        let ResourceMetadata::Directory(change) = &fact.metadata else {
            return false;
        };
        let target = self.intent.target();
        if fact.author.subject != self.subject
            || fact.domain != target.domain
            || fact.resource != target.resource
            || fact.write_grant != self.write_grant
        {
            return false;
        }
        match (&self.intent, change) {
            (
                DirectoryWriteIntent::Initialize {
                    profile,
                    write_policy,
                    ..
                },
                DirectoryChange::Initialize {
                    write_policy: fact_policy,
                },
            ) => fact.is_genesis() && fact.profile == *profile && fact_policy == write_policy,
            (
                DirectoryWriteIntent::InitializeSpace {
                    space,
                    profile,
                    name,
                    write_policy,
                },
                DirectoryChange::InitializeSpace {
                    space: fact_space,
                    name: fact_name,
                    write_policy: fact_policy,
                },
            ) => {
                fact.is_genesis()
                    && fact.profile == *profile
                    && fact_space == space
                    && fact_name == name
                    && fact_policy == write_policy
            }
            (
                DirectoryWriteIntent::RenameSpace { name, observed, .. },
                DirectoryChange::RenameSpace {
                    observed: fact_observed,
                    name: fact_name,
                },
            ) => {
                !fact.is_genesis()
                    && fact_name == name
                    && observed
                        .as_ref()
                        .is_none_or(|expected| expected == fact_observed)
            }
            (
                DirectoryWriteIntent::CreateEntry { name, target, .. },
                DirectoryChange::Create {
                    name: fact_name,
                    target: fact_target,
                    ..
                },
            ) => !fact.is_genesis() && fact_name == name && fact_target == target,
            (
                DirectoryWriteIntent::RenameEntry {
                    entry, name, basis, ..
                },
                DirectoryChange::Rename {
                    entry: fact_entry,
                    observed: fact_observed,
                    name: fact_name,
                },
            ) => {
                !fact.is_genesis()
                    && fact_entry == entry
                    && fact_name == name
                    && basis
                        .as_ref()
                        .is_none_or(|b| b.parents == fact.parents && b.observed == *fact_observed)
            }
            (
                DirectoryWriteIntent::RemoveEntry { entry, basis, .. },
                DirectoryChange::Remove {
                    entry: fact_entry,
                    observed: fact_observed,
                },
            ) => {
                !fact.is_genesis()
                    && fact_entry == entry
                    && basis
                        .as_ref()
                        .is_none_or(|b| b.parents == fact.parents && b.observed == *fact_observed)
            }
            (
                DirectoryWriteIntent::RestoreEntry { name, .. },
                DirectoryChange::Create {
                    name: fact_name, ..
                },
            ) => !fact.is_genesis() && name.as_ref().is_none_or(|expected| expected == fact_name),
            _ => false,
        }
    }
}

impl WireValue for DirectoryOperation {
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
            intent: DirectoryWriteIntent::decode(decoder)?,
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

/// Idempotent directory workflows scoped to `(Subject, OperationId)`.
#[derive(Default)]
pub struct DirectoryIntentService;

impl DirectoryIntentService {
    pub fn new() -> Self {
        Self
    }

    pub fn submit(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        intent: DirectoryWriteIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        self.submit_with_grant(session, caller, id, intent, None, entropy)
    }

    pub fn submit_with_grant(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        intent: DirectoryWriteIntent,
        write_grant: Option<Box<SignedGrantV1>>,
        entropy: &mut impl EntropySource,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        let (kernel, store) = session.parts_mut()?;
        let subject = kernel.caller_subject(caller)?;
        let key = DirectoryOperation::key(store, subject, id)?;
        if let Some((operation, record)) = DirectoryOperation::load(store, key, subject, id)? {
            Self::check_access(
                kernel,
                caller,
                &operation.intent,
                operation.write_grant.as_deref(),
            )?;
            Self::check_result(kernel, caller, &operation)?;
            if operation.intent != intent || operation.write_grant != write_grant {
                return Err(IntentError::OperationConflict);
            }
            return Ok(operation.status(record.revision));
        }
        Self::check_access(kernel, caller, &intent, write_grant.as_deref())?;
        let operation = DirectoryOperation {
            subject,
            id,
            intent,
            fact: None,
            candidate: None,
            committed: false,
            write_grant,
        };
        let write = store.prepare_write(
            key,
            LocalRecordPurpose::DirectoryOperation,
            None,
            &operation,
            entropy,
        )?;
        store.commit(vec![write])?;
        Ok(operation.status(RecordRevision::FIRST))
    }

    pub fn observe(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        let (kernel, _) = session.parts()?;
        let (operation, record) = self.load(session, caller, id)?;
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        Ok(operation.status(record.revision))
    }

    pub fn prepare(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        let (kernel, store) = session.parts_mut()?;
        let subject = kernel.caller_subject(caller)?;
        let key = DirectoryOperation::key(store, subject, id)?;
        let (mut operation, record) = DirectoryOperation::load(store, key, subject, id)?
            .ok_or(IntentError::UnknownOperation)?;
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        Self::check_result(kernel, caller, &operation)?;
        if operation.fact.is_some() {
            return Ok(operation.status(record.revision));
        }
        let target = operation.intent.target();
        let (profile, parents, change) = Self::resolve(kernel, caller, &operation.intent, entropy)?;
        let plan = kernel.plan_directory_change_with_grant(
            caller,
            target,
            profile,
            parents,
            change,
            operation.write_grant.clone(),
        )?;
        operation.fact = Some(plan.fact().clone());
        let write = store.prepare_write(
            key,
            LocalRecordPurpose::DirectoryOperation,
            Some(record.revision),
            &operation,
            entropy,
        )?;
        let revision = write.revision()?;
        store.commit(vec![write])?;
        Ok(operation.status(revision))
    }

    pub fn commit_with_stored_keys(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        entropy: &mut impl EntropySource,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        let (mut operation, record) = self.load(session, caller, id)?;
        if operation.committed {
            return Ok(operation.status(record.revision));
        }
        let fixed = operation
            .fact
            .as_ref()
            .ok_or(IntentError::UnplannedOperation)?
            .clone();
        let (kernel, store) = session.parts()?;
        kernel.check_directory_fact_context_with_grant(
            caller,
            &fixed.context(),
            operation.write_grant.as_deref(),
        )?;
        let secret = crate::facts::load_fact_secret(kernel, store, &fixed.context())?;
        let signer = session.local_device_key(operation.subject)?;
        let prepared =
            kernel.prepare_fixed_directory_admission(caller, &fixed, &secret, &signer, entropy)?;
        let key = DirectoryOperation::key(store, operation.subject, id)?;
        operation.candidate = Some(prepared.fact().original().clone());
        operation.committed = true;
        let write = store.prepare_write(
            key,
            LocalRecordPurpose::DirectoryOperation,
            Some(record.revision),
            &operation,
            entropy,
        )?;
        let revision = write.revision()?;
        session.commit_admission_with_writes(prepared, vec![write], entropy)?;
        Ok(operation.status(revision))
    }

    pub fn execute_with_stored_keys(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        intent: DirectoryWriteIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        self.execute_with_stored_keys_with_grant(session, caller, id, intent, None, entropy)
    }

    pub fn execute_with_stored_keys_with_grant(
        &self,
        session: &mut ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
        intent: DirectoryWriteIntent,
        write_grant: Option<Box<SignedGrantV1>>,
        entropy: &mut impl EntropySource,
    ) -> Result<DirectoryOperationStatus, IntentError> {
        let has_existing = {
            let (kernel, store) = session.parts()?;
            let subject = kernel.caller_subject(caller)?;
            let key = DirectoryOperation::key(store, subject, id)?;
            DirectoryOperation::load(store, key, subject, id)?.is_some()
        };
        if has_existing {
            self.submit_with_grant(session, caller, id, intent, write_grant, entropy)?;
            self.prepare(session, caller, id, entropy)?;
            return self.commit_with_stored_keys(session, caller, id, entropy);
        }

        let (operation, write, prepared) = {
            let subject = session.kernel()?.caller_subject(caller)?;
            let signer = session.local_device_key(subject)?;
            let (kernel, store) = session.parts()?;
            Self::check_access(kernel, caller, &intent, write_grant.as_deref())?;
            let (profile, parents, change) = Self::resolve(kernel, caller, &intent, entropy)?;
            let plan = kernel.plan_directory_change_with_grant(
                caller,
                intent.target(),
                profile,
                parents,
                change,
                write_grant.clone(),
            )?;
            let fixed = plan.fact().clone();
            kernel.check_directory_fact_context_with_grant(
                caller,
                &fixed.context(),
                write_grant.as_deref(),
            )?;
            let secret = crate::facts::load_fact_secret(kernel, store, &fixed.context())?;
            let prepared = kernel
                .prepare_fixed_directory_admission(caller, &fixed, &secret, &signer, entropy)?;
            let candidate = prepared.fact().original().clone();
            let key = DirectoryOperation::key(store, subject, id)?;
            let operation = DirectoryOperation {
                subject,
                id,
                intent,
                fact: Some(fixed),
                candidate: Some(candidate),
                committed: true,
                write_grant,
            };
            let write = store.prepare_write(
                key,
                LocalRecordPurpose::DirectoryOperation,
                None,
                &operation,
                entropy,
            )?;
            (operation, write, prepared)
        };
        session.commit_admission_with_writes(prepared, vec![write], entropy)?;
        Ok(operation.status(RecordRevision::FIRST))
    }

    fn load(
        &self,
        session: &ResourceSession<impl Repository>,
        caller: &Caller,
        id: OperationId,
    ) -> Result<(DirectoryOperation, StoredRecord), IntentError> {
        let (kernel, store) = session.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let key = DirectoryOperation::key(store, subject, id)?;
        let (operation, record) = DirectoryOperation::load(store, key, subject, id)?
            .ok_or(IntentError::UnknownOperation)?;
        Self::check_access(
            kernel,
            caller,
            &operation.intent,
            operation.write_grant.as_deref(),
        )?;
        Self::check_result(kernel, caller, &operation)?;
        Ok((operation, record))
    }

    pub(crate) fn check_result(
        kernel: &Kernel,
        caller: &Caller,
        operation: &DirectoryOperation,
    ) -> Result<(), IntentError> {
        if operation.committed {
            let fact = operation
                .candidate
                .as_ref()
                .ok_or(IntentError::InvalidOperation)?;
            let target = operation.intent.target();
            let handle = kernel.open_read(caller, target.domain, target.resource, &[])?;
            let opened = kernel.read_fact(&handle, fact.id())?;
            if opened.original() != fact || operation.fact.as_ref() != Some(opened.body()) {
                return Err(IntentError::InvalidOperation);
            }
        }
        Ok(())
    }

    pub(crate) fn check_access(
        kernel: &Kernel,
        caller: &Caller,
        intent: &DirectoryWriteIntent,
        write_grant: Option<&SignedGrantV1>,
    ) -> Result<(), RuleError> {
        let target = intent.target();
        if kernel
            .authority(target.domain)?
            .can_edit(caller.subject().user)
            .is_err()
        {
            let grant = write_grant.ok_or(RuleError::NotAuthorized)?;
            kernel.check_write_resource_grant(caller, target, grant)?;
        }
        kernel.open_read(caller, target.domain, target.resource, &[])?;
        if !intent.valid_binding() {
            return Err(RuleError::InvalidDirectoryMetadata);
        }
        Ok(())
    }

    pub(crate) fn resolve(
        kernel: &Kernel,
        caller: &Caller,
        intent: &DirectoryWriteIntent,
        entropy: &mut impl EntropySource,
    ) -> Result<(ProtocolProfileId, CanonicalSet<FactId>, DirectoryChange), IntentError> {
        let target = intent.target();
        if let DirectoryWriteIntent::Initialize {
            profile,
            write_policy,
            ..
        } = intent
        {
            return Ok((
                *profile,
                CanonicalSet::new(Vec::new()),
                DirectoryChange::Initialize {
                    write_policy: *write_policy,
                },
            ));
        }
        if let DirectoryWriteIntent::InitializeSpace {
            space,
            profile,
            name,
            write_policy,
        } = intent
        {
            return Ok((
                *profile,
                CanonicalSet::new(Vec::new()),
                DirectoryChange::InitializeSpace {
                    space: *space,
                    name: name.clone(),
                    write_policy: *write_policy,
                },
            ));
        }
        let handle = kernel.open_read(caller, target.domain, target.resource, &[])?;
        let needs_view = matches!(
            intent,
            DirectoryWriteIntent::RenameSpace { .. }
                | DirectoryWriteIntent::RestoreEntry { .. }
                | DirectoryWriteIntent::RenameEntry { basis: None, .. }
                | DirectoryWriteIntent::RemoveEntry { basis: None, .. }
        );
        let (view, tips) = if needs_view {
            let (view, tips) = kernel.directory_snapshot(&handle)?;
            (Some(view), tips)
        } else {
            (None, kernel.directory_tips(&handle)?)
        };
        let Some(&first_tip) = tips.as_slice().first() else {
            return Err(RuleError::InvalidDirectoryMetadata.into());
        };
        let tip_profile = kernel.read_fact(&handle, first_tip)?.body().profile;
        match intent {
            DirectoryWriteIntent::RenameSpace { name, observed, .. } => {
                let view = view.as_ref().ok_or(RuleError::InvalidDirectoryMetadata)?;
                let header = view.space().ok_or(RuleError::InvalidDirectoryMetadata)?;
                let observed = match observed {
                    Some(observed) => observed.clone(),
                    None => CanonicalSet::new(header.names().keys().copied().collect()),
                };
                Ok((
                    tip_profile,
                    tips,
                    DirectoryChange::RenameSpace {
                        observed,
                        name: name.clone(),
                    },
                ))
            }
            DirectoryWriteIntent::CreateEntry { name, target, .. } => {
                let mut id = [0u8; 32];
                entropy
                    .fill_256_bits(&mut id)
                    .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
                Ok((
                    tip_profile,
                    tips,
                    DirectoryChange::Create {
                        entry: EntryId::from_bytes(id),
                        name: name.clone(),
                        target: *target,
                    },
                ))
            }
            DirectoryWriteIntent::RenameEntry {
                entry, name, basis, ..
            } => {
                let (profile, parents, observed) = Self::resolve_entry_basis(
                    kernel,
                    &handle,
                    view.as_ref(),
                    tip_profile,
                    &tips,
                    *entry,
                    basis,
                )?;
                Ok((
                    profile,
                    parents,
                    DirectoryChange::Rename {
                        entry: *entry,
                        observed,
                        name: name.clone(),
                    },
                ))
            }
            DirectoryWriteIntent::RemoveEntry { entry, basis, .. } => {
                let (profile, parents, observed) = Self::resolve_entry_basis(
                    kernel,
                    &handle,
                    view.as_ref(),
                    tip_profile,
                    &tips,
                    *entry,
                    basis,
                )?;
                Ok((
                    profile,
                    parents,
                    DirectoryChange::Remove {
                        entry: *entry,
                        observed,
                    },
                ))
            }
            DirectoryWriteIntent::RestoreEntry { entry, name, .. } => {
                let view = view.as_ref().ok_or(RuleError::InvalidDirectoryMetadata)?;
                let removed = view
                    .entry(*entry)?
                    .ok_or(RuleError::InvalidDirectoryMetadata)?;
                if !removed.is_removed() {
                    return Err(RuleError::InvalidDirectoryMetadata.into());
                }
                let resolved_name = match name {
                    Some(name) => name.clone(),
                    None => {
                        let mut names = removed.removed_names().values();
                        let Some(only) = names.next() else {
                            return Err(RuleError::InvalidDirectoryMetadata.into());
                        };
                        if names.next().is_some() {
                            return Err(RuleError::AmbiguousEntry.into());
                        }
                        only.clone()
                    }
                };
                let mut id = [0u8; 32];
                entropy
                    .fill_256_bits(&mut id)
                    .map_err(|_| protocol_crypto::CryptoError::EntropyUnavailable)?;
                Ok((
                    tip_profile,
                    tips,
                    DirectoryChange::Create {
                        entry: EntryId::from_bytes(id),
                        name: resolved_name,
                        target: removed.target(),
                    },
                ))
            }
            DirectoryWriteIntent::Initialize { .. }
            | DirectoryWriteIntent::InitializeSpace { .. } => unreachable!(),
        }
    }

    fn resolve_entry_basis(
        kernel: &Kernel,
        handle: &replica_kernel::ReadHandle,
        view: Option<&replica_kernel::files::DirectoryView>,
        tip_profile: ProtocolProfileId,
        tips: &CanonicalSet<FactId>,
        entry: EntryId,
        basis: &Option<DirectoryEditBasis>,
    ) -> Result<
        (
            ProtocolProfileId,
            CanonicalSet<FactId>,
            CanonicalSet<FactId>,
        ),
        IntentError,
    > {
        let (parents, observed) = match basis {
            Some(basis) => (basis.parents.clone(), basis.observed.clone()),
            None => {
                let view = view.ok_or(RuleError::InvalidDirectoryMetadata)?;
                let entry = view
                    .entry(entry)?
                    .ok_or(RuleError::InvalidDirectoryMetadata)?;
                if entry.is_removed() {
                    return Err(RuleError::InvalidDirectoryMetadata.into());
                }
                (
                    tips.clone(),
                    CanonicalSet::new(entry.versions().keys().copied().collect()),
                )
            }
        };
        let profile = match parents.as_slice().first() {
            Some(parent) => kernel.read_fact(handle, *parent)?.body().profile,
            None => tip_profile,
        };
        Ok((profile, parents, observed))
    }
}
