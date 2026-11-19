use std::fmt;
use std::ops::Range;

use protocol_crypto::{
    CryptoError, DomainIndexKey, EntropySource, ObjectBinding, PhaseSecret,
    RecoveryMaterialBinding, RecoveryReceivingKey, open_recovery_bundle, seal_recovery_bundle,
};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::recovery::{EncryptedRecoveryBundleV1, RecoveryEnvelopeContextV1};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{
    BackupId, CanonicalSet, DomainControlId, FactId, ObjectId, ProtocolProfileId, ResourceRef,
};
use zeroize::Zeroizing;

use super::{
    HistoricalFileRecoveryInput, HistoricalPhaseMaterial, VerifiedHistoricalFileRecovery,
    verify_historical_file_recovery,
};
use crate::RuleError;
use crate::control_evidence::ControlEvidence;
use crate::files::{FileVersion, SignedResourceFact};
use crate::keys::{DomainIndexBinding, PhaseSecretBinding};
use crate::objects::{
    FileBodyClosureValidation, FileRangeFragment, FileRangeReader, ManifestDescriptor, ObjectError,
    ValidatedFileBodyClosure,
};
use crate::repository::{ObjectRepository, RepositoryError};

const PAYLOAD_TAG: &[u8] = b"resource-file-recovery-bundle-payload-v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RecoveryBundleError {
    Rule(RuleError),
    Crypto(CryptoError),
    Decode(DecodeError),
    Object(ObjectError),
    Repository(RepositoryError),
    BodyInventoryMismatch,
    UnexpectedBodyObject(ObjectId),
    MissingBodyObject(ObjectId),
}

impl From<RuleError> for RecoveryBundleError {
    fn from(value: RuleError) -> Self {
        match value {
            RuleError::Crypto(error) => Self::Crypto(error),
            other => Self::Rule(other),
        }
    }
}

impl From<CryptoError> for RecoveryBundleError {
    fn from(value: CryptoError) -> Self {
        Self::Crypto(value)
    }
}

impl From<DecodeError> for RecoveryBundleError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}

impl From<ObjectError> for RecoveryBundleError {
    fn from(value: ObjectError) -> Self {
        match value {
            ObjectError::Crypto(error) => Self::Crypto(error),
            ObjectError::Decode(error) => Self::Decode(error),
            other => Self::Object(other),
        }
    }
}

impl From<RepositoryError> for RecoveryBundleError {
    fn from(value: RepositoryError) -> Self {
        Self::Repository(value)
    }
}

impl fmt::Display for RecoveryBundleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RecoveryBundleError {}

struct FileRecoveryBundlePayloadRef<'a> {
    backup: BackupId,
    profile: ProtocolProfileId,
    target: ResourceRef,
    version: FactId,
    settled_policy: DomainControlId,
    reader_policy: DomainControlId,
    body_objects: &'a CanonicalSet<ObjectId>,
    index_binding: &'a DomainIndexBinding,
    index: &'a DomainIndexKey,
    phases: &'a [HistoricalPhaseMaterial<'a>],
    controls: &'a [ControlEvidence],
    seal_proofs: &'a [(DomainControlId, ResourceSealProof)],
    content_facts: &'a [SignedResourceFact],
    seal_facts: &'a [SignedResourceFact],
}

impl FileRecoveryBundlePayloadRef<'_> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(16);
        SchemaVersion.encode(encoder);
        encoder.bytes(PAYLOAD_TAG);
        self.backup.encode(encoder);
        self.profile.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.settled_policy.encode(encoder);
        self.reader_policy.encode(encoder);
        self.body_objects.encode(encoder);
        self.index_binding.encode(encoder);
        encoder.bytes(self.index.expose_secret());
        encoder.array(self.phases.len() as u64);
        for phase in self.phases {
            encoder.array(2);
            phase.binding.encode(encoder);
            encoder.bytes(phase.secret.expose_secret());
        }
        encoder.array(self.controls.len() as u64);
        for control in self.controls {
            control.encode(encoder);
        }
        encoder.array(self.seal_proofs.len() as u64);
        for (control, proof) in self.seal_proofs {
            encoder.array(2);
            control.encode(encoder);
            proof.encode(encoder);
        }
        encoder.array(self.content_facts.len() as u64);
        for fact in self.content_facts {
            fact.encode(encoder);
        }
        encoder.array(self.seal_facts.len() as u64);
        for fact in self.seal_facts {
            fact.encode(encoder);
        }
    }
}

struct DecodedFileRecoveryBundlePayload {
    backup: BackupId,
    profile: ProtocolProfileId,
    target: ResourceRef,
    version: FactId,
    settled_policy: DomainControlId,
    reader_policy: DomainControlId,
    body_objects: CanonicalSet<ObjectId>,
    index_binding: DomainIndexBinding,
    index: DomainIndexKey,
    phases: Vec<(PhaseSecretBinding, PhaseSecret)>,
    controls: Vec<ControlEvidence>,
    seal_proofs: Vec<(DomainControlId, ResourceSealProof)>,
    content_facts: Vec<SignedResourceFact>,
    seal_facts: Vec<SignedResourceFact>,
}

impl WireValue for DecodedFileRecoveryBundlePayload {
    fn encode(&self, encoder: &mut Encoder) {
        let phases: Vec<HistoricalPhaseMaterial<'_>> = self
            .phases
            .iter()
            .map(|(binding, secret)| HistoricalPhaseMaterial { binding, secret })
            .collect();
        FileRecoveryBundlePayloadRef {
            backup: self.backup,
            profile: self.profile,
            target: self.target,
            version: self.version,
            settled_policy: self.settled_policy,
            reader_policy: self.reader_policy,
            body_objects: &self.body_objects,
            index_binding: &self.index_binding,
            index: &self.index,
            phases: &phases,
            controls: &self.controls,
            seal_proofs: &self.seal_proofs,
            content_facts: &self.content_facts,
            seal_facts: &self.seal_facts,
        }
        .encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(16)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != PAYLOAD_TAG {
            return Err(DecodeError::UnsupportedProfile);
        }
        let backup = BackupId::decode(decoder)?;
        let profile = ProtocolProfileId::decode(decoder)?;
        let target = ResourceRef::decode(decoder)?;
        let version = FactId::decode(decoder)?;
        let settled_policy = DomainControlId::decode(decoder)?;
        let reader_policy = DomainControlId::decode(decoder)?;
        let body_objects = CanonicalSet::<ObjectId>::decode(decoder)?;
        if body_objects.as_slice().is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        let index_binding = DomainIndexBinding::decode(decoder)?;
        if index_binding.domain != target.domain {
            return Err(DecodeError::InvalidValue);
        }
        let index_bytes = decode_secret_32(decoder)?;
        let index = DomainIndexKey::from_bytes(index_binding.domain, *index_bytes);
        if !index.verify_commitment(index_binding.commitment) {
            return Err(DecodeError::InvalidValue);
        }

        let mut phases = Vec::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(2)?;
            let binding = PhaseSecretBinding::decode(decoder)?;
            if binding.context.domain != target.domain || binding.context.profile != profile {
                return Err(DecodeError::InvalidValue);
            }
            if phases
                .last()
                .is_some_and(|(prev, _): &(PhaseSecretBinding, PhaseSecret)| {
                    prev.distribution >= binding.distribution
                })
            {
                return Err(DecodeError::NonCanonical);
            }
            let secret_bytes = decode_secret_32(decoder)?;
            let secret = PhaseSecret::from_bytes(*secret_bytes);
            if !secret.verify_commitment(&binding.context, binding.commitment) {
                return Err(DecodeError::InvalidValue);
            }
            phases.push((binding, secret));
        }

        let controls_len = decoder.array_len()?;
        if controls_len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut controls = Vec::new();
        for _ in 0..controls_len {
            controls.push(ControlEvidence::decode(decoder)?);
        }

        let mut seal_proofs = Vec::new();
        for _ in 0..decoder.array_len()? {
            decoder.array(2)?;
            let control = DomainControlId::decode(decoder)?;
            let proof = ResourceSealProof::decode(decoder)?;
            seal_proofs.push((control, proof));
        }

        let content_len = decoder.array_len()?;
        if content_len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut content_facts = Vec::new();
        let mut last_content_id = None;
        for _ in 0..content_len {
            let fact = SignedResourceFact::decode(decoder)?;
            if fact.encrypted.header.context.profile != profile {
                return Err(DecodeError::InvalidValue);
            }
            let id = fact.id();
            if last_content_id.is_some_and(|prev| prev >= id) {
                return Err(DecodeError::NonCanonical);
            }
            last_content_id = Some(id);
            content_facts.push(fact);
        }

        let mut seal_facts = Vec::new();
        let mut last_seal_id = None;
        for _ in 0..decoder.array_len()? {
            let fact = SignedResourceFact::decode(decoder)?;
            if fact.encrypted.header.context.profile != profile {
                return Err(DecodeError::InvalidValue);
            }
            let id = fact.id();
            if last_seal_id.is_some_and(|prev| prev >= id) {
                return Err(DecodeError::NonCanonical);
            }
            last_seal_id = Some(id);
            seal_facts.push(fact);
        }

        Ok(Self {
            backup,
            profile,
            target,
            version,
            settled_policy,
            reader_policy,
            body_objects,
            index_binding,
            index,
            phases,
            controls,
            seal_proofs,
            content_facts,
            seal_facts,
        })
    }
}

fn decode_secret_32(decoder: &mut Decoder<'_>) -> Result<Zeroizing<[u8; 32]>, DecodeError> {
    let bytes = decoder.bytes()?;
    if bytes.len() != 32 {
        return Err(DecodeError::InvalidValue);
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    secret.copy_from_slice(bytes);
    Ok(secret)
}

fn same_manifest_descriptor(a: &ManifestDescriptor, b: &ManifestDescriptor) -> bool {
    a.binding() == b.binding()
        && a.height() == b.height()
        && a.content_length() == b.content_length()
        && blake3::Hash::from_bytes(*a.key().expose_secret())
            == blake3::Hash::from_bytes(*b.key().expose_secret())
}

/// Seal a cold-verified historical file recovery closure and its validated body
/// object inventory to `input.binding.public_key` under `backup`.
///
/// All historical authorship, seal proofs, source disclosures, profile bindings,
/// and body-root consistency are checked before consuming any entropy. No root
/// recovery phrase, `RecoveryReceivingKey`, or repository IO is used.
pub fn seal_file_recovery_bundle(
    backup: BackupId,
    body: &ValidatedFileBodyClosure,
    input: HistoricalFileRecoveryInput<'_>,
    entropy: &mut impl EntropySource,
) -> Result<EncryptedRecoveryBundleV1, RecoveryBundleError> {
    if body.objects().as_slice().is_empty() {
        return Err(RecoveryBundleError::BodyInventoryMismatch);
    }
    let verified = verify_historical_file_recovery(HistoricalFileRecoveryInput {
        binding: input.binding,
        target: input.target,
        version: input.version,
        settled_policy: input.settled_policy,
        reader_policy: input.reader_policy,
        index_binding: input.index_binding,
        index: input.index,
        phases: input.phases,
        controls: input.controls,
        seal_proofs: input.seal_proofs,
        content_facts: input.content_facts,
        seal_facts: input.seal_facts,
    })?;
    let expected_root = verified.file_version().content.root();
    if !same_manifest_descriptor(expected_root, body.body().root())
        || body
            .objects()
            .as_slice()
            .binary_search(&expected_root.binding().object_id)
            .is_err()
    {
        return Err(RecoveryBundleError::BodyInventoryMismatch);
    }

    let profile = input
        .content_facts
        .first()
        .ok_or(RuleError::MissingFact(input.version))?
        .encrypted
        .header
        .context
        .profile;
    if input
        .content_facts
        .iter()
        .chain(input.seal_facts.iter())
        .any(|fact| fact.encrypted.header.context.profile != profile)
        || input
            .phases
            .iter()
            .any(|phase| phase.binding.context.profile != profile)
    {
        return Err(RuleError::WrongScope.into());
    }

    let context = RecoveryEnvelopeContextV1 {
        user: verified.binding().user,
        backup,
        profile,
    };
    let mut encoder = Encoder::default();
    FileRecoveryBundlePayloadRef {
        backup,
        profile,
        target: input.target,
        version: input.version,
        settled_policy: input.settled_policy,
        reader_policy: input.reader_policy,
        body_objects: body.objects(),
        index_binding: input.index_binding,
        index: input.index,
        phases: input.phases,
        controls: input.controls,
        seal_proofs: input.seal_proofs,
        content_facts: input.content_facts,
        seal_facts: input.seal_facts,
    }
    .encode(&mut encoder);
    let plaintext = Zeroizing::new(encoder.into_bytes());
    Ok(seal_recovery_bundle(
        &context,
        verified.binding().public_key,
        &plaintext,
        entropy,
    )?)
}

/// Cold-opened and historically verified single-file recovery bundle.
///
/// Secret `DomainIndexKey` and `PhaseSecret` material stay private and zeroize
/// on drop. Opening grants zero live write, management, or current membership
/// authority; body objects must still be authenticated via `open_body_check` or
/// `open_range_reader` / `open_full_reader`.
///
/// ```compile_fail
/// use replica_kernel::OpenedFileRecoveryBundle;
/// fn clone_bundle(bundle: &OpenedFileRecoveryBundle) -> OpenedFileRecoveryBundle {
///     bundle.clone()
/// }
/// ```
///
/// ```compile_fail
/// use replica_kernel::OpenedFileRecoveryBundle;
/// use protocol_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> OpenedFileRecoveryBundle {
///     OpenedFileRecoveryBundle::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct OpenedFileRecoveryBundle {
    context: RecoveryEnvelopeContextV1,
    verified: VerifiedHistoricalFileRecovery,
    body_objects: CanonicalSet<ObjectId>,
    index_binding: DomainIndexBinding,
    index: DomainIndexKey,
    phases: Vec<(PhaseSecretBinding, PhaseSecret)>,
    controls: Vec<ControlEvidence>,
    seal_proofs: Vec<(DomainControlId, ResourceSealProof)>,
    content_facts: Vec<SignedResourceFact>,
    seal_facts: Vec<SignedResourceFact>,
}

impl fmt::Debug for OpenedFileRecoveryBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedFileRecoveryBundle")
            .field("context", &self.context)
            .field("verified", &self.verified)
            .field("body_objects", &self.body_objects)
            .field("index_binding", &self.index_binding)
            .field("phases_len", &self.phases.len())
            .field("controls_len", &self.controls.len())
            .field("seal_proofs_len", &self.seal_proofs.len())
            .field("content_facts_len", &self.content_facts.len())
            .field("seal_facts_len", &self.seal_facts.len())
            .finish_non_exhaustive()
    }
}

/// Decrypt an `EncryptedRecoveryBundleV1` under `key` and cold-verify its
/// entire identity, domain control, resource seal, phase-commitment, and
/// metadata ancestry closure from scratch without a live `Kernel`.
pub fn open_file_recovery_bundle(
    binding: RecoveryMaterialBinding,
    expected: &RecoveryEnvelopeContextV1,
    key: &RecoveryReceivingKey,
    bundle: &EncryptedRecoveryBundleV1,
) -> Result<OpenedFileRecoveryBundle, RecoveryBundleError> {
    if expected.user != binding.user || key.public_key() != binding.public_key {
        return Err(CryptoError::EnvelopeMismatch.into());
    }
    let plaintext = open_recovery_bundle(expected, binding.public_key, key, bundle)?;
    let payload = DecodedFileRecoveryBundlePayload::from_canonical_bytes(plaintext.as_bytes())?;
    if payload.backup != expected.backup || payload.profile != expected.profile {
        return Err(CryptoError::EnvelopeMismatch.into());
    }

    let phase_refs: Vec<HistoricalPhaseMaterial<'_>> = payload
        .phases
        .iter()
        .map(|(phase_binding, secret)| HistoricalPhaseMaterial {
            binding: phase_binding,
            secret,
        })
        .collect();
    let verified = verify_historical_file_recovery(HistoricalFileRecoveryInput {
        binding,
        target: payload.target,
        version: payload.version,
        settled_policy: payload.settled_policy,
        reader_policy: payload.reader_policy,
        index_binding: &payload.index_binding,
        index: &payload.index,
        phases: &phase_refs,
        controls: &payload.controls,
        seal_proofs: &payload.seal_proofs,
        content_facts: &payload.content_facts,
        seal_facts: &payload.seal_facts,
    })?;
    drop(phase_refs);

    if payload
        .body_objects
        .as_slice()
        .binary_search(&verified.file_version().content.root_id())
        .is_err()
    {
        return Err(RecoveryBundleError::BodyInventoryMismatch);
    }

    Ok(OpenedFileRecoveryBundle {
        context: expected.clone(),
        verified,
        body_objects: payload.body_objects,
        index_binding: payload.index_binding,
        index: payload.index,
        phases: payload.phases,
        controls: payload.controls,
        seal_proofs: payload.seal_proofs,
        content_facts: payload.content_facts,
        seal_facts: payload.seal_facts,
    })
}

impl OpenedFileRecoveryBundle {
    pub fn context(&self) -> &RecoveryEnvelopeContextV1 {
        &self.context
    }

    pub fn binding(&self) -> RecoveryMaterialBinding {
        self.verified.binding()
    }

    pub fn verified(&self) -> &VerifiedHistoricalFileRecovery {
        &self.verified
    }

    pub fn target(&self) -> ResourceRef {
        self.verified.target()
    }

    pub fn version(&self) -> FactId {
        self.verified.version()
    }

    pub fn settled_policy(&self) -> DomainControlId {
        self.verified.settled_policy()
    }

    pub fn reader_policy(&self) -> DomainControlId {
        self.verified.reader_policy()
    }

    pub fn file_version(&self) -> &FileVersion {
        self.verified.file_version()
    }

    pub fn body_objects(&self) -> &CanonicalSet<ObjectId> {
        &self.body_objects
    }

    pub fn index_binding(&self) -> &DomainIndexBinding {
        &self.index_binding
    }

    pub fn controls(&self) -> &[ControlEvidence] {
        &self.controls
    }

    pub fn seal_proofs(&self) -> &[(DomainControlId, ResourceSealProof)] {
        &self.seal_proofs
    }

    pub fn content_facts(&self) -> &[SignedResourceFact] {
        &self.content_facts
    }

    pub fn seal_facts(&self) -> &[SignedResourceFact] {
        &self.seal_facts
    }

    /// Open a streaming body-object closure validator bound to this verified
    /// recovery bundle's root descriptor, `DomainIndexKey`, and exact committed
    /// `body_objects` inventory.
    pub fn open_body_check(&self) -> Result<RecoveryBundleBodyCheck<'_>, RecoveryBundleError> {
        Ok(RecoveryBundleBodyCheck {
            bundle: self,
            validation: self.verified.open_body_validation(&self.index)?,
        })
    }

    /// Open a cold streaming range reader over `[range.start, range.end)` bound
    /// to this verified recovery bundle without a live `Kernel` or session.
    pub fn open_range_reader(
        &self,
        range: Range<u64>,
    ) -> Result<RecoveryBundleRangeReader<'_>, RecoveryBundleError> {
        Ok(RecoveryBundleRangeReader {
            expected_objects: &self.body_objects,
            reader: FileRangeReader::new(
                self.file_version().content.clone().into_root(),
                &self.index,
                range,
            )?,
        })
    }

    /// Open a cold streaming reader over the entire verified file length.
    pub fn open_full_reader(&self) -> Result<RecoveryBundleRangeReader<'_>, RecoveryBundleError> {
        let length = self.file_version().content.length();
        self.open_range_reader(0..length)
    }
}

/// Receipt proving that every reachable private manifest and chunk context of
/// an `OpenedFileRecoveryBundle` was authenticated against actual `CipherObjectV1`
/// bytes and matched the bundle's committed `body_objects` inventory.
///
/// ```compile_fail
/// use replica_kernel::VerifiedRecoveryBundleBody;
/// use protocol_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> VerifiedRecoveryBundleBody {
///     VerifiedRecoveryBundleBody::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct VerifiedRecoveryBundleBody {
    context: RecoveryEnvelopeContextV1,
    target: ResourceRef,
    version: FactId,
    body: ValidatedFileBodyClosure,
}

impl VerifiedRecoveryBundleBody {
    pub fn context(&self) -> &RecoveryEnvelopeContextV1 {
        &self.context
    }

    pub fn target(&self) -> ResourceRef {
        self.target
    }

    pub fn version(&self) -> FactId {
        self.version
    }

    pub fn body(&self) -> &ValidatedFileBodyClosure {
        &self.body
    }
}

/// Streaming validator for an `OpenedFileRecoveryBundle`'s external body objects.
pub struct RecoveryBundleBodyCheck<'a> {
    bundle: &'a OpenedFileRecoveryBundle,
    validation: FileBodyClosureValidation<'a>,
}

impl RecoveryBundleBodyCheck<'_> {
    pub fn next_object(&mut self) -> Result<Option<ObjectBinding>, RecoveryBundleError> {
        let Some(binding) = self.validation.next_object() else {
            return Ok(None);
        };
        if self
            .bundle
            .body_objects
            .as_slice()
            .binary_search(&binding.object_id)
            .is_err()
        {
            return Err(RecoveryBundleError::UnexpectedBodyObject(binding.object_id));
        }
        Ok(Some(binding))
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RecoveryBundleError> {
        let expected = self.next_object()?.ok_or(ObjectError::ValidationComplete)?;
        self.validation.supply(object)?;
        Ok(expected.object_id)
    }

    /// Read and authenticate at most one object from `objects`.
    pub fn step(
        &mut self,
        objects: &impl ObjectRepository,
    ) -> Result<Option<ObjectId>, RecoveryBundleError> {
        let Some(expected) = self.next_object()? else {
            return Ok(None);
        };
        let object = objects
            .read(expected.object_id)?
            .ok_or(RecoveryBundleError::MissingBodyObject(expected.object_id))?;
        self.supply(&object).map(Some)
    }

    pub fn finish(self) -> Result<VerifiedRecoveryBundleBody, RecoveryBundleError> {
        let body = self.validation.finish()?;
        if body.objects() != &self.bundle.body_objects {
            return Err(RecoveryBundleError::BodyInventoryMismatch);
        }
        Ok(VerifiedRecoveryBundleBody {
            context: self.bundle.context.clone(),
            target: self.bundle.target(),
            version: self.bundle.version(),
            body,
        })
    }
}

pub enum RecoveryBundleReadStep {
    Manifest,
    Fragment(FileRangeFragment),
    Complete,
}

/// Cold streaming range/full plaintext reader bound to an `OpenedFileRecoveryBundle`.
pub struct RecoveryBundleRangeReader<'a> {
    expected_objects: &'a CanonicalSet<ObjectId>,
    reader: FileRangeReader<'a>,
}

impl RecoveryBundleRangeReader<'_> {
    pub fn range(&self) -> Range<u64> {
        self.reader.range()
    }

    pub fn position(&self) -> u64 {
        self.reader.position()
    }

    pub fn next_object(&self) -> Result<Option<ObjectBinding>, RecoveryBundleError> {
        let Some(binding) = self.reader.next_object() else {
            return Ok(None);
        };
        if self
            .expected_objects
            .as_slice()
            .binary_search(&binding.object_id)
            .is_err()
        {
            return Err(RecoveryBundleError::UnexpectedBodyObject(binding.object_id));
        }
        Ok(Some(binding))
    }

    pub fn supply(
        &mut self,
        object: &CipherObjectV1,
    ) -> Result<Option<FileRangeFragment>, RecoveryBundleError> {
        let _ = self.next_object()?.ok_or(ObjectError::ValidationComplete)?;
        Ok(self.reader.supply(object)?)
    }

    /// Read and authenticate at most one object from `objects`, returning either
    /// an intermediate manifest step, one zeroizing `FileRangeFragment`, or `Complete`.
    pub fn step(
        &mut self,
        objects: &impl ObjectRepository,
    ) -> Result<RecoveryBundleReadStep, RecoveryBundleError> {
        let Some(expected) = self.next_object()? else {
            return Ok(RecoveryBundleReadStep::Complete);
        };
        let object = objects
            .read(expected.object_id)?
            .ok_or(RecoveryBundleError::MissingBodyObject(expected.object_id))?;
        match self.supply(&object)? {
            Some(fragment) => Ok(RecoveryBundleReadStep::Fragment(fragment)),
            None => Ok(RecoveryBundleReadStep::Manifest),
        }
    }

    pub fn finish(self) -> Result<(), RecoveryBundleError> {
        Ok(self.reader.finish()?)
    }
}
