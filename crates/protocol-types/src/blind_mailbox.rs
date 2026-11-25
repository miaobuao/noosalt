//! Canonical wire types for bidirectional-anonymous BlindDepot custody, capability
//! advertisement (`PeerCapsV1`), and system-topic coordination payloads.
//!
//! No sender, recipient, or application identity is exposed in custodian-visible envelopes
//! or headers.

use std::fmt;

use crate::cipher::CipherObjectV1;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::conversation::{MAX_MEMBER_CHANNEL_APP_ID_BYTES, MAX_MEMBER_CHANNEL_NAME_BYTES};
use crate::fact::SignedFactEnvelopeV1;
use crate::{AccessDomainId, DeviceId, DomainControlId, Ed25519Signature, OperationId, UserId};

/// Inner authenticated envelope prefix (`u8` compression codec tag + `u32_be` encoded inner length).
pub const BLIND_ENVELOPE_INNER_HEADER_BYTES: usize = 5;
/// Maximum raw plaintext payload bytes carried inside a single `BlindPayloadV1::Inline` (`4 MiB`).
pub const MAX_BLIND_ENVELOPE_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum ciphertext bytes for a single sealed `BlindEnvelopeV1` (max bucket + 16-byte AEAD tag).
pub const MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES: usize = 4 * 1024 * 1024 + 64 * 1024 + 16;
/// Maximum recipient device HPKE key slots inside one `BlindEnvelopeV1`.
pub const MAX_BLIND_ENVELOPE_KEY_SLOTS: usize = 32;
/// Default custodian replication factor for offline envelopes.
pub const BLIND_REPLICATION_FACTOR: usize = 3;
/// Maximum pending envelope headers returned in one `ListPendingHeaders` page.
pub const MAX_BLIND_PULL_BATCH: usize = 128;
/// Default custodian TTL (7 days).
pub const DEFAULT_BLIND_TTL_SECS: u64 = 7 * 24 * 60 * 60;
/// Window duration for rotating anonymous group blind bucket tags (`24 hours`).
pub const BLIND_BUCKET_ROTATION_WINDOW_MS: u64 = 24 * 60 * 60 * 1000;
/// Number of prior rotation windows included alongside the active window for offline catchup.
pub const BLIND_BUCKET_LOOKBACK_WINDOWS: u64 = 8;
/// Metadata-resistance padding buckets applied to sealed inner envelopes before AEAD encryption.
pub const BLIND_PADDING_BUCKETS_BYTES: &[usize] = &[
    1024,
    4096,
    16 * 1024,
    64 * 1024,
    256 * 1024,
    1024 * 1024,
    4 * 1024 * 1024 + 64 * 1024,
];

/// Kernel-reserved blind depot topic for pushing verified domain delta capsules (`DomainDeltaCapsuleV1`).
pub const SYS_TOPIC_DOMAIN_DELTA_CAPSULE: &str = "sys.domain.delta_capsule.v1";
/// Kernel-reserved blind depot topic for returning signed management decision feedback (`ManagementDecisionPayloadV1`).
pub const SYS_TOPIC_MANAGEMENT_DECISION: &str = "sys.management.decision.v1";

/// Maximum signed control evidence entries inside one `DomainDeltaCapsuleV1`.
pub const MAX_CAPSULE_CONTROLS: usize = 128;
/// Maximum canonical byte length of one encoded `ControlEvidence` inside `DomainDeltaCapsuleV1`.
pub const MAX_CAPSULE_CONTROL_BYTES: usize = 128 * 1024;
/// Maximum signed resource fact envelopes inside one `DomainDeltaCapsuleV1`.
pub const MAX_CAPSULE_FACTS: usize = 256;
/// Maximum encrypted body objects inside one `DomainDeltaCapsuleV1`.
pub const MAX_CAPSULE_OBJECTS: usize = 64;
/// Maximum UTF-8 byte length of a structured management decision rejection reason.
pub const MAX_MANAGEMENT_DECISION_REASON_BYTES: usize = 512;

/// Peer persistence tier advertised during `PeerLink` handshake (`ReplicaStreamScope::PeerCaps`).
///
/// Ordered `Ephemeral < Intermittent < Durable < AlwaysOn` so sorting by `Reverse(storage_class)`
/// ranks `AlwaysOn` archival custodians highest while excluding `Ephemeral` peers from custody rings.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum StorageClass {
    Ephemeral = 0,
    Intermittent = 1,
    Durable = 2,
    AlwaysOn = 3,
}

impl WireValue for StorageClass {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Ephemeral => 0,
            Self::Intermittent => 1,
            Self::Durable => 2,
            Self::AlwaysOn => 3,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Ephemeral),
            1 => Ok(Self::Intermittent),
            2 => Ok(Self::Durable),
            3 => Ok(Self::AlwaysOn),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Capabilities advertised over `ReplicaStreamScope::PeerCaps` on unified `PeerLink`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerCapsV1 {
    pub storage_class: StorageClass,
}

impl WireValue for PeerCapsV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.storage_class.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            storage_class: StorageClass::decode(decoder)?,
        })
    }
}

macro_rules! blind_bytes32 {
    ($(#[$meta:meta])* $name:ident, $redact:expr) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; 32]);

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
                if $redact {
                    write!(f, "{}([REDACTED])", stringify!($name))
                } else {
                    write!(f, "{}(", stringify!($name))?;
                    for byte in self.0 {
                        write!(f, "{byte:02x}")?;
                    }
                    f.write_str(")")
                }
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
    };
}

blind_bytes32!(
    /// Random unlinked identifier for one sealed blind envelope.
    BlindEnvelopeId,
    false
);
blind_bytes32!(
    /// Rotating anonymous group bucket tag derived from a domain phase secret and time window.
    BlindBucketTag,
    false
);

pub(crate) fn encode_bounded_text(encoder: &mut Encoder, text: &str) {
    encoder.text(text);
}

pub(crate) fn decode_bounded_text(
    decoder: &mut Decoder<'_>,
    max_bytes: usize,
) -> Result<String, DecodeError> {
    let text = decoder.text()?;
    if text.len() > max_bytes {
        return Err(DecodeError::InvalidValue);
    }
    Ok(text.to_owned())
}

pub(crate) fn decode_bounded_bytes(
    decoder: &mut Decoder<'_>,
    max_bytes: usize,
) -> Result<Vec<u8>, DecodeError> {
    let bytes = decoder.bytes()?;
    if bytes.len() > max_bytes {
        return Err(DecodeError::InvalidValue);
    }
    Ok(bytes.to_vec())
}

/// Key-private HPKE wrapped envelope key slot (`encapsulated` + AEAD ciphertext).
///
/// Contains no recipient user or device hint so custodians cannot correlate recipients.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedEnvelopeKeySlotV1 {
    pub encapsulated: [u8; 32],
    pub wrapped_dek: [u8; 48],
}

impl WireValue for SealedEnvelopeKeySlotV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.bytes(&self.encapsulated);
        encoder.bytes(&self.wrapped_dek);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            encapsulated: decoder.fixed_bytes()?,
            wrapped_dek: decoder.fixed_bytes()?,
        })
    }
}

/// Custodian-visible envelope routing/access mode (`KeySlots` for unicast HPKE, `Bucket` for O(1) group encryption).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindEnvelopeAccessV1 {
    KeySlots(Vec<SealedEnvelopeKeySlotV1>),
    Bucket {
        bucket_tag: BlindBucketTag,
        key_epoch: u64,
    },
}

impl WireValue for BlindEnvelopeAccessV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::KeySlots(slots) => {
                encoder.unsigned(0);
                encoder.array(slots.len() as u64);
                for slot in slots {
                    slot.encode(encoder);
                }
            }
            Self::Bucket {
                bucket_tag,
                key_epoch,
            } => {
                encoder.unsigned(1);
                encoder.array(3);
                SchemaVersion.encode(encoder);
                bucket_tag.encode(encoder);
                encoder.unsigned(*key_epoch);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                let slots = decoder.decode_vec_max(
                    MAX_BLIND_ENVELOPE_KEY_SLOTS,
                    SealedEnvelopeKeySlotV1::decode,
                )?;
                if slots.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::KeySlots(slots))
            }
            1 => {
                decoder.array(3)?;
                SchemaVersion::decode(decoder)?;
                Ok(Self::Bucket {
                    bucket_tag: BlindBucketTag::decode(decoder)?,
                    key_epoch: decoder.unsigned()?,
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Authenticated inner target audience signed inside `BlindEnvelopeBodyV1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindAudienceV1 {
    User(UserId),
    Domain(AccessDomainId),
}

impl WireValue for BlindAudienceV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::User(user) => {
                encoder.unsigned(0);
                user.encode(encoder);
            }
            Self::Domain(domain) => {
                encoder.unsigned(1);
                domain.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::User(UserId::decode(decoder)?)),
            1 => Ok(Self::Domain(AccessDomainId::decode(decoder)?)),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Authenticated namespace inside an encrypted `BlindPayloadV1`.
///
/// Sandboxed apps are strictly restricted to `App(app_id)` injected by the host runtime;
/// `System` is reserved for internal kernel/runtime protocols.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum BlindNamespaceV1 {
    System,
    App(String),
}

impl WireValue for BlindNamespaceV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::System => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::App(app_id) => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encode_bounded_text(encoder, app_id);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (2, 0) => Ok(Self::System),
            (3, 1) => {
                let app_id = decode_bounded_text(decoder, MAX_MEMBER_CHANNEL_APP_ID_BYTES)?;
                if app_id.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::App(app_id))
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Generic topic-scoped payload encapsulated inside `BlindEnvelopeBodyV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindPayloadV1 {
    /// Bounded inline payload (`<= MAX_BLIND_ENVELOPE_PAYLOAD_BYTES`).
    Inline {
        namespace: BlindNamespaceV1,
        topic: String,
        data: Vec<u8>,
    },
}

impl BlindPayloadV1 {
    pub fn namespace(&self) -> &BlindNamespaceV1 {
        match self {
            Self::Inline { namespace, .. } => namespace,
        }
    }

    pub fn topic(&self) -> &str {
        match self {
            Self::Inline { topic, .. } => topic,
        }
    }
}

impl WireValue for BlindPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Inline {
                namespace,
                topic,
                data,
            } => {
                encoder.unsigned(0);
                encoder.array(4);
                SchemaVersion.encode(encoder);
                namespace.encode(encoder);
                encode_bounded_text(encoder, topic);
                encoder.bytes(data);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                decoder.array(4)?;
                SchemaVersion::decode(decoder)?;
                let namespace = BlindNamespaceV1::decode(decoder)?;
                let topic = decode_bounded_text(decoder, MAX_MEMBER_CHANNEL_NAME_BYTES)?;
                let data = decode_bounded_bytes(decoder, MAX_BLIND_ENVELOPE_PAYLOAD_BYTES)?;
                if topic.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Inline {
                    namespace,
                    topic,
                    data,
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Verified domain control closure, resource metadata facts, and bounded inline ciphertext
/// objects delivered in a single `BlindDepot` envelope under `SYS_TOPIC_DOMAIN_DELTA_CAPSULE`.
///
/// Receivers unpack and feed contents exclusively through `ResourceSession` / `Kernel::accept`.
/// Larger bodies omitted from `objects` are fetched asynchronously `OnDemand` via `ReplicaSync`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainDeltaCapsuleV1 {
    pub parent_space_domain: AccessDomainId,
    pub target_domain: AccessDomainId,
    /// Canonical CBOR bytes of `ControlEvidence` records verified and ordered by the receiver.
    pub domain_controls: Vec<Vec<u8>>,
    pub facts: Vec<SignedFactEnvelopeV1>,
    pub objects: Vec<CipherObjectV1>,
}

impl DomainDeltaCapsuleV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.domain_controls.len() > MAX_CAPSULE_CONTROLS
            || self.facts.len() > MAX_CAPSULE_FACTS
            || self.objects.len() > MAX_CAPSULE_OBJECTS
        {
            return Err(DecodeError::InvalidValue);
        }
        let mut total_bytes: usize = 0;
        for control in &self.domain_controls {
            if control.is_empty() || control.len() > MAX_CAPSULE_CONTROL_BYTES {
                return Err(DecodeError::InvalidValue);
            }
            total_bytes = total_bytes
                .checked_add(control.len())
                .ok_or(DecodeError::InvalidValue)?;
        }
        for fact in &self.facts {
            fact.encrypted.validate()?;
            if fact.encrypted.header.context.domain != self.target_domain {
                return Err(DecodeError::InvalidValue);
            }
            total_bytes = total_bytes
                .checked_add(fact.encrypted.ciphertext.len())
                .ok_or(DecodeError::InvalidValue)?;
        }
        for object in &self.objects {
            object.validate()?;
            if object.header.domain_id != self.target_domain {
                return Err(DecodeError::InvalidValue);
            }
            total_bytes = total_bytes
                .checked_add(object.ciphertext.len())
                .ok_or(DecodeError::InvalidValue)?;
        }
        if total_bytes > MAX_BLIND_ENVELOPE_PAYLOAD_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for DomainDeltaCapsuleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.parent_space_domain.encode(encoder);
        self.target_domain.encode(encoder);
        encoder.array(self.domain_controls.len() as u64);
        for control in &self.domain_controls {
            encoder.bytes(control);
        }
        encoder.array(self.facts.len() as u64);
        for fact in &self.facts {
            fact.encode(encoder);
        }
        encoder.array(self.objects.len() as u64);
        for object in &self.objects {
            object.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let parent_space_domain = AccessDomainId::decode(decoder)?;
        let target_domain = AccessDomainId::decode(decoder)?;
        let domain_controls = decoder.decode_vec_max(MAX_CAPSULE_CONTROLS, |d| {
            let bytes = decode_bounded_bytes(d, MAX_CAPSULE_CONTROL_BYTES)?;
            if bytes.is_empty() {
                return Err(DecodeError::InvalidValue);
            }
            Ok(bytes)
        })?;
        let facts = decoder.decode_vec_max(MAX_CAPSULE_FACTS, SignedFactEnvelopeV1::decode)?;
        let objects = decoder.decode_vec_max(MAX_CAPSULE_OBJECTS, CipherObjectV1::decode)?;
        let capsule = Self {
            parent_space_domain,
            target_domain,
            domain_controls,
            facts,
            objects,
        };
        capsule.validate()?;
        Ok(capsule)
    }
}

/// Terminal or retryable outcome returned asynchronously by a domain management host.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManagementDecisionOutcomeV1 {
    Rejected { reason: String },
    StaleDomain,
    NotHost,
}

impl WireValue for ManagementDecisionOutcomeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Rejected { reason } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                encode_bounded_text(encoder, reason);
            }
            Self::StaleDomain => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
            }
            Self::NotHost => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (3, 0) => {
                let reason = decode_bounded_text(decoder, MAX_MANAGEMENT_DECISION_REASON_BYTES)?;
                if reason.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Rejected { reason })
            }
            (2, 1) => Ok(Self::StaleDomain),
            (2, 2) => Ok(Self::NotHost),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Signed asynchronous feedback closing `SYS_TOPIC_MANAGEMENT_PROPOSAL` workflows under
/// `SYS_TOPIC_MANAGEMENT_DECISION`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementDecisionPayloadV1 {
    pub parent_space_domain: AccessDomainId,
    pub target_domain: AccessDomainId,
    pub operation_id: OperationId,
    pub outcome: ManagementDecisionOutcomeV1,
    pub head_hint: Option<DomainControlId>,
}

impl WireValue for ManagementDecisionPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.parent_space_domain.encode(encoder);
        self.target_domain.encode(encoder);
        self.operation_id.encode(encoder);
        self.outcome.encode(encoder);
        match self.head_hint {
            Some(head) => head.encode(encoder),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            parent_space_domain: AccessDomainId::decode(decoder)?,
            target_domain: AccessDomainId::decode(decoder)?,
            operation_id: OperationId::decode(decoder)?,
            outcome: ManagementDecisionOutcomeV1::decode(decoder)?,
            head_hint: decoder.optional::<DomainControlId>()?,
        })
    }
}

/// Signed plaintext body encrypted inside `BlindEnvelopeV1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindEnvelopeBodyV1 {
    pub envelope_id: BlindEnvelopeId,
    pub parent_domain: AccessDomainId,
    pub sender_user: UserId,
    pub sender_device: DeviceId,
    pub audience: BlindAudienceV1,
    pub created_at_ms: u64,
    pub payload: BlindPayloadV1,
}

impl WireValue for BlindEnvelopeBodyV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.envelope_id.encode(encoder);
        self.parent_domain.encode(encoder);
        self.sender_user.encode(encoder);
        self.sender_device.encode(encoder);
        self.audience.encode(encoder);
        encoder.unsigned(self.created_at_ms);
        self.payload.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            envelope_id: BlindEnvelopeId::decode(decoder)?,
            parent_domain: AccessDomainId::decode(decoder)?,
            sender_user: UserId::decode(decoder)?,
            sender_device: DeviceId::decode(decoder)?,
            audience: BlindAudienceV1::decode(decoder)?,
            created_at_ms: decoder.unsigned()?,
            payload: BlindPayloadV1::decode(decoder)?,
        })
    }
}

/// Inner signed envelope serialized before length-bucket padding and AEAD encryption.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedBlindEnvelopeInnerV1 {
    pub body: BlindEnvelopeBodyV1,
    pub sender_signature: Ed25519Signature,
}

impl WireValue for SignedBlindEnvelopeInnerV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.body.encode(encoder);
        self.sender_signature.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            body: BlindEnvelopeBodyV1::decode(decoder)?,
            sender_signature: Ed25519Signature::decode(decoder)?,
        })
    }
}

/// Custodian-visible sealed blind envelope containing zero sender, recipient, or app identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindEnvelopeV1 {
    pub envelope_id: BlindEnvelopeId,
    pub parent_domain: AccessDomainId,
    pub access: BlindEnvelopeAccessV1,
    pub created_at_ms: u64,
    pub expires_at_ms: u64,
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl BlindEnvelopeV1 {
    /// Extracts the minimal header used by pulling peers to filter targets without downloading ciphertexts.
    pub fn header(&self, seq: u64) -> BlindEnvelopeHeaderV1 {
        BlindEnvelopeHeaderV1 {
            seq,
            envelope_id: self.envelope_id,
            expires_at_ms: self.expires_at_ms,
            access: self.access.clone(),
        }
    }
}

impl WireValue for BlindEnvelopeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.envelope_id.encode(encoder);
        self.parent_domain.encode(encoder);
        self.access.encode(encoder);
        encoder.unsigned(self.created_at_ms);
        encoder.unsigned(self.expires_at_ms);
        encoder.bytes(&self.nonce);
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let envelope_id = BlindEnvelopeId::decode(decoder)?;
        let parent_domain = AccessDomainId::decode(decoder)?;
        let access = BlindEnvelopeAccessV1::decode(decoder)?;
        let created_at_ms = decoder.unsigned()?;
        let expires_at_ms = decoder.unsigned()?;
        let nonce = decoder.fixed_bytes()?;
        let ciphertext = decode_bounded_bytes(decoder, MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES)?;
        if ciphertext.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            envelope_id,
            parent_domain,
            access,
            created_at_ms,
            expires_at_ms,
            nonce,
            ciphertext,
        })
    }
}

/// Compact metadata returned by `ListPendingHeaders` so peers filter target envelopes without downloading ciphertexts.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BlindEnvelopeHeaderV1 {
    pub seq: u64,
    pub envelope_id: BlindEnvelopeId,
    pub expires_at_ms: u64,
    pub access: BlindEnvelopeAccessV1,
}

impl WireValue for BlindEnvelopeHeaderV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.seq);
        self.envelope_id.encode(encoder);
        encoder.unsigned(self.expires_at_ms);
        self.access.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let seq = decoder.unsigned()?;
        let envelope_id = BlindEnvelopeId::decode(decoder)?;
        let expires_at_ms = decoder.unsigned()?;
        let access = BlindEnvelopeAccessV1::decode(decoder)?;
        Ok(Self {
            seq,
            envelope_id,
            expires_at_ms,
            access,
        })
    }
}

/// Request messages exchanged on `ReplicaStreamScope::BlindDepot` over unified `PeerLink`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindMailboxRequestV1 {
    StoreEnvelope {
        envelope: BlindEnvelopeV1,
    },
    DeliverDirect {
        envelope: BlindEnvelopeV1,
    },
    ListPendingHeaders {
        parent_domain: AccessDomainId,
        after_seq: u64,
        limit: u16,
    },
    FetchEnvelope {
        envelope_id: BlindEnvelopeId,
    },
}

impl WireValue for BlindMailboxRequestV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::StoreEnvelope { envelope } => {
                encoder.unsigned(0);
                envelope.encode(encoder);
            }
            Self::DeliverDirect { envelope } => {
                encoder.unsigned(1);
                envelope.encode(encoder);
            }
            Self::ListPendingHeaders {
                parent_domain,
                after_seq,
                limit,
            } => {
                encoder.unsigned(2);
                encoder.array(4);
                SchemaVersion.encode(encoder);
                parent_domain.encode(encoder);
                encoder.unsigned(*after_seq);
                encoder.unsigned(u64::from(*limit));
            }
            Self::FetchEnvelope { envelope_id } => {
                encoder.unsigned(3);
                envelope_id.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => Ok(Self::StoreEnvelope {
                envelope: BlindEnvelopeV1::decode(decoder)?,
            }),
            1 => Ok(Self::DeliverDirect {
                envelope: BlindEnvelopeV1::decode(decoder)?,
            }),
            2 => {
                decoder.array(4)?;
                SchemaVersion::decode(decoder)?;
                let parent_domain = AccessDomainId::decode(decoder)?;
                let after_seq = decoder.unsigned()?;
                let limit_u64 = decoder.unsigned()?;
                let limit = u16::try_from(limit_u64).map_err(|_| DecodeError::IntegerOverflow)?;
                if usize::from(limit) == 0 || usize::from(limit) > MAX_BLIND_PULL_BATCH {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::ListPendingHeaders {
                    parent_domain,
                    after_seq,
                    limit,
                })
            }
            3 => Ok(Self::FetchEnvelope {
                envelope_id: BlindEnvelopeId::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Structured rejection codes returned by `BlindDepot` custodians or receivers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BlindRejectReason {
    QuotaExceeded,
    PayloadTooLarge,
    UnauthorizedPeer,
    InvalidEnvelope,
    NotFound,
    NotCustodian,
}

impl WireValue for BlindRejectReason {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::QuotaExceeded => 0,
            Self::PayloadTooLarge => 1,
            Self::UnauthorizedPeer => 2,
            Self::InvalidEnvelope => 3,
            Self::NotFound => 4,
            Self::NotCustodian => 5,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::QuotaExceeded),
            1 => Ok(Self::PayloadTooLarge),
            2 => Ok(Self::UnauthorizedPeer),
            3 => Ok(Self::InvalidEnvelope),
            4 => Ok(Self::NotFound),
            5 => Ok(Self::NotCustodian),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Response messages returned on `ReplicaStreamScope::BlindDepot` over unified `PeerLink`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindMailboxResponseV1 {
    Stored {
        id: [u8; 32],
        expires_at_ms: u64,
        boot_epoch: u64,
        seq: u64,
    },
    Delivered {
        envelope_id: BlindEnvelopeId,
    },
    PendingHeaders {
        headers: Vec<BlindEnvelopeHeaderV1>,
        next_seq: u64,
        has_more: bool,
        boot_epoch: u64,
        earliest_available_seq: u64,
    },
    Envelope(Option<BlindEnvelopeV1>),
    Rejected {
        reason: BlindRejectReason,
    },
}

impl WireValue for BlindMailboxResponseV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        match self {
            Self::Stored {
                id,
                expires_at_ms,
                boot_epoch,
                seq,
            } => {
                encoder.unsigned(0);
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.bytes(id);
                encoder.unsigned(*expires_at_ms);
                encoder.unsigned(*boot_epoch);
                encoder.unsigned(*seq);
            }
            Self::Delivered { envelope_id } => {
                encoder.unsigned(1);
                envelope_id.encode(encoder);
            }
            Self::PendingHeaders {
                headers,
                next_seq,
                has_more,
                boot_epoch,
                earliest_available_seq,
            } => {
                encoder.unsigned(2);
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.array(headers.len() as u64);
                for header in headers {
                    header.encode(encoder);
                }
                encoder.unsigned(*next_seq);
                encoder.boolean(*has_more);
                encoder.unsigned(*boot_epoch);
                encoder.unsigned(*earliest_available_seq);
            }
            Self::Envelope(envelope) => {
                encoder.unsigned(3);
                match envelope {
                    Some(env) => env.encode(encoder),
                    None => encoder.null(),
                }
            }
            Self::Rejected { reason } => {
                encoder.unsigned(4);
                reason.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        match decoder.unsigned()? {
            0 => {
                decoder.array(5)?;
                SchemaVersion::decode(decoder)?;
                Ok(Self::Stored {
                    id: decoder.fixed_bytes()?,
                    expires_at_ms: decoder.unsigned()?,
                    boot_epoch: decoder.unsigned()?,
                    seq: decoder.unsigned()?,
                })
            }
            1 => Ok(Self::Delivered {
                envelope_id: BlindEnvelopeId::decode(decoder)?,
            }),
            2 => {
                decoder.array(6)?;
                SchemaVersion::decode(decoder)?;
                let headers =
                    decoder.decode_vec_max(MAX_BLIND_PULL_BATCH, BlindEnvelopeHeaderV1::decode)?;
                let next_seq = decoder.unsigned()?;
                let has_more = decoder.boolean()?;
                let boot_epoch = decoder.unsigned()?;
                let earliest_available_seq = decoder.unsigned()?;
                Ok(Self::PendingHeaders {
                    headers,
                    next_seq,
                    has_more,
                    boot_epoch,
                    earliest_available_seq,
                })
            }
            3 => Ok(Self::Envelope(decoder.optional::<BlindEnvelopeV1>()?)),
            4 => Ok(Self::Rejected {
                reason: BlindRejectReason::decode(decoder)?,
            }),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObjectId;
    use crate::cipher::{CipherHeaderV1, CipherKind, CipherProfile, ObjectNonce};
    use crate::fact::{EncryptedFactMetadataV1, FactCipherHeaderV1, FactContextV1};
    use crate::{
        CanonicalSet, DeviceRef, FactId, ProtocolProfileId, ResourceId, ResourceKind, Subject,
        UserControlId,
    };

    fn sample_envelope() -> BlindEnvelopeV1 {
        BlindEnvelopeV1 {
            envelope_id: BlindEnvelopeId::from_bytes([0x11; 32]),
            parent_domain: AccessDomainId::from_bytes([0x22; 32]),
            access: BlindEnvelopeAccessV1::KeySlots(vec![SealedEnvelopeKeySlotV1 {
                encapsulated: [0x33; 32],
                wrapped_dek: [0x44; 48],
            }]),
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_604_800_000,
            nonce: [0x66; 24],
            ciphertext: vec![0x77; 128],
        }
    }

    fn sample_bucket_envelope() -> BlindEnvelopeV1 {
        BlindEnvelopeV1 {
            envelope_id: BlindEnvelopeId::from_bytes([0x12; 32]),
            parent_domain: AccessDomainId::from_bytes([0x22; 32]),
            access: BlindEnvelopeAccessV1::Bucket {
                bucket_tag: BlindBucketTag::from_bytes([0xab; 32]),
                key_epoch: 3,
            },
            created_at_ms: 1_700_000_000_000,
            expires_at_ms: 1_700_604_800_000,
            nonce: [0x67; 24],
            ciphertext: vec![0x78; 128],
        }
    }

    fn sample_fact(domain: AccessDomainId) -> SignedFactEnvelopeV1 {
        SignedFactEnvelopeV1 {
            encrypted: EncryptedFactMetadataV1 {
                header: FactCipherHeaderV1 {
                    context: FactContextV1 {
                        domain,
                        resource: ResourceId::from_bytes([0x12; 32]),
                        profile: ProtocolProfileId::from_bytes([0x13; 32]),
                        author: DeviceRef {
                            subject: Subject {
                                user: UserId::from_bytes([0x14; 32]),
                                device: DeviceId::from_bytes([0x15; 32]),
                            },
                            control: UserControlId::from_object_id(ObjectId::from_bytes(
                                [0x16; 32],
                            )),
                        },
                        policy: DomainControlId::from_object_id(ObjectId::from_bytes([0x17; 32])),
                        parents: CanonicalSet::new(Vec::<FactId>::new()),
                        kind: ResourceKind::AppendLog,
                    },
                    cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
                    plaintext_length: 32,
                    nonce: ObjectNonce::from_bytes([0x18; 24]),
                },
                ciphertext: vec![0xaa; 32 + 16],
            },
            signature: Ed25519Signature::from_bytes([0x19; 64]),
        }
    }

    fn sample_object(domain_id: AccessDomainId, ct_len: usize) -> CipherObjectV1 {
        CipherObjectV1 {
            header: CipherHeaderV1 {
                kind: CipherKind::DataChunk,
                domain_id,
                cipher_profile: CipherProfile::Blake3Ed25519XChaCha20Poly1305,
                plaintext_length: (ct_len - 16) as u64,
                storage_children: CanonicalSet::new(Vec::new()),
                nonce: ObjectNonce::from_bytes([0x21; 24]),
            },
            ciphertext: vec![0xbb; ct_len],
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn roundtrip_blind_envelope_and_rpc_messages() {
        let env = sample_envelope();
        let store_req = BlindMailboxRequestV1::StoreEnvelope {
            envelope: env.clone(),
        };
        let bytes = store_req.to_canonical_bytes();
        assert_eq!(
            BlindMailboxRequestV1::from_canonical_bytes(&bytes),
            Ok(store_req)
        );

        let bucket_env = sample_bucket_envelope();
        let direct_req = BlindMailboxRequestV1::DeliverDirect {
            envelope: bucket_env.clone(),
        };
        assert_eq!(
            BlindMailboxRequestV1::from_canonical_bytes(&direct_req.to_canonical_bytes()),
            Ok(direct_req)
        );

        let pull_req = BlindMailboxRequestV1::ListPendingHeaders {
            parent_domain: env.parent_domain,
            after_seq: 12,
            limit: 64,
        };
        assert_eq!(
            BlindMailboxRequestV1::from_canonical_bytes(&pull_req.to_canonical_bytes()),
            Ok(pull_req)
        );

        let fetch_req = BlindMailboxRequestV1::FetchEnvelope {
            envelope_id: env.envelope_id,
        };
        assert_eq!(
            BlindMailboxRequestV1::from_canonical_bytes(&fetch_req.to_canonical_bytes()),
            Ok(fetch_req)
        );

        let stored_resp = BlindMailboxResponseV1::Stored {
            id: *env.envelope_id.as_bytes(),
            expires_at_ms: env.expires_at_ms,
            boot_epoch: 4,
            seq: 99,
        };
        assert_eq!(
            BlindMailboxResponseV1::from_canonical_bytes(&stored_resp.to_canonical_bytes()),
            Ok(stored_resp)
        );

        let delivered_resp = BlindMailboxResponseV1::Delivered {
            envelope_id: env.envelope_id,
        };
        assert_eq!(
            BlindMailboxResponseV1::from_canonical_bytes(&delivered_resp.to_canonical_bytes()),
            Ok(delivered_resp)
        );

        let headers_resp = BlindMailboxResponseV1::PendingHeaders {
            headers: vec![env.header(7), bucket_env.header(8)],
            next_seq: 8,
            has_more: false,
            boot_epoch: 4,
            earliest_available_seq: 5,
        };
        assert_eq!(
            BlindMailboxResponseV1::from_canonical_bytes(&headers_resp.to_canonical_bytes()),
            Ok(headers_resp)
        );

        let env_resp = BlindMailboxResponseV1::Envelope(Some(env.clone()));
        assert_eq!(
            BlindMailboxResponseV1::from_canonical_bytes(&env_resp.to_canonical_bytes()),
            Ok(env_resp)
        );

        for reason in [
            BlindRejectReason::QuotaExceeded,
            BlindRejectReason::PayloadTooLarge,
            BlindRejectReason::UnauthorizedPeer,
            BlindRejectReason::InvalidEnvelope,
            BlindRejectReason::NotFound,
            BlindRejectReason::NotCustodian,
        ] {
            let rej_resp = BlindMailboxResponseV1::Rejected { reason };
            assert_eq!(
                BlindMailboxResponseV1::from_canonical_bytes(&rej_resp.to_canonical_bytes()),
                Ok(rej_resp)
            );
        }

        let sys_payload = BlindPayloadV1::Inline {
            namespace: BlindNamespaceV1::System,
            topic: SYS_TOPIC_DOMAIN_DELTA_CAPSULE.into(),
            data: b"sys-data".to_vec(),
        };
        assert_eq!(
            BlindPayloadV1::from_canonical_bytes(&sys_payload.to_canonical_bytes()),
            Ok(sys_payload)
        );

        let signed_inner = SignedBlindEnvelopeInnerV1 {
            body: BlindEnvelopeBodyV1 {
                envelope_id: env.envelope_id,
                parent_domain: env.parent_domain,
                sender_user: UserId::from_bytes([0x01; 32]),
                sender_device: DeviceId::from_bytes([0x02; 32]),
                audience: BlindAudienceV1::Domain(AccessDomainId::from_bytes([0x44; 32])),
                created_at_ms: 1234,
                payload: BlindPayloadV1::Inline {
                    namespace: BlindNamespaceV1::App("com.example.app".into()),
                    topic: "signal".into(),
                    data: b"hello".to_vec(),
                },
            },
            sender_signature: Ed25519Signature::from_bytes([0xfe; 64]),
        };
        assert_eq!(
            SignedBlindEnvelopeInnerV1::from_canonical_bytes(&signed_inner.to_canonical_bytes()),
            Ok(signed_inner)
        );

        let unicast_aud = BlindAudienceV1::User(UserId::from_bytes([0x03; 32]));
        assert_eq!(
            BlindAudienceV1::from_canonical_bytes(&unicast_aud.to_canonical_bytes()),
            Ok(unicast_aud)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn storage_class_ordering_and_peer_caps_roundtrip() {
        let mut classes = [
            StorageClass::Ephemeral,
            StorageClass::AlwaysOn,
            StorageClass::Intermittent,
            StorageClass::Durable,
        ];
        classes.sort_by_key(|c| std::cmp::Reverse(*c));
        assert_eq!(
            classes,
            [
                StorageClass::AlwaysOn,
                StorageClass::Durable,
                StorageClass::Intermittent,
                StorageClass::Ephemeral,
            ]
        );
        for class in classes {
            let caps = PeerCapsV1 {
                storage_class: class,
            };
            assert_eq!(
                PeerCapsV1::from_canonical_bytes(&caps.to_canonical_bytes()),
                Ok(caps)
            );
        }
        assert!(StorageClass::from_canonical_bytes(&[4]).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn domain_delta_capsule_and_management_decision_roundtrip_and_bounds() {
        let parent_domain = AccessDomainId::from_bytes([0x10; 32]);
        let target_domain = AccessDomainId::from_bytes([0x20; 32]);
        let other_domain = AccessDomainId::from_bytes([0x30; 32]);

        let capsule = DomainDeltaCapsuleV1 {
            parent_space_domain: parent_domain,
            target_domain,
            domain_controls: vec![vec![0xaa, 0xbb, 0xcc]],
            facts: vec![sample_fact(target_domain)],
            objects: vec![sample_object(target_domain, 64)],
        };
        assert_eq!(
            DomainDeltaCapsuleV1::from_canonical_bytes(&capsule.to_canonical_bytes()),
            Ok(capsule.clone())
        );

        let mut wrong_fact_domain = capsule.clone();
        wrong_fact_domain.facts = vec![sample_fact(other_domain)];
        assert_eq!(
            DomainDeltaCapsuleV1::from_canonical_bytes(&wrong_fact_domain.to_canonical_bytes()),
            Err(DecodeError::InvalidValue)
        );

        let mut wrong_obj_domain = capsule.clone();
        wrong_obj_domain.objects = vec![sample_object(other_domain, 64)];
        assert_eq!(
            DomainDeltaCapsuleV1::from_canonical_bytes(&wrong_obj_domain.to_canonical_bytes()),
            Err(DecodeError::InvalidValue)
        );

        let mut empty_ctrl = capsule;
        empty_ctrl.domain_controls = vec![Vec::new()];
        assert_eq!(
            DomainDeltaCapsuleV1::from_canonical_bytes(&empty_ctrl.to_canonical_bytes()),
            Err(DecodeError::InvalidValue)
        );

        for outcome in [
            ManagementDecisionOutcomeV1::Rejected {
                reason: "member lacks manager authority".to_owned(),
            },
            ManagementDecisionOutcomeV1::StaleDomain,
            ManagementDecisionOutcomeV1::NotHost,
        ] {
            let payload = ManagementDecisionPayloadV1 {
                parent_space_domain: parent_domain,
                target_domain,
                operation_id: OperationId::from_bytes([0x55; 32]),
                outcome,
                head_hint: Some(DomainControlId::from_object_id(ObjectId::from_bytes(
                    [0x66; 32],
                ))),
            };
            assert_eq!(
                ManagementDecisionPayloadV1::from_canonical_bytes(&payload.to_canonical_bytes()),
                Ok(payload)
            );
        }

        let empty_reason = ManagementDecisionPayloadV1 {
            parent_space_domain: parent_domain,
            target_domain,
            operation_id: OperationId::from_bytes([0x55; 32]),
            outcome: ManagementDecisionOutcomeV1::Rejected {
                reason: String::new(),
            },
            head_hint: None,
        };
        assert_eq!(
            ManagementDecisionPayloadV1::from_canonical_bytes(&empty_reason.to_canonical_bytes()),
            Err(DecodeError::InvalidValue)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn rejects_empty_key_slots_empty_namespace_or_topic_and_invalid_pull_limits() {
        let mut empty_slots = sample_envelope();
        empty_slots.access = BlindEnvelopeAccessV1::KeySlots(Vec::new());
        assert!(BlindEnvelopeV1::from_canonical_bytes(&empty_slots.to_canonical_bytes()).is_err());

        let zero_limit = BlindMailboxRequestV1::ListPendingHeaders {
            parent_domain: AccessDomainId::from_bytes([0x22; 32]),
            after_seq: 0,
            limit: 0,
        };
        assert!(
            BlindMailboxRequestV1::from_canonical_bytes(&zero_limit.to_canonical_bytes()).is_err()
        );

        let empty_app = BlindNamespaceV1::App(String::new());
        assert!(BlindNamespaceV1::from_canonical_bytes(&empty_app.to_canonical_bytes()).is_err());

        let empty_topic = BlindPayloadV1::Inline {
            namespace: BlindNamespaceV1::System,
            topic: String::new(),
            data: b"x".to_vec(),
        };
        assert!(BlindPayloadV1::from_canonical_bytes(&empty_topic.to_canonical_bytes()).is_err());

        let oversized_inline = BlindPayloadV1::Inline {
            namespace: BlindNamespaceV1::System,
            topic: SYS_TOPIC_DOMAIN_DELTA_CAPSULE.into(),
            data: vec![0u8; MAX_BLIND_ENVELOPE_PAYLOAD_BYTES + 1],
        };
        assert!(
            BlindPayloadV1::from_canonical_bytes(&oversized_inline.to_canonical_bytes()).is_err()
        );
    }
}
