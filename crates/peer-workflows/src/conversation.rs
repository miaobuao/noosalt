use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::EntropySource;
use protocol_types::blind_mailbox::{
    BlindEnvelopeId, DomainDeltaCapsuleV1, MAX_MANAGEMENT_DECISION_REASON_BYTES,
    ManagementDecisionOutcomeV1, ManagementDecisionPayloadV1,
};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::conversation::{
    ConversationInvitePayloadV1, ConversationKind, ConversationReceiptKindV1,
    MAX_CONVERSATION_TITLE_BYTES, MAX_PRIVATE_ID_BYTES,
};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{
    AccessDomainId, DeviceId, DomainControlId, LocalRecordId, OperationId, ResourceId, SpaceId,
    UserId,
};
use replica_kernel::authority::DomainProposal;
use replica_kernel::repository::{Repository, StoredRecord};
use replica_kernel::{SignedGrantV1, SignedRequest, Subject};

use crate::store::EncryptedStore;
use crate::{IntentError, ProductError, ResourceSession};

pub const MAX_LOCAL_CONVERSATION_LINKS: usize = 4096;
pub const MAX_LOCAL_RECEIPT_USERS: usize = 256;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalConversationLinkV1 {
    pub parent_space: SpaceId,
    pub parent_domain: AccessDomainId,
    pub conversation_domain: AccessDomainId,
    pub conversation_genesis: DomainControlId,
    pub root_directory: ResourceId,
    pub messages_log: ResourceId,
    pub attachments_directory: ResourceId,
    pub kind: ConversationKind,
    pub title: Option<String>,
    pub dm_peer: Option<UserId>,
    pub bootstrap_bucket_key: [u8; 32],
    pub bootstrap_key_epoch: u64,
    pub inviter: Subject,
    pub created_at_ms: u64,
}

impl LocalConversationLinkV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.parent_domain != self.parent_space.default_domain() {
            return Err(DecodeError::InvalidValue);
        }
        if self.conversation_domain == self.parent_domain {
            return Err(DecodeError::InvalidValue);
        }
        if self.root_directory == self.messages_log
            || self.root_directory == self.attachments_directory
            || self.messages_log == self.attachments_directory
        {
            return Err(DecodeError::InvalidValue);
        }
        if let Some(title) = &self.title
            && (title.trim().is_empty() || title.len() > MAX_CONVERSATION_TITLE_BYTES)
        {
            return Err(DecodeError::InvalidValue);
        }
        match self.kind {
            ConversationKind::Dm => {
                if self.dm_peer.is_none_or(|peer| peer == self.inviter.user) {
                    return Err(DecodeError::InvalidValue);
                }
            }
            ConversationKind::PrivateGroup => {
                if self.dm_peer.is_some() {
                    return Err(DecodeError::InvalidValue);
                }
            }
        }
        if self.bootstrap_bucket_key == [0u8; 32] {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for LocalConversationLinkV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(15);
        SchemaVersion.encode(encoder);
        self.parent_space.encode(encoder);
        self.parent_domain.encode(encoder);
        self.conversation_domain.encode(encoder);
        self.conversation_genesis.encode(encoder);
        self.root_directory.encode(encoder);
        self.messages_log.encode(encoder);
        self.attachments_directory.encode(encoder);
        self.kind.encode(encoder);
        match &self.title {
            Some(title) => encoder.text(title),
            None => encoder.null(),
        }
        match &self.dm_peer {
            Some(peer) => peer.encode(encoder),
            None => encoder.null(),
        }
        encoder.bytes(&self.bootstrap_bucket_key);
        encoder.unsigned(self.bootstrap_key_epoch);
        self.inviter.encode(encoder);
        encoder.unsigned(self.created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(15)?;
        SchemaVersion::decode(decoder)?;
        let link = Self {
            parent_space: SpaceId::decode(decoder)?,
            parent_domain: AccessDomainId::decode(decoder)?,
            conversation_domain: AccessDomainId::decode(decoder)?,
            conversation_genesis: DomainControlId::decode(decoder)?,
            root_directory: ResourceId::decode(decoder)?,
            messages_log: ResourceId::decode(decoder)?,
            attachments_directory: ResourceId::decode(decoder)?,
            kind: ConversationKind::decode(decoder)?,
            title: decoder.optional_text()?.map(ToOwned::to_owned),
            dm_peer: decoder.optional::<UserId>()?,
            bootstrap_bucket_key: decoder.fixed_bytes()?,
            bootstrap_key_epoch: decoder.unsigned()?,
            inviter: Subject::decode(decoder)?,
            created_at_ms: decoder.unsigned()?,
        };
        link.validate()?;
        Ok(link)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct LocalConversationLinksRegistryV1 {
    links: BTreeMap<AccessDomainId, LocalConversationLinkV1>,
}

impl WireValue for LocalConversationLinksRegistryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.links.len() as u64);
        for link in self.links.values() {
            link.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let items = decoder.decode_vec_max(
            MAX_LOCAL_CONVERSATION_LINKS,
            LocalConversationLinkV1::decode,
        )?;
        let mut links = BTreeMap::new();
        for link in items {
            if links.insert(link.conversation_domain, link).is_some() {
                return Err(DecodeError::NonCanonical);
            }
        }
        Ok(Self { links })
    }
}

fn registry_record_key<R: Repository>(
    store: &EncryptedStore<R>,
    user: UserId,
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    user.encode(&mut locator);
    locator.bytes(b"conversation-links-v1");
    store.record_key(LocalRecordPurpose::ConversationLink, &locator.into_bytes())
}

fn read_registry<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
) -> Result<Option<(LocalConversationLinksRegistryV1, StoredRecord)>, IntentError> {
    let (_, store) = session.parts()?;
    let key = registry_record_key(store, user)?;
    store.read::<LocalConversationLinksRegistryV1>(key, LocalRecordPurpose::ConversationLink)
}

pub(crate) fn load_conversation_links_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
) -> Result<Vec<LocalConversationLinkV1>, IntentError> {
    let Some((registry, _)) = read_registry(session, user)? else {
        return Ok(Vec::new());
    };
    Ok(registry.links.into_values().collect())
}

pub(crate) fn load_conversation_link_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<Option<LocalConversationLinkV1>, IntentError> {
    let Some((mut registry, _)) = read_registry(session, user)? else {
        return Ok(None);
    };
    Ok(registry.links.remove(&conversation_domain))
}

pub(crate) fn save_conversation_link_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    user: UserId,
    link: LocalConversationLinkV1,
    entropy: &mut impl EntropySource,
) -> Result<LocalConversationLinkV1, ProductError> {
    link.validate().map_err(|_| ProductError::InvalidInput)?;
    let (_, store) = session.parts_mut()?;
    let key = registry_record_key(store, user)?;
    let existing = store
        .read::<LocalConversationLinksRegistryV1>(key, LocalRecordPurpose::ConversationLink)?;
    let (mut registry, expected) = match existing {
        Some((reg, rec)) => (reg, Some(rec.revision)),
        None => (LocalConversationLinksRegistryV1::default(), None),
    };

    if let Some(prev) = registry.links.get(&link.conversation_domain) {
        if prev.conversation_genesis != link.conversation_genesis
            || prev.parent_space != link.parent_space
            || prev.parent_domain != link.parent_domain
            || prev.root_directory != link.root_directory
            || prev.messages_log != link.messages_log
            || prev.attachments_directory != link.attachments_directory
            || prev.kind != link.kind
            || prev.dm_peer != link.dm_peer
            || prev.bootstrap_bucket_key != link.bootstrap_bucket_key
            || prev.bootstrap_key_epoch != link.bootstrap_key_epoch
            || prev.inviter != link.inviter
        {
            return Err(IntentError::OperationConflict.into());
        }
        if prev.title == link.title {
            return Ok(prev.clone());
        }
    } else if registry.links.len() >= MAX_LOCAL_CONVERSATION_LINKS {
        return Err(ProductError::InvalidInput);
    }

    registry
        .links
        .insert(link.conversation_domain, link.clone());
    let write = store.prepare_write(
        key,
        LocalRecordPurpose::ConversationLink,
        expected,
        &registry,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(link)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalReceiptWatermarkV1 {
    pub up_to_message_id: String,
    pub up_to_created_at_ms: u64,
}

impl WireValue for LocalReceiptWatermarkV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.text(&self.up_to_message_id);
        encoder.unsigned(self.up_to_created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let up_to_message_id = decoder.text()?;
        if up_to_message_id.is_empty() || up_to_message_id.len() > MAX_PRIVATE_ID_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        let up_to_created_at_ms = decoder.unsigned()?;
        Ok(Self {
            up_to_message_id: up_to_message_id.to_owned(),
            up_to_created_at_ms,
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LocalConversationReceiptStateV1 {
    pub delivered: BTreeMap<UserId, LocalReceiptWatermarkV1>,
    pub read: BTreeMap<UserId, LocalReceiptWatermarkV1>,
}

fn encode_receipt_map(map: &BTreeMap<UserId, LocalReceiptWatermarkV1>, encoder: &mut Encoder) {
    encoder.array(map.len() as u64);
    for (user, mark) in map {
        encoder.array(2);
        user.encode(encoder);
        mark.encode(encoder);
    }
}

fn decode_receipt_map(
    decoder: &mut Decoder<'_>,
) -> Result<BTreeMap<UserId, LocalReceiptWatermarkV1>, DecodeError> {
    let entries = decoder.decode_vec_max(MAX_LOCAL_RECEIPT_USERS, |d| {
        d.array(2)?;
        Ok((UserId::decode(d)?, LocalReceiptWatermarkV1::decode(d)?))
    })?;
    let mut map = BTreeMap::new();
    for (user, mark) in entries {
        if map.insert(user, mark).is_some() {
            return Err(DecodeError::NonCanonical);
        }
    }
    Ok(map)
}

impl WireValue for LocalConversationReceiptStateV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encode_receipt_map(&self.delivered, encoder);
        encode_receipt_map(&self.read, encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            delivered: decode_receipt_map(decoder)?,
            read: decode_receipt_map(decoder)?,
        })
    }
}

fn receipt_state_record_key<R: Repository>(
    store: &EncryptedStore<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(4);
    SchemaVersion.encode(&mut locator);
    user.encode(&mut locator);
    conversation_domain.encode(&mut locator);
    locator.bytes(b"private-receipt-watermarks-v1");
    store.record_key(
        LocalRecordPurpose::ConversationReceiptState,
        &locator.into_bytes(),
    )
}

fn advance_watermark_map(
    map: &mut BTreeMap<UserId, LocalReceiptWatermarkV1>,
    peer_user: UserId,
    up_to_message_id: &str,
    up_to_created_at_ms: u64,
) -> Result<bool, ProductError> {
    let should_replace = match map.get(&peer_user) {
        None => {
            if map.len() >= MAX_LOCAL_RECEIPT_USERS {
                return Err(ProductError::InvalidInput);
            }
            true
        }
        Some(existing) => {
            (up_to_created_at_ms, up_to_message_id)
                > (
                    existing.up_to_created_at_ms,
                    existing.up_to_message_id.as_str(),
                )
        }
    };
    if should_replace {
        map.insert(
            peer_user,
            LocalReceiptWatermarkV1 {
                up_to_message_id: up_to_message_id.to_owned(),
                up_to_created_at_ms,
            },
        );
    }
    Ok(should_replace)
}

pub(crate) fn load_conversation_receipts_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<LocalConversationReceiptStateV1, IntentError> {
    let (_, store) = session.parts()?;
    let key = receipt_state_record_key(store, user, conversation_domain)?;
    Ok(store
        .read::<LocalConversationReceiptStateV1>(key, LocalRecordPurpose::ConversationReceiptState)?
        .map(|(state, _)| state)
        .unwrap_or_default())
}

pub(crate) fn record_conversation_receipt_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    local_user: UserId,
    conversation_domain: AccessDomainId,
    peer_user: UserId,
    kind: ConversationReceiptKindV1,
    watermark: (&str, u64),
    entropy: &mut impl EntropySource,
) -> Result<bool, ProductError> {
    let (up_to_message_id, up_to_created_at_ms) = watermark;
    if up_to_message_id.is_empty() || up_to_message_id.len() > MAX_PRIVATE_ID_BYTES {
        return Err(ProductError::InvalidInput);
    }
    let (_, store) = session.parts_mut()?;
    let key = receipt_state_record_key(store, local_user, conversation_domain)?;
    let existing = store.read::<LocalConversationReceiptStateV1>(
        key,
        LocalRecordPurpose::ConversationReceiptState,
    )?;
    let (mut state, expected) = match existing {
        Some((s, rec)) => (s, Some(rec.revision)),
        None => (LocalConversationReceiptStateV1::default(), None),
    };

    let mut changed = advance_watermark_map(
        &mut state.delivered,
        peer_user,
        up_to_message_id,
        up_to_created_at_ms,
    )?;
    if kind == ConversationReceiptKindV1::Read {
        let read_changed = advance_watermark_map(
            &mut state.read,
            peer_user,
            up_to_message_id,
            up_to_created_at_ms,
        )?;
        changed |= read_changed;
    }
    if !changed {
        return Ok(false);
    }

    let write = store.prepare_write(
        key,
        LocalRecordPurpose::ConversationReceiptState,
        expected,
        &state,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(true)
}

pub const MAX_LOCAL_BLIND_OUTBOX_ENTRIES: usize = 4096;
pub const MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS: usize = 256;
pub const MAX_LOCAL_BLIND_OUTBOX_ENTRY_ID_BYTES: usize = 256;

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn blind_outbox_invite_entry_id(conversation_domain: AccessDomainId) -> String {
    format!("invite:{}", encode_hex_32(conversation_domain.as_bytes()))
}

pub fn blind_outbox_invite_batch_entry_id(
    conversation_domain: AccessDomainId,
    batch_index: usize,
) -> String {
    if batch_index == 0 {
        blind_outbox_invite_entry_id(conversation_domain)
    } else {
        format!(
            "invite:{}:b{batch_index}",
            encode_hex_32(conversation_domain.as_bytes())
        )
    }
}

fn validate_blind_outbox_entry(entry: &LocalBlindOutboxEntryV1) -> Result<(), ProductError> {
    if entry.entry_id.is_empty() || entry.entry_id.len() > MAX_LOCAL_BLIND_OUTBOX_ENTRY_ID_BYTES {
        return Err(ProductError::InvalidInput);
    }
    match &entry.payload {
        LocalBlindOutboxPayloadV1::PrivateInvite {
            invite,
            pending_recipients,
        } => {
            if invite.validate().is_err()
                || pending_recipients.is_empty()
                || pending_recipients.len() > MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS
            {
                return Err(ProductError::InvalidInput);
            }
        }
        LocalBlindOutboxPayloadV1::Receipt {
            up_to_message_id,
            pending_recipients,
            ..
        } => {
            if up_to_message_id.is_empty()
                || up_to_message_id.len() > MAX_PRIVATE_ID_BYTES
                || pending_recipients.is_empty()
                || pending_recipients.len() > MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS
            {
                return Err(ProductError::InvalidInput);
            }
        }
        LocalBlindOutboxPayloadV1::WriteGrant {
            pending_recipients, ..
        } => {
            if pending_recipients.is_empty()
                || pending_recipients.len() > MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS
            {
                return Err(ProductError::InvalidInput);
            }
        }
        LocalBlindOutboxPayloadV1::ManagementProposal { .. } => {}
        LocalBlindOutboxPayloadV1::ManagementDecision { decision, .. } => {
            if let ManagementDecisionOutcomeV1::Rejected { reason } = &decision.outcome
                && (reason.is_empty() || reason.len() > MAX_MANAGEMENT_DECISION_REASON_BYTES)
            {
                return Err(ProductError::InvalidInput);
            }
        }
        LocalBlindOutboxPayloadV1::DomainDeltaCapsule {
            capsule,
            pending_recipients,
        } => {
            if capsule.validate().is_err()
                || pending_recipients.is_empty()
                || pending_recipients.len() > MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS
            {
                return Err(ProductError::InvalidInput);
            }
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalBlindOutboxPayloadV1 {
    PrivateInvite {
        invite: Box<ConversationInvitePayloadV1>,
        pending_recipients: Vec<UserId>,
    },
    Receipt {
        conversation_domain: AccessDomainId,
        kind: ConversationReceiptKindV1,
        up_to_message_id: String,
        up_to_created_at_ms: u64,
        pending_recipients: Vec<UserId>,
    },
    WriteGrant {
        grant: Box<SignedGrantV1>,
        pending_recipients: Vec<UserId>,
    },
    ManagementProposal {
        operation_id: OperationId,
        request: Box<SignedRequest<DomainProposal>>,
        recipient_host: Subject,
    },
    ManagementDecision {
        decision: Box<ManagementDecisionPayloadV1>,
        recipient: Subject,
    },
    DomainDeltaCapsule {
        capsule: Box<DomainDeltaCapsuleV1>,
        pending_recipients: Vec<UserId>,
    },
}

impl WireValue for LocalBlindOutboxPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::PrivateInvite {
                invite,
                pending_recipients,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                invite.encode(encoder);
                encoder.array(pending_recipients.len() as u64);
                for user in pending_recipients {
                    user.encode(encoder);
                }
            }
            Self::Receipt {
                conversation_domain,
                kind,
                up_to_message_id,
                up_to_created_at_ms,
                pending_recipients,
            } => {
                encoder.array(7);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                conversation_domain.encode(encoder);
                kind.encode(encoder);
                encoder.text(up_to_message_id);
                encoder.unsigned(*up_to_created_at_ms);
                encoder.array(pending_recipients.len() as u64);
                for user in pending_recipients {
                    user.encode(encoder);
                }
            }
            Self::WriteGrant {
                grant,
                pending_recipients,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                grant.encode(encoder);
                encoder.array(pending_recipients.len() as u64);
                for user in pending_recipients {
                    user.encode(encoder);
                }
            }
            Self::ManagementProposal {
                operation_id,
                request,
                recipient_host,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                operation_id.encode(encoder);
                request.encode(encoder);
                recipient_host.encode(encoder);
            }
            Self::ManagementDecision {
                decision,
                recipient,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(4);
                decision.encode(encoder);
                recipient.encode(encoder);
            }
            Self::DomainDeltaCapsule {
                capsule,
                pending_recipients,
            } => {
                encoder.array(4);
                SchemaVersion.encode(encoder);
                encoder.unsigned(5);
                capsule.encode(encoder);
                encoder.array(pending_recipients.len() as u64);
                for user in pending_recipients {
                    user.encode(encoder);
                }
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.array_len()?;
        SchemaVersion::decode(decoder)?;
        match (len, decoder.unsigned()?) {
            (4, 0) => {
                let invite = ConversationInvitePayloadV1::decode(decoder)?;
                let pending_recipients =
                    decoder.decode_vec_max(MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, UserId::decode)?;
                if pending_recipients.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::PrivateInvite {
                    invite: Box::new(invite),
                    pending_recipients,
                })
            }
            (7, 1) => {
                let conversation_domain = AccessDomainId::decode(decoder)?;
                let kind = ConversationReceiptKindV1::decode(decoder)?;
                let up_to_message_id = decoder.text()?;
                if up_to_message_id.is_empty() || up_to_message_id.len() > MAX_PRIVATE_ID_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                let up_to_created_at_ms = decoder.unsigned()?;
                let pending_recipients =
                    decoder.decode_vec_max(MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, UserId::decode)?;
                if pending_recipients.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::Receipt {
                    conversation_domain,
                    kind,
                    up_to_message_id: up_to_message_id.to_owned(),
                    up_to_created_at_ms,
                    pending_recipients,
                })
            }
            (4, 2) => {
                let grant = SignedGrantV1::decode(decoder)?;
                let pending_recipients =
                    decoder.decode_vec_max(MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, UserId::decode)?;
                if pending_recipients.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::WriteGrant {
                    grant: Box::new(grant),
                    pending_recipients,
                })
            }
            (5, 3) => Ok(Self::ManagementProposal {
                operation_id: OperationId::decode(decoder)?,
                request: Box::new(SignedRequest::decode(decoder)?),
                recipient_host: Subject::decode(decoder)?,
            }),
            (4, 4) => Ok(Self::ManagementDecision {
                decision: Box::new(ManagementDecisionPayloadV1::decode(decoder)?),
                recipient: Subject::decode(decoder)?,
            }),
            (4, 5) => {
                let capsule = DomainDeltaCapsuleV1::decode(decoder)?;
                let pending_recipients =
                    decoder.decode_vec_max(MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, UserId::decode)?;
                if pending_recipients.is_empty() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::DomainDeltaCapsule {
                    capsule: Box::new(capsule),
                    pending_recipients,
                })
            }
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalBlindOutboxEntryV1 {
    pub entry_id: String,
    pub parent_domain: AccessDomainId,
    pub target_domain: AccessDomainId,
    pub payload: LocalBlindOutboxPayloadV1,
    pub created_at_ms: u64,
}

impl WireValue for LocalBlindOutboxEntryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        encoder.text(&self.entry_id);
        self.parent_domain.encode(encoder);
        self.target_domain.encode(encoder);
        self.payload.encode(encoder);
        encoder.unsigned(self.created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let entry_id = decoder.text()?;
        if entry_id.is_empty() || entry_id.len() > MAX_LOCAL_BLIND_OUTBOX_ENTRY_ID_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        let parent_domain = AccessDomainId::decode(decoder)?;
        let target_domain = AccessDomainId::decode(decoder)?;
        let payload = LocalBlindOutboxPayloadV1::decode(decoder)?;
        let created_at_ms = decoder.unsigned()?;
        Ok(Self {
            entry_id: entry_id.to_owned(),
            parent_domain,
            target_domain,
            payload,
            created_at_ms,
        })
    }
}

const MAX_LOCAL_CUSTODY_ONLY_INVITE_RECIPIENTS: usize = 4096;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct LocalBlindOutboxRegistryV1 {
    entries: BTreeMap<String, LocalBlindOutboxEntryV1>,
}

impl WireValue for LocalBlindOutboxRegistryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        encoder.array(self.entries.len() as u64);
        for entry in self.entries.values() {
            entry.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        let items = decoder.decode_vec_max(
            MAX_LOCAL_BLIND_OUTBOX_ENTRIES,
            LocalBlindOutboxEntryV1::decode,
        )?;
        let mut entries = BTreeMap::new();
        for item in items {
            if entries.insert(item.entry_id.clone(), item).is_some() {
                return Err(DecodeError::NonCanonical);
            }
        }
        Ok(Self { entries })
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum LocalInviteDeliveryStateV1 {
    Pending,
    CustodianStored,
    Delivered,
}

impl WireValue for LocalInviteDeliveryStateV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Pending => 0,
            Self::CustodianStored => 1,
            Self::Delivered => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Pending),
            1 => Ok(Self::CustodianStored),
            2 => Ok(Self::Delivered),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct LocalBlindDeliveryStateV1 {
    invite_status: Option<LocalInviteDeliveryStateV1>,
    custody_only_invite_recipients: BTreeSet<UserId>,
}

impl WireValue for LocalBlindDeliveryStateV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self.invite_status {
            Some(status) => status.encode(encoder),
            None => encoder.null(),
        }
        encoder.array(self.custody_only_invite_recipients.len() as u64);
        for user in &self.custody_only_invite_recipients {
            user.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let invite_status = decoder.optional::<LocalInviteDeliveryStateV1>()?;
        let custody_users =
            decoder.decode_vec_max(MAX_LOCAL_CUSTODY_ONLY_INVITE_RECIPIENTS, UserId::decode)?;
        let mut custody_only_invite_recipients = BTreeSet::new();
        for user in custody_users {
            if !custody_only_invite_recipients.insert(user) {
                return Err(DecodeError::NonCanonical);
            }
        }
        Ok(Self {
            invite_status,
            custody_only_invite_recipients,
        })
    }
}

fn blind_outbox_registry_key<R: Repository>(
    store: &EncryptedStore<R>,
    user: UserId,
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    user.encode(&mut locator);
    locator.bytes(b"blind-outbox-registry-v1");
    store.record_key(LocalRecordPurpose::BlindOutbox, &locator.into_bytes())
}

fn blind_delivery_state_key<R: Repository>(
    store: &EncryptedStore<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(4);
    SchemaVersion.encode(&mut locator);
    user.encode(&mut locator);
    conversation_domain.encode(&mut locator);
    locator.bytes(b"blind-delivery-state-v1");
    store.record_key(LocalRecordPurpose::BlindOutbox, &locator.into_bytes())
}

/// Atomically persist multiple `BlindOutbox` entries (e.g. all batches of a large
/// `PrivateInvite`) in a single repository transaction BEFORE any network delivery.
pub(crate) fn upsert_blind_outbox_entries_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    user: UserId,
    entries: Vec<LocalBlindOutboxEntryV1>,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    if entries.is_empty() {
        return Ok(());
    }
    for entry in &entries {
        validate_blind_outbox_entry(entry)?;
    }
    let (_, store) = session.parts_mut()?;
    let key = blind_outbox_registry_key(store, user)?;
    let existing =
        store.read::<LocalBlindOutboxRegistryV1>(key, LocalRecordPurpose::BlindOutbox)?;
    let (mut registry, expected) = match existing {
        Some((reg, rec)) => (reg, Some(rec.revision)),
        None => (LocalBlindOutboxRegistryV1::default(), None),
    };
    let mut new_count = 0_usize;
    let mut seen_new_ids = BTreeSet::new();
    for entry in &entries {
        if !registry.entries.contains_key(&entry.entry_id)
            && seen_new_ids.insert(entry.entry_id.as_str())
        {
            new_count += 1;
        }
    }
    if registry.entries.len().saturating_add(new_count) > MAX_LOCAL_BLIND_OUTBOX_ENTRIES {
        return Err(ProductError::InvalidInput);
    }
    for entry in entries {
        registry.entries.insert(entry.entry_id.clone(), entry);
    }
    let write = store.prepare_write(
        key,
        LocalRecordPurpose::BlindOutbox,
        expected,
        &registry,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(())
}

pub(crate) fn upsert_blind_outbox_entry_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    user: UserId,
    entry: LocalBlindOutboxEntryV1,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    validate_blind_outbox_entry(&entry)?;
    let (_, store) = session.parts_mut()?;
    let key = blind_outbox_registry_key(store, user)?;
    let existing =
        store.read::<LocalBlindOutboxRegistryV1>(key, LocalRecordPurpose::BlindOutbox)?;
    let (mut registry, expected) = match existing {
        Some((reg, rec)) => (reg, Some(rec.revision)),
        None => (LocalBlindOutboxRegistryV1::default(), None),
    };
    if !registry.entries.contains_key(&entry.entry_id)
        && registry.entries.len() >= MAX_LOCAL_BLIND_OUTBOX_ENTRIES
    {
        return Err(ProductError::InvalidInput);
    }
    registry.entries.insert(entry.entry_id.clone(), entry);
    let write = store.prepare_write(
        key,
        LocalRecordPurpose::BlindOutbox,
        expected,
        &registry,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(())
}

pub(crate) fn remove_blind_outbox_entry_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    user: UserId,
    entry_id: &str,
    entropy: &mut impl EntropySource,
) -> Result<bool, ProductError> {
    let (_, store) = session.parts_mut()?;
    let key = blind_outbox_registry_key(store, user)?;
    let Some((mut registry, rec)) =
        store.read::<LocalBlindOutboxRegistryV1>(key, LocalRecordPurpose::BlindOutbox)?
    else {
        return Ok(false);
    };
    if registry.entries.remove(entry_id).is_none() {
        return Ok(false);
    }
    let write = store.prepare_write(
        key,
        LocalRecordPurpose::BlindOutbox,
        Some(rec.revision),
        &registry,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(true)
}

/// Atomically remove/update a `PrivateInvite` outbox batch and persist the conversation's
/// honest invite delivery state (`CustodianStored` vs `Delivered` vs `Pending`) along with
/// the exact set of custody-only recipients in one repository transaction.
#[expect(
    clippy::too_many_arguments,
    reason = "atomic invite completion updates outbox batch, sticky status, and custody-only recipient set"
)]
pub(crate) fn complete_blind_outbox_invite_batch_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    user: UserId,
    entry_id: &str,
    conversation_domain: AccessDomainId,
    remaining_entry: Option<LocalBlindOutboxEntryV1>,
    batch_status: LocalInviteDeliveryStateV1,
    direct_recipients: &[UserId],
    custody_recipients: &[UserId],
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    if let Some(ref entry) = remaining_entry {
        validate_blind_outbox_entry(entry)?;
    }
    let (_, store) = session.parts_mut()?;
    let reg_key = blind_outbox_registry_key(store, user)?;
    let existing_reg =
        store.read::<LocalBlindOutboxRegistryV1>(reg_key, LocalRecordPurpose::BlindOutbox)?;
    let (mut registry, expected_reg) = match existing_reg {
        Some((reg, rec)) => (reg, Some(rec.revision)),
        None => (LocalBlindOutboxRegistryV1::default(), None),
    };
    let mut writes = Vec::new();
    match remaining_entry {
        Some(entry) => {
            if !registry.entries.contains_key(&entry.entry_id)
                && registry.entries.len() >= MAX_LOCAL_BLIND_OUTBOX_ENTRIES
            {
                return Err(ProductError::InvalidInput);
            }
            registry.entries.insert(entry.entry_id.clone(), entry);
        }
        None => {
            let _ = registry.entries.remove(entry_id);
        }
    }
    writes.push(store.prepare_write(
        reg_key,
        LocalRecordPurpose::BlindOutbox,
        expected_reg,
        &registry,
        entropy,
    )?);

    let has_any_pending_invite = registry.entries.values().any(|e| {
        e.target_domain == conversation_domain
            && matches!(e.payload, LocalBlindOutboxPayloadV1::PrivateInvite { .. })
    });
    let state_key = blind_delivery_state_key(store, user, conversation_domain)?;
    let existing_state =
        store.read::<LocalBlindDeliveryStateV1>(state_key, LocalRecordPurpose::BlindOutbox)?;
    let (mut state, expected_state) = match existing_state {
        Some((s, rec)) => (s, Some(rec.revision)),
        None => (LocalBlindDeliveryStateV1::default(), None),
    };
    let mut state_changed = false;
    for direct_user in direct_recipients {
        if state.custody_only_invite_recipients.remove(direct_user) {
            state_changed = true;
        }
    }
    for custody_user in custody_recipients {
        if state.custody_only_invite_recipients.len() < MAX_LOCAL_CUSTODY_ONLY_INVITE_RECIPIENTS
            && state.custody_only_invite_recipients.insert(*custody_user)
        {
            state_changed = true;
        }
    }
    let next_status = match (state.invite_status, batch_status, has_any_pending_invite) {
        // Once any recipient across any batch/attempt relied on custodian backup,
        // keep CustodianStored sticky so a later direct batch cannot falsely claim
        // direct Delivered before every custody-only peer confirms receipt.
        (_, LocalInviteDeliveryStateV1::CustodianStored, _)
        | (Some(LocalInviteDeliveryStateV1::CustodianStored), _, _) => {
            LocalInviteDeliveryStateV1::CustodianStored
        }
        (_, _, true) => LocalInviteDeliveryStateV1::Pending,
        (_, LocalInviteDeliveryStateV1::Pending, false) => LocalInviteDeliveryStateV1::Pending,
        (_, LocalInviteDeliveryStateV1::Delivered, false) => LocalInviteDeliveryStateV1::Delivered,
    };
    if state.invite_status != Some(next_status) {
        state.invite_status = Some(next_status);
        state_changed = true;
    }
    if state_changed {
        writes.push(store.prepare_write(
            state_key,
            LocalRecordPurpose::BlindOutbox,
            expected_state,
            &state,
            entropy,
        )?);
    }

    store.commit(writes)?;
    Ok(())
}

pub(crate) fn list_blind_outbox_entries_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
) -> Result<Vec<LocalBlindOutboxEntryV1>, IntentError> {
    let (_, store) = session.parts()?;
    let key = blind_outbox_registry_key(store, user)?;
    let Some((registry, _)) =
        store.read::<LocalBlindOutboxRegistryV1>(key, LocalRecordPurpose::BlindOutbox)?
    else {
        return Ok(Vec::new());
    };
    let mut out: Vec<LocalBlindOutboxEntryV1> = registry.entries.into_values().collect();
    out.sort_by(|a, b| {
        a.created_at_ms
            .cmp(&b.created_at_ms)
            .then_with(|| a.entry_id.cmp(&b.entry_id))
    });
    Ok(out)
}

pub(crate) fn has_blind_outbox_entry_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
    entry_id: &str,
) -> Result<bool, IntentError> {
    let (_, store) = session.parts()?;
    let key = blind_outbox_registry_key(store, user)?;
    let Some((registry, _)) =
        store.read::<LocalBlindOutboxRegistryV1>(key, LocalRecordPurpose::BlindOutbox)?
    else {
        return Ok(false);
    };
    Ok(registry.entries.contains_key(entry_id))
}

pub(crate) fn has_pending_blind_invite_for_conversation_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<bool, IntentError> {
    let (_, store) = session.parts()?;
    let key = blind_outbox_registry_key(store, user)?;
    let Some((registry, _)) =
        store.read::<LocalBlindOutboxRegistryV1>(key, LocalRecordPurpose::BlindOutbox)?
    else {
        return Ok(false);
    };
    Ok(registry.entries.values().any(|entry| {
        entry.target_domain == conversation_domain
            && matches!(
                entry.payload,
                LocalBlindOutboxPayloadV1::PrivateInvite { .. }
            )
    }))
}

pub(crate) fn blind_invite_delivery_details_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<(Option<LocalInviteDeliveryStateV1>, BTreeSet<UserId>), IntentError> {
    let (_, store) = session.parts()?;
    let key = blind_delivery_state_key(store, user, conversation_domain)?;
    let (stored_status, custody_users) = store
        .read::<LocalBlindDeliveryStateV1>(key, LocalRecordPurpose::BlindOutbox)?
        .map_or((None, BTreeSet::new()), |(s, _)| {
            (s.invite_status, s.custody_only_invite_recipients)
        });
    if has_pending_blind_invite_for_conversation_for_user(session, user, conversation_domain)? {
        return Ok((Some(LocalInviteDeliveryStateV1::Pending), custody_users));
    }
    Ok((stored_status, custody_users))
}

pub(crate) fn blind_invite_delivery_status_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
    conversation_domain: AccessDomainId,
) -> Result<Option<LocalInviteDeliveryStateV1>, IntentError> {
    Ok(blind_invite_delivery_details_for_user(session, user, conversation_domain)?.0)
}

pub const MAX_BLIND_DEPOT_CURSORS: usize = 4096;
pub const MAX_BLIND_DEPOT_SEEN_ENVELOPES: usize = 16_384;
pub const MAX_BLIND_RELAYED_OUTBOX_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlindDepotCursorV1 {
    pub boot_epoch: u64,
    pub last_seq: u64,
}

impl WireValue for BlindDepotCursorV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.unsigned(self.boot_epoch);
        encoder.unsigned(self.last_seq);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            boot_epoch: decoder.unsigned()?,
            last_seq: decoder.unsigned()?,
        })
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct BlindDepotCursorStateV1 {
    pub cursors: BTreeMap<(DeviceId, AccessDomainId), BlindDepotCursorV1>,
    pub seen_envelopes: BTreeMap<BlindEnvelopeId, u64>,
    pub blind_relayed_outbox: BTreeMap<OperationId, DomainControlId>,
}

impl BlindDepotCursorStateV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.cursors.len() > MAX_BLIND_DEPOT_CURSORS
            || self.seen_envelopes.len() > MAX_BLIND_DEPOT_SEEN_ENVELOPES
            || self.blind_relayed_outbox.len() > MAX_BLIND_RELAYED_OUTBOX_ENTRIES
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }

    pub fn advance_cursor(
        &mut self,
        custodian: DeviceId,
        parent_domain: AccessDomainId,
        boot_epoch: u64,
        seq: u64,
    ) -> Result<bool, ProductError> {
        let key = (custodian, parent_domain);
        match self.cursors.get_mut(&key) {
            Some(prev) => {
                if prev.boot_epoch != boot_epoch {
                    *prev = BlindDepotCursorV1 {
                        boot_epoch,
                        last_seq: seq,
                    };
                    Ok(true)
                } else if seq > prev.last_seq {
                    prev.last_seq = seq;
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
            None => {
                if self.cursors.len() >= MAX_BLIND_DEPOT_CURSORS {
                    return Err(ProductError::InvalidInput);
                }
                self.cursors.insert(
                    key,
                    BlindDepotCursorV1 {
                        boot_epoch,
                        last_seq: seq,
                    },
                );
                Ok(true)
            }
        }
    }

    pub fn prune_seen_envelopes(&mut self, now_ms: u64) -> usize {
        let before = self.seen_envelopes.len();
        self.seen_envelopes
            .retain(|_, expires_at_ms| *expires_at_ms > now_ms);
        before.saturating_sub(self.seen_envelopes.len())
    }

    pub fn mark_seen(&mut self, id: BlindEnvelopeId, expires_at_ms: u64, now_ms: u64) -> bool {
        let _pruned = self.prune_seen_envelopes(now_ms);
        if expires_at_ms <= now_ms || self.seen_envelopes.contains_key(&id) {
            return false;
        }
        while self.seen_envelopes.len() >= MAX_BLIND_DEPOT_SEEN_ENVELOPES {
            let Some(oldest) = self
                .seen_envelopes
                .iter()
                .min_by_key(|(eid, exp)| (**exp, *eid))
                .map(|(eid, _)| *eid)
            else {
                break;
            };
            let _removed = self.seen_envelopes.remove(&oldest);
        }
        self.seen_envelopes.insert(id, expires_at_ms);
        true
    }

    pub fn is_seen(&self, id: &BlindEnvelopeId, now_ms: u64) -> bool {
        self.seen_envelopes
            .get(id)
            .is_some_and(|&expires_at_ms| expires_at_ms > now_ms)
    }

    pub fn record_blind_relayed_outbox(
        &mut self,
        operation: OperationId,
        head_control: DomainControlId,
    ) -> Result<(), ProductError> {
        if !self.blind_relayed_outbox.contains_key(&operation)
            && self.blind_relayed_outbox.len() >= MAX_BLIND_RELAYED_OUTBOX_ENTRIES
        {
            return Err(ProductError::InvalidInput);
        }
        self.blind_relayed_outbox.insert(operation, head_control);
        Ok(())
    }

    pub fn clear_blind_relayed_outbox(&mut self, operation: OperationId) -> bool {
        self.blind_relayed_outbox.remove(&operation).is_some()
    }
}

impl WireValue for BlindDepotCursorStateV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.array(self.cursors.len() as u64);
        for ((custodian, parent_domain), cursor) in &self.cursors {
            encoder.array(3);
            custodian.encode(encoder);
            parent_domain.encode(encoder);
            cursor.encode(encoder);
        }
        encoder.array(self.seen_envelopes.len() as u64);
        for (envelope_id, expires_at_ms) in &self.seen_envelopes {
            encoder.array(2);
            envelope_id.encode(encoder);
            encoder.unsigned(*expires_at_ms);
        }
        encoder.array(self.blind_relayed_outbox.len() as u64);
        for (operation_id, head_control) in &self.blind_relayed_outbox {
            encoder.array(2);
            operation_id.encode(encoder);
            head_control.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;

        let cursor_items = decoder.decode_vec_max(MAX_BLIND_DEPOT_CURSORS, |d| {
            d.array(3)?;
            Ok((
                (DeviceId::decode(d)?, AccessDomainId::decode(d)?),
                BlindDepotCursorV1::decode(d)?,
            ))
        })?;
        let mut cursors = BTreeMap::new();
        let mut prev_cursor_key: Option<(DeviceId, AccessDomainId)> = None;
        for (key, cursor) in cursor_items {
            if prev_cursor_key.is_some_and(|prev| prev >= key) {
                return Err(DecodeError::NonCanonical);
            }
            prev_cursor_key = Some(key);
            cursors.insert(key, cursor);
        }

        let seen_items = decoder.decode_vec_max(MAX_BLIND_DEPOT_SEEN_ENVELOPES, |d| {
            d.array(2)?;
            Ok((BlindEnvelopeId::decode(d)?, d.unsigned()?))
        })?;
        let mut seen_envelopes = BTreeMap::new();
        let mut prev_seen_key: Option<BlindEnvelopeId> = None;
        for (id, exp) in seen_items {
            if prev_seen_key.is_some_and(|prev| prev >= id) {
                return Err(DecodeError::NonCanonical);
            }
            prev_seen_key = Some(id);
            seen_envelopes.insert(id, exp);
        }

        let relay_items = decoder.decode_vec_max(MAX_BLIND_RELAYED_OUTBOX_ENTRIES, |d| {
            d.array(2)?;
            Ok((OperationId::decode(d)?, DomainControlId::decode(d)?))
        })?;
        let mut blind_relayed_outbox = BTreeMap::new();
        let mut prev_relay_key: Option<OperationId> = None;
        for (op, ctrl) in relay_items {
            if prev_relay_key.is_some_and(|prev| prev >= op) {
                return Err(DecodeError::NonCanonical);
            }
            prev_relay_key = Some(op);
            blind_relayed_outbox.insert(op, ctrl);
        }

        Ok(Self {
            cursors,
            seen_envelopes,
            blind_relayed_outbox,
        })
    }
}

fn blind_depot_cursor_state_key<R: Repository>(
    store: &EncryptedStore<R>,
    user: UserId,
) -> Result<LocalRecordId, IntentError> {
    let mut locator = Encoder::default();
    locator.array(3);
    SchemaVersion.encode(&mut locator);
    user.encode(&mut locator);
    locator.bytes(b"blind-depot-cursor-state-v1");
    store.record_key(LocalRecordPurpose::BlindDepotCursor, &locator.into_bytes())
}

pub(crate) fn load_blind_depot_cursor_state_for_user<R: Repository>(
    session: &ResourceSession<R>,
    user: UserId,
) -> Result<BlindDepotCursorStateV1, IntentError> {
    let (_, store) = session.parts()?;
    let key = blind_depot_cursor_state_key(store, user)?;
    Ok(store
        .read::<BlindDepotCursorStateV1>(key, LocalRecordPurpose::BlindDepotCursor)?
        .map(|(state, _)| state)
        .unwrap_or_default())
}

pub(crate) fn save_blind_depot_cursor_state_for_user<R: Repository>(
    session: &mut ResourceSession<R>,
    user: UserId,
    state: &BlindDepotCursorStateV1,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    state.validate().map_err(|_| ProductError::InvalidInput)?;
    let (_, store) = session.parts_mut()?;
    let key = blind_depot_cursor_state_key(store, user)?;
    let expected = store
        .read::<BlindDepotCursorStateV1>(key, LocalRecordPurpose::BlindDepotCursor)?
        .map(|(_, rec)| rec.revision);
    let write = store.prepare_write(
        key,
        LocalRecordPurpose::BlindDepotCursor,
        expected,
        state,
        entropy,
    )?;
    store.commit(vec![write])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use protocol_crypto::{CryptoError, DeviceSigner, DeviceSigningKey, EntropyUnavailable};
    use protocol_types::seal::HistorySeal;
    use protocol_types::{DeviceId, IntentNonce, ObjectId, ProtocolProfileId, UserControlId};
    use replica_kernel::authority::{DomainChange, DomainProposal};
    use replica_kernel::grants::{GrantAction, SignedGrantV1};
    use replica_kernel::{DeviceRef, Request};

    use super::*;

    struct TestEntropy(u64);

    impl EntropySource for TestEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            for (idx, byte) in output.iter_mut().enumerate() {
                self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1);
                *byte = self.0.to_le_bytes()[idx & 7];
            }
            Ok(())
        }
    }

    #[test]
    fn conversation_link_and_outbox_and_cursor_state_roundtrip() {
        let mut entropy = TestEntropy(42);
        let space = SpaceId::from_bytes([0x11; 32]);
        let alice = UserId::from_bytes([0x22; 32]);
        let bob = UserId::from_bytes([0x33; 32]);
        let signer = DeviceSigningKey::generate(&mut entropy).expect("generate signer");
        let alice_device = signer.device_id();
        let valid = LocalConversationLinkV1 {
            parent_space: space,
            parent_domain: space.default_domain(),
            conversation_domain: AccessDomainId::from_bytes([0x44; 32]),
            conversation_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([0x55; 32])),
            root_directory: ResourceId::from_bytes([0x66; 32]),
            messages_log: ResourceId::from_bytes([0x77; 32]),
            attachments_directory: ResourceId::from_bytes([0x88; 32]),
            kind: ConversationKind::Dm,
            title: None,
            dm_peer: Some(bob),
            bootstrap_bucket_key: [0x1c; 32],
            bootstrap_key_epoch: 1,
            inviter: Subject {
                user: alice,
                device: alice_device,
            },
            created_at_ms: 1_700_000_000_000,
        };
        let mut reg = LocalConversationLinksRegistryV1::default();
        reg.links.insert(valid.conversation_domain, valid.clone());
        let bytes = reg.to_canonical_bytes();
        assert_eq!(
            LocalConversationLinksRegistryV1::from_canonical_bytes(&bytes),
            Ok(reg)
        );

        let mut dup_dir = valid.clone();
        dup_dir.attachments_directory = dup_dir.messages_log;
        assert!(dup_dir.validate().is_err());

        let mut group_with_dm_peer = valid;
        group_with_dm_peer.kind = ConversationKind::PrivateGroup;
        assert!(group_with_dm_peer.validate().is_err());
        group_with_dm_peer.dm_peer = None;
        assert!(group_with_dm_peer.validate().is_ok());

        let mut receipt_state = LocalConversationReceiptStateV1::default();
        assert!(advance_watermark_map(&mut receipt_state.delivered, bob, "m1", 10).is_ok());
        assert!(!advance_watermark_map(&mut receipt_state.delivered, bob, "m0", 9).expect("ok"));
        assert!(advance_watermark_map(&mut receipt_state.delivered, bob, "m2", 11).expect("newer"));
        let r_bytes = receipt_state.to_canonical_bytes();
        assert_eq!(
            LocalConversationReceiptStateV1::from_canonical_bytes(&r_bytes),
            Ok(receipt_state)
        );

        let conv_dom = AccessDomainId::from_bytes([0x44; 32]);
        let parent_dom = space.default_domain();
        let op_id = OperationId::from_bytes([0x5a; 32]);
        let author_ref = DeviceRef {
            subject: Subject {
                user: alice,
                device: alice_device,
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([0x6c; 32])),
        };
        let mut outbox = LocalBlindOutboxRegistryV1::default();
        outbox.entries.insert(
            "rcpt".to_owned(),
            LocalBlindOutboxEntryV1 {
                entry_id: "rcpt".to_owned(),
                parent_domain: parent_dom,
                target_domain: conv_dom,
                payload: LocalBlindOutboxPayloadV1::Receipt {
                    conversation_domain: conv_dom,
                    kind: ConversationReceiptKindV1::Read,
                    up_to_message_id: "m2".to_owned(),
                    up_to_created_at_ms: 11,
                    pending_recipients: vec![bob],
                },
                created_at_ms: 11,
            },
        );
        let req = Request {
            scope: protocol_types::control::ControlScope::Domain(conv_dom),
            predecessor: DomainControlId::from_object_id(ObjectId::from_bytes([0x55; 32])),
            term: 1,
            requester: author_ref,
            nonce: IntentNonce::from_bytes([0x7c; 32]),
            action: DomainProposal {
                change: DomainChange::Seal,
                seal: HistorySeal::empty(conv_dom),
            },
        };
        let signed_req = SignedRequest::sign(req, &signer).expect("sign request");
        outbox.entries.insert(
            "prop".to_owned(),
            LocalBlindOutboxEntryV1 {
                entry_id: "prop".to_owned(),
                parent_domain: parent_dom,
                target_domain: conv_dom,
                payload: LocalBlindOutboxPayloadV1::ManagementProposal {
                    operation_id: op_id,
                    request: Box::new(signed_req),
                    recipient_host: Subject {
                        user: bob,
                        device: DeviceId::from_bytes([0x7d; 32]),
                    },
                },
                created_at_ms: 12,
            },
        );
        outbox.entries.insert(
            "dec".to_owned(),
            LocalBlindOutboxEntryV1 {
                entry_id: "dec".to_owned(),
                parent_domain: parent_dom,
                target_domain: conv_dom,
                payload: LocalBlindOutboxPayloadV1::ManagementDecision {
                    decision: Box::new(ManagementDecisionPayloadV1 {
                        parent_space_domain: parent_dom,
                        target_domain: conv_dom,
                        operation_id: op_id,
                        outcome: ManagementDecisionOutcomeV1::StaleDomain,
                        head_hint: Some(DomainControlId::from_object_id(ObjectId::from_bytes(
                            [0x8e; 32],
                        ))),
                    }),
                    recipient: Subject {
                        user: bob,
                        device: DeviceId::from_bytes([0x7d; 32]),
                    },
                },
                created_at_ms: 13,
            },
        );
        outbox.entries.insert(
            "cap".to_owned(),
            LocalBlindOutboxEntryV1 {
                entry_id: "cap".to_owned(),
                parent_domain: parent_dom,
                target_domain: conv_dom,
                payload: LocalBlindOutboxPayloadV1::DomainDeltaCapsule {
                    capsule: Box::new(DomainDeltaCapsuleV1 {
                        parent_space_domain: parent_dom,
                        target_domain: conv_dom,
                        domain_controls: Vec::new(),
                        facts: Vec::new(),
                        objects: Vec::new(),
                    }),
                    pending_recipients: vec![bob],
                },
                created_at_ms: 14,
            },
        );
        let ticket_key = DeviceSigningKey::generate(&mut entropy)
            .map_err(|_: CryptoError| ())
            .expect("generate ticket key");
        let signed_grant = SignedGrantV1::sign(
            protocol_types::InvitationId::from_bytes([0x91; 32]),
            ProtocolProfileId::from_bytes([0xc0; 32]),
            author_ref,
            *ticket_key.device_id().as_bytes(),
            None,
            GrantAction::WriteResource {
                domain: conv_dom,
                domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([0x55; 32])),
                resource: ResourceId::from_bytes([0x77; 32]),
                grantee: bob,
            },
            &signer,
        )
        .expect("sign grant");
        outbox.entries.insert(
            "wg".to_owned(),
            LocalBlindOutboxEntryV1 {
                entry_id: "wg".to_owned(),
                parent_domain: parent_dom,
                target_domain: conv_dom,
                payload: LocalBlindOutboxPayloadV1::WriteGrant {
                    grant: Box::new(signed_grant),
                    pending_recipients: vec![bob],
                },
                created_at_ms: 15,
            },
        );
        let outbox_bytes = outbox.to_canonical_bytes();
        assert_eq!(
            LocalBlindOutboxRegistryV1::from_canonical_bytes(&outbox_bytes),
            Ok(outbox)
        );

        let mut cursors = BlindDepotCursorStateV1::default();
        assert!(
            cursors
                .advance_cursor(alice_device, parent_dom, 1, 5)
                .expect("ok")
        );
        assert!(
            !cursors
                .advance_cursor(alice_device, parent_dom, 1, 4)
                .expect("stale")
        );
        assert!(
            cursors
                .advance_cursor(alice_device, parent_dom, 2, 1)
                .expect("new epoch")
        );
        let env1 = BlindEnvelopeId::from_bytes([0xa1; 32]);
        let env2 = BlindEnvelopeId::from_bytes([0xa2; 32]);
        assert!(cursors.mark_seen(env1, 100, 10));
        assert!(cursors.mark_seen(env2, 200, 10));
        assert!(cursors.is_seen(&env1, 50));
        assert!(!cursors.is_seen(&env1, 100));
        assert_eq!(cursors.prune_seen_envelopes(100), 1);
        assert!(
            cursors
                .record_blind_relayed_outbox(
                    op_id,
                    DomainControlId::from_object_id(ObjectId::from_bytes([0x55; 32])),
                )
                .is_ok()
        );
        let cursor_bytes = cursors.to_canonical_bytes();
        assert_eq!(
            BlindDepotCursorStateV1::from_canonical_bytes(&cursor_bytes),
            Ok(cursors)
        );
    }
}
