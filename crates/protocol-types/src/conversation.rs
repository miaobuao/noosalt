//! Canonical wire types for Space-scoped private conversations,
//! anonymous HPKE conversation invites, Space Member Channel v1 frames,
//! and system-topic coordination payloads over generic `BlindDepot`.

pub use crate::blind_mailbox::{
    DomainDeltaCapsuleV1, ManagementDecisionOutcomeV1, ManagementDecisionPayloadV1,
    SYS_TOPIC_DOMAIN_DELTA_CAPSULE, SYS_TOPIC_MANAGEMENT_DECISION,
};
use crate::blind_mailbox::{decode_bounded_bytes, decode_bounded_text, encode_bounded_text};
use crate::cipher::ObjectNonce;
use crate::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use crate::{AccessDomainId, DomainControlId, EndpointId, ResourceId, SpaceId, Subject, UserId};

pub const MAX_CONVERSATION_TITLE_BYTES: usize = 128;
pub const MAX_INVITE_ENTRYPOINTS: usize = 16;
pub const MAX_INVITE_ADDRS_PER_ENDPOINT: usize = 16;
pub const MAX_INVITE_ADDR_BYTES: usize = 256;
pub const MAX_SEALED_INVITE_RECIPIENTS: usize = 256;
pub const MAX_SEALED_INVITE_CIPHERTEXT_BYTES: usize = 64 * 1024;
pub const MAX_MEMBER_CHANNEL_APP_ID_BYTES: usize = 128;
pub const MAX_MEMBER_CHANNEL_NAME_BYTES: usize = 64;
pub const MAX_MEMBER_CHANNEL_PAYLOAD_BYTES: usize = 64 * 1024;
/// Maximum canonical encoded size in bytes of a single `MemberChannelFrameV1`.
pub const MAX_MEMBER_CHANNEL_FRAME_BYTES: usize = MAX_MEMBER_CHANNEL_PAYLOAD_BYTES
    + MAX_MEMBER_CHANNEL_APP_ID_BYTES
    + MAX_MEMBER_CHANNEL_NAME_BYTES
    + 256;

/// Kernel-reserved blind depot topic for private conversation invitations (`CINV`).
pub const SYS_TOPIC_CONVERSATION_INVITE: &str = "sys.conversations.invite.v1";
/// Kernel-reserved blind depot topic for monotonic private conversation delivery/read watermarks.
pub const SYS_TOPIC_CONVERSATION_RECEIPT: &str = "sys.conversations.receipt.v1";
/// Kernel-reserved blind depot topic for off-chain delegated [`WriteResource`] grant delivery.
pub const SYS_TOPIC_WRITE_GRANT: &str = "sys.write.grant.v1";
/// Kernel-reserved blind depot topic for asynchronous domain `ManagementOutbox` proposals.
pub const SYS_TOPIC_MANAGEMENT_PROPOSAL: &str = "sys.management.proposal.v1";

/// Maximum byte length of a logical message identifier in conversation receipt watermarks.
pub const MAX_PRIVATE_ID_BYTES: usize = 128;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConversationKind {
    Dm,
    PrivateGroup,
}

impl WireValue for ConversationKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Dm => 0,
            Self::PrivateGroup => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Dm),
            1 => Ok(Self::PrivateGroup),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Plaintext payload sealed inside [`SealedConversationInviteV1`] or transmitted
/// under `BlindNamespaceV1::System` / `SYS_TOPIC_CONVERSATION_INVITE`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConversationInvitePayloadV1 {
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
    pub entrypoints: Vec<(EndpointId, Vec<String>)>,
}

impl ConversationInvitePayloadV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.parent_space.default_domain() != self.parent_domain {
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
            && title.len() > MAX_CONVERSATION_TITLE_BYTES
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
        if self.entrypoints.len() > MAX_INVITE_ENTRYPOINTS {
            return Err(DecodeError::InvalidValue);
        }
        for (_, addrs) in &self.entrypoints {
            if addrs.len() > MAX_INVITE_ADDRS_PER_ENDPOINT {
                return Err(DecodeError::InvalidValue);
            }
            for addr in addrs {
                if addr.is_empty() || addr.len() > MAX_INVITE_ADDR_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
            }
        }
        Ok(())
    }
}

impl WireValue for ConversationInvitePayloadV1 {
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
        encoder.array(self.entrypoints.len() as u64);
        for (endpoint, addrs) in &self.entrypoints {
            encoder.array(2);
            endpoint.encode(encoder);
            encoder.array(addrs.len() as u64);
            for addr in addrs {
                encoder.text(addr);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(15)?;
        SchemaVersion::decode(decoder)?;
        let parent_space = SpaceId::decode(decoder)?;
        let parent_domain = AccessDomainId::decode(decoder)?;
        let conversation_domain = AccessDomainId::decode(decoder)?;
        let conversation_genesis = DomainControlId::decode(decoder)?;
        let root_directory = ResourceId::decode(decoder)?;
        let messages_log = ResourceId::decode(decoder)?;
        let attachments_directory = ResourceId::decode(decoder)?;
        let kind = ConversationKind::decode(decoder)?;
        let title = match decoder.optional_text()? {
            Some(s) => {
                if s.len() > MAX_CONVERSATION_TITLE_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Some(s.to_owned())
            }
            None => None,
        };
        let dm_peer = decoder.optional::<UserId>()?;
        let bootstrap_bucket_key = decoder.fixed_bytes()?;
        let bootstrap_key_epoch = decoder.unsigned()?;
        let inviter = Subject::decode(decoder)?;
        let entrypoints = decoder.decode_vec_max(MAX_INVITE_ENTRYPOINTS, |decoder| {
            decoder.array(2)?;
            let ep = EndpointId::decode(decoder)?;
            let addrs = decoder.decode_vec_max(MAX_INVITE_ADDRS_PER_ENDPOINT, |decoder| {
                let s = decoder.text()?;
                if s.is_empty() || s.len() > MAX_INVITE_ADDR_BYTES {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(s.to_owned())
            })?;
            Ok((ep, addrs))
        })?;
        let payload = Self {
            parent_space,
            parent_domain,
            conversation_domain,
            conversation_genesis,
            root_directory,
            messages_log,
            attachments_directory,
            kind,
            title,
            dm_peer,
            bootstrap_bucket_key,
            bootstrap_key_epoch,
            inviter,
            entrypoints,
        };
        payload.validate()?;
        Ok(payload)
    }
}

/// Monotonic private conversation receipt kind published over `SYS_TOPIC_CONVERSATION_RECEIPT`.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ConversationReceiptKindV1 {
    Delivered,
    Read,
}

impl WireValue for ConversationReceiptKindV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::Delivered => 0,
            Self::Read => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Delivered),
            1 => Ok(Self::Read),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// End-to-end encrypted monotonic watermark receipt carried via `BlindNamespaceV1::System` /
/// `SYS_TOPIC_CONVERSATION_RECEIPT`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ConversationReceiptPayloadV1 {
    pub parent_space_domain: AccessDomainId,
    pub conversation_domain: AccessDomainId,
    pub kind: ConversationReceiptKindV1,
    pub up_to_message_id: String,
    pub up_to_created_at_ms: u64,
}

impl WireValue for ConversationReceiptPayloadV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.parent_space_domain.encode(encoder);
        self.conversation_domain.encode(encoder);
        self.kind.encode(encoder);
        encode_bounded_text(encoder, &self.up_to_message_id);
        encoder.unsigned(self.up_to_created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let parent_space_domain = AccessDomainId::decode(decoder)?;
        let conversation_domain = AccessDomainId::decode(decoder)?;
        let kind = ConversationReceiptKindV1::decode(decoder)?;
        let up_to_message_id = decode_bounded_text(decoder, MAX_PRIVATE_ID_BYTES)?;
        if up_to_message_id.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        let up_to_created_at_ms = decoder.unsigned()?;
        Ok(Self {
            parent_space_domain,
            conversation_domain,
            kind,
            up_to_message_id,
            up_to_created_at_ms,
        })
    }
}

/// Anonymous per-device wrapped DEK entry (carries zero plaintext user/device/key IDs).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SealedConversationRecipientV1 {
    pub encapsulated_key: [u8; 32],
    pub wrapped_dek: [u8; 48],
}

impl WireValue for SealedConversationRecipientV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.bytes(&self.encapsulated_key);
        encoder.bytes(&self.wrapped_dek);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            encapsulated_key: decoder.fixed_bytes()?,
            wrapped_dek: decoder.fixed_bytes()?,
        })
    }
}

/// Key-private multi-recipient HPKE sealed conversation invite.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealedConversationInviteV1 {
    pub invite_id: [u8; 32],
    pub parent_domain: AccessDomainId,
    pub nonce: ObjectNonce,
    pub recipients: Vec<SealedConversationRecipientV1>,
    pub ciphertext: Vec<u8>,
}

impl SealedConversationInviteV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.recipients.is_empty() || self.recipients.len() > MAX_SEALED_INVITE_RECIPIENTS {
            return Err(DecodeError::InvalidValue);
        }
        if self.ciphertext.len() < 16 || self.ciphertext.len() > MAX_SEALED_INVITE_CIPHERTEXT_BYTES
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for SealedConversationInviteV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        encoder.bytes(&self.invite_id);
        self.parent_domain.encode(encoder);
        self.nonce.encode(encoder);
        encoder.array(self.recipients.len() as u64);
        for recipient in &self.recipients {
            recipient.encode(encoder);
        }
        encoder.bytes(&self.ciphertext);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let invite_id = decoder.fixed_bytes()?;
        let parent_domain = AccessDomainId::decode(decoder)?;
        let nonce = ObjectNonce::decode(decoder)?;
        let recipients = decoder.decode_vec_max(
            MAX_SEALED_INVITE_RECIPIENTS,
            SealedConversationRecipientV1::decode,
        )?;
        let ciphertext = decoder.bytes()?;
        if ciphertext.len() < 16 || ciphertext.len() > MAX_SEALED_INVITE_CIPHERTEXT_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        let invite = Self {
            invite_id,
            parent_domain,
            nonce,
            recipients,
            ciphertext: ciphertext.to_vec(),
        };
        invite.validate()?;
        Ok(invite)
    }
}

/// Directed app-scoped message carried over `noosalt/member-channel/1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberChannelFrameV1 {
    pub parent_domain: AccessDomainId,
    pub app_id: String,
    pub channel: String,
    pub sender_subject: Subject,
    pub payload: Vec<u8>,
}

impl MemberChannelFrameV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.app_id.is_empty() || self.app_id.len() > MAX_MEMBER_CHANNEL_APP_ID_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        if self.channel.is_empty() || self.channel.len() > MAX_MEMBER_CHANNEL_NAME_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        if self.payload.len() > MAX_MEMBER_CHANNEL_PAYLOAD_BYTES {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for MemberChannelFrameV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.parent_domain.encode(encoder);
        encoder.text(&self.app_id);
        encoder.text(&self.channel);
        self.sender_subject.encode(encoder);
        encoder.bytes(&self.payload);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let parent_domain = AccessDomainId::decode(decoder)?;
        let app_id = decode_bounded_text(decoder, MAX_MEMBER_CHANNEL_APP_ID_BYTES)?;
        let channel = decode_bounded_text(decoder, MAX_MEMBER_CHANNEL_NAME_BYTES)?;
        let sender_subject = Subject::decode(decoder)?;
        let payload = decode_bounded_bytes(decoder, MAX_MEMBER_CHANNEL_PAYLOAD_BYTES)?;
        let frame = Self {
            parent_domain,
            app_id,
            channel,
            sender_subject,
            payload,
        };
        frame.validate()?;
        Ok(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceId;

    fn sample_payload() -> ConversationInvitePayloadV1 {
        let space = SpaceId::from_bytes([0x11; 32]);
        let alice = UserId::from_bytes([0x22; 32]);
        let bob = UserId::from_bytes([0x33; 32]);
        ConversationInvitePayloadV1 {
            parent_space: space,
            parent_domain: space.default_domain(),
            conversation_domain: AccessDomainId::from_bytes([0x44; 32]),
            conversation_genesis: DomainControlId::from_object_id(crate::ObjectId::from_bytes(
                [0x55; 32],
            )),
            root_directory: ResourceId::from_bytes([0x66; 32]),
            messages_log: ResourceId::from_bytes([0x77; 32]),
            attachments_directory: ResourceId::from_bytes([0x88; 32]),
            kind: ConversationKind::Dm,
            title: Some("Alice & Bob".to_owned()),
            dm_peer: Some(bob),
            bootstrap_bucket_key: [0x1a; 32],
            bootstrap_key_epoch: 1,
            inviter: Subject {
                user: alice,
                device: DeviceId::from_bytes([0x99; 32]),
            },
            entrypoints: vec![(
                EndpointId::from_bytes([0xaa; 32]),
                vec!["127.0.0.1:4433".to_owned()],
            )],
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn conversation_wire_types_round_trip_and_reject_invalid_bounds() {
        let payload = sample_payload();
        let encoded = payload.to_canonical_bytes();
        assert_eq!(
            ConversationInvitePayloadV1::from_canonical_bytes(&encoded),
            Ok(payload.clone())
        );

        let mut group_payload = payload.clone();
        group_payload.kind = ConversationKind::PrivateGroup;
        group_payload.dm_peer = None;
        assert_eq!(
            ConversationInvitePayloadV1::from_canonical_bytes(&group_payload.to_canonical_bytes()),
            Ok(group_payload.clone())
        );

        let mut wrong_parent = payload.clone();
        wrong_parent.parent_domain = AccessDomainId::from_bytes([0xff; 32]);
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(&wrong_parent.to_canonical_bytes())
                .is_err()
        );

        let mut dm_missing_peer = payload.clone();
        dm_missing_peer.dm_peer = None;
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(
                &dm_missing_peer.to_canonical_bytes()
            )
            .is_err()
        );

        let mut dm_self_peer = payload.clone();
        dm_self_peer.dm_peer = Some(dm_self_peer.inviter.user);
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(&dm_self_peer.to_canonical_bytes())
                .is_err()
        );

        let mut group_with_peer = group_payload;
        group_with_peer.dm_peer = Some(UserId::from_bytes([0x33; 32]));
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(
                &group_with_peer.to_canonical_bytes()
            )
            .is_err()
        );

        let mut zero_bucket_key = payload.clone();
        zero_bucket_key.bootstrap_bucket_key = [0u8; 32];
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(
                &zero_bucket_key.to_canonical_bytes()
            )
            .is_err()
        );

        let receipt = ConversationReceiptPayloadV1 {
            parent_space_domain: payload.parent_domain,
            conversation_domain: payload.conversation_domain,
            kind: ConversationReceiptKindV1::Read,
            up_to_message_id: "msg-42".to_owned(),
            up_to_created_at_ms: 1_700_000_005_000,
        };
        assert_eq!(
            ConversationReceiptPayloadV1::from_canonical_bytes(&receipt.to_canonical_bytes()),
            Ok(receipt.clone())
        );
        let mut empty_receipt_id = receipt;
        empty_receipt_id.up_to_message_id.clear();
        assert!(
            ConversationReceiptPayloadV1::from_canonical_bytes(
                &empty_receipt_id.to_canonical_bytes()
            )
            .is_err()
        );

        let invite = SealedConversationInviteV1 {
            invite_id: [0x12; 32],
            parent_domain: payload.parent_domain,
            nonce: ObjectNonce::from_bytes([0x34; 24]),
            recipients: vec![SealedConversationRecipientV1 {
                encapsulated_key: [0x56; 32],
                wrapped_dek: [0x78; 48],
            }],
            ciphertext: vec![0xab; 32],
        };
        assert_eq!(
            SealedConversationInviteV1::from_canonical_bytes(&invite.to_canonical_bytes()),
            Ok(invite.clone())
        );

        let mut empty_recipients = invite.clone();
        empty_recipients.recipients.clear();
        assert!(
            SealedConversationInviteV1::from_canonical_bytes(
                &empty_recipients.to_canonical_bytes()
            )
            .is_err()
        );

        let mut short_ct = invite;
        short_ct.ciphertext = vec![0xab; 15];
        assert!(
            SealedConversationInviteV1::from_canonical_bytes(&short_ct.to_canonical_bytes())
                .is_err()
        );

        let frame = MemberChannelFrameV1 {
            parent_domain: payload.parent_domain,
            app_id: "com.noosalt.chat".to_owned(),
            channel: "typing".to_owned(),
            sender_subject: payload.inviter,
            payload: b"{\"typing\":true}".to_vec(),
        };
        assert_eq!(
            MemberChannelFrameV1::from_canonical_bytes(&frame.to_canonical_bytes()),
            Ok(frame.clone())
        );

        let mut oversized_frame = frame;
        oversized_frame.payload = vec![0u8; MAX_MEMBER_CHANNEL_PAYLOAD_BYTES + 1];
        assert!(
            MemberChannelFrameV1::from_canonical_bytes(&oversized_frame.to_canonical_bytes())
                .is_err()
        );

        let mut dup_log = payload.clone();
        dup_log.messages_log = dup_log.root_directory;
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(&dup_log.to_canonical_bytes())
                .is_err()
        );

        let mut dup_att = payload;
        dup_att.messages_log = dup_att.attachments_directory;
        assert!(
            ConversationInvitePayloadV1::from_canonical_bytes(&dup_att.to_canonical_bytes())
                .is_err()
        );
    }
}
