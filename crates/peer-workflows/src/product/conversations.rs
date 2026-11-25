use std::collections::{BTreeMap, BTreeSet};

use protocol_crypto::{
    EntropySource, blind_bucket_routing_key, blind_envelope_routing_key, derive_blind_bucket_tag,
    derive_domain_blind_bucket_key, open_blind_envelope, open_conversation_invite,
    open_group_blind_envelope, seal_blind_envelope, seal_conversation_invite,
    seal_group_blind_envelope, try_open_envelope_key_slots,
};
use protocol_types::blind_mailbox::{
    BLIND_BUCKET_LOOKBACK_WINDOWS, BLIND_BUCKET_ROTATION_WINDOW_MS, BlindAudienceV1,
    BlindBucketTag, BlindEnvelopeAccessV1, BlindEnvelopeId, BlindEnvelopeV1, BlindPayloadV1,
    SealedEnvelopeKeySlotV1, SignedBlindEnvelopeInnerV1,
};
use protocol_types::codec::WireValue;
use protocol_types::conversation::{
    ConversationInvitePayloadV1, ConversationKind, ConversationReceiptKindV1,
    MAX_CONVERSATION_TITLE_BYTES, SealedConversationInviteV1,
};
use protocol_types::{
    AccessDomainId, DomainVisibility, EndpointId, EntryName, IntentNonce, OperationId,
    ProtocolProfileId, ResourceId, ResourceRef, ResourceWritePolicy, SpaceId, UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository, Repository};
use replica_kernel::{RuleError, Subject};

use super::domains::{
    ensure_domain_and_phase_ready, ensure_domain_created, seal_domain_with_nonce,
    set_domain_member_inner,
};
use super::files::set_domain_member_only;
use super::logs::ensure_append_log_initialized;
use super::{Host, ProductError, random};
use crate::conversation::{
    BlindDepotCursorStateV1, LocalBlindOutboxEntryV1, LocalConversationLinkV1,
    LocalConversationReceiptStateV1, LocalInviteDeliveryStateV1,
    blind_invite_delivery_details_for_user, blind_invite_delivery_status_for_user,
    complete_blind_outbox_invite_batch_for_user, has_blind_outbox_entry_for_user,
    has_pending_blind_invite_for_conversation_for_user, list_blind_outbox_entries_for_user,
    load_blind_depot_cursor_state_for_user, load_conversation_link_for_user,
    load_conversation_links_for_user, load_conversation_receipts_for_user,
    record_conversation_receipt_for_user, remove_blind_outbox_entry_for_user,
    save_blind_depot_cursor_state_for_user, save_conversation_link_for_user,
    upsert_blind_outbox_entries_for_user, upsert_blind_outbox_entry_for_user,
};
use crate::directories::DirectoryWriteIntent;
use crate::{DomainRotationIntent, IntentError, ResourceSession};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ConversationParentAccess {
    Allowed,
    LocalRemovedFromParent,
    ParticipantsRemovedFromParent { removed: Vec<UserId> },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum VerifiedBlindScope {
    User(UserId),
    Conversation { conversation_domain: AccessDomainId },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedBlindEnvelope {
    pub inner: SignedBlindEnvelopeInnerV1,
    pub scope: VerifiedBlindScope,
}

pub type AcceptedConversationInvite = (LocalConversationLinkV1, Vec<(EndpointId, Vec<String>)>);

pub type BlindBucketEntry = (AccessDomainId, [u8; 32], u64);

type CreatedPrivateConversation = (
    LocalConversationLinkV1,
    ConversationInvitePayloadV1,
    Vec<[u8; 32]>,
    [u8; 32],
);

fn current_domain_bucket_key<R: Repository>(
    session: &ResourceSession<R>,
    caller: &replica_kernel::Caller,
    conversation_domain: AccessDomainId,
) -> Result<([u8; 32], u64), ProductError> {
    let (epoch, secret) = {
        let kernel = session.kernel()?;
        let handle = kernel.open_phase_secret_handle(caller, conversation_domain)?;
        let epoch = kernel.phase_secret_binding(&handle)?.context.phase;
        let secret = session.load_phase_secret(caller, &handle)?;
        (epoch, secret)
    };
    let bucket_key = derive_domain_blind_bucket_key(conversation_domain, &secret);
    Ok((*bucket_key, epoch))
}

fn resolve_outbound_conversation_bucket_key<R: Repository>(
    session: &ResourceSession<R>,
    caller: &replica_kernel::Caller,
    expected_parent_domain: Option<AccessDomainId>,
    conversation_domain: AccessDomainId,
) -> Result<(Subject, LocalConversationLinkV1, [u8; 32], u64), ProductError> {
    let kernel = session.kernel()?;
    let local = kernel.caller_subject(caller)?;
    let link = load_conversation_link_for_user(session, local.user, conversation_domain)?
        .ok_or(RuleError::NotAuthorized)?;
    if let Some(expected_parent) = expected_parent_domain
        && link.parent_domain != expected_parent
    {
        return Err(RuleError::WrongScope.into());
    }
    let parent_auth = kernel.authority(link.parent_domain)?;
    parent_auth.can_read_content(local.user)?;
    let (key, epoch) = if let Ok(conv_auth) = kernel.authority(conversation_domain) {
        conv_auth.can_read_content(local.user)?;
        for member in conv_auth.member_roles()?.keys() {
            if *member != local.user && parent_auth.can_read(*member).is_err() {
                return Err(RuleError::NotAuthorized.into());
            }
        }
        if link.kind == ConversationKind::Dm
            && let Some(peer) = link.dm_peer
            && peer != local.user
            && parent_auth.can_read(peer).is_err()
        {
            return Err(RuleError::NotAuthorized.into());
        }
        // Domain authority is known locally: NEVER downgrade to bootstrap_bucket_key after
        // any phase rotation. Only while still at the unrotated bootstrap phase and awaiting
        // the initial HPKE seal (`WaitingSeal` / `WaitingKeys`) is the unrotated bootstrap
        // key equivalent to the current phase secret. Use `qualified_phase()` (not
        // `current_phase()`, which itself returns `WaitingSeal` while awaiting the seal).
        match current_domain_bucket_key(session, caller, conversation_domain) {
            Ok(pair) => pair,
            Err(ProductError::Rule(RuleError::WaitingSeal | RuleError::WaitingKeys))
                if conv_auth.qualified_phase().ok() == Some(link.bootstrap_key_epoch) =>
            {
                (link.bootstrap_bucket_key, link.bootstrap_key_epoch)
            }
            Err(err) => return Err(err),
        }
    } else {
        if let Some(peer) = link.dm_peer
            && peer != local.user
            && parent_auth.can_read(peer).is_err()
        {
            return Err(RuleError::NotAuthorized.into());
        }
        if link.inviter.user != local.user && parent_auth.can_read(link.inviter.user).is_err() {
            return Err(RuleError::NotAuthorized.into());
        }
        (link.bootstrap_bucket_key, link.bootstrap_key_epoch)
    };
    Ok((local, link, key, epoch))
}

fn resolve_conversation_bucket_keys<R: Repository>(
    session: &ResourceSession<R>,
    caller: &replica_kernel::Caller,
    link: &LocalConversationLinkV1,
) -> Vec<([u8; 32], u64)> {
    let mut keys = Vec::new();
    if let Ok((key, epoch)) = current_domain_bucket_key(session, caller, link.conversation_domain) {
        keys.push((key, epoch));
    }
    if let Ok((kernel, store)) = session.parts()
        && let Ok(local) = kernel.caller_subject(caller)
        && let Ok(conv_auth) = kernel.authority(link.conversation_domain)
        && conv_auth.can_read_content(local.user).is_ok()
        && let Ok(policies) = conv_auth.selected_phase_key_policies()
    {
        let receiving = session.local_receiving_key(caller).ok();
        for policy in policies.into_iter().rev() {
            let Ok(source) =
                kernel.historical_phase_secret_source(link.conversation_domain, policy)
            else {
                continue;
            };
            let epoch = source.context.phase;
            let secret = crate::secrets::StoredPhaseSecret::load(store, source)
                .ok()
                .flatten()
                .map(|stored| stored.secret)
                .or_else(|| {
                    let recv = receiving.as_ref()?;
                    kernel
                        .phase_material_evidence_at(caller, link.conversation_domain, policy)
                        .ok()?
                        .decrypt(recv)
                        .ok()
                });
            if let Some(secret) = secret {
                let bucket_key = derive_domain_blind_bucket_key(link.conversation_domain, &secret);
                let pair = (*bucket_key, epoch);
                if !keys.contains(&pair) {
                    keys.push(pair);
                }
            }
        }
    }
    let boot = (link.bootstrap_bucket_key, link.bootstrap_key_epoch);
    if !keys.contains(&boot) {
        keys.push(boot);
    }
    keys
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    fn create_private_conversation_inner(
        &mut self,
        operation: OperationId,
        parent_space: SpaceId,
        kind: ConversationKind,
        title: Option<String>,
        other_participants: Vec<UserId>,
        conversation_domain: AccessDomainId,
        root_directory: ResourceId,
        messages_log: ResourceId,
        attachments_directory: ResourceId,
        profile: ProtocolProfileId,
        entrypoints: Vec<(EndpointId, Vec<String>)>,
        created_at_ms: u64,
        collect_invite_keys: bool,
        entropy: &mut impl EntropySource,
    ) -> Result<CreatedPrivateConversation, ProductError> {
        let parent_domain = parent_space.default_domain();
        if conversation_domain == parent_domain {
            return Err(ProductError::InvalidInput);
        }
        if root_directory == messages_log
            || root_directory == attachments_directory
            || messages_log == attachments_directory
        {
            return Err(ProductError::InvalidInput);
        }
        if let Some(ref text) = title
            && (text.trim().is_empty() || text.len() > MAX_CONVERSATION_TITLE_BYTES)
        {
            return Err(ProductError::InvalidInput);
        }

        self.with_services(|session, _, caller, _, directories| {
            let local = session.kernel()?.caller_subject(caller)?;
            let mut participants_set = BTreeSet::new();
            participants_set.insert(local.user);
            for user in other_participants {
                participants_set.insert(user);
            }
            match kind {
                ConversationKind::Dm if participants_set.len() != 2 => {
                    return Err(ProductError::InvalidInput);
                }
                ConversationKind::PrivateGroup if participants_set.len() < 2 => {
                    return Err(ProductError::InvalidInput);
                }
                _ => {}
            }
            let dm_peer = match kind {
                ConversationKind::Dm => participants_set.iter().copied().find(|u| *u != local.user),
                ConversationKind::PrivateGroup => None,
            };

            let recipient_keys = {
                let kernel = session.kernel()?;
                if kernel.authority(conversation_domain).is_ok() {
                    return Err(IntentError::OperationConflict.into());
                }
                let parent_auth = kernel.authority(parent_domain)?;
                let mut keys = Vec::new();
                for participant in &participants_set {
                    parent_auth.can_read(*participant)?;
                    let identity = kernel.identity(*participant)?;
                    let devices = identity.active_devices()?;
                    if devices.is_empty() {
                        return Err(RuleError::NotAuthorized.into());
                    }
                    if collect_invite_keys {
                        for dev in devices {
                            keys.push(dev.registration().receiving_public_key);
                        }
                    }
                }
                keys
            };

            let domain_nonce = IntentNonce::from_bytes(random(entropy)?);
            let rotate_nonce = IntentNonce::from_bytes(random(entropy)?);
            let seal_nonce = IntentNonce::from_bytes(random(entropy)?);
            let invite_id = random(entropy)?;

            ensure_domain_created(
                session,
                caller,
                conversation_domain,
                DomainVisibility::PrivateEncrypted,
                domain_nonce,
                entropy,
            )?;

            for participant in &participants_set {
                if *participant != local.user {
                    let member_nonce = IntentNonce::from_bytes(random(entropy)?);
                    set_domain_member_only(
                        session,
                        caller,
                        conversation_domain,
                        *participant,
                        Role::Editor,
                        member_nonce,
                        entropy,
                    )?;
                }
            }

            ensure_domain_and_phase_ready(
                session,
                caller,
                conversation_domain,
                profile,
                DomainVisibility::PrivateEncrypted,
                domain_nonce,
                rotate_nonce,
                OperationId::for_workflow_step(operation, 0),
                entropy,
            )?;

            let root_ref = ResourceRef {
                domain: conversation_domain,
                resource: root_directory,
            };
            let messages_ref = ResourceRef {
                domain: conversation_domain,
                resource: messages_log,
            };
            let attachments_ref = ResourceRef {
                domain: conversation_domain,
                resource: attachments_directory,
            };

            let messages_name =
                EntryName::new("messages").map_err(|_| ProductError::InvalidInput)?;
            let attachments_name =
                EntryName::new("attachments").map_err(|_| ProductError::InvalidInput)?;

            directories.execute_with_stored_keys(
                session,
                caller,
                OperationId::for_workflow_step(operation, 1),
                DirectoryWriteIntent::Initialize {
                    target: root_ref,
                    profile,
                    write_policy: ResourceWritePolicy::DomainEditors,
                },
                entropy,
            )?;
            let _messages_genesis = ensure_append_log_initialized(
                session,
                caller,
                messages_ref,
                profile,
                ResourceWritePolicy::DomainEditors,
                entropy,
            )?;
            directories.execute_with_stored_keys(
                session,
                caller,
                OperationId::for_workflow_step(operation, 3),
                DirectoryWriteIntent::CreateEntry {
                    directory: root_ref,
                    name: messages_name,
                    target: messages_ref,
                },
                entropy,
            )?;
            directories.execute_with_stored_keys(
                session,
                caller,
                OperationId::for_workflow_step(operation, 4),
                DirectoryWriteIntent::Initialize {
                    target: attachments_ref,
                    profile,
                    write_policy: ResourceWritePolicy::DomainEditors,
                },
                entropy,
            )?;
            directories.execute_with_stored_keys(
                session,
                caller,
                OperationId::for_workflow_step(operation, 5),
                DirectoryWriteIntent::CreateEntry {
                    directory: root_ref,
                    name: attachments_name,
                    target: attachments_ref,
                },
                entropy,
            )?;

            seal_domain_with_nonce(session, caller, conversation_domain, seal_nonce, entropy)?;

            let conversation_genesis = session
                .kernel()?
                .authority(conversation_domain)?
                .domain_index_binding()
                .genesis;
            let (bootstrap_bucket_key, bootstrap_key_epoch) =
                current_domain_bucket_key(session, caller, conversation_domain)?;

            let payload = ConversationInvitePayloadV1 {
                parent_space,
                parent_domain,
                conversation_domain,
                conversation_genesis,
                root_directory,
                messages_log,
                attachments_directory,
                kind,
                title: title.clone(),
                dm_peer,
                bootstrap_bucket_key,
                bootstrap_key_epoch,
                inviter: local,
                entrypoints,
            };
            payload.validate().map_err(|_| ProductError::InvalidInput)?;

            let link = LocalConversationLinkV1 {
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
                inviter: local,
                created_at_ms,
            };
            let saved = save_conversation_link_for_user(session, local.user, link, entropy)?;
            Ok((saved, payload, recipient_keys, invite_id))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_private_conversation(
        &mut self,
        operation: OperationId,
        parent_space: SpaceId,
        kind: ConversationKind,
        title: Option<String>,
        other_participants: Vec<UserId>,
        conversation_domain: AccessDomainId,
        root_directory: ResourceId,
        messages_log: ResourceId,
        attachments_directory: ResourceId,
        profile: ProtocolProfileId,
        entrypoints: Vec<(EndpointId, Vec<String>)>,
        created_at_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<(LocalConversationLinkV1, SealedConversationInviteV1), ProductError> {
        let (saved, payload, recipient_keys, invite_id) = self.create_private_conversation_inner(
            operation,
            parent_space,
            kind,
            title,
            other_participants,
            conversation_domain,
            root_directory,
            messages_log,
            attachments_directory,
            profile,
            entrypoints,
            created_at_ms,
            true,
            entropy,
        )?;
        let sealed = seal_conversation_invite(
            saved.parent_domain,
            invite_id,
            &recipient_keys,
            &payload.to_canonical_bytes(),
            entropy,
        )?;
        Ok((saved, sealed))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_private_conversation_payload(
        &mut self,
        operation: OperationId,
        parent_space: SpaceId,
        kind: ConversationKind,
        title: Option<String>,
        other_participants: Vec<UserId>,
        conversation_domain: AccessDomainId,
        root_directory: ResourceId,
        messages_log: ResourceId,
        attachments_directory: ResourceId,
        profile: ProtocolProfileId,
        entrypoints: Vec<(EndpointId, Vec<String>)>,
        created_at_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<(LocalConversationLinkV1, ConversationInvitePayloadV1), ProductError> {
        let (saved, payload, _, _) = self.create_private_conversation_inner(
            operation,
            parent_space,
            kind,
            title,
            other_participants,
            conversation_domain,
            root_directory,
            messages_log,
            attachments_directory,
            profile,
            entrypoints,
            created_at_ms,
            false,
            entropy,
        )?;
        Ok((saved, payload))
    }

    fn persist_verified_conversation_invite(
        &mut self,
        parent_space: SpaceId,
        invite_author: Subject,
        payload: ConversationInvitePayloadV1,
        now_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<AcceptedConversationInvite, ProductError> {
        payload.validate().map_err(|_| ProductError::InvalidInput)?;
        self.with_session_and_objects(|session, _, caller| {
            let parent_domain = parent_space.default_domain();
            let (local_user, link, entrypoints) = {
                let kernel = session.kernel()?;
                let local = kernel.caller_subject(caller)?;
                if payload.parent_space != parent_space
                    || payload.parent_domain != parent_domain
                    || payload.inviter != invite_author
                {
                    return Err(RuleError::NotAuthorized.into());
                }
                if payload.kind == ConversationKind::Dm
                    && payload.dm_peer != Some(local.user)
                    && invite_author.user != local.user
                {
                    return Err(RuleError::NotAuthorized.into());
                }
                let parent_auth = kernel.authority(parent_domain)?;
                parent_auth.can_read(local.user)?;
                parent_auth.can_read(invite_author.user)?;
                // Prevent a peer from binding an invite to an unrelated locally known
                // authority (e.g. a Space or independently owned domain) that the inviter
                // does not own or whose genesis differs.
                if payload.conversation_domain == parent_domain {
                    return Err(RuleError::NotAuthorized.into());
                }
                if let Ok(existing_conv_auth) = kernel.authority(payload.conversation_domain)
                    && (existing_conv_auth.owner()? != invite_author.user
                        || existing_conv_auth.domain_index_binding().genesis
                            != payload.conversation_genesis)
                {
                    return Err(RuleError::NotAuthorized.into());
                }

                let link = LocalConversationLinkV1 {
                    parent_space: payload.parent_space,
                    parent_domain: payload.parent_domain,
                    conversation_domain: payload.conversation_domain,
                    conversation_genesis: payload.conversation_genesis,
                    root_directory: payload.root_directory,
                    messages_log: payload.messages_log,
                    attachments_directory: payload.attachments_directory,
                    kind: payload.kind,
                    title: payload.title,
                    dm_peer: payload.dm_peer,
                    bootstrap_bucket_key: payload.bootstrap_bucket_key,
                    bootstrap_key_epoch: payload.bootstrap_key_epoch,
                    inviter: payload.inviter,
                    created_at_ms: now_ms,
                };
                (local.user, link, payload.entrypoints)
            };

            let saved = save_conversation_link_for_user(session, local_user, link, entropy)?;
            Ok((saved, entrypoints))
        })
    }

    pub fn try_accept_sealed_conversation_invite(
        &mut self,
        parent_space: SpaceId,
        invite_author: Subject,
        sealed: &SealedConversationInviteV1,
        now_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<AcceptedConversationInvite>, ProductError> {
        let maybe_payload = self.with_session_and_objects(|session, _, caller| {
            let parent_domain = parent_space.default_domain();
            let receiving_key = session.local_receiving_key(caller)?;
            let Some(plaintext) = open_conversation_invite(parent_domain, &receiving_key, sealed)?
            else {
                return Ok(None);
            };
            let payload = ConversationInvitePayloadV1::from_canonical_bytes(&plaintext)
                .map_err(|_| ProductError::InvalidInput)?;
            Ok(Some(payload))
        })?;
        let Some(payload) = maybe_payload else {
            return Ok(None);
        };
        Ok(Some(self.persist_verified_conversation_invite(
            parent_space,
            invite_author,
            payload,
            now_ms,
            entropy,
        )?))
    }

    pub fn accept_verified_conversation_invite(
        &mut self,
        sender: Subject,
        payload: ConversationInvitePayloadV1,
        now_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<AcceptedConversationInvite, ProductError> {
        let parent_space = payload.parent_space;
        self.persist_verified_conversation_invite(parent_space, sender, payload, now_ms, entropy)
    }

    pub fn list_conversation_links(
        &mut self,
        parent_space: Option<SpaceId>,
    ) -> Result<Vec<LocalConversationLinkV1>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            let mut links = load_conversation_links_for_user(session, local.user)?;
            if let Some(space) = parent_space {
                links.retain(|link| link.parent_space == space);
            }
            Ok(links)
        })
    }

    pub fn conversation_link(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<Option<LocalConversationLinkV1>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(load_conversation_link_for_user(
                session,
                local.user,
                conversation_domain,
            )?)
        })
    }

    pub fn conversation_members(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<Vec<UserId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let mut members = BTreeSet::new();
            if let Ok(conv_auth) = kernel.authority(conversation_domain)
                && let Ok(roles) = conv_auth.member_roles()
            {
                for user in roles.keys() {
                    if conv_auth.can_read_content(*user).is_ok() {
                        members.insert(*user);
                    }
                }
            }
            if members.is_empty() {
                if let Some(link) =
                    load_conversation_link_for_user(session, local.user, conversation_domain)?
                {
                    members.insert(link.inviter.user);
                    members.insert(local.user);
                    if let Some(peer) = link.dm_peer {
                        members.insert(peer);
                    }
                } else {
                    return Err(RuleError::NotAuthorized.into());
                }
            }
            Ok(members.into_iter().collect())
        })
    }

    pub fn conversation_membership_complete(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let link = load_conversation_link_for_user(session, local.user, conversation_domain)?
                .ok_or(RuleError::NotAuthorized)?;
            if link.kind == ConversationKind::Dm {
                return Ok(true);
            }
            Ok(kernel
                .authority(conversation_domain)
                .and_then(|auth| auth.member_roles())
                .is_ok())
        })
    }

    pub fn current_conversation_bucket_key(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<(AccessDomainId, [u8; 32], u64), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (_, link, key, epoch) = resolve_outbound_conversation_bucket_key(
                session,
                caller,
                None,
                conversation_domain,
            )?;
            Ok((link.parent_domain, key, epoch))
        })
    }

    pub fn active_blind_bucket_lookup(
        &mut self,
        parent_domain: AccessDomainId,
        now_ms: u64,
    ) -> Result<BTreeMap<BlindBucketTag, BlindBucketEntry>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            let links = load_conversation_links_for_user(session, local.user)?;
            let current_window = now_ms / BLIND_BUCKET_ROTATION_WINDOW_MS;
            let start_window = current_window.saturating_sub(BLIND_BUCKET_LOOKBACK_WINDOWS);
            let end_window = current_window.saturating_add(1);
            let mut map = BTreeMap::new();
            for link in links {
                if link.parent_domain != parent_domain {
                    continue;
                }
                for (bucket_key, key_epoch) in
                    resolve_conversation_bucket_keys(session, caller, &link)
                {
                    for window in start_window..=end_window {
                        let tag = derive_blind_bucket_tag(
                            parent_domain,
                            link.conversation_domain,
                            &bucket_key,
                            key_epoch,
                            window,
                        );
                        map.entry(tag)
                            .or_insert((link.conversation_domain, bucket_key, key_epoch));
                    }
                }
            }
            Ok(map)
        })
    }

    pub fn check_conversation_parent_access(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<ConversationParentAccess, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let link = load_conversation_link_for_user(session, local.user, conversation_domain)?
                .ok_or(RuleError::NotAuthorized)?;
            let parent_auth = kernel.authority(link.parent_domain)?;
            match parent_auth.can_read(local.user) {
                Ok(()) => {}
                Err(RuleError::NotAuthorized) => {
                    return Ok(ConversationParentAccess::LocalRemovedFromParent);
                }
                Err(err) => return Err(err.into()),
            }

            let mut checked = BTreeSet::new();
            if let Some(peer) = link.dm_peer {
                checked.insert(peer);
            }
            if let Ok(conv_auth) = kernel.authority(conversation_domain)
                && let Ok(roles) = conv_auth.member_roles()
            {
                for u in roles.keys() {
                    checked.insert(*u);
                }
                if link.kind == ConversationKind::Dm {
                    checked.insert(link.inviter.user);
                }
            } else {
                checked.insert(link.inviter.user);
            }

            let mut removed = Vec::new();
            for user in checked {
                match parent_auth.can_read(user) {
                    Ok(()) => {}
                    Err(RuleError::NotAuthorized) => removed.push(user),
                    Err(err) => return Err(err.into()),
                }
            }
            if removed.is_empty() {
                Ok(ConversationParentAccess::Allowed)
            } else {
                Ok(ConversationParentAccess::ParticipantsRemovedFromParent { removed })
            }
        })
    }

    pub fn revoke_removed_parent_members(
        &mut self,
        conversation_domain: AccessDomainId,
        profile: ProtocolProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<Vec<UserId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (to_remove, needs_rekey) = {
                let kernel = session.kernel()?;
                let local = kernel.caller_subject(caller)?;
                let link =
                    load_conversation_link_for_user(session, local.user, conversation_domain)?
                        .ok_or(RuleError::NotAuthorized)?;
                // Only the creator/owner who bound `conversation_domain` under `parent_domain`
                // may automatically mutate `conversation_domain` membership during reconciliation.
                // An invite-derived link from another user must never authorize destructive
                // mutations on a locally owned/managed domain.
                if link.inviter.user != local.user {
                    return Ok(Vec::new());
                }
                let parent_auth = kernel.authority(link.parent_domain)?;
                // Verify parent authority is conclusively healthy before inspecting departures.
                match parent_auth.can_read(local.user) {
                    Ok(()) => {}
                    Err(RuleError::NotAuthorized) => return Ok(Vec::new()),
                    Err(err) => return Err(err.into()),
                }
                let conv_auth = kernel.authority(conversation_domain)?;
                if conv_auth.owner()? != local.user {
                    return Ok(Vec::new());
                }
                let is_manager = conv_auth
                    .member_role(local.user)?
                    .is_some_and(|role| role.is_manager_or_owner());
                if !is_manager {
                    return Ok(Vec::new());
                }
                let mut remove_users = Vec::new();
                for user in conv_auth.member_roles()?.keys() {
                    if *user == local.user {
                        continue;
                    }
                    match parent_auth.can_read(*user) {
                        Ok(()) => {}
                        Err(RuleError::NotAuthorized) => remove_users.push(*user),
                        // ControlFork / ManagementHostUnavailable / WaitingSeal is NOT proof
                        // of departure; abort without mutating child membership.
                        Err(err) => return Err(err.into()),
                    }
                }
                // Detect an interrupted prior revocation where `SetMember { role: None }`
                // committed (advancing `current_phase`) before `RotateSecret` completed.
                let current_phase = conv_auth.current_phase()?;
                let needs_rekey = match kernel.open_phase_secret_handle(caller, conversation_domain)
                {
                    Ok(handle) => {
                        let key_phase = kernel.phase_secret_binding(&handle)?.context.phase;
                        key_phase < current_phase
                    }
                    Err(RuleError::WaitingKeys) => true,
                    Err(_) => false,
                };
                (remove_users, needs_rekey)
            };
            if to_remove.is_empty() && !needs_rekey {
                return Ok(Vec::new());
            }
            for user in &to_remove {
                let rot_op = OperationId::from_bytes(random(entropy)?);
                let change_nonce = IntentNonce::from_bytes(random(entropy)?);
                let rotate_nonce = IntentNonce::from_bytes(random(entropy)?);
                set_domain_member_inner(
                    session,
                    caller,
                    rot_op,
                    conversation_domain,
                    profile,
                    *user,
                    None,
                    change_nonce,
                    rotate_nonce,
                    entropy,
                )?;
            }
            if to_remove.is_empty() && needs_rekey {
                let base = session
                    .kernel()?
                    .authority(conversation_domain)?
                    .current_control()?;
                let rot_op = OperationId::from_bytes(random(entropy)?);
                let rotate_nonce = IntentNonce::from_bytes(random(entropy)?);
                session.prepare_domain_rotation_with_stored_key(
                    caller,
                    rot_op,
                    DomainRotationIntent {
                        domain: conversation_domain,
                        base,
                        profile,
                        nonce: rotate_nonce,
                        seal: protocol_types::seal::HistorySealIndex::empty(conversation_domain),
                    },
                    entropy,
                )?;
                session.advance_domain_rotation_with_stored_keys(caller, rot_op, entropy)?;
            }
            Ok(to_remove)
        })
    }

    pub fn seal_blind_envelope_for_recipient(
        &mut self,
        parent_domain: AccessDomainId,
        recipient_user: UserId,
        payload: BlindPayloadV1,
        created_at_ms: u64,
        ttl_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<(BlindEnvelopeV1, [u8; 32]), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (local, recipient_keys) = {
                let kernel = session.kernel()?;
                let local = kernel.caller_subject(caller)?;
                let parent_auth = kernel.authority(parent_domain)?;
                parent_auth.can_read_content(local.user)?;
                parent_auth.can_read_content(recipient_user)?;
                let identity = kernel.identity(recipient_user)?;
                let devices = identity.active_devices()?;
                if devices.is_empty() {
                    return Err(RuleError::NotAuthorized.into());
                }
                let keys: Vec<[u8; 32]> = devices
                    .into_iter()
                    .map(|dev| dev.registration().receiving_public_key)
                    .collect();
                (local, keys)
            };
            let signer = session.local_device_key(local)?;
            let envelope = seal_blind_envelope(
                parent_domain,
                local.user,
                &signer,
                recipient_user,
                &recipient_keys,
                payload,
                created_at_ms,
                ttl_ms,
                entropy,
            )?;
            let routing_key = blind_envelope_routing_key(parent_domain, recipient_user);
            Ok((envelope, routing_key))
        })
    }

    pub fn seal_group_blind_envelope_for_conversation(
        &mut self,
        parent_domain: AccessDomainId,
        conversation_domain: AccessDomainId,
        payload: BlindPayloadV1,
        created_at_ms: u64,
        ttl_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<(BlindEnvelopeV1, [u8; 32]), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (local, _, bucket_key, key_epoch) = resolve_outbound_conversation_bucket_key(
                session,
                caller,
                Some(parent_domain),
                conversation_domain,
            )?;
            let signer = session.local_device_key(local)?;
            let envelope = seal_group_blind_envelope(
                parent_domain,
                conversation_domain,
                local.user,
                &signer,
                &bucket_key,
                key_epoch,
                payload,
                created_at_ms,
                ttl_ms,
                entropy,
            )?;
            let BlindEnvelopeAccessV1::Bucket { bucket_tag, .. } = envelope.access else {
                return Err(ProductError::InvalidInput);
            };
            let routing_key = blind_bucket_routing_key(parent_domain, bucket_tag);
            Ok((envelope, routing_key))
        })
    }

    pub fn try_open_blind_envelope_key_slots(
        &mut self,
        envelope_id: BlindEnvelopeId,
        parent_domain: AccessDomainId,
        expires_at_ms: u64,
        key_slots: &[SealedEnvelopeKeySlotV1],
    ) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let receiving_key = session.local_receiving_key(caller)?;
            Ok(try_open_envelope_key_slots(
                &receiving_key,
                envelope_id,
                parent_domain,
                expires_at_ms,
                key_slots,
            )
            .is_some())
        })
    }

    pub fn open_and_verify_blind_envelope(
        &mut self,
        envelope: &BlindEnvelopeV1,
    ) -> Result<Option<VerifiedBlindEnvelope>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (inner, conv_link) = match &envelope.access {
                BlindEnvelopeAccessV1::KeySlots(_) => {
                    let receiving_key = session.local_receiving_key(caller)?;
                    let opened = match open_blind_envelope(&receiving_key, envelope) {
                        Ok(inner) => inner,
                        Err(protocol_crypto::CryptoError::EnvelopeMismatch) => return Ok(None),
                        Err(err) => return Err(err.into()),
                    };
                    (opened, None)
                }
                BlindEnvelopeAccessV1::Bucket {
                    bucket_tag,
                    key_epoch,
                } => {
                    let local = session.kernel()?.caller_subject(caller)?;
                    let links = load_conversation_links_for_user(session, local.user)?;
                    let window = envelope.created_at_ms / BLIND_BUCKET_ROTATION_WINDOW_MS;
                    let mut matched = None;
                    for link in links {
                        if link.parent_domain != envelope.parent_domain {
                            continue;
                        }
                        for (bucket_key, epoch) in
                            resolve_conversation_bucket_keys(session, caller, &link)
                        {
                            if epoch == *key_epoch
                                && derive_blind_bucket_tag(
                                    envelope.parent_domain,
                                    link.conversation_domain,
                                    &bucket_key,
                                    epoch,
                                    window,
                                ) == *bucket_tag
                            {
                                matched = Some((link, bucket_key, epoch));
                                break;
                            }
                        }
                        if matched.is_some() {
                            break;
                        }
                    }
                    let Some((link, bucket_key, epoch)) = matched else {
                        return Ok(None);
                    };
                    let opened = match open_group_blind_envelope(
                        link.conversation_domain,
                        &bucket_key,
                        epoch,
                        envelope,
                    ) {
                        Ok(inner) => inner,
                        Err(protocol_crypto::CryptoError::EnvelopeMismatch) => return Ok(None),
                        Err(err) => return Err(err.into()),
                    };
                    (opened, Some(link))
                }
            };

            let kernel = session.kernel()?;
            let local = kernel.caller_subject(caller)?;
            let scope = match (inner.body.audience, conv_link) {
                (BlindAudienceV1::User(target_user), None) => {
                    if target_user != local.user {
                        return Err(RuleError::NotAuthorized.into());
                    }
                    VerifiedBlindScope::User(target_user)
                }
                (BlindAudienceV1::Domain(conv_domain), Some(link)) => {
                    if conv_domain != link.conversation_domain {
                        return Err(RuleError::NotAuthorized.into());
                    }
                    if let Ok(conv_auth) = kernel.authority(conv_domain) {
                        conv_auth.can_read_content(local.user)?;
                        conv_auth.can_read_content(inner.body.sender_user)?;
                    } else if link.kind == ConversationKind::Dm
                        && inner.body.sender_user != link.inviter.user
                        && Some(inner.body.sender_user) != link.dm_peer
                    {
                        return Err(RuleError::NotAuthorized.into());
                    }
                    VerifiedBlindScope::Conversation {
                        conversation_domain: conv_domain,
                    }
                }
                _ => return Err(RuleError::NotAuthorized.into()),
            };

            let parent_auth = kernel.authority(inner.body.parent_domain)?;
            parent_auth.can_read(local.user)?;
            parent_auth.can_read(inner.body.sender_user)?;
            let sender_identity = kernel.identity(inner.body.sender_user)?;
            let active_sender = sender_identity
                .active_devices()?
                .into_iter()
                .any(|dev| dev.registration().subject.device == inner.body.sender_device);
            if !active_sender {
                return Err(RuleError::NotAuthorized.into());
            }
            Ok(Some(VerifiedBlindEnvelope { inner, scope }))
        })
    }

    pub fn record_conversation_receipt(
        &mut self,
        conversation_domain: AccessDomainId,
        peer_user: UserId,
        kind: ConversationReceiptKindV1,
        up_to_message_id: &str,
        up_to_created_at_ms: u64,
        entropy: &mut impl EntropySource,
    ) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            record_conversation_receipt_for_user(
                session,
                local.user,
                conversation_domain,
                peer_user,
                kind,
                (up_to_message_id, up_to_created_at_ms),
                entropy,
            )
        })
    }

    pub fn list_conversation_receipts(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<LocalConversationReceiptStateV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(load_conversation_receipts_for_user(
                session,
                local.user,
                conversation_domain,
            )?)
        })
    }

    pub fn upsert_blind_outbox_entry(
        &mut self,
        entry: LocalBlindOutboxEntryV1,
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            upsert_blind_outbox_entry_for_user(session, local.user, entry, entropy)
        })
    }

    pub fn remove_blind_outbox_entry(
        &mut self,
        entry_id: &str,
        entropy: &mut impl EntropySource,
    ) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            remove_blind_outbox_entry_for_user(session, local.user, entry_id, entropy)
        })
    }

    pub fn list_blind_outbox_entries(
        &mut self,
    ) -> Result<Vec<LocalBlindOutboxEntryV1>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(list_blind_outbox_entries_for_user(session, local.user)?)
        })
    }

    pub fn has_blind_outbox_entry(&mut self, entry_id: &str) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(has_blind_outbox_entry_for_user(
                session, local.user, entry_id,
            )?)
        })
    }

    pub fn has_pending_blind_invite(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(has_pending_blind_invite_for_conversation_for_user(
                session,
                local.user,
                conversation_domain,
            )?)
        })
    }

    pub fn upsert_blind_outbox_entries(
        &mut self,
        entries: Vec<LocalBlindOutboxEntryV1>,
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            upsert_blind_outbox_entries_for_user(session, local.user, entries, entropy)
        })
    }

    pub fn blind_invite_delivery_details(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<(Option<LocalInviteDeliveryStateV1>, BTreeSet<UserId>), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(blind_invite_delivery_details_for_user(
                session,
                local.user,
                conversation_domain,
            )?)
        })
    }

    pub fn blind_invite_delivery_status(
        &mut self,
        conversation_domain: AccessDomainId,
    ) -> Result<Option<LocalInviteDeliveryStateV1>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(blind_invite_delivery_status_for_user(
                session,
                local.user,
                conversation_domain,
            )?)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "atomic invite completion updates outbox batch, sticky status, and custody-only recipients"
    )]
    pub fn complete_blind_outbox_invite_batch(
        &mut self,
        entry_id: &str,
        conversation_domain: AccessDomainId,
        remaining_entry: Option<LocalBlindOutboxEntryV1>,
        batch_status: LocalInviteDeliveryStateV1,
        direct_recipients: &[UserId],
        custody_recipients: &[UserId],
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            complete_blind_outbox_invite_batch_for_user(
                session,
                local.user,
                entry_id,
                conversation_domain,
                remaining_entry,
                batch_status,
                direct_recipients,
                custody_recipients,
                entropy,
            )
        })
    }

    pub fn load_blind_depot_cursor_state(
        &mut self,
    ) -> Result<BlindDepotCursorStateV1, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            Ok(load_blind_depot_cursor_state_for_user(session, local.user)?)
        })
    }

    pub fn save_blind_depot_cursor_state(
        &mut self,
        state: &BlindDepotCursorStateV1,
        entropy: &mut impl EntropySource,
    ) -> Result<(), ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let local = session.kernel()?.caller_subject(caller)?;
            save_blind_depot_cursor_state_for_user(session, local.user, state, entropy)
        })
    }
}
