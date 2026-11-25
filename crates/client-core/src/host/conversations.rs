use std::collections::{BTreeMap, BTreeSet};

use peer_runtime::{
    BlindPublishResult, FileImportOrigin, LocalConversationLinkV1, LocalConversationReceiptStateV1,
    LocalReceiptWatermarkV1, RuntimeHandle,
};
use peer_workflows::LocalInviteDeliveryStateV1;
use peer_workflows::product::DirectoryListing;
use protocol_types::conversation::{ConversationKind, ConversationReceiptKindV1};
use protocol_types::local::LocalRecordPurpose;
use protocol_types::{
    AccessDomainId, EntryName, FactId, FileImportId, FileVersionId, LogEventRoot, ObjectId,
    OperationId, ResourceId, ResourceKind, ResourceRef, ResourceWritePolicy, SpaceId, StorageEpoch,
    UserId,
};
use replica_kernel::Subject;
use serde::{Deserialize, Serialize};

use super::helpers::{collect_endpoint_addrs, map_vfs_error, now_epoch_ms, parse_hex_32, rand_32};
use super::state::{
    HostObjects, HostRepo, NodeDirectory, flush_if_web_for_handle, get_node_streaming, get_node_vfs,
};
use super::streaming::{
    AttachmentUploadSession, STREAMING_CHUNK_BYTES_HINT, STREAMING_MAX_CHUNK_BYTES,
    STREAMING_SESSION_IDLE_TIMEOUT_MS,
};
use crate::error::{ClientError, ClientErrorCode, is_missing_object};
use crate::model::{
    ConversationAttachmentRef, ConversationDeliveryStatusDto, ConversationKindDto,
    ConversationMessage, ConversationSummary, CreatePrivateConversationResult,
    SendConversationMessageResult,
};

const CHAT_ROOT_DIR: &str = ".chat";
const CHAT_CHANNELS_DIR: &str = "channels";
const DEFAULT_CHANNEL_ID: &str = "general";
const DEFAULT_CHANNEL_TITLE: &str = "#general";
const CHANNEL_META_FILE: &str = "meta.json";
const CONVERSATION_SCHEMA_VERSION: u64 = 1;
const MAX_CONVERSATION_MESSAGE_BYTES: usize = 64 * 1024;
const DEFAULT_LIST_MESSAGES_LIMIT: u32 = 50;
const MAX_LIST_MESSAGES_LIMIT: u32 = 200;
const MAX_LIST_MESSAGES_LIMIT_USIZE: usize = 200;
const MAX_ATTACHMENTS_PER_MESSAGE: usize = 32;
const MAX_CAPSULE_DIR_FACTS: usize = 128;
const CONV_DELIVERY_STATUS_KEY_PREFIX: &[u8] = b"conv_msg_delivery_v1:";

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ChannelMetaJsonV1 {
    schema_version: u64,
    channel_id: String,
    title: String,
    created_at_ms: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct MessageAttachmentJsonV1 {
    name: String,
    resource_hex: String,
    size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ConversationMessageJsonV1 {
    schema_version: u64,
    client_message_id: String,
    body: String,
    sent_at_ms: u64,
    #[serde(default)]
    attachments: Vec<MessageAttachmentJsonV1>,
}

#[derive(Clone, Debug)]
pub(super) struct UploadedAttachmentInput {
    pub(super) resource_hex: String,
    pub(super) name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AttachmentUploadSessionResult {
    pub(super) upload_id: String,
    pub(super) max_chunk_bytes: u64,
    pub(super) chunk_bytes_hint: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AttachmentUploadChunkResult {
    pub(super) upload_id: String,
    pub(super) received_bytes: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct AttachmentRangeMeta {
    pub(super) offset: u64,
    pub(super) total_size: u64,
    pub(super) eof: bool,
}

pub(super) struct AttachmentRangeResult {
    pub(super) meta: AttachmentRangeMeta,
    pub(super) data: Vec<u8>,
}

enum ConversationTarget {
    SpaceChannel { channel_id: String },
    Private { conversation_domain: AccessDomainId },
}

fn parse_conversation_id(raw: &str) -> Result<ConversationTarget, ClientError> {
    let trimmed = raw.trim();
    if let Some(channel_id) = trimmed.strip_prefix("channel:") {
        let sanitized = sanitize_id_token(channel_id, "channel_id")?;
        return Ok(ConversationTarget::SpaceChannel {
            channel_id: sanitized,
        });
    }
    if let Some(domain_hex) = trimmed.strip_prefix("priv:") {
        let bytes = parse_hex_32(domain_hex, "conversation_domain")?;
        return Ok(ConversationTarget::Private {
            conversation_domain: AccessDomainId::from_bytes(bytes),
        });
    }
    Err(ClientError::invalid_input("invalid conversation_id"))
}

fn sanitize_id_token(raw: &str, label: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(ClientError::invalid_input(format!(
            "{label} must be 1..=64 ASCII characters"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ClientError::invalid_input(format!(
            "{label} contains unsupported characters"
        )));
    }
    Ok(trimmed.to_owned())
}

fn sanitize_attachment_name(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 120 {
        return Err(ClientError::invalid_input(
            "attachment name must be 1..=120 characters",
        ));
    }
    let clean: String = trimmed
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if clean == "." || clean == ".." {
        return Err(ClientError::invalid_input("invalid attachment name"));
    }
    Ok(clean)
}

fn make_attachment_entry_name(
    target: ResourceRef,
    clean_name: &str,
) -> Result<EntryName, ClientError> {
    let res_hex = hex::encode(target.resource.as_bytes());
    let prefix = res_hex.get(..8).unwrap_or("att00000");
    let raw = format!("{prefix}__{clean_name}");
    EntryName::new(&raw)
        .map_err(|_| ClientError::invalid_input("invalid attachment directory entry name"))
}

fn recover_attachment_display_name(raw_entry_name: &str, resource_hex: &str) -> String {
    if let Some(prefix) = resource_hex.get(..8)
        && let Some(stripped) = raw_entry_name.strip_prefix(&format!("{prefix}__"))
        && !stripped.is_empty()
    {
        return stripped.to_owned();
    }
    raw_entry_name.to_owned()
}

fn find_child_entry(
    listing: &DirectoryListing,
    name: &str,
    kind: ResourceKind,
) -> Option<ResourceRef> {
    listing
        .entries
        .iter()
        .find(|entry| {
            !entry.is_removed()
                && entry.kind == Some(kind)
                && entry.names.iter().any(|n| n.name.as_str() == name)
        })
        .map(|entry| entry.target)
}

fn find_any_entry(listing: &DirectoryListing, name: &str) -> Option<ResourceRef> {
    listing
        .entries
        .iter()
        .find(|entry| !entry.is_removed() && entry.names.iter().any(|n| n.name.as_str() == name))
        .map(|entry| entry.target)
}

async fn ensure_mounted_dir(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: &str,
    write_policy: ResourceWritePolicy,
) -> Result<ResourceRef, ClientError> {
    let entry_name = EntryName::new(name)
        .map_err(|_| ClientError::invalid_input(format!("invalid directory name '{name}'")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if let Some(existing) = find_child_entry(&listing, name, ResourceKind::Directory) {
        return Ok(existing);
    }

    let child = ResourceRef {
        domain: parent.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let res = handle.create_mounted_directory_with_policy(
        OperationId::from_bytes(rand_32()?),
        OperationId::from_bytes(rand_32()?),
        parent,
        entry_name,
        child,
        Some(write_policy),
    );
    match res {
        Ok(_) => Ok(child),
        Err(err) => {
            // If another peer concurrently initialized the same directory, return it.
            let updated = handle
                .list_directory_committed(parent)
                .await
                .map_err(|e| ClientError::from_runtime("re-list directory", &e))?;
            if let Some(existing) = find_child_entry(&updated, name, ResourceKind::Directory) {
                return Ok(existing);
            }
            Err(ClientError::from_runtime(
                "create conversation directory",
                &err,
            ))
        }
    }
}

async fn ensure_mounted_append_log(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: &str,
    write_policy: ResourceWritePolicy,
) -> Result<ResourceRef, ClientError> {
    let entry_name = EntryName::new(name)
        .map_err(|_| ClientError::invalid_input(format!("invalid log name '{name}'")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if let Some(existing) = find_child_entry(&listing, name, ResourceKind::AppendLog) {
        return Ok(existing);
    }

    let log_id = ResourceId::from_bytes(rand_32()?);
    let log_ref = ResourceRef {
        domain: parent.domain,
        resource: log_id,
    };
    let res = handle.create_mounted_append_log(
        OperationId::from_bytes(rand_32()?),
        parent,
        entry_name,
        log_id,
        write_policy,
    );
    match res {
        Ok(_) => Ok(log_ref),
        Err(err) => {
            // If another peer concurrently initialized the same append log, return it.
            let updated = handle
                .list_directory_committed(parent)
                .await
                .map_err(|e| ClientError::from_runtime("re-list directory", &e))?;
            if let Some(existing) = find_child_entry(&updated, name, ResourceKind::AppendLog) {
                return Ok(existing);
            }
            Err(ClientError::from_runtime(
                "create conversation append log",
                &err,
            ))
        }
    }
}

async fn create_mounted_file_if_absent(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    parent: ResourceRef,
    name: &str,
    write_policy: ResourceWritePolicy,
    bytes: &[u8],
) -> Result<(ResourceRef, bool), ClientError> {
    let entry_name = EntryName::new(name)
        .map_err(|_| ClientError::invalid_input(format!("invalid file name '{name}'")))?;
    let listing = handle
        .list_directory_committed(parent)
        .await
        .map_err(|e| ClientError::from_runtime("list directory", &e))?;
    if let Some(existing) = find_child_entry(&listing, name, ResourceKind::File) {
        return Ok((existing, false));
    }

    let target = ResourceRef {
        domain: parent.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let res = handle.create_mounted_file_with_policy(
        FileImportId::from_bytes(rand_32()?),
        OperationId::from_bytes(rand_32()?),
        parent,
        entry_name,
        target,
        Some(write_policy),
        bytes,
    );
    match res {
        Ok(_) => Ok((target, true)),
        Err(err) => {
            let updated = handle
                .list_directory_committed(parent)
                .await
                .map_err(|e| ClientError::from_runtime("re-list directory", &e))?;
            if let Some(existing) = find_child_entry(&updated, name, ResourceKind::File) {
                return Ok((existing, false));
            }
            Err(ClientError::from_runtime("create conversation file", &err))
        }
    }
}

async fn resolve_optional_chat_subdir(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    subdir: &str,
) -> Result<Option<ResourceRef>, ClientError> {
    let root_listing = handle
        .list_directory_committed(space.root_ref())
        .await
        .map_err(|e| ClientError::from_runtime("list space root", &e))?;
    let Some(chat_dir) = find_child_entry(&root_listing, CHAT_ROOT_DIR, ResourceKind::Directory)
    else {
        return Ok(None);
    };
    let chat_listing = handle
        .list_directory_committed(chat_dir)
        .await
        .map_err(|e| ClientError::from_runtime("list .chat", &e))?;
    Ok(find_child_entry(
        &chat_listing,
        subdir,
        ResourceKind::Directory,
    ))
}

async fn ensure_chat_subdir(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    subdir: &str,
) -> Result<ResourceRef, ClientError> {
    let chat_dir = ensure_mounted_dir(
        handle,
        space.root_ref(),
        CHAT_ROOT_DIR,
        ResourceWritePolicy::DomainEditors,
    )
    .await?;
    ensure_mounted_dir(handle, chat_dir, subdir, ResourceWritePolicy::DomainEditors).await
}

async fn ensure_channel_resources(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    channels_dir: ResourceRef,
    channel_id: &str,
    title: &str,
    created_at_ms: u64,
) -> Result<(ResourceRef, ResourceRef, ResourceRef), ClientError> {
    let chan_dir = ensure_mounted_dir(
        handle,
        channels_dir,
        channel_id,
        ResourceWritePolicy::DomainEditors,
    )
    .await?;
    let messages_log = ensure_mounted_append_log(
        handle,
        chan_dir,
        "messages",
        ResourceWritePolicy::DomainEditors,
    )
    .await?;
    let attachments_dir = ensure_mounted_dir(
        handle,
        chan_dir,
        "attachments",
        ResourceWritePolicy::DomainEditors,
    )
    .await?;
    let meta = ChannelMetaJsonV1 {
        schema_version: CONVERSATION_SCHEMA_VERSION,
        channel_id: channel_id.to_owned(),
        title: title.to_owned(),
        created_at_ms,
    };
    let meta_bytes = serde_json::to_vec(&meta)
        .map_err(|e| ClientError::internal(format!("serialize channel meta: {e}")))?;
    create_mounted_file_if_absent(
        handle,
        chan_dir,
        CHANNEL_META_FILE,
        ResourceWritePolicy::AuthorOnly,
        &meta_bytes,
    )
    .await?;
    Ok((chan_dir, messages_log, attachments_dir))
}

async fn resolve_channel_resources(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    channel_id: &str,
) -> Result<(ResourceRef, ResourceRef), ClientError> {
    let Some(channels_dir) = resolve_optional_chat_subdir(handle, space, CHAT_CHANNELS_DIR).await?
    else {
        return Err(ClientError::not_found("channel not found"));
    };
    let channels_listing = handle
        .list_directory_committed(channels_dir)
        .await
        .map_err(|e| ClientError::from_runtime("list channels", &e))?;
    let Some(chan_dir) = find_child_entry(&channels_listing, channel_id, ResourceKind::Directory)
    else {
        return Err(ClientError::not_found(format!(
            "channel '{channel_id}' not found"
        )));
    };
    let chan_listing = handle
        .list_directory_committed(chan_dir)
        .await
        .map_err(|e| ClientError::from_runtime("list channel", &e))?;
    let messages_log = find_child_entry(&chan_listing, "messages", ResourceKind::AppendLog)
        .ok_or_else(|| ClientError::not_found("channel messages log missing"))?;
    let attachments_dir =
        find_child_entry(&chan_listing, "attachments", ResourceKind::Directory)
            .ok_or_else(|| ClientError::not_found("channel attachments directory missing"))?;
    Ok((messages_log, attachments_dir))
}

async fn resolve_private_link_for_space(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    conversation_domain: AccessDomainId,
) -> Result<LocalConversationLinkV1, ClientError> {
    let link = handle
        .conversation_link_committed(conversation_domain)
        .await
        .map_err(|e| ClientError::from_runtime("lookup conversation link", &e))?
        .ok_or_else(|| ClientError::not_found("private conversation not found"))?;
    if link.parent_space != space {
        return Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "conversation does not belong to current Space",
        ));
    }
    Ok(link)
}

async fn ensure_private_write_access(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    conversation_domain: AccessDomainId,
) -> Result<LocalConversationLinkV1, ClientError> {
    let link = resolve_private_link_for_space(handle, space, conversation_domain).await?;
    match handle
        .check_conversation_parent_access_committed(conversation_domain)
        .await
        .map_err(|e| ClientError::from_runtime("check conversation parent access", &e))?
    {
        peer_runtime::ConversationParentAccess::Allowed => Ok(link),
        peer_runtime::ConversationParentAccess::LocalRemovedFromParent => Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "you are no longer an active member of this Space",
        )),
        peer_runtime::ConversationParentAccess::ParticipantsRemovedFromParent { .. } => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort revocation before returning permission denied"
            )]
            let _ = handle
                .revoke_removed_parent_members_committed(conversation_domain)
                .await;
            Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "a participant was removed from this Space; private sends are blocked",
            ))
        }
    }
}

async fn resolve_conversation_resources_for_read(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    target: ConversationTarget,
) -> Result<(ResourceRef, ResourceRef, Option<LocalConversationLinkV1>), ClientError> {
    match target {
        ConversationTarget::SpaceChannel { channel_id } => {
            let (messages_log, attachments_dir) =
                resolve_channel_resources(handle, space, &channel_id).await?;
            Ok((messages_log, attachments_dir, None))
        }
        ConversationTarget::Private {
            conversation_domain,
        } => {
            let link = resolve_private_link_for_space(handle, space, conversation_domain).await?;
            let messages_log = ResourceRef {
                domain: link.conversation_domain,
                resource: link.messages_log,
            };
            let attachments_dir = ResourceRef {
                domain: link.conversation_domain,
                resource: link.attachments_directory,
            };
            Ok((messages_log, attachments_dir, Some(link)))
        }
    }
}

async fn resolve_conversation_resources_for_write(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
    target: ConversationTarget,
) -> Result<(ResourceRef, ResourceRef, Option<LocalConversationLinkV1>), ClientError> {
    match target {
        ConversationTarget::SpaceChannel { channel_id } => {
            let (messages_log, attachments_dir) =
                resolve_channel_resources(handle, space, &channel_id).await?;
            Ok((messages_log, attachments_dir, None))
        }
        ConversationTarget::Private {
            conversation_domain,
        } => {
            let link = ensure_private_write_access(handle, space, conversation_domain).await?;
            let messages_log = ResourceRef {
                domain: link.conversation_domain,
                resource: link.messages_log,
            };
            let attachments_dir = ResourceRef {
                domain: link.conversation_domain,
                resource: link.attachments_directory,
            };
            Ok((messages_log, attachments_dir, Some(link)))
        }
    }
}

fn delivery_status_rank(status: ConversationDeliveryStatusDto) -> u8 {
    match status {
        ConversationDeliveryStatusDto::Pending => 0,
        ConversationDeliveryStatusDto::CustodianStored => 1,
        ConversationDeliveryStatusDto::Delivered => 2,
    }
}

fn max_delivery_status(
    a: ConversationDeliveryStatusDto,
    b: ConversationDeliveryStatusDto,
) -> ConversationDeliveryStatusDto {
    if delivery_status_rank(a) >= delivery_status_rank(b) {
        a
    } else {
        b
    }
}

fn derive_publish_delivery_status(
    publish_res: &BlindPublishResult,
    has_pending: bool,
) -> ConversationDeliveryStatusDto {
    if has_pending {
        ConversationDeliveryStatusDto::Pending
    } else if publish_res.delivered_direct > 0 && publish_res.stored_custodians == 0 {
        ConversationDeliveryStatusDto::Delivered
    } else if publish_res.stored_custodians > 0 {
        ConversationDeliveryStatusDto::CustodianStored
    } else {
        ConversationDeliveryStatusDto::Pending
    }
}

fn delivery_status_record_key(conversation_domain: AccessDomainId) -> Vec<u8> {
    let mut key = Vec::with_capacity(CONV_DELIVERY_STATUS_KEY_PREFIX.len() + 32);
    key.extend_from_slice(CONV_DELIVERY_STATUS_KEY_PREFIX);
    key.extend_from_slice(conversation_domain.as_bytes());
    key
}

async fn load_private_delivery_statuses(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    conversation_domain: AccessDomainId,
) -> BTreeMap<String, ConversationDeliveryStatusDto> {
    let key = delivery_status_record_key(conversation_domain);
    let Ok(Some(bytes)) = handle
        .get_local_app_record_committed(LocalRecordPurpose::AppVarEntry, &key)
        .await
    else {
        return BTreeMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

async fn record_private_delivery_status(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    conversation_domain: AccessDomainId,
    message_id: &str,
    status: ConversationDeliveryStatusDto,
) {
    let mut map = load_private_delivery_statuses(handle, conversation_domain).await;
    let next = map
        .get(message_id)
        .copied()
        .map_or(status, |prev| max_delivery_status(prev, status));
    if map.get(message_id).copied() == Some(next) {
        return;
    }
    map.insert(message_id.to_owned(), next);
    if let Ok(encoded) = serde_json::to_vec(&map) {
        let key = delivery_status_record_key(conversation_domain);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cache of monotonic private message delivery status"
        )]
        let _ = handle.put_local_app_record(LocalRecordPurpose::AppVarEntry, &key, &encoded);
    }
}

fn peer_has_delivered_receipt(
    receipts: &LocalConversationReceiptStateV1,
    local_user: UserId,
    message_id: &str,
    sent_at_ms: u64,
) -> bool {
    receipts
        .delivered
        .iter()
        .chain(receipts.read.iter())
        .any(|(user, mark)| {
            *user != local_user
                && (mark.up_to_created_at_ms, mark.up_to_message_id.as_str())
                    >= (sent_at_ms, message_id)
        })
}

fn compute_private_message_status(
    author_user: UserId,
    local_user: UserId,
    message_id: &str,
    sent_at_ms: u64,
    stored_statuses: &BTreeMap<String, ConversationDeliveryStatusDto>,
    receipts: &LocalConversationReceiptStateV1,
) -> ConversationDeliveryStatusDto {
    if author_user != local_user {
        return ConversationDeliveryStatusDto::Delivered;
    }
    let stored = stored_statuses
        .get(message_id)
        .copied()
        .unwrap_or(ConversationDeliveryStatusDto::Pending);
    if peer_has_delivered_receipt(receipts, local_user, message_id, sent_at_ms) {
        max_delivery_status(stored, ConversationDeliveryStatusDto::Delivered)
    } else {
        stored
    }
}

fn collect_attachments_dir_facts(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    attachments_dir: ResourceRef,
    target_resources: &BTreeSet<ResourceId>,
) -> Vec<FactId> {
    if target_resources.is_empty() {
        return Vec::new();
    }
    handle
        .with_host(|host, _| {
            let collected = host.with_session_and_objects(|session, _, caller| {
                let proofs = session.cached_resource_seal_proofs(attachments_dir)?;
                let kernel = session.kernel()?;
                let read = kernel.open_read(
                    caller,
                    attachments_dir.domain,
                    attachments_dir.resource,
                    &proofs,
                )?;
                let (view, tips) = kernel.directory_snapshot(&read)?;
                let mut seeds = Vec::new();
                for entry in view.entries() {
                    if !entry.is_removed() && target_resources.contains(&entry.target().resource) {
                        seeds.push(entry.creation());
                        seeds.extend(entry.versions().keys().copied());
                    }
                }
                if seeds.is_empty() {
                    seeds.extend(tips.as_slice().iter().copied());
                }
                let mut visited = BTreeSet::new();
                let mut ordered = Vec::new();
                let mut stack: Vec<(FactId, bool)> =
                    seeds.into_iter().rev().map(|id| (id, false)).collect();
                while let Some((id, expanded)) = stack.pop() {
                    if expanded {
                        ordered.push(id);
                        continue;
                    }
                    if !visited.insert(id) {
                        continue;
                    }
                    let fact = kernel.read_fact(&read, id)?;
                    stack.push((id, true));
                    for &parent in fact.body().parents.as_slice().iter().rev() {
                        if !visited.contains(&parent) {
                            stack.push((parent, false));
                        }
                    }
                }
                if ordered.len() > MAX_CAPSULE_DIR_FACTS {
                    ordered.truncate(MAX_CAPSULE_DIR_FACTS);
                }
                Ok(ordered)
            });
            Ok(collected.unwrap_or_default())
        })
        .unwrap_or_default()
}

fn decode_log_message(
    fact_id: FactId,
    author: Subject,
    bytes: &[u8],
    delivery_status: ConversationDeliveryStatusDto,
) -> Option<ConversationMessage> {
    if bytes.len() > MAX_CONVERSATION_MESSAGE_BYTES {
        return None;
    }
    let parsed = serde_json::from_slice::<ConversationMessageJsonV1>(bytes).ok()?;
    if parsed.schema_version != CONVERSATION_SCHEMA_VERSION {
        return None;
    }
    let msg_id = parsed.client_message_id.trim();
    if msg_id.is_empty() {
        return None;
    }
    Some(ConversationMessage {
        message_id: msg_id.to_owned(),
        resource_hex: hex::encode(fact_id.object_id().as_bytes()),
        author_user_hex: hex::encode(author.user.as_bytes()),
        author_device_hex: hex::encode(author.device.as_bytes()),
        body: parsed.body,
        sent_at_ms: parsed.sent_at_ms,
        attachments: parsed
            .attachments
            .into_iter()
            .map(|a| ConversationAttachmentRef {
                name: a.name,
                resource_hex: a.resource_hex,
                size: a.size,
            })
            .collect(),
        delivery_status,
    })
}

async fn find_existing_log_segment_by_message_id(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    messages_log: ResourceRef,
    msg_id: &str,
) -> Result<Option<(peer_runtime::LogSegmentSummary, ConversationMessageJsonV1)>, ClientError> {
    let segments = match handle.list_log_segments_committed(messages_log).await {
        Ok(segs) => segs,
        Err(err) if is_missing_object(&err) => return Ok(None),
        Err(err) => return Err(ClientError::from_runtime("list log segments", &err)),
    };
    for seg in segments {
        let bytes = match handle
            .read_log_segment_bytes_committed(messages_log, seg.fact_id)
            .await
        {
            Ok(b) => b,
            Err(err) if is_missing_object(&err) => continue,
            Err(err) => return Err(ClientError::from_runtime("read log segment", &err)),
        };
        if bytes.len() > MAX_CONVERSATION_MESSAGE_BYTES {
            continue;
        }
        let Ok(parsed) = serde_json::from_slice::<ConversationMessageJsonV1>(&bytes) else {
            continue;
        };
        if parsed.schema_version == CONVERSATION_SCHEMA_VERSION
            && parsed.client_message_id.trim() == msg_id
        {
            return Ok(Some((seg, parsed)));
        }
    }
    Ok(None)
}

async fn summarize_private_link(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    link: LocalConversationLinkV1,
) -> Result<ConversationSummary, ClientError> {
    let access = handle
        .check_conversation_parent_access_committed(link.conversation_domain)
        .await
        .map_err(|e| ClientError::from_runtime("check conversation parent access", &e))?;
    let (parent_access_blocked, removed_participant_hexes) = match access {
        peer_runtime::ConversationParentAccess::Allowed => (false, Vec::new()),
        peer_runtime::ConversationParentAccess::LocalRemovedFromParent => (true, Vec::new()),
        peer_runtime::ConversationParentAccess::ParticipantsRemovedFromParent { removed } => (
            true,
            removed
                .into_iter()
                .map(|u| hex::encode(u.as_bytes()))
                .collect(),
        ),
    };
    let kind = match link.kind {
        ConversationKind::Dm => ConversationKindDto::Dm,
        ConversationKind::PrivateGroup => ConversationKindDto::PrivateGroup,
    };
    let domain_hex = hex::encode(link.conversation_domain.as_bytes());
    let title = link.title.unwrap_or_else(|| match link.kind {
        ConversationKind::Dm => "Direct Message".to_owned(),
        ConversationKind::PrivateGroup => "Private Group".to_owned(),
    });
    let members = handle
        .conversation_members_committed(link.conversation_domain)
        .await
        .map_err(|e| ClientError::from_runtime("conversation members", &e))?;
    let local_user = local_subject_for_handle(handle).await.ok().map(|s| s.user);
    let invite_delivery_status = match handle
        .blind_invite_delivery_details_committed(link.conversation_domain)
        .await
    {
        Err(_) => ConversationDeliveryStatusDto::Pending,
        Ok((Some(LocalInviteDeliveryStateV1::Pending), _)) => {
            ConversationDeliveryStatusDto::Pending
        }
        Ok((Some(LocalInviteDeliveryStateV1::CustodianStored), custody_only_users)) => {
            // Upgrade CustodianStored -> Delivered ONLY when EVERY outstanding custody-only
            // recipient (or every non-local member if the set is unpopulated) has confirmed
            // arrival via a receipt watermark or peer-authored AppendLog segment.
            let required_users: BTreeSet<UserId> = if !custody_only_users.is_empty() {
                custody_only_users
                    .into_iter()
                    .filter(|u| Some(*u) != local_user)
                    .collect()
            } else {
                members
                    .iter()
                    .copied()
                    .filter(|u| Some(*u) != local_user)
                    .collect()
            };
            let all_confirmed = if required_users.is_empty() {
                false
            } else {
                let mut confirmed_users = BTreeSet::new();
                if let Ok(r) = handle
                    .list_conversation_receipts_committed(link.conversation_domain)
                    .await
                {
                    confirmed_users.extend(r.delivered.keys().copied());
                    confirmed_users.extend(r.read.keys().copied());
                }
                let messages_log = ResourceRef {
                    domain: link.conversation_domain,
                    resource: link.messages_log,
                };
                if let Ok(segs) = handle.list_log_segments_committed(messages_log).await {
                    confirmed_users.extend(segs.into_iter().map(|seg| seg.author.user));
                }
                required_users.iter().all(|u| confirmed_users.contains(u))
            };
            if all_confirmed {
                ConversationDeliveryStatusDto::Delivered
            } else {
                ConversationDeliveryStatusDto::CustodianStored
            }
        }
        Ok((Some(LocalInviteDeliveryStateV1::Delivered) | None, _)) => {
            ConversationDeliveryStatusDto::Delivered
        }
    };
    Ok(ConversationSummary {
        conversation_id: format!("priv:{domain_hex}"),
        kind,
        domain_hex,
        parent_space_hex: hex::encode(link.parent_space.as_bytes()),
        title,
        participant_user_hexes: members
            .into_iter()
            .map(|u| hex::encode(u.as_bytes()))
            .collect(),
        created_at_ms: link.created_at_ms,
        parent_access_blocked,
        removed_participant_hexes,
        invite_delivery_status: Some(invite_delivery_status),
    })
}

async fn ensure_default_general_channel(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    space: SpaceId,
) -> Result<(), ClientError> {
    if let Some(channels_dir) =
        resolve_optional_chat_subdir(handle, space, CHAT_CHANNELS_DIR).await?
    {
        let listing = handle
            .list_directory_committed(channels_dir)
            .await
            .map_err(|e| ClientError::from_runtime("list channels", &e))?;
        if find_any_entry(&listing, DEFAULT_CHANNEL_ID).is_some() {
            return Ok(());
        }
    }
    let local_user = local_subject_for_handle(handle).await?.user;
    let (_, members) = handle
        .domain_members_committed(space.default_domain())
        .await
        .map_err(|e| ClientError::from_runtime("domain members", &e))?;
    if !members.get(&local_user).is_some_and(|role| role.can_edit()) {
        return Ok(());
    }
    let channels_dir = ensure_chat_subdir(handle, space, CHAT_CHANNELS_DIR).await?;
    ensure_channel_resources(
        handle,
        channels_dir,
        DEFAULT_CHANNEL_ID,
        DEFAULT_CHANNEL_TITLE,
        now_epoch_ms(),
    )
    .await?;
    flush_if_web_for_handle(dir, handle).await?;
    Ok(())
}

pub(super) async fn list(node_id: u64, pid: u64) -> Result<Vec<ConversationSummary>, ClientError> {
    let (dir, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("list conversations", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;
    let parent_domain = space.default_domain();
    let parent_space_hex = hex::encode(space.as_bytes());
    let parent_domain_hex = hex::encode(parent_domain.as_bytes());

    #[expect(
        clippy::let_underscore_must_use,
        reason = "trigger background peer sync and blind mailbox pull without blocking list on unreachable peers"
    )]
    let _ = handle.sync_now();
    ensure_default_general_channel(&dir, &handle, space).await?;

    let (_, members) = handle
        .domain_members_committed(parent_domain)
        .await
        .map_err(|e| ClientError::from_runtime("domain members", &e))?;
    let space_member_hexes: Vec<String> =
        members.keys().map(|u| hex::encode(u.as_bytes())).collect();

    let mut out = Vec::new();
    if let Some(channels_dir) =
        resolve_optional_chat_subdir(&handle, space, CHAT_CHANNELS_DIR).await?
    {
        let channels_listing = handle
            .list_directory_committed(channels_dir)
            .await
            .map_err(|e| ClientError::from_runtime("list channels", &e))?;
        for entry in channels_listing.entries {
            if entry.is_removed() || entry.kind != Some(ResourceKind::Directory) {
                continue;
            }
            let Some(first_name) = entry.names.first() else {
                continue;
            };
            let channel_id = first_name.name.as_str().to_owned();
            let mut title = format!("#{channel_id}");
            let mut created_at_ms = 0_u64;
            if let Ok(chan_listing) = handle.list_directory_committed(entry.target).await
                && let Some(meta_ref) =
                    find_child_entry(&chan_listing, CHANNEL_META_FILE, ResourceKind::File)
                && let Ok(read) = handle.read_file_committed(meta_ref).await
                && let Ok(meta) = serde_json::from_slice::<ChannelMetaJsonV1>(&read.bytes)
                && meta.schema_version == CONVERSATION_SCHEMA_VERSION
            {
                if !meta.title.trim().is_empty() {
                    title = meta.title;
                }
                created_at_ms = meta.created_at_ms;
            }
            out.push(ConversationSummary {
                conversation_id: format!("channel:{channel_id}"),
                kind: ConversationKindDto::SpaceChannel,
                domain_hex: parent_domain_hex.clone(),
                parent_space_hex: parent_space_hex.clone(),
                title,
                participant_user_hexes: space_member_hexes.clone(),
                created_at_ms,
                parent_access_blocked: false,
                removed_participant_hexes: Vec::new(),
                invite_delivery_status: None,
            });
        }
    }

    let links = handle
        .list_conversation_links_committed(Some(space))
        .await
        .map_err(|e| ClientError::from_runtime("list conversation links", &e))?;
    for link in links {
        out.push(summarize_private_link(&handle, link).await?);
    }

    flush_if_web_for_handle(&dir, &handle).await?;
    Ok(out)
}

pub(super) async fn create_channel(
    node_id: u64,
    pid: u64,
    title: String,
) -> Result<ConversationSummary, ClientError> {
    let (dir, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("create channel", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;
    let trimmed = title.trim();
    if trimmed.is_empty() || trimmed.len() > 80 {
        return Err(ClientError::invalid_input(
            "channel title must be 1..=80 characters",
        ));
    }

    let slug: String = trimmed
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c
            } else if c == ' ' || c == '-' || c == '_' {
                '-'
            } else {
                '_'
            }
        })
        .collect::<String>()
        .trim_matches('-')
        .to_owned();
    let rand_suffix = hex::encode(&rand_32()?[..4]);
    let channel_id = if slug.is_empty() {
        format!("ch-{rand_suffix}")
    } else {
        let truncated: String = slug.chars().take(48).collect();
        format!("{truncated}-{rand_suffix}")
    };
    let created_at_ms = now_epoch_ms();
    let channels_dir = ensure_chat_subdir(&handle, space, CHAT_CHANNELS_DIR).await?;
    let display_title = if trimmed.starts_with('#') {
        trimmed.to_owned()
    } else {
        format!("#{trimmed}")
    };
    ensure_channel_resources(
        &handle,
        channels_dir,
        &channel_id,
        &display_title,
        created_at_ms,
    )
    .await?;
    flush_if_web_for_handle(&dir, &handle).await?;

    let (_, members) = handle
        .domain_members_committed(space.default_domain())
        .await
        .map_err(|e| ClientError::from_runtime("domain members", &e))?;

    Ok(ConversationSummary {
        conversation_id: format!("channel:{channel_id}"),
        kind: ConversationKindDto::SpaceChannel,
        domain_hex: hex::encode(space.default_domain().as_bytes()),
        parent_space_hex: hex::encode(space.as_bytes()),
        title: display_title,
        participant_user_hexes: members.keys().map(|u| hex::encode(u.as_bytes())).collect(),
        created_at_ms,
        parent_access_blocked: false,
        removed_participant_hexes: Vec::new(),
        invite_delivery_status: None,
    })
}

pub(super) async fn create_private(
    node_id: u64,
    pid: u64,
    kind: ConversationKindDto,
    title: Option<String>,
    participant_user_hexes: Vec<String>,
) -> Result<CreatePrivateConversationResult, ClientError> {
    let (dir, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("create private conversation", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;

    let conv_kind = match kind {
        ConversationKindDto::SpaceChannel => {
            return Err(ClientError::invalid_input(
                "use createChannel for SpaceChannel",
            ));
        }
        ConversationKindDto::Dm => ConversationKind::Dm,
        ConversationKindDto::PrivateGroup => ConversationKind::PrivateGroup,
    };

    let mut other_participants = Vec::with_capacity(participant_user_hexes.len());
    for raw in participant_user_hexes {
        let bytes = parse_hex_32(&raw, "participant user")?;
        other_participants.push(UserId::from_bytes(bytes));
    }

    let clean_title = title.and_then(|t| {
        let s = t.trim().to_owned();
        (!s.is_empty()).then_some(s)
    });

    let addrs = collect_endpoint_addrs(&handle, true).await;
    let entrypoints = if addrs.is_empty() {
        Vec::new()
    } else {
        vec![(handle.endpoint_id(), addrs)]
    };

    let (link, invite_payload) = handle
        .create_private_conversation_payload_committed(
            OperationId::from_bytes(rand_32()?),
            space,
            conv_kind,
            clean_title,
            other_participants.clone(),
            AccessDomainId::from_bytes(rand_32()?),
            ResourceId::from_bytes(rand_32()?),
            ResourceId::from_bytes(rand_32()?),
            ResourceId::from_bytes(rand_32()?),
            entrypoints,
        )
        .await
        .map_err(|e| ClientError::from_runtime("create private conversation", &e))?;

    let invite_recipients: Vec<UserId> = other_participants
        .into_iter()
        .filter(|u| *u != link.inviter.user)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let invite_delivery_status = if invite_recipients.is_empty() {
        ConversationDeliveryStatusDto::Delivered
    } else {
        let bootstrap_recipients = invite_recipients.clone();
        let publish_res = handle
            .send_private_conversation_invite_reliable(invite_payload, invite_recipients)
            .await
            .map_err(|e| ClientError::from_runtime("deliver private conversation invite", &e))?;
        let has_still_pending = handle
            .has_pending_blind_invite_committed(link.conversation_domain)
            .await
            .unwrap_or(true);
        let status = if has_still_pending {
            ConversationDeliveryStatusDto::Pending
        } else if publish_res.delivered_direct > 0 && publish_res.stored_custodians == 0 {
            ConversationDeliveryStatusDto::Delivered
        } else if publish_res.stored_custodians > 0 {
            ConversationDeliveryStatusDto::CustodianStored
        } else {
            ConversationDeliveryStatusDto::Pending
        };
        let _bootstrap = handle
            .push_domain_delta_capsule(
                link.parent_domain,
                link.conversation_domain,
                Vec::new(),
                bootstrap_recipients,
            )
            .await
            .map_err(|e| ClientError::from_runtime("bootstrap private conversation domain", &e))?;
        status
    };
    flush_if_web_for_handle(&dir, &handle).await?;

    let mut conversation = summarize_private_link(&handle, link).await?;
    conversation.invite_delivery_status = Some(invite_delivery_status);
    Ok(CreatePrivateConversationResult {
        conversation,
        invite_file_path: String::new(),
        invite_delivery_status,
    })
}

pub(super) async fn upload_attachment_begin(
    node_id: u64,
    pid: u64,
    connection_id: String,
    conversation_id: String,
    name: Option<String>,
    total_size: Option<u64>,
) -> Result<AttachmentUploadSessionResult, ClientError> {
    let (_, handle, pm, streaming) = get_node_streaming(node_id)?;
    let now_ms = now_epoch_ms();
    streaming
        .sweep_expired(&handle, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
        .await;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("upload attachment begin", e))?;
    streaming.ensure_pid_quota(pid)?;

    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("upload attachment begin", e))?;
    let target_conv = parse_conversation_id(&conversation_id)?;
    let (_, attachments_dir, _) =
        resolve_conversation_resources_for_write(&handle, space, target_conv).await?;
    let attachment_name = sanitize_attachment_name(name.as_deref().unwrap_or("attachment.bin"))?;
    let target = ResourceRef {
        domain: attachments_dir.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let entry_name = make_attachment_entry_name(target, &attachment_name)?;
    let import_id = FileImportId::from_bytes(rand_32()?);
    handle
        .begin_streaming_file_import_committed(
            import_id,
            target,
            FileImportOrigin::Whole { base: None },
        )
        .await
        .map_err(|e| ClientError::from_runtime("begin attachment upload", &e))?;

    let upload_id = match streaming.mint_id("attup") {
        Ok(id) => id,
        Err(err) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "rollback streaming import when minting upload id fails"
            )]
            let _ = handle
                .abort_streaming_file_import_committed(import_id)
                .await;
            return Err(err);
        }
    };

    if let Err(err) = streaming.insert_attachment_upload(
        upload_id.clone(),
        AttachmentUploadSession {
            node_id,
            pid,
            connection_id,
            import_id,
            target,
            attachments_dir,
            attachment_name,
            entry_name,
            expected_total_size: total_size,
            received_bytes: 0,
            last_activity_ms: now_ms,
        },
    ) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "rollback streaming import when registering upload session fails"
        )]
        let _ = handle
            .abort_streaming_file_import_committed(import_id)
            .await;
        return Err(err);
    }

    Ok(AttachmentUploadSessionResult {
        upload_id,
        max_chunk_bytes: STREAMING_MAX_CHUNK_BYTES,
        chunk_bytes_hint: STREAMING_CHUNK_BYTES_HINT,
    })
}

pub(super) async fn upload_attachment_chunk(
    node_id: u64,
    pid: u64,
    connection_id: String,
    upload_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<AttachmentUploadChunkResult, ClientError> {
    if data.is_empty() || (data.len() as u64) > STREAMING_MAX_CHUNK_BYTES {
        return Err(ClientError::invalid_input(format!(
            "chunk length must be between 1 and {STREAMING_MAX_CHUNK_BYTES} bytes"
        )));
    }
    let (_, handle, pm, streaming) = get_node_streaming(node_id)?;
    let now_ms = now_epoch_ms();
    streaming
        .sweep_expired(&handle, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
        .await;
    pm.ensure_conversations(pid)
        .map_err(|e| map_vfs_error("upload attachment chunk", e))?;

    let entry = streaming
        .get_attachment_upload(node_id, pid, &connection_id, &upload_id)
        .await?;
    let mut guard = entry.lock().await;
    if offset != guard.received_bytes {
        return Err(ClientError::invalid_input(format!(
            "offset mismatch: expected {}, got {offset}",
            guard.received_bytes
        )));
    }
    let Some(next_total) = guard.received_bytes.checked_add(data.len() as u64) else {
        return Err(ClientError::invalid_input("attachment upload overflow"));
    };
    if guard
        .expected_total_size
        .is_some_and(|exp| next_total > exp)
    {
        return Err(ClientError::invalid_input(
            "chunk exceeds declared totalSize",
        ));
    }
    handle
        .feed_streaming_file_chunk_committed(guard.import_id, offset, &data)
        .await
        .map_err(|e| ClientError::from_runtime("upload attachment chunk", &e))?;
    guard.received_bytes = next_total;
    guard.last_activity_ms = now_ms;
    Ok(AttachmentUploadChunkResult {
        upload_id,
        received_bytes: guard.received_bytes,
    })
}

pub(super) async fn upload_attachment_commit(
    node_id: u64,
    pid: u64,
    connection_id: String,
    upload_id: String,
) -> Result<ConversationAttachmentRef, ClientError> {
    let (dir, handle, pm, streaming) = get_node_streaming(node_id)?;
    let now_ms = now_epoch_ms();
    streaming
        .sweep_expired(&handle, now_ms, STREAMING_SESSION_IDLE_TIMEOUT_MS)
        .await;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("upload attachment commit", e))?;

    let entry = streaming
        .get_attachment_upload(node_id, pid, &connection_id, &upload_id)
        .await?;
    let (import_id, target, attachments_dir, attachment_name, entry_name) = {
        let guard = entry.lock().await;
        if let Some(exp) = guard.expected_total_size
            && guard.received_bytes != exp
        {
            return Err(ClientError::invalid_input(format!(
                "expected {exp} bytes, received {}",
                guard.received_bytes
            )));
        }
        (
            guard.import_id,
            guard.target,
            guard.attachments_dir,
            guard.attachment_name.clone(),
            guard.entry_name.clone(),
        )
    };
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("upload attachment commit", e))?;
    if attachments_dir.domain != space.default_domain() {
        let _link = ensure_private_write_access(&handle, space, attachments_dir.domain).await?;
    }

    let _taken = streaming
        .take_attachment_upload(node_id, pid, &connection_id, &upload_id)
        .await?;
    let receipt = match handle
        .commit_streaming_file_import_committed(import_id, None)
        .await
    {
        Ok(receipt) => receipt,
        Err(err) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "abort attachment streaming import when commit fails"
            )]
            let _ = handle
                .abort_streaming_file_import_committed(import_id)
                .await;
            return Err(ClientError::from_runtime("commit attachment upload", &err));
        }
    };
    let _ = handle
        .add_directory_entry(
            OperationId::from_bytes(rand_32()?),
            attachments_dir,
            entry_name,
            target,
        )
        .map_err(|e| ClientError::from_runtime("mount conversation attachment", &e))?;
    flush_if_web_for_handle(&dir, &handle).await?;

    Ok(ConversationAttachmentRef {
        name: attachment_name,
        resource_hex: hex::encode(target.resource.as_bytes()),
        size: receipt.total_length,
    })
}

pub(super) async fn upload_attachment_abort(
    node_id: u64,
    pid: u64,
    connection_id: String,
    upload_id: String,
) -> Result<(), ClientError> {
    let (_, handle, pm, streaming) = get_node_streaming(node_id)?;
    pm.ensure_conversations(pid)
        .map_err(|e| map_vfs_error("upload attachment abort", e))?;
    let taken = streaming
        .take_attachment_upload(node_id, pid, &connection_id, &upload_id)
        .await?;
    let import_id = taken.lock().await.import_id;
    handle
        .abort_streaming_file_import_committed(import_id)
        .await
        .map_err(|e| ClientError::from_runtime("abort attachment upload", &e))
}

async fn import_inline_attachment_streaming(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    attachments_dir: ResourceRef,
    name: &str,
    bytes: &[u8],
) -> Result<(ResourceRef, FileVersionId, u64), ClientError> {
    let target = ResourceRef {
        domain: attachments_dir.domain,
        resource: ResourceId::from_bytes(rand_32()?),
    };
    let entry_name = make_attachment_entry_name(target, name)?;
    let import_id = FileImportId::from_bytes(rand_32()?);
    handle
        .begin_streaming_file_import_committed(
            import_id,
            target,
            FileImportOrigin::Whole { base: None },
        )
        .await
        .map_err(|e| ClientError::from_runtime("begin attachment import", &e))?;

    let chunk_limit = usize::try_from(STREAMING_MAX_CHUNK_BYTES).unwrap_or(4 * 1024 * 1024);
    let mut offset = 0_u64;
    for chunk in bytes.chunks(chunk_limit) {
        if let Err(err) = handle
            .feed_streaming_file_chunk_committed(import_id, offset, chunk)
            .await
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "abort inline attachment import after chunk failure"
            )]
            let _ = handle
                .abort_streaming_file_import_committed(import_id)
                .await;
            return Err(ClientError::from_runtime("feed attachment chunk", &err));
        }
        offset = offset.saturating_add(chunk.len() as u64);
    }

    let receipt = match handle
        .commit_streaming_file_import_committed(import_id, None)
        .await
    {
        Ok(receipt) => receipt,
        Err(err) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "abort inline attachment import after commit failure"
            )]
            let _ = handle
                .abort_streaming_file_import_committed(import_id)
                .await;
            return Err(ClientError::from_runtime("commit attachment import", &err));
        }
    };
    let _ = handle
        .add_directory_entry(
            OperationId::from_bytes(rand_32()?),
            attachments_dir,
            entry_name,
            target,
        )
        .map_err(|e| ClientError::from_runtime("mount conversation attachment", &e))?;
    Ok((target, receipt.version, receipt.total_length))
}

async fn repair_private_message_dedup(
    dir: &NodeDirectory,
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    link: &LocalConversationLinkV1,
    attachments_dir: ResourceRef,
    seg: &peer_runtime::LogSegmentSummary,
    payload: &ConversationMessageJsonV1,
) -> Result<ConversationDeliveryStatusDto, ClientError> {
    let local_user = local_subject_for_handle(handle).await?.user;
    let stored_statuses = load_private_delivery_statuses(handle, link.conversation_domain).await;
    let receipts = handle
        .list_conversation_receipts_committed(link.conversation_domain)
        .await
        .unwrap_or_default();
    let mut status = compute_private_message_status(
        seg.author.user,
        local_user,
        payload.client_message_id.trim(),
        payload.sent_at_ms,
        &stored_statuses,
        &receipts,
    );
    let has_pending_before = handle
        .has_pending_blind_outbox_committed(link.conversation_domain)
        .await
        .unwrap_or(false);
    if has_pending_before {
        let flushed = handle.flush_blind_outbox_now().await.unwrap_or(0);
        let has_pending_after = handle
            .has_pending_blind_outbox_committed(link.conversation_domain)
            .await
            .unwrap_or(true);
        if flushed > 0 && !has_pending_after {
            status = max_delivery_status(status, ConversationDeliveryStatusDto::CustodianStored);
            record_private_delivery_status(
                handle,
                link.conversation_domain,
                payload.client_message_id.trim(),
                status,
            )
            .await;
        }
        flush_if_web_for_handle(dir, handle).await?;
    } else if seg.author.user == local_user && status == ConversationDeliveryStatusDto::Pending {
        let att_listing = handle
            .list_directory_committed(attachments_dir)
            .await
            .map_err(|e| ClientError::from_runtime("list attachments for repair", &e))?;
        let mut att_targets = Vec::with_capacity(payload.attachments.len());
        let mut att_res_ids = BTreeSet::new();
        for att in &payload.attachments {
            let res_id = ResourceId::from_bytes(parse_hex_32(&att.resource_hex, "attachment")?);
            let target = att_listing
                .entries
                .iter()
                .find(|e| {
                    !e.is_removed()
                        && e.kind == Some(ResourceKind::File)
                        && e.target.resource == res_id
                })
                .map(|e| e.target)
                .ok_or_else(|| {
                    ClientError::not_found(format!(
                        "cannot retry message '{}': missing attachment '{}'",
                        payload.client_message_id, att.resource_hex
                    ))
                })?;
            att_targets.push(target);
            att_res_ids.insert(res_id);
        }
        let mut fact_ids = collect_attachments_dir_facts(handle, attachments_dir, &att_res_ids);
        if !att_targets.is_empty() {
            let metas = handle
                .batch_file_current_meta_committed(att_targets.clone())
                .await
                .map_err(|e| ClientError::from_runtime("check attachment metadata", &e))?;
            for (idx, (_, meta)) in metas.into_iter().enumerate() {
                let Some((_, version)) = meta else {
                    return Err(ClientError::not_found(format!(
                        "cannot retry message '{}': missing attachment '{}'",
                        payload.client_message_id,
                        hex::encode(att_targets[idx].resource.as_bytes())
                    )));
                };
                fact_ids.push(version.fact_id());
            }
        }
        fact_ids.push(seg.fact_id);
        let publish_res = handle
            .push_domain_delta_capsule(
                link.parent_domain,
                link.conversation_domain,
                fact_ids,
                Vec::new(),
            )
            .await
            .map_err(|e| ClientError::from_runtime("retry private chat message", &e))?;
        let has_pending_after = handle
            .has_pending_blind_outbox_committed(link.conversation_domain)
            .await
            .unwrap_or(false);
        status = max_delivery_status(
            status,
            derive_publish_delivery_status(&publish_res, has_pending_after),
        );
        record_private_delivery_status(
            handle,
            link.conversation_domain,
            payload.client_message_id.trim(),
            status,
        )
        .await;
        flush_if_web_for_handle(dir, handle).await?;
    }
    Ok(status)
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit conversation send parameters match CAP_CONVERSATIONS RPC contract"
)]
pub(super) async fn send_message(
    node_id: u64,
    pid: u64,
    conversation_id: String,
    client_message_id: String,
    body: String,
    uploaded_attachments: Vec<UploadedAttachmentInput>,
    attachment_name: Option<String>,
    attachment_bytes: Option<Vec<u8>>,
) -> Result<SendConversationMessageResult, ClientError> {
    let (dir, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("send conversation message", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;

    let msg_id = sanitize_id_token(&client_message_id, "client_message_id")?;
    if body.len() > 32 * 1024 {
        return Err(ClientError::invalid_input("message body too large"));
    }
    let has_inline_att = attachment_bytes.as_ref().is_some_and(|b| !b.is_empty());
    if body.trim().is_empty() && uploaded_attachments.is_empty() && !has_inline_att {
        return Err(ClientError::invalid_input(
            "message body or attachment is required",
        ));
    }
    let total_atts = uploaded_attachments
        .len()
        .saturating_add(usize::from(has_inline_att));
    if total_atts > MAX_ATTACHMENTS_PER_MESSAGE {
        return Err(ClientError::invalid_input(format!(
            "at most {MAX_ATTACHMENTS_PER_MESSAGE} attachments per message are supported"
        )));
    }

    let target = parse_conversation_id(&conversation_id)?;
    let (messages_log, attachments_dir, private_link) =
        resolve_conversation_resources_for_write(&handle, space, target).await?;

    if let Some((existing_seg, existing_payload)) =
        find_existing_log_segment_by_message_id(&handle, messages_log, &msg_id).await?
    {
        let status = if let Some(ref link) = private_link {
            repair_private_message_dedup(
                &dir,
                &handle,
                link,
                attachments_dir,
                &existing_seg,
                &existing_payload,
            )
            .await?
        } else {
            ConversationDeliveryStatusDto::Delivered
        };
        let message = ConversationMessage {
            message_id: existing_payload.client_message_id,
            resource_hex: hex::encode(existing_seg.fact_id.object_id().as_bytes()),
            author_user_hex: hex::encode(existing_seg.author.user.as_bytes()),
            author_device_hex: hex::encode(existing_seg.author.device.as_bytes()),
            body: existing_payload.body,
            sent_at_ms: existing_payload.sent_at_ms,
            attachments: existing_payload
                .attachments
                .into_iter()
                .map(|a| ConversationAttachmentRef {
                    name: a.name,
                    resource_hex: a.resource_hex,
                    size: a.size,
                })
                .collect(),
            delivery_status: status,
        };
        return Ok(SendConversationMessageResult {
            message,
            deduplicated: true,
        });
    }

    let mut attachments = Vec::new();
    let mut attachment_fact_ids = Vec::new();
    let mut attachment_res_ids = BTreeSet::new();

    if !uploaded_attachments.is_empty() {
        let att_listing = handle
            .list_directory_committed(attachments_dir)
            .await
            .map_err(|e| ClientError::from_runtime("list attachments", &e))?;
        let mut requested_refs = Vec::with_capacity(uploaded_attachments.len());
        let mut resolved_names = Vec::with_capacity(uploaded_attachments.len());
        for item in &uploaded_attachments {
            let res_id = ResourceId::from_bytes(parse_hex_32(&item.resource_hex, "attachment")?);
            let Some(entry) = att_listing.entries.iter().find(|e| {
                !e.is_removed() && e.kind == Some(ResourceKind::File) && e.target.resource == res_id
            }) else {
                return Err(ClientError::not_found(format!(
                    "attachment '{}' not found in conversation",
                    item.resource_hex
                )));
            };
            let normalized_hex = hex::encode(res_id.as_bytes());
            let clean_name = if let Some(ref raw_name) = item.name {
                sanitize_attachment_name(raw_name)?
            } else {
                let fallback = entry
                    .names
                    .first()
                    .map(|n| recover_attachment_display_name(n.name.as_str(), &normalized_hex))
                    .unwrap_or_else(|| "attachment.bin".to_owned());
                sanitize_attachment_name(&fallback)?
            };
            requested_refs.push(entry.target);
            resolved_names.push((clean_name, normalized_hex, res_id));
        }
        let metas = handle
            .batch_file_current_meta_committed(requested_refs)
            .await
            .map_err(|e| ClientError::from_runtime("batch attachment metadata", &e))?;
        for ((clean_name, res_hex, res_id), (_, meta)) in resolved_names.into_iter().zip(metas) {
            let Some((size, version)) = meta else {
                return Err(ClientError::not_found(format!(
                    "attachment '{res_hex}' has no committed version"
                )));
            };
            if attachment_res_ids.insert(res_id) {
                attachment_fact_ids.push(version.fact_id());
            }
            attachments.push(MessageAttachmentJsonV1 {
                name: clean_name,
                resource_hex: res_hex,
                size,
            });
        }
    }

    if let Some(bytes) = attachment_bytes
        && !bytes.is_empty()
    {
        let clean_name =
            sanitize_attachment_name(attachment_name.as_deref().unwrap_or("attachment.bin"))?;
        let (att_ref, version, size) =
            import_inline_attachment_streaming(&handle, attachments_dir, &clean_name, &bytes)
                .await?;
        if attachment_res_ids.insert(att_ref.resource) {
            attachment_fact_ids.push(version.fact_id());
        }
        attachments.push(MessageAttachmentJsonV1 {
            name: clean_name,
            resource_hex: hex::encode(att_ref.resource.as_bytes()),
            size,
        });
    }

    let sent_at_ms = now_epoch_ms();
    let payload = ConversationMessageJsonV1 {
        schema_version: CONVERSATION_SCHEMA_VERSION,
        client_message_id: msg_id.clone(),
        body,
        sent_at_ms,
        attachments,
    };
    let payload_bytes = serde_json::to_vec(&payload)
        .map_err(|e| ClientError::internal(format!("serialize message: {e}")))?;
    let event_root =
        LogEventRoot::from_bytes(*ObjectId::for_stored_object(&payload_bytes).as_bytes());
    let storage_epoch = StorageEpoch::from_unix_ms_utc_day(sent_at_ms).unwrap_or_default();

    let seg_fact_id = handle
        .append_log_segment_committed(
            messages_log,
            storage_epoch,
            1,
            event_root,
            payload_bytes,
            Vec::new(),
        )
        .await
        .map_err(|e| ClientError::from_runtime("append conversation message", &e))?;

    let delivery_status = if let Some(ref link) = private_link {
        let mut capsule_facts =
            collect_attachments_dir_facts(&handle, attachments_dir, &attachment_res_ids);
        capsule_facts.extend(attachment_fact_ids);
        capsule_facts.push(seg_fact_id);
        let publish_res = handle
            .push_domain_delta_capsule(
                link.parent_domain,
                link.conversation_domain,
                capsule_facts,
                Vec::new(),
            )
            .await
            .map_err(|e| ClientError::from_runtime("send private chat message", &e))?;
        let has_pending = handle
            .has_pending_blind_outbox_committed(link.conversation_domain)
            .await
            .unwrap_or(false);
        let mut status = derive_publish_delivery_status(&publish_res, has_pending);
        let local_user = local_subject_for_handle(&handle).await?.user;
        if let Ok(receipts) = handle
            .list_conversation_receipts_committed(link.conversation_domain)
            .await
            && peer_has_delivered_receipt(&receipts, local_user, &msg_id, sent_at_ms)
        {
            status = max_delivery_status(status, ConversationDeliveryStatusDto::Delivered);
        }
        record_private_delivery_status(&handle, link.conversation_domain, &msg_id, status).await;
        status
    } else {
        ConversationDeliveryStatusDto::Delivered
    };

    flush_if_web_for_handle(&dir, &handle).await?;

    let subject = local_subject_for_handle(&handle).await?;
    Ok(SendConversationMessageResult {
        message: ConversationMessage {
            message_id: payload.client_message_id,
            resource_hex: hex::encode(seg_fact_id.object_id().as_bytes()),
            author_user_hex: hex::encode(subject.user.as_bytes()),
            author_device_hex: hex::encode(subject.device.as_bytes()),
            body: payload.body,
            sent_at_ms: payload.sent_at_ms,
            attachments: payload
                .attachments
                .into_iter()
                .map(|a| ConversationAttachmentRef {
                    name: a.name,
                    resource_hex: a.resource_hex,
                    size: a.size,
                })
                .collect(),
            delivery_status,
        },
        deduplicated: false,
    })
}

pub(super) async fn list_messages(
    node_id: u64,
    pid: u64,
    conversation_id: String,
    limit: Option<u32>,
) -> Result<Vec<ConversationMessage>, ClientError> {
    if limit == Some(0) {
        return Err(ClientError::invalid_input("limit must be at least 1"));
    }
    let effective_limit = usize::try_from(
        limit
            .unwrap_or(DEFAULT_LIST_MESSAGES_LIMIT)
            .min(MAX_LIST_MESSAGES_LIMIT),
    )
    .unwrap_or(MAX_LIST_MESSAGES_LIMIT_USIZE);

    let (dir, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("list conversation messages", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;

    let target = parse_conversation_id(&conversation_id)?;
    let (messages_log, _, private_link) =
        resolve_conversation_resources_for_read(&handle, space, target).await?;

    let segments = match handle.list_log_segments_committed(messages_log).await {
        Ok(segs) => segs,
        Err(err) if is_missing_object(&err) => Vec::new(),
        Err(err) => return Err(ClientError::from_runtime("list messages", &err)),
    };

    let (local_user, stored_statuses, receipts) = if let Some(ref link) = private_link {
        let local_user = local_subject_for_handle(&handle).await?.user;
        let stored_statuses =
            load_private_delivery_statuses(&handle, link.conversation_domain).await;
        let receipts = handle
            .list_conversation_receipts_committed(link.conversation_domain)
            .await
            .unwrap_or_default();
        (Some(local_user), Some(stored_statuses), Some(receipts))
    } else {
        (None, None, None)
    };

    let mut by_id: BTreeMap<String, ConversationMessage> = BTreeMap::new();
    for seg in segments {
        let bytes = match handle
            .read_log_segment_bytes_committed(messages_log, seg.fact_id)
            .await
        {
            Ok(b) => b,
            Err(err) if is_missing_object(&err) => continue,
            Err(err) => return Err(ClientError::from_runtime("read message segment", &err)),
        };
        let status = match (local_user, stored_statuses.as_ref(), receipts.as_ref()) {
            (Some(local), Some(map), Some(rcpts)) => compute_private_message_status(
                seg.author.user,
                local,
                "",
                seg.storage_epoch.as_u32() as u64,
                map,
                rcpts,
            ),
            _ => ConversationDeliveryStatusDto::Delivered,
        };
        if let Some(mut msg) = decode_log_message(seg.fact_id, seg.author, &bytes, status) {
            if let (Some(local), Some(map), Some(rcpts)) =
                (local_user, stored_statuses.as_ref(), receipts.as_ref())
            {
                msg.delivery_status = compute_private_message_status(
                    seg.author.user,
                    local,
                    &msg.message_id,
                    msg.sent_at_ms,
                    map,
                    rcpts,
                );
            }
            by_id.entry(msg.message_id.clone()).or_insert(msg);
        }
    }

    let mut out: Vec<ConversationMessage> = by_id.into_values().collect();
    out.sort_by(|a, b| {
        b.sent_at_ms
            .cmp(&a.sent_at_ms)
            .then_with(|| b.message_id.cmp(&a.message_id))
    });

    if let (Some(link), Some(local), Some(rcpts)) = (private_link, local_user, receipts) {
        let local_hex = hex::encode(local.as_bytes());
        if let Some(newest_incoming) = out.iter().find(|m| m.author_user_hex != local_hex) {
            let needs_delivered_receipt = rcpts.delivered.get(&local).is_none_or(|mark| {
                (mark.up_to_created_at_ms, mark.up_to_message_id.as_str())
                    < (
                        newest_incoming.sent_at_ms,
                        newest_incoming.message_id.as_str(),
                    )
            });
            if needs_delivered_receipt {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort delivery receipt watermark update on message list"
                )]
                let _ = handle
                    .send_conversation_receipt_reliable(
                        link.parent_domain,
                        link.conversation_domain,
                        ConversationReceiptKindV1::Delivered,
                        newest_incoming.message_id.clone(),
                        newest_incoming.sent_at_ms,
                    )
                    .await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort flush after sending delivery receipt"
                )]
                let _ = flush_if_web_for_handle(&dir, &handle).await;
            }
        }
    }

    out.truncate(effective_limit);
    Ok(out)
}

async fn resolve_attachment_target(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    attachments_dir: ResourceRef,
    resource_id: ResourceId,
) -> Result<ResourceRef, ClientError> {
    let listing = handle
        .list_directory_committed(attachments_dir)
        .await
        .map_err(|e| ClientError::from_runtime("list attachments", &e))?;
    listing
        .entries
        .iter()
        .find(|e| {
            !e.is_removed()
                && e.kind == Some(ResourceKind::File)
                && e.target.resource == resource_id
        })
        .map(|e| e.target)
        .ok_or_else(|| ClientError::not_found("attachment not found in conversation"))
}

pub(super) async fn read_attachment(
    node_id: u64,
    pid: u64,
    conversation_id: String,
    resource_hex: String,
) -> Result<Vec<u8>, ClientError> {
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("read conversation attachment", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;
    let resource_id = ResourceId::from_bytes(parse_hex_32(&resource_hex, "resource")?);
    let (_, attachments_dir, _) = resolve_conversation_resources_for_read(
        &handle,
        space,
        parse_conversation_id(&conversation_id)?,
    )
    .await?;
    let target = resolve_attachment_target(&handle, attachments_dir, resource_id).await?;
    let read = handle
        .read_file_committed(target)
        .await
        .map_err(|e| ClientError::from_runtime("read attachment", &e))?;
    Ok(read.bytes)
}

pub(super) async fn read_attachment_range(
    node_id: u64,
    pid: u64,
    conversation_id: String,
    resource_hex: String,
    offset: u64,
    len: u64,
) -> Result<AttachmentRangeResult, ClientError> {
    if len == 0 || len > STREAMING_MAX_CHUNK_BYTES {
        return Err(ClientError::invalid_input(format!(
            "range len must be between 1 and {STREAMING_MAX_CHUNK_BYTES} bytes"
        )));
    }
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("read conversation attachment range", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;
    let resource_id = ResourceId::from_bytes(parse_hex_32(&resource_hex, "resource")?);
    let (_, attachments_dir, _) = resolve_conversation_resources_for_read(
        &handle,
        space,
        parse_conversation_id(&conversation_id)?,
    )
    .await?;
    let target = resolve_attachment_target(&handle, attachments_dir, resource_id).await?;
    let metas = handle
        .batch_file_current_meta_committed(vec![target])
        .await
        .map_err(|e| ClientError::from_runtime("read attachment metadata", &e))?;
    let Some((total_size, version)) = metas.into_iter().next().and_then(|(_, meta)| meta) else {
        return Err(ClientError::not_found(
            "attachment has no committed version",
        ));
    };
    if offset > total_size {
        return Err(ClientError::invalid_input(format!(
            "offset {offset} exceeds attachment size {total_size}"
        )));
    }
    if offset == total_size {
        return Ok(AttachmentRangeResult {
            meta: AttachmentRangeMeta {
                offset,
                total_size,
                eof: true,
            },
            data: Vec::new(),
        });
    }
    let read_len = len.min(total_size - offset);
    let data = handle
        .read_file_range_on_demand(target, version, offset, read_len)
        .await
        .map_err(|e| ClientError::from_runtime("read attachment range", &e))?;
    let eof = offset.saturating_add(data.len() as u64) >= total_size;
    Ok(AttachmentRangeResult {
        meta: AttachmentRangeMeta {
            offset,
            total_size,
            eof,
        },
        data,
    })
}

async fn local_subject_for_handle(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
) -> Result<Subject, ClientError> {
    handle
        .status_committed()
        .await
        .map_err(|e| ClientError::from_runtime("node status", &e))?
        .subject
        .ok_or_else(|| ClientError::internal("missing local node subject"))
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MarkConversationReadResult {
    pub conversation_id: String,
    pub up_to_message_id: String,
    pub up_to_sent_at_ms: u64,
    pub delivered_direct: usize,
    pub stored_custodians: usize,
    pub broadcast: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConversationReceiptEntry {
    pub user_hex: String,
    pub up_to_message_id: String,
    pub up_to_sent_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct ConversationReceiptsResult {
    pub delivered: Vec<ConversationReceiptEntry>,
    pub read: Vec<ConversationReceiptEntry>,
}

fn format_watermarks(
    map: &BTreeMap<UserId, LocalReceiptWatermarkV1>,
) -> Vec<ConversationReceiptEntry> {
    map.iter()
        .map(|(user, mark)| ConversationReceiptEntry {
            user_hex: hex::encode(user.as_bytes()),
            up_to_message_id: mark.up_to_message_id.clone(),
            up_to_sent_at_ms: mark.up_to_created_at_ms,
        })
        .collect()
}

pub(super) async fn mark_read(
    node_id: u64,
    pid: u64,
    conversation_id: String,
    up_to_message_id: String,
    up_to_sent_at_ms: u64,
) -> Result<MarkConversationReadResult, ClientError> {
    let (dir, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("mark conversation read", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;
    let ConversationTarget::Private {
        conversation_domain,
    } = parse_conversation_id(&conversation_id)?
    else {
        return Err(ClientError::invalid_input(
            "receipts are only supported for private conversations",
        ));
    };
    let up_to_msg_id = sanitize_id_token(&up_to_message_id, "up_to_message_id")?;
    let link = resolve_private_link_for_space(&handle, space, conversation_domain).await?;
    let (res, broadcast) = handle
        .send_conversation_receipt_reliable(
            link.parent_domain,
            link.conversation_domain,
            ConversationReceiptKindV1::Read,
            up_to_msg_id.clone(),
            up_to_sent_at_ms,
        )
        .await
        .map_err(|e| ClientError::from_runtime("mark conversation read", &e))?;
    flush_if_web_for_handle(&dir, &handle).await?;
    Ok(MarkConversationReadResult {
        conversation_id,
        up_to_message_id: up_to_msg_id,
        up_to_sent_at_ms,
        delivered_direct: res.delivered_direct,
        stored_custodians: res.stored_custodians,
        broadcast,
    })
}

pub(super) async fn receipts(
    node_id: u64,
    pid: u64,
    conversation_id: String,
) -> Result<ConversationReceiptsResult, ClientError> {
    let (_, handle, pm) = get_node_vfs(node_id)?;
    let proc_ref = pm
        .ensure_conversations(pid)
        .map_err(|e| map_vfs_error("list conversation receipts", e))?;
    let space = proc_ref
        .require_space()
        .map_err(|e| map_vfs_error("conversation space", e))?;
    let ConversationTarget::Private {
        conversation_domain,
    } = parse_conversation_id(&conversation_id)?
    else {
        return Err(ClientError::invalid_input(
            "receipts are only supported for private conversations",
        ));
    };
    let link = resolve_private_link_for_space(&handle, space, conversation_domain).await?;
    let state = handle
        .list_conversation_receipts_committed(link.conversation_domain)
        .await
        .map_err(|e| ClientError::from_runtime("list conversation receipts", &e))?;
    Ok(ConversationReceiptsResult {
        delivered: format_watermarks(&state.delivered),
        read: format_watermarks(&state.read),
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod repair_tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    use super::*;
    use crate::host;
    use crate::{MemberRole, TargetKindInfo};
    use space_apps::PKG_CHAT;

    static REPAIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct RepairDir(PathBuf);

    impl RepairDir {
        fn new() -> Self {
            let seq = REPAIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "client-core-conv-repair-{}-{seq}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("create temp dir");
            Self(dir)
        }
    }

    impl Drop for RepairDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dedup_retry_repairs_persisted_private_message_missing_blind_outbox_entry() {
        let root = RepairDir::new();
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();

        let _a_init = host::init_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            Some(root.0.join("alice.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice");
        let b_init = host::init_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            Some(root.0.join("bob.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init bob");

        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            None,
            true,
        )
        .await
        .expect("open alice");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");

        let space = host::create_space(alice, "Repair Space".to_owned())
            .await
            .expect("create space");
        let inv_b = host::create_space_invitation(
            alice,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite bob");
        host::claim_invitation(bob, inv_b.bundle_hex)
            .await
            .expect("bob claim");

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = host::trigger_sync(alice).await;
            let _ = host::trigger_sync(bob).await;
            let a_ok = host::domain_members(alice, space.domain_hex.clone())
                .await
                .is_ok_and(|m| m.len() == 2);
            let b_ok = host::domain_members(bob, space.domain_hex.clone())
                .await
                .is_ok_and(|m| m.len() == 2);
            if a_ok && b_ok {
                break;
            }
            assert!(Instant::now() < deadline, "timed out converging space");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        let alice_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("alice desk");
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("alice chat");
        let bob_desk =
            host::proc_spawn_desktop(bob, space.space_hex.clone(), TargetKindInfo::SpaceGraphical)
                .await
                .expect("bob desk");
        let bob_chat = host::proc_spawn_app(bob, bob_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("bob chat");

        let created = create_private(
            alice,
            alice_chat.pid,
            ConversationKindDto::Dm,
            None,
            vec![b_init.user_hex.clone()],
        )
        .await
        .expect("create DM");
        let dm_id = created.conversation.conversation_id.clone();
        let ConversationTarget::Private {
            conversation_domain,
        } = parse_conversation_id(&dm_id).expect("parse dm id")
        else {
            panic!("expected private DM");
        };

        // Wait until Bob receives the DM link.
        let link_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = host::trigger_sync(alice).await;
            let _ = host::trigger_sync(bob).await;
            if list(bob, bob_chat.pid)
                .await
                .is_ok_and(|c| c.iter().any(|x| x.conversation_id == dm_id))
                && list_messages(bob, bob_chat.pid, dm_id.clone(), None)
                    .await
                    .is_ok()
            {
                break;
            }
            assert!(Instant::now() < link_deadline, "bob never got DM link");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        // Simulate crash AFTER persisting the attachment file + AppendLog segment on Alice,
        // BEFORE pushing any DomainDeltaCapsule or queuing any blind outbox entry.
        let (_, alice_handle, _) = get_node_vfs(alice).expect("alice handle");
        let link = alice_handle
            .conversation_link_committed(conversation_domain)
            .await
            .expect("link")
            .expect("dm link");
        let msg_id = "orphan-repair-1".to_owned();
        let att_bytes = b"orphan-attachment-payload".to_vec();
        let attachments_dir = ResourceRef {
            domain: link.conversation_domain,
            resource: link.attachments_directory,
        };
        let (att_ref, _, att_len) = import_inline_attachment_streaming(
            &alice_handle,
            attachments_dir,
            "proof.bin",
            &att_bytes,
        )
        .await
        .expect("write orphan att");
        let sent_at_ms = now_epoch_ms();
        let payload = ConversationMessageJsonV1 {
            schema_version: CONVERSATION_SCHEMA_VERSION,
            client_message_id: msg_id.clone(),
            body: "repaired via dedup retry".to_owned(),
            sent_at_ms,
            attachments: vec![MessageAttachmentJsonV1 {
                name: "proof.bin".to_owned(),
                resource_hex: hex::encode(att_ref.resource.as_bytes()),
                size: att_len,
            }],
        };
        let payload_bytes = serde_json::to_vec(&payload).expect("serialize");
        let event_root =
            LogEventRoot::from_bytes(*ObjectId::for_stored_object(&payload_bytes).as_bytes());
        let storage_epoch = StorageEpoch::from_unix_ms_utc_day(sent_at_ms).unwrap_or_default();
        let _ = alice_handle
            .append_log_segment_committed(
                ResourceRef {
                    domain: link.conversation_domain,
                    resource: link.messages_log,
                },
                storage_epoch,
                1,
                event_root,
                payload_bytes,
                Vec::new(),
            )
            .await
            .expect("append orphan log segment");
        assert!(
            !alice_handle
                .has_pending_blind_outbox_committed(conversation_domain)
                .await
                .expect("pending check")
        );

        // Deduplicated retry on send_message must detect Pending + no outbox entry,
        // rebuild the DomainDeltaCapsule for directory + attachment + log segment, and deliver to Bob!
        let retry = send_message(
            alice,
            alice_chat.pid,
            dm_id.clone(),
            msg_id.clone(),
            "repaired via dedup retry".to_owned(),
            Vec::new(),
            Some("proof.bin".to_owned()),
            Some(att_bytes.clone()),
        )
        .await
        .expect("dedup repair send");
        assert!(retry.deduplicated);
        assert_eq!(
            retry.message.delivery_status,
            ConversationDeliveryStatusDto::Delivered
        );

        let bob_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let msgs = list_messages(bob, bob_chat.pid, dm_id.clone(), None)
                .await
                .expect("bob listMessages");
            if let Some(m) = msgs.iter().find(|m| m.message_id == msg_id) {
                assert_eq!(m.body, "repaired via dedup retry");
                let att_hex = m.attachments[0].resource_hex.clone();
                let bytes = read_attachment(bob, bob_chat.pid, dm_id.clone(), att_hex)
                    .await
                    .expect("bob read repaired attachment");
                assert_eq!(bytes, att_bytes);
                break;
            }
            assert!(
                Instant::now() < bob_deadline,
                "bob never received repaired message"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        host::close_node(bob).await.expect("close bob");
        host::close_node(alice).await.expect("close alice");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dedup_repair_fails_closed_on_missing_attachment() {
        let root = RepairDir::new();
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();
        let a_card = root.0.join("alice.card").to_string_lossy().into_owned();
        let b_card = root.0.join("bob.card").to_string_lossy().into_owned();

        let _a_init = host::init_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            Some(a_card),
            None,
        )
        .await
        .expect("init alice");
        let b_init = host::init_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            Some(b_card),
            None,
        )
        .await
        .expect("init bob");
        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            None,
            true,
        )
        .await
        .expect("open alice");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");

        let space = host::create_space(alice, "FailClosedSpace".to_owned())
            .await
            .expect("create space");
        let inv = host::create_space_invitation(
            alice,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite bob");
        host::claim_invitation(bob, inv.bundle_hex)
            .await
            .expect("claim invite");

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = host::trigger_sync(alice).await;
            let _ = host::trigger_sync(bob).await;
            let a_ok = host::domain_members(alice, space.domain_hex.clone())
                .await
                .is_ok_and(|m| m.len() == 2);
            let b_ok = host::domain_members(bob, space.domain_hex.clone())
                .await
                .is_ok_and(|m| m.len() == 2);
            if a_ok && b_ok {
                break;
            }
            assert!(Instant::now() < deadline, "timed out converging space");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        let alice_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("alice desk");
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("alice chat");
        let bob_desk =
            host::proc_spawn_desktop(bob, space.space_hex.clone(), TargetKindInfo::SpaceGraphical)
                .await
                .expect("bob desk");
        let bob_chat = host::proc_spawn_app(bob, bob_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("bob chat");

        let created = create_private(
            alice,
            alice_chat.pid,
            ConversationKindDto::Dm,
            None,
            vec![b_init.user_hex.clone()],
        )
        .await
        .expect("create DM");
        let dm_id = created.conversation.conversation_id.clone();
        let ConversationTarget::Private {
            conversation_domain,
        } = parse_conversation_id(&dm_id).expect("parse dm id")
        else {
            panic!("expected private DM");
        };

        let link_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = host::trigger_sync(alice).await;
            let _ = host::trigger_sync(bob).await;
            if list(bob, bob_chat.pid)
                .await
                .is_ok_and(|c| c.iter().any(|x| x.conversation_id == dm_id))
                && list_messages(bob, bob_chat.pid, dm_id.clone(), None)
                    .await
                    .is_ok()
            {
                break;
            }
            assert!(Instant::now() < link_deadline, "bob never got DM link");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        // Close Bob before simulating the local crash on Alice so background L3 gossip/RBSR sync
        // cannot replicate the orphan segment while send_message fails closed.
        host::close_node(bob).await.expect("close bob");

        // Orphan message declaring a missing attachment resource MUST fail closed
        // on deduplicated retry — never pushing a stripped segment under the original ID.
        let (_, alice_handle, _) = get_node_vfs(alice).expect("alice handle");
        let link = alice_handle
            .conversation_link_committed(conversation_domain)
            .await
            .expect("link")
            .expect("dm link");
        let messages_log = ResourceRef {
            domain: link.conversation_domain,
            resource: link.messages_log,
        };
        let missing_att_hex = hex::encode([0xfe_u8; 32]);
        let broken_msg_id = "orphan-missing-att-1".to_owned();
        let sent_at_ms = now_epoch_ms();
        let broken_payload = ConversationMessageJsonV1 {
            schema_version: CONVERSATION_SCHEMA_VERSION,
            client_message_id: broken_msg_id.clone(),
            body: "must not send stripped".to_owned(),
            sent_at_ms,
            attachments: vec![MessageAttachmentJsonV1 {
                name: "missing.bin".to_owned(),
                resource_hex: missing_att_hex,
                size: 16,
            }],
        };
        let payload_bytes = serde_json::to_vec(&broken_payload).expect("serialize");
        let event_root =
            LogEventRoot::from_bytes(*ObjectId::for_stored_object(&payload_bytes).as_bytes());
        let storage_epoch = StorageEpoch::from_unix_ms_utc_day(sent_at_ms).unwrap_or_default();
        let _ = alice_handle
            .append_log_segment_committed(
                messages_log,
                storage_epoch,
                1,
                event_root,
                payload_bytes,
                Vec::new(),
            )
            .await
            .expect("write broken orphan seg");

        let repair_err = send_message(
            alice,
            alice_chat.pid,
            dm_id.clone(),
            broken_msg_id.clone(),
            "must not send stripped".to_owned(),
            Vec::new(),
            None,
            None,
        )
        .await
        .expect_err("dedup repair must fail closed when declared attachment is unreadable");
        assert!(
            repair_err.message.contains("missing attachment")
                || matches!(
                    repair_err.code,
                    ClientErrorCode::MissingObject
                        | ClientErrorCode::NotFound
                        | ClientErrorCode::InvalidInput
                ),
            "unexpected repair error: {repair_err:?}"
        );
        assert!(
            !alice_handle
                .has_pending_blind_outbox_committed(conversation_domain)
                .await
                .expect("pending check"),
            "failed dedup repair must not enqueue a blind outbox entry"
        );
        let segs = alice_handle
            .list_log_segments_committed(messages_log)
            .await
            .expect("alice segs");
        assert_eq!(
            segs.len(),
            1,
            "failed dedup repair must not append a stripped replacement segment"
        );

        host::close_node(alice).await.expect("close alice");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn mixed_group_invite_stays_custodian_stored_until_every_custody_recipient_confirms() {
        let root = RepairDir::new();
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let c_dir = root.0.join("charlie");
        let d_dir = root.0.join("dave");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();
        let c_key = c_dir.join("store.key").to_string_lossy().into_owned();
        let d_key = d_dir.join("store.key").to_string_lossy().into_owned();

        let _a_init = host::init_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            Some(root.0.join("a.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice");
        let b_init = host::init_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            Some(root.0.join("b.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init bob");
        let c_init = host::init_node(
            c_dir.to_string_lossy().into_owned(),
            Some(c_key.clone()),
            Some(root.0.join("c.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init charlie");
        let d_init = host::init_node(
            d_dir.to_string_lossy().into_owned(),
            Some(d_key.clone()),
            Some(root.0.join("d.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init dave");

        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            None,
            true,
        )
        .await
        .expect("open alice");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");
        let charlie = host::open_node(
            c_dir.to_string_lossy().into_owned(),
            Some(c_key.clone()),
            None,
            true,
        )
        .await
        .expect("open charlie");
        let dave = host::open_node(
            d_dir.to_string_lossy().into_owned(),
            Some(d_key),
            None,
            true,
        )
        .await
        .expect("open dave");

        let space = host::create_space(alice, "MixedInviteSpace".to_owned())
            .await
            .expect("create space");
        for (peer_node, user_hex) in [
            (bob, &b_init.user_hex),
            (charlie, &c_init.user_hex),
            (dave, &d_init.user_hex),
        ] {
            let inv = host::create_space_invitation(
                alice,
                space.space_hex.clone(),
                MemberRole::Editor,
                Some(user_hex.clone()),
                None,
                None,
            )
            .await
            .expect("invite peer");
            host::claim_invitation(peer_node, inv.bundle_hex)
                .await
                .expect("claim peer");
        }

        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            for n in [alice, bob, charlie, dave] {
                let _ = host::trigger_sync(n).await;
            }
            let all_4 = [alice, bob, charlie, dave].into_iter();
            let mut ok = true;
            for n in all_4 {
                if !host::domain_members(n, space.domain_hex.clone())
                    .await
                    .is_ok_and(|m| m.len() == 4)
                {
                    ok = false;
                    break;
                }
            }
            if ok {
                break;
            }
            assert!(Instant::now() < deadline, "4-member space did not converge");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        // Take Charlie offline while Bob (group member) and Dave (external custodian) stay online.
        host::close_node(charlie).await.expect("close charlie");

        let alice_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("alice desk");
        let alice_chat = host::proc_spawn_app(alice, alice_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("alice chat");
        let bob_desk =
            host::proc_spawn_desktop(bob, space.space_hex.clone(), TargetKindInfo::SpaceGraphical)
                .await
                .expect("bob desk");
        let bob_chat = host::proc_spawn_app(bob, bob_desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("bob chat");

        let created = create_private(
            alice,
            alice_chat.pid,
            ConversationKindDto::PrivateGroup,
            Some("MixedGroup".to_owned()),
            vec![b_init.user_hex.clone(), c_init.user_hex.clone()],
        )
        .await
        .expect("create mixed group");
        let group_id = created.conversation.conversation_id.clone();
        assert_eq!(
            created.conversation.invite_delivery_status,
            Some(ConversationDeliveryStatusDto::CustodianStored),
            "Bob direct + Charlie custodian-stored must report CustodianStored"
        );

        let bob_link_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = host::trigger_sync(alice).await;
            let _ = host::trigger_sync(bob).await;
            if list(bob, bob_chat.pid)
                .await
                .is_ok_and(|c| c.iter().any(|x| x.conversation_id == group_id))
                && list_messages(bob, bob_chat.pid, group_id.clone(), None)
                    .await
                    .is_ok()
            {
                break;
            }
            assert!(
                Instant::now() < bob_link_deadline,
                "bob never got group link"
            );
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        let _ = send_message(
            bob,
            bob_chat.pid,
            group_id.clone(),
            "bob-early-msg".to_owned(),
            "hello from bob while charlie offline".to_owned(),
            Vec::new(),
            None,
            None,
        )
        .await
        .expect("bob send message");
        let msg_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if list_messages(alice, alice_chat.pid, group_id.clone(), None)
                .await
                .is_ok_and(|ms| ms.iter().any(|m| m.message_id == "bob-early-msg"))
            {
                break;
            }
            assert!(Instant::now() < msg_deadline, "alice never got bob message");
            tokio::time::sleep(Duration::from_millis(60)).await;
        }

        // Bob's activity MUST NOT upgrade Charlie's custody-only invite to Delivered!
        let alice_list = list(alice, alice_chat.pid).await.expect("alice list");
        let summary_while_charlie_offline = alice_list
            .iter()
            .find(|c| c.conversation_id == group_id)
            .expect("group summary");
        assert_eq!(
            summary_while_charlie_offline.invite_delivery_status,
            Some(ConversationDeliveryStatusDto::CustodianStored),
            "activity by direct recipient Bob must not upgrade offline custody-only Charlie to Delivered"
        );

        // Bring Charlie back online, reconnect to the Space peers, and pull from custodian.
        let charlie2 = host::open_node(
            c_dir.to_string_lossy().into_owned(),
            Some(c_key),
            None,
            true,
        )
        .await
        .expect("reopen charlie");
        {
            let (_, a_h, _) = get_node_vfs(alice).expect("alice handle");
            let (_, b_h, _) = get_node_vfs(bob).expect("bob handle");
            let (_, d_h, _) = get_node_vfs(dave).expect("dave handle");
            let (_, c_h, _) = get_node_vfs(charlie2).expect("charlie2 handle");
            let c_addrs: Vec<std::net::SocketAddr> =
                c_h.endpoint_addr().ip_addrs().copied().collect();
            for peer_h in [&a_h, &b_h, &d_h] {
                let p_addrs: Vec<std::net::SocketAddr> =
                    peer_h.endpoint_addr().ip_addrs().copied().collect();
                let _ = c_h.register_peer_addr(peer_h.endpoint_id(), p_addrs);
                let _ = peer_h.register_peer_addr(c_h.endpoint_id(), c_addrs.clone());
            }
        }
        let charlie_desk = host::proc_spawn_desktop(
            charlie2,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("charlie desk");
        let charlie_chat =
            host::proc_spawn_app(charlie2, charlie_desk.pid, PKG_CHAT.to_owned(), None)
                .await
                .expect("charlie chat");

        let charlie_deadline = Instant::now() + Duration::from_secs(20);
        let (_, c2_handle, _) = get_node_vfs(charlie2).expect("charlie2 handle");
        loop {
            let _ = host::trigger_sync(charlie2).await;
            let _ = host::trigger_sync(dave).await;
            let _ = c2_handle.pull_blind_mailbox_now().await;
            if list(charlie2, charlie_chat.pid)
                .await
                .is_ok_and(|c| c.iter().any(|x| x.conversation_id == group_id))
            {
                break;
            }
            assert!(
                Instant::now() < charlie_deadline,
                "charlie never pulled invite"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }
        let _ = send_message(
            charlie2,
            charlie_chat.pid,
            group_id.clone(),
            "charlie-arrived".to_owned(),
            "i am here".to_owned(),
            Vec::new(),
            None,
            None,
        )
        .await
        .expect("charlie send");

        let upgrade_deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let _ = host::trigger_sync(alice).await;
            let _ = host::trigger_sync(charlie2).await;
            let status = list(alice, alice_chat.pid).await.ok().and_then(|c| {
                c.into_iter()
                    .find(|x| x.conversation_id == group_id)
                    .and_then(|x| x.invite_delivery_status)
            });
            if status == Some(ConversationDeliveryStatusDto::Delivered) {
                break;
            }
            assert!(
                Instant::now() < upgrade_deadline,
                "invite status did not upgrade to Delivered after custody-only Charlie confirmed: {status:?}"
            );
            tokio::time::sleep(Duration::from_millis(80)).await;
        }

        host::close_node(charlie2).await.expect("close charlie2");
        host::close_node(dave).await.expect("close dave");
        host::close_node(bob).await.expect("close bob");
        host::close_node(alice).await.expect("close alice");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn streaming_session_sweep_cleans_up_expired_sessions() {
        let root = RepairDir::new();
        let n_dir = root.0.join("node");
        let n_key = n_dir.join("store.key").to_string_lossy().into_owned();
        host::init_node(
            n_dir.to_string_lossy().into_owned(),
            Some(n_key.clone()),
            Some(root.0.join("node.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init node");
        let node = host::open_node(
            n_dir.to_string_lossy().into_owned(),
            Some(n_key),
            None,
            false,
        )
        .await
        .expect("open node");
        let space = host::create_space(node, "SweepSpace".to_owned())
            .await
            .expect("create space");
        let desk = host::proc_spawn_desktop(
            node,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desk");
        let chat = host::proc_spawn_app(node, desk.pid, PKG_CHAT.to_owned(), None)
            .await
            .expect("spawn chat");
        let conv = host::srv_connect(
            node,
            chat.pid,
            space_apps::CAP_CONVERSATIONS.to_owned(),
            Some("1".to_owned()),
        )
        .await
        .expect("connect conv");
        let _ = list(node, chat.pid).await.expect("init #general");
        let _ = host::proc_grant_mount(node, chat.pid, "/space".to_owned(), "/".to_owned(), true)
            .await
            .expect("grant /space");

        let att_sess = upload_attachment_begin(
            node,
            chat.pid,
            conv.connection_id.clone(),
            "channel:general".to_owned(),
            Some("stale.bin".to_owned()),
            Some(10),
        )
        .await
        .expect("begin attachment upload");
        let vfs_sess =
            host::vfs_begin_write(node, chat.pid, "/space/stale.txt".to_owned(), None, Some(5))
                .await
                .expect("begin vfs write");
        let save_sess = host::sys_begin_save_as(
            node,
            chat.pid,
            "/".to_owned(),
            "stale-save.txt".to_owned(),
            Some(5),
        )
        .await
        .expect("begin save_as");

        let (_, handle, _, streaming) = get_node_streaming(node).expect("streaming parts");
        assert_eq!(streaming.active_counts(), (1, 1, 1));

        // Before idle timeout elapses, sweep keeps active sessions.
        let expired_none = streaming
            .sweep_expired(&handle, now_epoch_ms(), STREAMING_SESSION_IDLE_TIMEOUT_MS)
            .await;
        assert_eq!(expired_none, 0);
        assert_eq!(streaming.active_counts(), (1, 1, 1));

        // After idle timeout elapses, sweep aborts all three expired streaming sessions.
        let expired = streaming
            .sweep_expired(
                &handle,
                now_epoch_ms() + STREAMING_SESSION_IDLE_TIMEOUT_MS + 10_000,
                STREAMING_SESSION_IDLE_TIMEOUT_MS,
            )
            .await;
        assert_eq!(expired, 3);
        assert_eq!(streaming.active_counts(), (0, 0, 0));

        let att_err = upload_attachment_chunk(
            node,
            chat.pid,
            conv.connection_id,
            att_sess.upload_id,
            0,
            b"123".to_vec(),
        )
        .await
        .expect_err("expired attachment session must be rejected");
        assert_eq!(att_err.code, ClientErrorCode::NotFound);

        let vfs_err = host::vfs_write_chunk(node, chat.pid, vfs_sess.session_id, 0, b"12".to_vec())
            .await
            .expect_err("expired vfs session must be rejected");
        assert_eq!(vfs_err.code, ClientErrorCode::NotFound);

        let save_err =
            host::sys_write_save_as_chunk(node, chat.pid, save_sess.session_id, 0, b"12".to_vec())
                .await
                .expect_err("expired save_as session must be rejected");
        assert_eq!(save_err.code, ClientErrorCode::NotFound);

        host::close_node(node).await.expect("close node");
    }
}
