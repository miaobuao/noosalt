//! Device-local encrypted host asset store & portal primitives (`host.assets`).
//!
//! All supported media types (images and videos alike) are stored uniformly in fixed-size
//! 2 MiB chunks inside the node's AEAD-sealed device-local KV (`NS_SEALED_LOCAL_KV`), keyed
//! by validated slot identifier (e.g. `"workbench.backdrop"`), giving identical behavior
//! across Native and Web/WASM32, constant-memory streaming ingest, O(1) byte-range reads for
//! HTTP 206 playback, and fail-closed digest-pinned portal commits with zero global state.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, OnceLock};

use peer_fabric::FabricFacade;
use serde::{Deserialize, Serialize};
use space_vfs::{VfsError, VfsNodeKind, VfsPath};
use tokio::sync::Mutex;

use super::content_type::{has_known_extension, sniff_content_type};
use super::error::{ClientError, ClientErrorCode};
use super::manifest::{
    GrantedCapability, HostCapabilityScope, SLOT_WORKBENCH_BACKDROP, validate_host_asset_slot,
};
use super::model::{HostAssetInfo, HostAssetMediaKind, HostAssetSourceInfo, VfsReadChunkInfo};
use super::process::ProcessManager;
use super::streaming::STREAMING_MAX_CHUNK_BYTES;
use crate::vfs::VersionedJson;

const HOST_ASSET_CHUNK_BYTES_U32: NonZeroU32 = match NonZeroU32::new(2 * 1024 * 1024) {
    Some(v) => v,
    None => unreachable!(),
};
pub const HOST_ASSET_CHUNK_BYTES: usize = HOST_ASSET_CHUNK_BYTES_U32.get() as usize;
const MAX_FILE_NAME_BYTES: usize = 255;

/// Validated device-local host asset slot identifier (e.g. `"workbench.backdrop"`).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct HostAssetSlot(String);

impl HostAssetSlot {
    pub fn parse(raw: &str) -> Result<Self, ClientError> {
        let normalized = validate_host_asset_slot(raw)
            .map_err(|e| ClientError::from_vfs("host asset slot", &e))?;
        Ok(Self(normalized))
    }

    pub fn workbench_backdrop() -> Self {
        Self(SLOT_WORKBENCH_BACKDROP.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum StoredAssetMediaKind {
    Image,
    Video,
}

impl From<HostAssetMediaKind> for StoredAssetMediaKind {
    fn from(v: HostAssetMediaKind) -> Self {
        match v {
            HostAssetMediaKind::Image => Self::Image,
            HostAssetMediaKind::Video => Self::Video,
        }
    }
}

impl From<StoredAssetMediaKind> for HostAssetMediaKind {
    fn from(v: StoredAssetMediaKind) -> Self {
        match v {
            StoredAssetMediaKind::Image => Self::Image,
            StoredAssetMediaKind::Video => Self::Video,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredHostAssetMeta {
    revision: u64,
    file_name: String,
    mime: String,
    kind: StoredAssetMediaKind,
    size_bytes: NonZeroU64,
    chunk_size: NonZeroU32,
    chunk_count: NonZeroU32,
}

impl StoredHostAssetMeta {
    fn into_info(self, slot: &HostAssetSlot) -> HostAssetInfo {
        HostAssetInfo {
            slot: slot.as_str().to_owned(),
            revision: self.revision,
            file_name: self.file_name,
            mime: self.mime,
            kind: self.kind.into(),
            size_bytes: self.size_bytes.get(),
        }
    }
}

fn write_mutex() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

fn meta_key(slot: &HostAssetSlot) -> Vec<u8> {
    format!("spacekernel/host-asset-v1:meta:{}", slot.as_str()).into_bytes()
}

fn chunk_key(slot: &HostAssetSlot, revision: u64, chunk_idx: u32) -> Vec<u8> {
    format!(
        "spacekernel/host-asset-v1:chunk:{}:{revision}:{chunk_idx}",
        slot.as_str()
    )
    .into_bytes()
}

fn sanitize_file_name(raw: &str) -> String {
    let base = raw.trim().rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_FILE_NAME_BYTES)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "asset".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn classify_asset_media(
    file_name: &str,
    prefix_bytes: &[u8],
) -> Result<(String, HostAssetMediaKind), ClientError> {
    let info = sniff_content_type(file_name, prefix_bytes);
    if info.mime.starts_with("image/") {
        return Ok((info.mime, HostAssetMediaKind::Image));
    }
    if info.mime.starts_with("video/") {
        return Ok((info.mime, HostAssetMediaKind::Video));
    }
    Err(ClientError::invalid_input(format!(
        "unsupported host asset media type '{}' for '{file_name}'",
        info.mime
    )))
}

async fn load_meta(
    fabric: &Arc<dyn FabricFacade>,
    slot: &HostAssetSlot,
) -> Result<Option<StoredHostAssetMeta>, ClientError> {
    let raw = fabric
        .local_kv_get(&meta_key(slot))
        .await
        .map_err(|e| ClientError::from_fabric("load host asset metadata", &e))?;
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let meta: StoredHostAssetMeta = VersionedJson::decode_v1(&bytes, "decode host asset metadata")
        .map_err(|e| match e {
            VfsError::VersionTooNew { .. } => {
                ClientError::new(ClientErrorCode::StorageVersionTooNew, e.to_string())
            }
            other => ClientError::new(ClientErrorCode::StorageCorrupt, other.to_string()),
        })?;
    Ok(Some(meta))
}

async fn delete_revision_chunks(
    fabric: &Arc<dyn FabricFacade>,
    slot: &HostAssetSlot,
    revision: u64,
    chunk_count: u32,
) {
    for idx in 0..chunk_count {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of superseded host asset chunks"
        )]
        let _ = fabric
            .local_kv_delete(&chunk_key(slot, revision, idx))
            .await;
    }
}

fn ensure_can_read_asset(pm: &ProcessManager, pid: u64) -> Result<(), ClientError> {
    let proc_ref = pm
        .process(pid)
        .map_err(|e| ClientError::from_vfs("host asset read pid", &e))?;
    if proc_ref.has_capability(&GrantedCapability::SysHost(HostCapabilityScope::AssetRead))
        || proc_ref.has_capability(&GrantedCapability::SysHost(HostCapabilityScope::AssetWrite))
    {
        Ok(())
    } else {
        Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "permission denied: sys:host(asset_read) required",
        ))
    }
}

fn ensure_can_write_asset(pm: &ProcessManager, pid: u64) -> Result<(), ClientError> {
    let proc_ref = pm
        .process(pid)
        .map_err(|e| ClientError::from_vfs("host asset write pid", &e))?;
    if proc_ref.has_capability(&GrantedCapability::SysHost(HostCapabilityScope::AssetWrite)) {
        Ok(())
    } else {
        Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "permission denied: sys:host(asset_write) required",
        ))
    }
}

fn ensure_can_submit_asset_intent(
    pm: &ProcessManager,
    pid: u64,
    slot: &HostAssetSlot,
) -> Result<(), ClientError> {
    let proc_ref = pm
        .process(pid)
        .map_err(|e| ClientError::from_vfs("host asset intent pid", &e))?;
    if proc_ref.has_capability(&GrantedCapability::IntentSetHostAsset(
        slot.as_str().to_owned(),
    )) || proc_ref.has_capability(&GrantedCapability::SysHost(HostCapabilityScope::AssetWrite))
    {
        Ok(())
    } else {
        Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            format!(
                "permission denied: intent:set_host_asset({}) required",
                slot.as_str()
            ),
        ))
    }
}

fn compute_source_pin(
    caller_pid: u64,
    slot: &HostAssetSlot,
    vfs_path: &VfsPath,
    size: u64,
    version_or_digest: &str,
) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel/host-asset-pin/v1\0");
    hasher.update(&caller_pid.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(slot.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(vfs_path.as_str().as_bytes());
    hasher.update(b"\0");
    hasher.update(&size.to_be_bytes());
    hasher.update(b"\0");
    hasher.update(version_or_digest.as_bytes());
    hex::encode(hasher.finalize().as_bytes())
}

async fn resolve_version_or_content_digest(
    caller: &super::process::AppProcess,
    vfs_path: &VfsPath,
    version_hex: Option<&str>,
) -> Result<String, ClientError> {
    if let Some(ver) = version_hex.filter(|s| !s.is_empty()) {
        return Ok(format!("ver:{ver}"));
    }
    let mut hasher = blake3::Hasher::new();
    let mut offset: u64 = 0;
    loop {
        let chunk = caller
            .namespace
            .read_range(vfs_path, offset, HOST_ASSET_CHUNK_BYTES as u64)
            .await
            .map_err(|e| ClientError::from_vfs("host asset digest read", &e))?;
        let eof = chunk.eof();
        let data = chunk.into_data();
        if !data.is_empty() {
            hasher.update(&data);
            offset = offset.saturating_add(data.len() as u64);
        }
        if eof || data.is_empty() {
            break;
        }
    }
    Ok(format!(
        "blake3:{}",
        hex::encode(hasher.finalize().as_bytes())
    ))
}

/// Inspects a VFS path strictly within `caller_pid`'s namespace before presenting the
/// trusted host asset confirmation portal, returning a fail-closed cryptographic `source_pin`
/// bound to `(caller_pid, slot, path, size, version_or_digest)`.
pub async fn inspect_host_asset_source(
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    raw_path: &str,
) -> Result<HostAssetSourceInfo, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_submit_asset_intent(pm, caller_pid, &slot)?;
    let caller = pm
        .process(caller_pid)
        .map_err(|e| ClientError::from_vfs("inspect host asset pid", &e))?;
    let vfs_path = VfsPath::parse(raw_path)
        .map_err(|e| ClientError::from_vfs("inspect host asset path", &e))?;
    let st = caller
        .namespace
        .stat(&vfs_path)
        .await
        .map_err(|e| ClientError::from_vfs("inspect host asset stat", &e))?;
    if st.kind == VfsNodeKind::Directory {
        return Err(ClientError::new(
            ClientErrorCode::IsADirectory,
            "cannot use a directory as a host asset",
        ));
    }
    if st.size == 0 {
        return Err(ClientError::invalid_input("host asset file is empty"));
    }
    let file_name = sanitize_file_name(vfs_path.file_name().unwrap_or("asset"));
    let prefix = if has_known_extension(&file_name) {
        Vec::new()
    } else {
        caller
            .namespace
            .read_range(&vfs_path, 0, 4096)
            .await
            .map_err(|e| ClientError::from_vfs("inspect host asset sniff", &e))?
            .into_data()
    };
    let (mime, kind) = classify_asset_media(&file_name, &prefix)?;
    let ver_or_digest =
        resolve_version_or_content_digest(&caller, &vfs_path, st.version_hex.as_deref()).await?;
    let source_pin = compute_source_pin(caller_pid, &slot, &vfs_path, st.size, &ver_or_digest);
    Ok(HostAssetSourceInfo {
        slot: slot.as_str().to_owned(),
        file_name,
        mime,
        kind,
        size_bytes: st.size,
        source_pin,
    })
}

/// Streams a verified media file from `caller_pid`'s namespace into encrypted device-local
/// fixed-size chunks for `slot`, failing closed if `expected_source_pin` does not match the
/// live file's `(caller_pid, slot, path, size, version_or_digest)`.
pub async fn commit_host_asset_from_vfs(
    fabric: &Arc<dyn FabricFacade>,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    raw_path: &str,
    expected_source_pin: &str,
) -> Result<HostAssetInfo, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_submit_asset_intent(pm, caller_pid, &slot)?;
    let trimmed_pin = expected_source_pin.trim();
    if trimmed_pin.len() != 64 || !trimmed_pin.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(ClientError::new(
            ClientErrorCode::Conflict,
            "missing or invalid host asset source pin; inspect source before committing",
        ));
    }
    let caller = pm
        .process(caller_pid)
        .map_err(|e| ClientError::from_vfs("commit host asset pid", &e))?;
    let vfs_path = VfsPath::parse(raw_path)
        .map_err(|e| ClientError::from_vfs("commit host asset path", &e))?;
    let st = caller
        .namespace
        .stat(&vfs_path)
        .await
        .map_err(|e| ClientError::from_vfs("commit host asset stat", &e))?;
    if st.kind == VfsNodeKind::Directory {
        return Err(ClientError::new(
            ClientErrorCode::IsADirectory,
            "cannot use a directory as a host asset",
        ));
    }
    let has_version_pin = st.version_hex.as_deref().is_some_and(|s| !s.is_empty());
    if has_version_pin {
        let ver_or_digest = format!("ver:{}", st.version_hex.as_deref().unwrap_or_default());
        let live_pin = compute_source_pin(caller_pid, &slot, &vfs_path, st.size, &ver_or_digest);
        if live_pin != trimmed_pin {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "host asset source file changed between confirmation and commit",
            ));
        }
    }
    let file_name = sanitize_file_name(vfs_path.file_name().unwrap_or("asset"));

    let _guard = write_mutex().lock().await;
    let prev = match load_meta(fabric, &slot).await {
        Ok(meta) => meta,
        Err(err) if err.code == ClientErrorCode::StorageVersionTooNew => return Err(err),
        Err(_) => None,
    };
    let next_rev = prev.as_ref().map_or(1, |m| m.revision.saturating_add(1));

    let mut offset: u64 = 0;
    let mut total_written: u64 = 0;
    let mut chunk_idx: u32 = 0;
    let mut buf: Vec<u8> = Vec::new();
    let mut header_sample: Vec<u8> = Vec::new();
    let mut content_hasher = blake3::Hasher::new();

    let ingest_res: Result<(String, HostAssetMediaKind), ClientError> = async {
        loop {
            let chunk = caller
                .namespace
                .read_range(&vfs_path, offset, HOST_ASSET_CHUNK_BYTES as u64)
                .await
                .map_err(|e| ClientError::from_vfs("commit host asset read", &e))?;
            let eof = chunk.eof();
            let part = chunk.into_data();
            if header_sample.len() < 4096 && !part.is_empty() {
                let need = 4096 - header_sample.len();
                let take = need.min(part.len());
                header_sample.extend_from_slice(&part[..take]);
            }
            if !part.is_empty() {
                content_hasher.update(&part);
                offset = offset.saturating_add(part.len() as u64);
                total_written = total_written.saturating_add(part.len() as u64);
                buf.extend_from_slice(&part);
                while buf.len() >= HOST_ASSET_CHUNK_BYTES {
                    let rest = buf.split_off(HOST_ASSET_CHUNK_BYTES);
                    fabric
                        .local_kv_put(&chunk_key(&slot, next_rev, chunk_idx), &buf)
                        .await
                        .map_err(|e| {
                            ClientError::new(ClientErrorCode::StorageError, e.to_string())
                        })?;
                    chunk_idx = chunk_idx.checked_add(1).ok_or_else(|| {
                        ClientError::invalid_input("host asset chunk count overflow")
                    })?;
                    buf = rest;
                }
            }
            if eof || part.is_empty() {
                break;
            }
        }
        if total_written == 0 {
            return Err(ClientError::invalid_input("host asset file is empty"));
        }
        // Fail-closed verification against TOCTOU mutation during streaming read:
        if total_written != st.size {
            return Err(ClientError::new(
                ClientErrorCode::Conflict,
                "host asset source size changed during commit",
            ));
        }
        if has_version_pin {
            let post_st = caller
                .namespace
                .stat(&vfs_path)
                .await
                .map_err(|e| ClientError::from_vfs("commit host asset post-stat", &e))?;
            if post_st.version_hex != st.version_hex || post_st.size != st.size {
                return Err(ClientError::new(
                    ClientErrorCode::Conflict,
                    "host asset source changed during commit",
                ));
            }
        } else {
            let digest_token = format!(
                "blake3:{}",
                hex::encode(content_hasher.finalize().as_bytes())
            );
            let streamed_pin =
                compute_source_pin(caller_pid, &slot, &vfs_path, total_written, &digest_token);
            if streamed_pin != trimmed_pin {
                return Err(ClientError::new(
                    ClientErrorCode::Conflict,
                    "host asset source content changed between confirmation and commit",
                ));
            }
        }
        let classified = classify_asset_media(&file_name, &header_sample)?;
        if !buf.is_empty() {
            fabric
                .local_kv_put(&chunk_key(&slot, next_rev, chunk_idx), &buf)
                .await
                .map_err(|e| ClientError::new(ClientErrorCode::StorageError, e.to_string()))?;
            chunk_idx = chunk_idx
                .checked_add(1)
                .ok_or_else(|| ClientError::invalid_input("host asset chunk count overflow"))?;
        }
        Ok(classified)
    }
    .await;

    let (mime, kind) = match ingest_res {
        Ok(v) => v,
        Err(err) => {
            delete_revision_chunks(fabric, &slot, next_rev, chunk_idx).await;
            return Err(err);
        }
    };

    let (size_bytes, chunk_count) =
        match (NonZeroU64::new(total_written), NonZeroU32::new(chunk_idx)) {
            (Some(sz), Some(cc)) => (sz, cc),
            _ => {
                delete_revision_chunks(fabric, &slot, next_rev, chunk_idx).await;
                return Err(ClientError::invalid_input("host asset file is empty"));
            }
        };
    let meta = StoredHostAssetMeta {
        revision: next_rev,
        file_name,
        mime,
        kind: kind.into(),
        size_bytes,
        chunk_size: HOST_ASSET_CHUNK_BYTES_U32,
        chunk_count,
    };
    let meta_bytes = VersionedJson::encode_v1(&meta)
        .map_err(|e| ClientError::internal(format!("encode host asset metadata: {e}")))?;
    if let Err(err) = fabric.local_kv_put(&meta_key(&slot), &meta_bytes).await {
        delete_revision_chunks(fabric, &slot, next_rev, chunk_idx).await;
        return Err(ClientError::new(
            ClientErrorCode::StorageError,
            err.to_string(),
        ));
    }
    if let Some(old) = prev {
        delete_revision_chunks(fabric, &slot, old.revision, old.chunk_count.get()).await;
    }
    Ok(meta.into_info(&slot))
}

/// Stores raw host asset bytes directly for `slot` (used by Settings importing a local file).
pub async fn set_host_asset_bytes(
    fabric: &Arc<dyn FabricFacade>,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    file_name: &str,
    bytes: &[u8],
) -> Result<HostAssetInfo, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_write_asset(pm, caller_pid)?;
    if bytes.is_empty() {
        return Err(ClientError::invalid_input("host asset file is empty"));
    }
    let clean_name = sanitize_file_name(file_name);
    let (mime, kind) = classify_asset_media(&clean_name, &bytes[..bytes.len().min(4096)])?;

    let _guard = write_mutex().lock().await;
    let prev = match load_meta(fabric, &slot).await {
        Ok(meta) => meta,
        Err(err) if err.code == ClientErrorCode::StorageVersionTooNew => return Err(err),
        Err(_) => None,
    };
    let next_rev = prev.as_ref().map_or(1, |m| m.revision.saturating_add(1));

    let mut chunk_idx: u32 = 0;
    for slice in bytes.chunks(HOST_ASSET_CHUNK_BYTES) {
        if let Err(err) = fabric
            .local_kv_put(&chunk_key(&slot, next_rev, chunk_idx), slice)
            .await
        {
            delete_revision_chunks(fabric, &slot, next_rev, chunk_idx).await;
            return Err(ClientError::new(
                ClientErrorCode::StorageError,
                err.to_string(),
            ));
        }
        chunk_idx = chunk_idx
            .checked_add(1)
            .ok_or_else(|| ClientError::invalid_input("host asset chunk count overflow"))?;
    }

    let (size_bytes, chunk_count) = match (
        NonZeroU64::new(bytes.len() as u64),
        NonZeroU32::new(chunk_idx),
    ) {
        (Some(sz), Some(cc)) => (sz, cc),
        _ => {
            delete_revision_chunks(fabric, &slot, next_rev, chunk_idx).await;
            return Err(ClientError::invalid_input("host asset file is empty"));
        }
    };
    let meta = StoredHostAssetMeta {
        revision: next_rev,
        file_name: clean_name,
        mime,
        kind: kind.into(),
        size_bytes,
        chunk_size: HOST_ASSET_CHUNK_BYTES_U32,
        chunk_count,
    };
    let meta_bytes = VersionedJson::encode_v1(&meta)
        .map_err(|e| ClientError::internal(format!("encode host asset metadata: {e}")))?;
    if let Err(err) = fabric.local_kv_put(&meta_key(&slot), &meta_bytes).await {
        delete_revision_chunks(fabric, &slot, next_rev, chunk_idx).await;
        return Err(ClientError::new(
            ClientErrorCode::StorageError,
            err.to_string(),
        ));
    }
    if let Some(old) = prev {
        delete_revision_chunks(fabric, &slot, old.revision, old.chunk_count.get()).await;
    }
    Ok(meta.into_info(&slot))
}

/// Clears the active device-local host asset for `slot` and deletes all stored chunks.
pub async fn clear_host_asset(
    fabric: &Arc<dyn FabricFacade>,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
) -> Result<(), ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_write_asset(pm, caller_pid)?;
    let _guard = write_mutex().lock().await;
    let prev = load_meta(fabric, &slot).await.ok().flatten();
    fabric
        .local_kv_delete(&meta_key(&slot))
        .await
        .map_err(|e| ClientError::new(ClientErrorCode::StorageError, e.to_string()))?;
    if let Some(old) = prev {
        delete_revision_chunks(fabric, &slot, old.revision, old.chunk_count.get()).await;
    }
    Ok(())
}

/// Returns metadata for the active device-local host asset in `slot`, if any.
pub async fn get_host_asset_meta(
    fabric: &Arc<dyn FabricFacade>,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
) -> Result<Option<HostAssetInfo>, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_read_asset(pm, caller_pid)?;
    Ok(load_meta(fabric, &slot).await?.map(|m| m.into_info(&slot)))
}

/// Reads an arbitrary byte range from the active device-local host asset in `slot`, fetching
/// only the overlapping 2 MiB chunk(s) for constant-memory HTTP 206 streaming.
pub async fn read_host_asset_range(
    fabric: &Arc<dyn FabricFacade>,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkInfo, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_read_asset(pm, caller_pid)?;
    let Some(meta) = load_meta(fabric, &slot).await? else {
        return Err(ClientError::not_found(format!(
            "no active host asset for slot '{}'",
            slot.as_str()
        )));
    };
    let total = meta.size_bytes.get();
    if offset >= total {
        return Ok(VfsReadChunkInfo {
            data: Vec::new(),
            total_size: total,
            eof: true,
        });
    }
    let req_len = if len == 0 {
        HOST_ASSET_CHUNK_BYTES as u64
    } else {
        len.min(STREAMING_MAX_CHUNK_BYTES)
    };
    let end = offset.saturating_add(req_len).min(total);
    let chunk_size = u64::from(meta.chunk_size.get());
    let start_chunk = u32::try_from(offset / chunk_size)
        .map_err(|_| ClientError::invalid_input("host asset offset out of range"))?;
    let end_chunk = u32::try_from(end.saturating_sub(1) / chunk_size)
        .map_err(|_| ClientError::invalid_input("host asset offset out of range"))?;

    let expected_len = usize::try_from(end - offset)
        .map_err(|_| ClientError::invalid_input("host asset read range too large"))?;
    let mut out = Vec::with_capacity(expected_len);

    for idx in start_chunk..=end_chunk {
        let Some(raw) = fabric
            .local_kv_get(&chunk_key(&slot, meta.revision, idx))
            .await
            .map_err(|e| ClientError::new(ClientErrorCode::StorageError, e.to_string()))?
        else {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("missing host asset chunk {idx}"),
            ));
        };
        let chunk_start_abs = u64::from(idx).saturating_mul(chunk_size);
        let slice_start = usize::try_from(offset.saturating_sub(chunk_start_abs))
            .unwrap_or(raw.len())
            .min(raw.len());
        let slice_end = usize::try_from(end.saturating_sub(chunk_start_abs))
            .unwrap_or(raw.len())
            .min(raw.len());
        if slice_start < slice_end {
            out.extend_from_slice(&raw[slice_start..slice_end]);
        }
    }

    Ok(VfsReadChunkInfo {
        data: out,
        total_size: total,
        eof: end >= total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_host_asset_slots() {
        assert_eq!(
            HostAssetSlot::parse("workbench.backdrop").unwrap().as_str(),
            "workbench.backdrop"
        );
        assert!(HostAssetSlot::parse("custom_slot-1").is_ok());
        assert!(HostAssetSlot::parse("").is_err());
        assert!(HostAssetSlot::parse("../evil").is_err());
        assert!(HostAssetSlot::parse("bad/slot").is_err());
        assert!(HostAssetSlot::parse("a..b").is_err());
        assert!(HostAssetSlot::parse(".leading").is_err());
    }

    #[test]
    fn classifies_supported_image_and_video_and_rejects_other_types() {
        let (mime, kind) = classify_asset_media("hero.png", b"").expect("png");
        assert_eq!(mime, "image/png");
        assert_eq!(kind, HostAssetMediaKind::Image);

        let (mime, kind) = classify_asset_media("loop.mp4", b"").expect("mp4");
        assert_eq!(mime, "video/mp4");
        assert_eq!(kind, HostAssetMediaKind::Video);

        let (mime, kind) =
            classify_asset_media("unknown.bin", b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00")
                .expect("sniffed mp4");
        assert_eq!(mime, "video/mp4");
        assert_eq!(kind, HostAssetMediaKind::Video);

        let (mime, kind) = classify_asset_media("unknown.bin", b"\x1a\x45\xdf\xa3\x93\x42\x82")
            .expect("sniffed webm");
        assert_eq!(mime, "video/webm");
        assert_eq!(kind, HostAssetMediaKind::Video);

        assert!(classify_asset_media("notes.md", b"# hi").is_err());
        assert!(classify_asset_media("archive.zip", b"PK\x03\x04").is_err());
    }

    #[test]
    fn sanitizes_asset_file_names() {
        assert_eq!(sanitize_file_name("/spaces/abc/files/bg.webp"), "bg.webp");
        assert_eq!(sanitize_file_name("..\\evil\nname.mp4"), "evilname.mp4");
        assert_eq!(sanitize_file_name("   "), "asset");
    }

    #[test]
    fn source_pin_changes_when_any_component_differs() {
        let slot = HostAssetSlot::workbench_backdrop();
        let path = VfsPath::parse("/space/bg.png").unwrap();
        let p1 = compute_source_pin(1, &slot, &path, 128, "ver:aa");
        let p2 = compute_source_pin(2, &slot, &path, 128, "ver:aa");
        let p3 = compute_source_pin(1, &slot, &path, 129, "ver:aa");
        let p4 = compute_source_pin(1, &slot, &path, 128, "ver:bb");
        assert_ne!(p1, p2);
        assert_ne!(p1, p3);
        assert_ne!(p1, p4);
    }
}
