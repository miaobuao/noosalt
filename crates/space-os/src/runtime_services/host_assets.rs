//! Device-local encrypted host asset store (`host.assets`).
//!
//! All supported media types (images and videos alike) are stored uniformly in fixed-size
//! 2 MiB chunks inside the node's AEAD-sealed device-local KV (`NS_SEALED_LOCAL_KV`), keyed
//! by validated slot identifier (e.g. `"workbench.backdrop"`), giving identical behavior
//! across Native and Web/WASM32, constant-memory streaming ingest from FS handles or raw
//! bytes, and O(1) byte-range reads for HTTP 206 playback.

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::OnceLock;

use peer_fabric::FabricDataPlane;
use serde::{Deserialize, Serialize};
use space_fs::{FsError, FsNodeKind, FsPath};
use tokio::sync::Mutex;

use super::content_type::sniff_content_type;
use super::error::{ClientError, ClientErrorCode};
use super::manifest::{GrantedCapability, KernelContract, validate_host_asset_slot};
use super::model::{FsReadChunkInfo, HostAssetInfo, HostAssetMediaKind};
use super::process::ProcessManager;
use super::streaming::STREAMING_MAX_CHUNK_BYTES;
use crate::fs::VersionedJson;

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
            .map_err(|e| ClientError::from_fs("host asset slot", &e))?;
        Ok(Self(normalized))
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

fn write_mutex_for(
    fabric: &dyn FabricDataPlane,
    slot: &HostAssetSlot,
) -> std::sync::Arc<Mutex<()>> {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex as StdMutex, Weak};

    type SlotLockMap = BTreeMap<([u8; 32], String), Weak<Mutex<()>>>;
    static LOCKS: OnceLock<StdMutex<SlotLockMap>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| StdMutex::new(BTreeMap::new()));
    let key = (fabric.store_id(), slot.as_str().to_owned());
    let mut guard = table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    guard.insert(key, Arc::downgrade(&created));
    created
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

enum LoadedHostAssetMeta {
    Missing,
    Valid(StoredHostAssetMeta),
    CorruptJson(ClientError),
}

async fn load_meta_classified(
    fabric: &dyn FabricDataPlane,
    slot: &HostAssetSlot,
) -> Result<LoadedHostAssetMeta, ClientError> {
    let raw = fabric
        .local_kv_get(&meta_key(slot))
        .await
        .map_err(|e| ClientError::from_fabric("load host asset metadata", &e))?;
    let Some(bytes) = raw else {
        return Ok(LoadedHostAssetMeta::Missing);
    };
    match VersionedJson::decode_v1(&bytes, "decode host asset metadata") {
        Ok(meta) => Ok(LoadedHostAssetMeta::Valid(meta)),
        Err(e @ FsError::VersionTooNew { .. }) => Err(ClientError::new(
            ClientErrorCode::StorageVersionTooNew,
            e.to_string(),
        )),
        Err(other) => Ok(LoadedHostAssetMeta::CorruptJson(ClientError::new(
            ClientErrorCode::StorageCorrupt,
            other.to_string(),
        ))),
    }
}

async fn load_meta(
    fabric: &dyn FabricDataPlane,
    slot: &HostAssetSlot,
) -> Result<Option<StoredHostAssetMeta>, ClientError> {
    match load_meta_classified(fabric, slot).await? {
        LoadedHostAssetMeta::Missing => Ok(None),
        LoadedHostAssetMeta::Valid(meta) => Ok(Some(meta)),
        LoadedHostAssetMeta::CorruptJson(err) => Err(err),
    }
}

async fn load_meta_for_mutation(
    fabric: &dyn FabricDataPlane,
    slot: &HostAssetSlot,
) -> Result<Option<StoredHostAssetMeta>, ClientError> {
    match load_meta_classified(fabric, slot).await? {
        LoadedHostAssetMeta::Missing | LoadedHostAssetMeta::CorruptJson(_) => Ok(None),
        LoadedHostAssetMeta::Valid(meta) => Ok(Some(meta)),
    }
}

async fn delete_revision_chunks(
    fabric: &dyn FabricDataPlane,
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
        .map_err(|e| ClientError::from_fs("host asset read pid", &e))?;
    if proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::HostAssetsRead,
    )) || proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::HostAssetsWrite,
    )) {
        Ok(())
    } else {
        Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "permission denied: kernel.host.assets.read@1 required",
        ))
    }
}

fn ensure_can_write_asset(pm: &ProcessManager, pid: u64) -> Result<(), ClientError> {
    let proc_ref = pm
        .process(pid)
        .map_err(|e| ClientError::from_fs("host asset write pid", &e))?;
    if proc_ref.has_capability(&GrantedCapability::kernel_srv(
        KernelContract::HostAssetsWrite,
    )) {
        Ok(())
    } else {
        Err(ClientError::new(
            ClientErrorCode::PermissionDenied,
            "permission denied: kernel.host.assets.write@1 required",
        ))
    }
}

/// Streams a verified media file from `caller_pid`'s FS namespace (including `/open/<handle>`
/// mounts passed over userland `/srv`) into encrypted device-local 2 MiB chunks for `slot`.
/// Strictly gated by `kernel.host.assets.write@1` with constant-memory streaming ingest.
pub async fn commit_host_asset_from_fs_path(
    fabric: &dyn FabricDataPlane,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    raw_path: &str,
) -> Result<HostAssetInfo, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_write_asset(pm, caller_pid)?;
    let caller = pm
        .process(caller_pid)
        .map_err(|e| ClientError::from_fs("commit host asset pid", &e))?;
    let fs_path =
        FsPath::parse(raw_path).map_err(|e| ClientError::from_fs("commit host asset path", &e))?;
    let st = caller
        .namespace
        .stat(&fs_path)
        .await
        .map_err(|e| ClientError::from_fs("commit host asset stat", &e))?;
    if st.kind == FsNodeKind::Directory {
        return Err(ClientError::new(
            ClientErrorCode::IsADirectory,
            "cannot use a directory as a host asset",
        ));
    }
    if st.size == 0 {
        return Err(ClientError::invalid_input("host asset file is empty"));
    }
    let file_name = sanitize_file_name(fs_path.file_name().unwrap_or("asset"));

    let slot_lock = write_mutex_for(fabric, &slot);
    let _guard = slot_lock.lock().await;
    let prev = load_meta_for_mutation(fabric, &slot).await?;
    let next_rev = prev.as_ref().map_or(1, |m| m.revision.saturating_add(1));

    let mut offset: u64 = 0;
    let mut total_written: u64 = 0;
    let mut chunk_idx: u32 = 0;
    let mut buf: Vec<u8> = Vec::new();
    let mut header_sample: Vec<u8> = Vec::new();

    let ingest_res: Result<(String, HostAssetMediaKind), ClientError> = async {
        loop {
            let chunk = caller
                .namespace
                .read_range(&fs_path, offset, HOST_ASSET_CHUNK_BYTES as u64)
                .await
                .map_err(|e| ClientError::from_fs("commit host asset read", &e))?;
            let eof = chunk.eof();
            let part = chunk.into_data();
            if header_sample.len() < 4096 && !part.is_empty() {
                let need = 4096 - header_sample.len();
                let take = need.min(part.len());
                header_sample.extend_from_slice(&part[..take]);
            }
            if !part.is_empty() {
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
    fabric: &dyn FabricDataPlane,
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

    let slot_lock = write_mutex_for(fabric, &slot);
    let _guard = slot_lock.lock().await;
    let prev = load_meta_for_mutation(fabric, &slot).await?;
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
    fabric: &dyn FabricDataPlane,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
) -> Result<(), ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_write_asset(pm, caller_pid)?;
    let slot_lock = write_mutex_for(fabric, &slot);
    let _guard = slot_lock.lock().await;
    let prev = load_meta_for_mutation(fabric, &slot).await?;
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
    fabric: &dyn FabricDataPlane,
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
    fabric: &dyn FabricDataPlane,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    offset: u64,
    len: u64,
) -> Result<FsReadChunkInfo, ClientError> {
    read_host_asset_range_pinned(fabric, pm, caller_pid, raw_slot, None, offset, len).await
}

/// Revision-pinned variant of [`read_host_asset_range`] that fails with `Conflict` if the active
/// host asset revision changed mid-stream, preventing cross-revision byte splicing.
pub async fn read_host_asset_range_pinned(
    fabric: &dyn FabricDataPlane,
    pm: &ProcessManager,
    caller_pid: u64,
    raw_slot: &str,
    expected_revision: Option<u64>,
    offset: u64,
    len: u64,
) -> Result<FsReadChunkInfo, ClientError> {
    let slot = HostAssetSlot::parse(raw_slot)?;
    ensure_can_read_asset(pm, caller_pid)?;
    let Some(meta) = load_meta(fabric, &slot).await? else {
        return Err(ClientError::not_found(format!(
            "no active host asset for slot '{}'",
            slot.as_str()
        )));
    };
    if expected_revision.is_some_and(|rev| meta.revision != rev) {
        return Err(ClientError::new(
            ClientErrorCode::Conflict,
            format!(
                "host asset revision changed for slot '{}' (active {})",
                slot.as_str(),
                meta.revision
            ),
        ));
    }
    let total = meta.size_bytes.get();
    if offset >= total {
        return Ok(FsReadChunkInfo {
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

    Ok(FsReadChunkInfo {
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
}
