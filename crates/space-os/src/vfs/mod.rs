//! Unified Plan 9 9P Capability VFS (`File | Dir | AppendLog + TMP`).
//! Strictly isolated: imports ONLY `crate::projectors`, `peer_fabric`, and `space_vfs`
//! (MUST NOT import `crate::runtime_services`).

pub mod backends;
pub mod local_fs;
pub mod partitions;

pub use backends::{
    MultiSpaceBackend, QuarantineReason, QuarantinedDirEntry, ResolvedObjectRef,
    SpaceResourceBackend, SpaceStreamingWriteTarget, SpaceVfsBackend, base_policy_to_vfs,
    map_fabric_err, node_kind_to_vfs, vfs_policy_to_base,
};
pub use local_fs::LocalFsBackend;
pub use partitions::{
    AppDataDirResolution, AppDataMergeOutcome, DOMAIN_PARTITIONS, DomainPartitions,
    ETC_MEMBERS_DIR_NAME, MEMBER_AVATARS_DIR_NAME, MEMBER_PROFILES_LOG_NAME, PARTITION_APPS,
    PARTITION_DATA, PARTITION_ETC, PARTITION_FILES, PARTITION_SHARE, anchor_files_subpath,
    ensure_app_data_dir, ensure_domain_five_partitions, ensure_etc_members_layout,
    ensure_managers_only_dir, ensure_member_profiles_log, merge_app_data_conflicts,
    resolve_app_data_dir, resolve_data_partition_dir, resolve_etc_members_dir,
    resolve_member_avatars_dir, resolve_member_profiles_log,
};

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use peer_fabric::{
    AccessDomainId, AppendRecordRequest, BaseWritePolicy, BlobCompressionPolicy, BlobRef,
    BoundedCanonicalSet, DagPolicy, FabricError, FabricFacade, InlinePayload,
    MAX_INLINE_RECORD_BYTES, MAX_LOG_PARENTS, MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD,
    ObjectGenesisV1, ObjectId, RecordId, RecordPayloadV1, RecordSummaryPage, RetentionRef,
    STORAGE_VERSION_V1, StorageGateAction, StorageGateError, SubkeyClaimV1, TipsPageLimit,
    TipsQuery, TypeId, WireValue, WritePolicy, evaluate_numeric_storage_gate,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use space_vfs::{VfsCapability, VfsError, VfsPath};

use crate::projectors::{
    DirEntryName, DirEntryView, DirOpV1, FileContentView, LogEventView, LogMutationOp,
    LogPayloadV1, NodeFlags, NodeKind, TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG, project_dir,
    project_file, project_log,
};

/// JSON schema version witness locked strictly to `1` across all L4 persisted/manifest documents.
/// Makes representing or deserializing any `schema_version != 1` impossible by construction.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct SchemaVersionV1;

impl SchemaVersionV1 {
    pub const VALUE: u64 = 1;
}

impl Serialize for SchemaVersionV1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(Self::VALUE)
    }
}

impl<'de> Deserialize<'de> for SchemaVersionV1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        if raw != Self::VALUE {
            return Err(serde::de::Error::custom(format!(
                "unsupported schema_version {raw} (expected {})",
                Self::VALUE
            )));
        }
        Ok(Self)
    }
}

#[derive(Deserialize)]
struct JsonSchemaVersionProbe {
    #[serde(default, alias = "schemaVersion")]
    schema_version: Option<u64>,
}

#[derive(Serialize)]
struct VersionedJsonEncodeEnvelope<'a, T: Serialize> {
    schema_version: SchemaVersionV1,
    #[serde(flatten)]
    body: &'a T,
}

#[derive(Deserialize)]
struct VersionedJsonDecodeEnvelope<T> {
    #[serde(default, alias = "schemaVersion")]
    #[expect(
        dead_code,
        reason = "consumes schema_version/schemaVersion so flattened payload structs stay version-agnostic"
    )]
    schema_version: SchemaVersionV1,
    #[serde(flatten)]
    body: T,
}

/// Sealed version-gated JSON persistence envelope (`schema_version = 1`).
///
/// Serializes flat as `{"schema_version": 1, ...}` so persisted payload structs never repeat or
/// omit `schema_version`, and decoding always runs [`evaluate_numeric_storage_gate`] before
/// deserializing `T` (distinguishing `VfsError::VersionTooNew` from malformed/corrupt JSON).
pub struct VersionedJson<T>(std::marker::PhantomData<T>);

impl<T> VersionedJson<T> {
    pub fn encode_v1(body: &T) -> Result<Vec<u8>, VfsError>
    where
        T: Serialize,
    {
        serde_json::to_vec(&VersionedJsonEncodeEnvelope {
            schema_version: SchemaVersionV1,
            body,
        })
        .map_err(|e| VfsError::Backend(e.to_string()))
    }

    pub fn encode_pretty_v1(body: &T) -> Result<Vec<u8>, VfsError>
    where
        T: Serialize,
    {
        serde_json::to_vec_pretty(&VersionedJsonEncodeEnvelope {
            schema_version: SchemaVersionV1,
            body,
        })
        .map_err(|e| VfsError::Backend(e.to_string()))
    }

    pub fn decode_v1(bytes: &[u8], context: &str) -> Result<T, VfsError>
    where
        T: DeserializeOwned,
    {
        if let Ok(probe) = serde_json::from_slice::<JsonSchemaVersionProbe>(bytes)
            && let Some(raw_ver) = probe.schema_version
        {
            match evaluate_numeric_storage_gate(Some(raw_ver), false, STORAGE_VERSION_V1) {
                Ok(StorageGateAction::Ready) => {}
                Ok(StorageGateAction::Bootstrap(_) | StorageGateAction::Upgrade { .. }) => {
                    return Err(VfsError::Backend(format!(
                        "{context}: unsupported schema_version {raw_ver} (expected {STORAGE_VERSION_V1})"
                    )));
                }
                Err(StorageGateError::TooNew { found, supported }) => {
                    return Err(VfsError::VersionTooNew {
                        found: Some(found),
                        supported,
                    });
                }
                Err(
                    StorageGateError::MissingVersionOnNonEmptyStore
                    | StorageGateError::CorruptVersionHeader,
                ) => {
                    return Err(VfsError::Backend(format!(
                        "{context}: unsupported schema_version {raw_ver} (expected {STORAGE_VERSION_V1})"
                    )));
                }
            }
        }
        let env: VersionedJsonDecodeEnvelope<T> = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::Backend(format!("{context}: {e}")))?;
        Ok(env.body)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MountSpec {
    pub mount_path: VfsPath,
    pub domain: AccessDomainId,
    pub root_dir: ObjectId,
    pub capabilities: BTreeSet<VfsCapability>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VfsNodeStat {
    pub path: VfsPath,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub kind: NodeKind,
    pub flags: NodeFlags,
}

struct MountTable {
    mounts: BTreeMap<VfsPath, MountSpec>,
}

/// Per-process 9P capability namespace bound to a `mount_revocation_epoch`.
#[derive(Clone)]
pub struct ProcessNamespace {
    vfs: Arc<SpaceVfs>,
    bound_epoch: NonZeroU64,
    allowed_caps: BTreeSet<VfsCapability>,
}

impl ProcessNamespace {
    fn check_epoch_and_cap(&self, path: &VfsPath, cap: VfsCapability) -> Result<(), VfsError> {
        if self.vfs.current_revocation_epoch() != self.bound_epoch {
            return Err(VfsError::SessionInvalidated);
        }
        if !self.allowed_caps.contains(&cap) {
            return Err(VfsError::PermissionDenied);
        }
        let (mount, _) = self.vfs.resolve_mount(path)?;
        if !mount.capabilities.contains(&cap) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }

    pub async fn stat(&self, path: &VfsPath) -> Result<VfsNodeStat, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Read)?;
        self.vfs.stat(path).await
    }

    pub async fn readdir(&self, path: &VfsPath) -> Result<Vec<DirEntryView>, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::List)?;
        self.vfs.readdir(path).await
    }

    pub async fn mkdir(&self, path: &VfsPath, flags: NodeFlags) -> Result<ObjectId, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Create)?;
        self.vfs.mkdir(path, flags).await
    }

    pub async fn write_file(
        &self,
        path: &VfsPath,
        data: &[u8],
        compression: BlobCompressionPolicy,
        flags: NodeFlags,
    ) -> Result<(ObjectId, RecordId), VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Write)?;
        if matches!(self.vfs.stat(path).await, Err(VfsError::NotFound)) {
            self.check_epoch_and_cap(path, VfsCapability::Create)?;
        }
        self.vfs.write_file(path, data, compression, flags).await
    }

    pub async fn read_file(&self, path: &VfsPath) -> Result<Vec<u8>, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Read)?;
        self.vfs.read_file(path).await
    }

    pub async fn read_file_range(
        &self,
        path: &VfsPath,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Read)?;
        self.vfs.read_file_range(path, offset, len).await
    }

    pub async fn read_file_tips(
        &self,
        path: &VfsPath,
        cursor: Option<RecordId>,
        limit: u16,
    ) -> Result<RecordSummaryPage, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Read)?;
        self.vfs.read_file_tips(path, cursor, limit).await
    }

    pub async fn merge_file(
        &self,
        path: &VfsPath,
        data: &[u8],
        compression: BlobCompressionPolicy,
    ) -> Result<RecordId, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Write)?;
        self.vfs.merge_file(path, data, compression).await
    }

    pub async fn rename(&self, from: &VfsPath, new_name: &str) -> Result<RecordId, VfsError> {
        self.check_epoch_and_cap(from, VfsCapability::Write)?;
        self.vfs.rename_entry(from, new_name).await
    }

    pub async fn remove(&self, path: &VfsPath) -> Result<RecordId, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Delete)?;
        self.vfs.remove_entry(path).await
    }

    pub async fn create_log(&self, path: &VfsPath, flags: NodeFlags) -> Result<ObjectId, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Create)?;
        self.vfs.create_log(path, flags).await
    }

    pub async fn append_log(
        &self,
        path: &VfsPath,
        body: Vec<u8>,
        attachments: Vec<RetentionRef>,
    ) -> Result<(SubkeyClaimV1, RecordId), VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Write)?;
        self.vfs.append_log(path, body, attachments).await
    }

    pub async fn mutate_log(
        &self,
        path: &VfsPath,
        target_subkey: SubkeyClaimV1,
        target_parents: Vec<RecordId>,
        op: LogMutationOp,
        attachments: Vec<RetentionRef>,
    ) -> Result<RecordId, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Write)?;
        self.vfs
            .mutate_log(path, target_subkey, target_parents, op, attachments)
            .await
    }

    pub async fn read_log(&self, path: &VfsPath) -> Result<Vec<LogEventView>, VfsError> {
        self.check_epoch_and_cap(path, VfsCapability::Read)?;
        self.vfs.read_log(path).await
    }
}

pub struct SpaceVfs {
    fabric: Arc<dyn FabricFacade>,
    mounts: Mutex<MountTable>,
    revocation_epoch: AtomicU64,
    nonce_counter: Mutex<u64>,
}

impl SpaceVfs {
    pub fn new(fabric: Arc<dyn FabricFacade>) -> Arc<Self> {
        Arc::new(Self {
            fabric,
            mounts: Mutex::new(MountTable {
                mounts: BTreeMap::new(),
            }),
            revocation_epoch: AtomicU64::new(1),
            nonce_counter: Mutex::new(1),
        })
    }

    fn bump_revocation_epoch(&self) {
        let _prev = self
            .revocation_epoch
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                Some(cur.saturating_add(1).max(1))
            });
    }

    fn next_nonce(&self, salt: &[u8]) -> [u8; 32] {
        let seq = self
            .nonce_counter
            .lock()
            .map(|mut c| {
                let v = *c;
                *c = c.saturating_add(1);
                v
            })
            .unwrap_or(1);
        let mut enc = peer_fabric::Encoder::default();
        enc.unsigned(seq);
        enc.bytes(salt);
        *peer_fabric::derive_content_hash(&enc.into_bytes()).as_bytes()
    }

    pub fn current_revocation_epoch(&self) -> NonZeroU64 {
        let raw = self.revocation_epoch.load(Ordering::Acquire);
        NonZeroU64::new(raw).unwrap_or(NonZeroU64::MIN)
    }

    pub fn revoke_all_namespaces(&self) {
        self.bump_revocation_epoch();
    }

    pub fn mount(&self, spec: MountSpec) {
        if let Ok(mut m) = self.mounts.lock() {
            let replaced = m.mounts.insert(spec.mount_path.clone(), spec).is_some();
            if replaced {
                self.bump_revocation_epoch();
            }
        }
    }

    pub fn open_process_namespace(
        self: &Arc<Self>,
        allowed_caps: BTreeSet<VfsCapability>,
    ) -> ProcessNamespace {
        ProcessNamespace {
            vfs: Arc::clone(self),
            bound_epoch: self.current_revocation_epoch(),
            allowed_caps,
        }
    }

    fn map_err(err: FabricError) -> VfsError {
        match err {
            FabricError::Unauthorized => VfsError::PermissionDenied,
            FabricError::Rejected(k) => VfsError::Backend(format!("{k:?}")),
            FabricError::RoutedToLocalWork(reason) => VfsError::Backend(format!("{reason:?}")),
            FabricError::Node(n) => VfsError::Backend(format!("{n:?}")),
            FabricError::Transport(s) => VfsError::Backend(s),
        }
    }

    fn resolve_mount(&self, path: &VfsPath) -> Result<(MountSpec, Vec<String>), VfsError> {
        let guard = self
            .mounts
            .lock()
            .map_err(|_| VfsError::Backend("mount lock poisoned".into()))?;
        let mut best: Option<(&VfsPath, &MountSpec)> = None;
        for (mp, spec) in &guard.mounts {
            if path.strip_prefix(mp).is_some()
                && best.is_none_or(|(prev, _)| mp.as_str().len() > prev.as_str().len())
            {
                best = Some((mp, spec));
            }
        }
        let Some((mp, spec)) = best else {
            return Err(VfsError::NotFound);
        };
        let tail = path.strip_prefix(mp).ok_or(VfsError::NotFound)?;
        let segments: Vec<String> = tail
            .as_str()
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        Ok((spec.clone(), segments))
    }

    async fn walk_to_node(
        &self,
        path: &VfsPath,
    ) -> Result<
        (
            VfsNodeStat,
            Option<(AccessDomainId, ObjectId, DirEntryView)>,
        ),
        VfsError,
    > {
        let (mount, segments) = self.resolve_mount(path)?;
        let mut cur_domain = mount.domain;
        let mut cur_obj = mount.root_dir;
        let mut cur_kind = NodeKind::Dir;
        let mut cur_flags = NodeFlags::NONE;
        let mut parent_info = None;
        let mut visited = std::collections::BTreeSet::new();
        visited.insert(cur_obj);

        let domain_roots: std::collections::BTreeSet<ObjectId> = self
            .fabric
            .domain_info(mount.domain)
            .await
            .map_err(Self::map_err)?
            .map(|i| i.domain_roots.into_iter().collect())
            .unwrap_or_default();

        for seg in segments {
            if cur_kind != NodeKind::Dir {
                return Err(VfsError::NotADirectory);
            }
            let recs = self
                .fabric
                .list_object_records(cur_domain, cur_obj)
                .await
                .map_err(Self::map_err)?;
            let cur_policy = crate::projectors::extract_object_genesis(&recs)
                .map(|g| crate::projectors::extract_base_write_policy(g.write_policy));
            let proj = project_dir(cur_domain, cur_obj, &recs);
            let mut matched: Option<DirEntryView> = None;
            for entry in proj.entries {
                if entry.name != seg {
                    continue;
                }
                if entry.target_domain != mount.domain {
                    return Err(VfsError::PermissionDenied);
                }
                if visited.contains(&entry.target_object)
                    || domain_roots.contains(&entry.target_object)
                {
                    return Err(VfsError::PermissionDenied);
                }
                let target_recs = match self
                    .fabric
                    .list_object_records(entry.target_domain, entry.target_object)
                    .await
                {
                    Ok(r) => r,
                    Err(FabricError::Rejected(peer_fabric::KernelError::UnknownObject)) => {
                        continue;
                    }
                    Err(err) => return Err(Self::map_err(err)),
                };
                let Some((target_genesis, genesis_phase)) =
                    crate::projectors::extract_object_genesis_with_phase(&target_recs)
                else {
                    // Fail closed on missing genesis on partial replicas.
                    continue;
                };
                let expected_type = match entry.kind {
                    NodeKind::File => crate::projectors::TYPE_CORE_FILE,
                    NodeKind::Dir => crate::projectors::TYPE_CORE_DIR,
                    NodeKind::AppendLog => crate::projectors::TYPE_CORE_LOG,
                };
                if target_genesis.type_id.as_str() != expected_type {
                    if cur_policy == Some(peer_fabric::BaseWritePolicy::DomainEditors) {
                        continue;
                    }
                    return Err(VfsError::PermissionDenied);
                }
                let is_container = matches!(entry.kind, NodeKind::Dir | NodeKind::AppendLog);
                if is_container
                    && !matches!(
                        target_genesis.write_policy,
                        WritePolicy::SubkeyAuthorOnly { .. }
                    )
                {
                    if cur_policy == Some(peer_fabric::BaseWritePolicy::DomainEditors) {
                        continue;
                    }
                    return Err(VfsError::PermissionDenied);
                }
                let target_policy =
                    crate::projectors::extract_base_write_policy(target_genesis.write_policy);
                if cur_policy == Some(peer_fabric::BaseWritePolicy::DomainEditors) {
                    if is_container && target_policy != peer_fabric::BaseWritePolicy::DomainEditors
                    {
                        let creator_role = self
                            .fabric
                            .effective_role_at_phase(
                                entry.target_domain,
                                target_genesis.creator_user,
                                genesis_phase,
                            )
                            .await
                            .map_err(Self::map_err)?;
                        let linker_role = self
                            .fabric
                            .effective_role_at_phase(
                                mount.domain,
                                entry.entry_subkey.owner_user,
                                entry.origin_policy_phase,
                            )
                            .await
                            .map_err(Self::map_err)?;
                        if !(backends::allows_container_write_policy(
                            cur_policy,
                            target_policy,
                            creator_role,
                        ) && backends::allows_container_write_policy(
                            cur_policy,
                            target_policy,
                            linker_role,
                        )) {
                            continue;
                        }
                    } else if entry.kind == NodeKind::File
                        && target_policy == peer_fabric::BaseWritePolicy::ManagersOnly
                    {
                        let linker_role = self
                            .fabric
                            .effective_role_at_phase(
                                mount.domain,
                                entry.entry_subkey.owner_user,
                                entry.origin_policy_phase,
                            )
                            .await
                            .map_err(Self::map_err)?;
                        if !matches!(
                            linker_role,
                            Some(peer_fabric::Role::Owner | peer_fabric::Role::Manager)
                        ) {
                            return Err(VfsError::PermissionDenied);
                        }
                    }
                }
                if matched.is_some() {
                    return Err(VfsError::Conflict);
                }
                matched = Some(entry);
            }
            let entry = matched.ok_or(VfsError::NotFound)?;
            if !visited.insert(entry.target_object) {
                return Err(VfsError::PermissionDenied);
            }
            parent_info = Some((cur_domain, cur_obj, entry.clone()));
            cur_domain = entry.target_domain;
            cur_obj = entry.target_object;
            cur_kind = entry.kind;
            cur_flags = entry.flags;
        }

        Ok((
            VfsNodeStat {
                path: path.clone(),
                domain: cur_domain,
                object: cur_obj,
                kind: cur_kind,
                flags: cur_flags,
            },
            parent_info,
        ))
    }

    async fn resolve_parent(
        &self,
        path: &VfsPath,
    ) -> Result<(VfsNodeStat, DirEntryName), VfsError> {
        let parent_path = path.parent().ok_or(VfsError::InvalidPath)?;
        let raw_name = path.file_name().ok_or(VfsError::InvalidPath)?;
        let name = DirEntryName::parse(raw_name).map_err(|_| VfsError::InvalidPath)?;
        let (parent_stat, _) = self.walk_to_node(&parent_path).await?;
        if parent_stat.kind != NodeKind::Dir {
            return Err(VfsError::NotADirectory);
        }
        Ok((parent_stat, name))
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "internal directory entry linking helper"
    )]
    async fn link_child_in_dir(
        &self,
        dir_domain: AccessDomainId,
        dir_obj: ObjectId,
        name: DirEntryName,
        target_domain: AccessDomainId,
        target_object: ObjectId,
        kind: NodeKind,
        flags: NodeFlags,
    ) -> Result<RecordId, VfsError> {
        let user = self.fabric.local_user().await.map_err(Self::map_err)?;
        let tips_page = self
            .fabric
            .read_tips(TipsQuery {
                domain: dir_domain,
                object: dir_obj,
                cursor: None,
                limit: TipsPageLimit::DEFAULT,
            })
            .await
            .map_err(Self::map_err)?;
        let parents = BoundedCanonicalSet::try_new(
            tips_page.items().iter().map(|s| s.record_id).collect(),
        )
        .map_err(|_| VfsError::InvalidInput("directory tip count exceeds parent cap".into()))?;
        let entry_subkey = SubkeyClaimV1 {
            owner_user: user,
            nonce: self.next_nonce(name.as_bytes()),
        };
        let op = DirOpV1::CreateEntry {
            entry_subkey,
            name,
            target_domain,
            target_object,
            kind,
            flags,
        };
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(op.to_canonical_bytes())
                .map_err(|e| VfsError::Backend(format!("{e:?}")))?,
        );
        let retained = BoundedCanonicalSet::singleton(RetentionRef::Object {
            domain: target_domain,
            object: target_object,
        })
        .map_err(|_| VfsError::Backend("retention ref limit exceeded".into()))?;
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents,
                subkey: Some(entry_subkey),
                payload,
                retained_refs: retained,
            })
            .await
            .map_err(Self::map_err)
    }

    async fn encode_file_payload(
        &self,
        domain: AccessDomainId,
        data: &[u8],
        compression: BlobCompressionPolicy,
    ) -> Result<
        (
            RecordPayloadV1,
            BoundedCanonicalSet<RetentionRef, MAX_RETAINED_REFS_PER_RECORD>,
        ),
        VfsError,
    > {
        if !data.is_empty()
            && data.len() <= MAX_INLINE_RECORD_BYTES
            && compression == BlobCompressionPolicy::default()
        {
            let inline =
                InlinePayload::from_slice(data).map_err(|e| VfsError::Backend(format!("{e:?}")))?;
            return Ok((
                RecordPayloadV1::Inline(inline),
                BoundedCanonicalSet::empty(),
            ));
        }
        if data.is_empty() {
            // Empty byte file stored as 0-chunk BlobRef (Inline forbids empty bytes).
            let blob = BlobRef::new(domain, Vec::new())
                .map_err(|e| VfsError::Backend(format!("{e:?}")))?;
            let retained = BoundedCanonicalSet::singleton(RetentionRef::Blob(blob.clone()))
                .map_err(|_| VfsError::Backend("retention ref limit exceeded".into()))?;
            return Ok((RecordPayloadV1::External(blob), retained));
        }
        let sid = self
            .fabric
            .begin_blob_write(domain, compression)
            .await
            .map_err(Self::map_err)?;
        self.fabric
            .write_blob_chunk(sid, Bytes::copy_from_slice(data))
            .await
            .map_err(Self::map_err)?;
        let blob = self
            .fabric
            .commit_blob_write(sid)
            .await
            .map_err(Self::map_err)?;
        let retained = BoundedCanonicalSet::singleton(RetentionRef::Blob(blob.clone()))
            .map_err(|_| VfsError::Backend("retention ref limit exceeded".into()))?;
        Ok((RecordPayloadV1::External(blob), retained))
    }

    pub async fn stat(&self, path: &VfsPath) -> Result<VfsNodeStat, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        Ok(stat)
    }

    pub async fn readdir(&self, path: &VfsPath) -> Result<Vec<DirEntryView>, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::Dir {
            return Err(VfsError::NotADirectory);
        }
        let recs = self
            .fabric
            .list_object_records(stat.domain, stat.object)
            .await
            .map_err(Self::map_err)?;
        let cur_policy = crate::projectors::extract_object_genesis(&recs)
            .map(|g| crate::projectors::extract_base_write_policy(g.write_policy));
        let entries = project_dir(stat.domain, stat.object, &recs).entries;
        let mut visible = Vec::with_capacity(entries.len());
        for entry in entries {
            if entry.target_domain != stat.domain {
                visible.push(entry);
                continue;
            }
            let target_recs = match self
                .fabric
                .list_object_records(entry.target_domain, entry.target_object)
                .await
            {
                Ok(r) => r,
                Err(FabricError::Rejected(peer_fabric::KernelError::UnknownObject)) => continue,
                Err(err) => return Err(Self::map_err(err)),
            };
            let Some((target_genesis, genesis_phase)) =
                crate::projectors::extract_object_genesis_with_phase(&target_recs)
            else {
                continue;
            };
            let expected_type = match entry.kind {
                NodeKind::File => crate::projectors::TYPE_CORE_FILE,
                NodeKind::Dir => crate::projectors::TYPE_CORE_DIR,
                NodeKind::AppendLog => crate::projectors::TYPE_CORE_LOG,
            };
            if target_genesis.type_id.as_str() != expected_type {
                continue;
            }
            let is_container = matches!(entry.kind, NodeKind::Dir | NodeKind::AppendLog);
            if is_container
                && !matches!(
                    target_genesis.write_policy,
                    WritePolicy::SubkeyAuthorOnly { .. }
                )
            {
                continue;
            }
            let target_policy =
                crate::projectors::extract_base_write_policy(target_genesis.write_policy);
            if cur_policy == Some(peer_fabric::BaseWritePolicy::DomainEditors) {
                if is_container && target_policy != peer_fabric::BaseWritePolicy::DomainEditors {
                    let creator_role = self
                        .fabric
                        .effective_role_at_phase(
                            entry.target_domain,
                            target_genesis.creator_user,
                            genesis_phase,
                        )
                        .await
                        .map_err(Self::map_err)?;
                    let linker_role = self
                        .fabric
                        .effective_role_at_phase(
                            stat.domain,
                            entry.entry_subkey.owner_user,
                            entry.origin_policy_phase,
                        )
                        .await
                        .map_err(Self::map_err)?;
                    if !(backends::allows_container_write_policy(
                        cur_policy,
                        target_policy,
                        creator_role,
                    ) && backends::allows_container_write_policy(
                        cur_policy,
                        target_policy,
                        linker_role,
                    )) {
                        continue;
                    }
                } else if entry.kind == NodeKind::File
                    && target_policy == peer_fabric::BaseWritePolicy::ManagersOnly
                {
                    let linker_role = self
                        .fabric
                        .effective_role_at_phase(
                            stat.domain,
                            entry.entry_subkey.owner_user,
                            entry.origin_policy_phase,
                        )
                        .await
                        .map_err(Self::map_err)?;
                    if !matches!(
                        linker_role,
                        Some(peer_fabric::Role::Owner | peer_fabric::Role::Manager)
                    ) {
                        continue;
                    }
                }
            }
            visible.push(entry);
        }
        Ok(visible)
    }

    pub async fn mkdir(&self, path: &VfsPath, flags: NodeFlags) -> Result<ObjectId, VfsError> {
        let (parent, name) = self.resolve_parent(path).await?;
        let user = self.fabric.local_user().await.map_err(Self::map_err)?;
        let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| VfsError::Backend(e.to_string()))?;
        let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: dir_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: BaseWritePolicy::DomainEditors,
            },
            dag_policy,
            flags: flags.to_object_flags(),
            creator_user: user,
            creation_nonce: self.next_nonce(path.as_str().as_bytes()),
            initial_content_root: None,
        };
        let (dir_obj, _) = self
            .fabric
            .create_object(parent.domain, spec, None, BoundedCanonicalSet::empty())
            .await
            .map_err(Self::map_err)?;
        self.link_child_in_dir(
            parent.domain,
            parent.object,
            name,
            parent.domain,
            dir_obj,
            NodeKind::Dir,
            flags,
        )
        .await?;
        Ok(dir_obj)
    }

    pub async fn write_file(
        &self,
        path: &VfsPath,
        data: &[u8],
        compression: BlobCompressionPolicy,
        flags: NodeFlags,
    ) -> Result<(ObjectId, RecordId), VfsError> {
        match self.walk_to_node(path).await {
            Ok((existing, _)) => {
                if existing.kind != NodeKind::File {
                    return Err(VfsError::IsADirectory);
                }
                let tips_page = self
                    .fabric
                    .read_tips(TipsQuery {
                        domain: existing.domain,
                        object: existing.object,
                        cursor: None,
                        limit: TipsPageLimit::DEFAULT,
                    })
                    .await
                    .map_err(Self::map_err)?;
                let parents = BoundedCanonicalSet::try_new(
                    tips_page.items().iter().map(|s| s.record_id).collect(),
                )
                .map_err(|_| VfsError::InvalidInput("file tip count exceeds parent cap".into()))?;
                let effective_compression = if existing.flags.is_no_compress() {
                    BlobCompressionPolicy::Off
                } else {
                    compression
                };
                let (payload, retained) = self
                    .encode_file_payload(existing.domain, data, effective_compression)
                    .await?;
                let rid = self
                    .fabric
                    .append_record(AppendRecordRequest {
                        domain: existing.domain,
                        object: existing.object,
                        parents,
                        subkey: None,
                        payload,
                        retained_refs: retained,
                    })
                    .await
                    .map_err(Self::map_err)?;
                Ok((existing.object, rid))
            }
            Err(VfsError::NotFound) => {
                let (parent, name) = self.resolve_parent(path).await?;
                let user = self.fabric.local_user().await.map_err(Self::map_err)?;
                let effective_compression = if flags.is_no_compress() {
                    BlobCompressionPolicy::Off
                } else {
                    compression
                };
                let (payload, retained) = self
                    .encode_file_payload(parent.domain, data, effective_compression)
                    .await?;
                let file_type =
                    TypeId::new(TYPE_CORE_FILE).map_err(|e| VfsError::Backend(e.to_string()))?;
                let dag_policy = DagPolicy::mergeable(MAX_MERGEABLE_PARENTS)
                    .map_err(|e| VfsError::Backend(e.to_string()))?;
                let spec = ObjectGenesisV1 {
                    type_id: file_type,
                    write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy,
                    flags: flags.to_object_flags(),
                    creator_user: user,
                    creation_nonce: self.next_nonce(path.as_str().as_bytes()),
                    initial_content_root: Some(payload.content_root()),
                };
                let (file_obj, rid) = self
                    .fabric
                    .create_object(parent.domain, spec, Some(payload), retained)
                    .await
                    .map_err(Self::map_err)?;
                self.link_child_in_dir(
                    parent.domain,
                    parent.object,
                    name,
                    parent.domain,
                    file_obj,
                    NodeKind::File,
                    flags,
                )
                .await?;
                Ok((file_obj, rid))
            }
            Err(other) => Err(other),
        }
    }

    pub async fn read_file(&self, path: &VfsPath) -> Result<Vec<u8>, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::File {
            return Err(VfsError::IsADirectory);
        }
        let recs = self
            .fabric
            .list_object_records(stat.domain, stat.object)
            .await
            .map_err(Self::map_err)?;
        let proj = project_file(&recs);
        match proj.into_content() {
            FileContentView::Empty => Ok(Vec::new()),
            FileContentView::Inline(bytes) => Ok(bytes),
            FileContentView::External(blob) => self
                .fabric
                .read_blob_range(&blob, 0, blob.total_logical_length())
                .await
                .map_err(Self::map_err),
        }
    }

    pub async fn read_file_range(
        &self,
        path: &VfsPath,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::File {
            return Err(VfsError::IsADirectory);
        }
        let recs = self
            .fabric
            .list_object_records(stat.domain, stat.object)
            .await
            .map_err(Self::map_err)?;
        let proj = project_file(&recs);
        match proj.into_content() {
            FileContentView::Empty => {
                if offset == 0 && len == 0 {
                    Ok(Vec::new())
                } else {
                    Err(VfsError::InvalidInput("range out of bounds".into()))
                }
            }
            FileContentView::Inline(bytes) => {
                let start = usize::try_from(offset)
                    .map_err(|_| VfsError::InvalidInput("offset overflow".into()))?;
                let count = usize::try_from(len)
                    .map_err(|_| VfsError::InvalidInput("len overflow".into()))?;
                let end = start
                    .checked_add(count)
                    .ok_or_else(|| VfsError::InvalidInput("range overflow".into()))?;
                bytes
                    .get(start..end)
                    .map(<[u8]>::to_vec)
                    .ok_or_else(|| VfsError::InvalidInput("range out of bounds".into()))
            }
            FileContentView::External(blob) => self
                .fabric
                .read_blob_range(&blob, offset, len)
                .await
                .map_err(Self::map_err),
        }
    }

    pub async fn read_file_tips(
        &self,
        path: &VfsPath,
        cursor: Option<RecordId>,
        limit: u16,
    ) -> Result<RecordSummaryPage, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::File {
            return Err(VfsError::IsADirectory);
        }
        let page_limit = TipsPageLimit::new(limit)
            .ok_or_else(|| VfsError::InvalidInput("tips limit must be within 1..=256".into()))?;
        self.fabric
            .read_tips(TipsQuery {
                domain: stat.domain,
                object: stat.object,
                cursor,
                limit: page_limit,
            })
            .await
            .map_err(Self::map_err)
    }

    pub async fn merge_file(
        &self,
        path: &VfsPath,
        data: &[u8],
        compression: BlobCompressionPolicy,
    ) -> Result<RecordId, VfsError> {
        let (_, rid) = self
            .write_file(path, data, compression, NodeFlags::NONE)
            .await?;
        Ok(rid)
    }

    pub async fn rename_entry(&self, from: &VfsPath, new_name: &str) -> Result<RecordId, VfsError> {
        let validated_name = DirEntryName::parse(new_name).map_err(|_| VfsError::InvalidPath)?;
        let (_, parent_info) = self.walk_to_node(from).await?;
        let Some((dir_domain, dir_obj, entry)) = parent_info else {
            return Err(VfsError::InvalidPath);
        };
        let op = DirOpV1::RenameEntry {
            entry_subkey: entry.entry_subkey,
            name: validated_name,
        };
        let parents = BoundedCanonicalSet::try_new(entry.active_records.as_slice().to_vec())
            .map_err(|_| VfsError::InvalidInput("active records exceed parent cap".into()))?;
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(op.to_canonical_bytes())
                .map_err(|e| VfsError::Backend(format!("{e:?}")))?,
        );
        let retained = BoundedCanonicalSet::singleton(RetentionRef::Object {
            domain: entry.target_domain,
            object: entry.target_object,
        })
        .map_err(|_| VfsError::Backend("retention ref limit exceeded".into()))?;
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents,
                subkey: Some(entry.entry_subkey),
                payload,
                retained_refs: retained,
            })
            .await
            .map_err(Self::map_err)
    }

    pub async fn remove_entry(&self, path: &VfsPath) -> Result<RecordId, VfsError> {
        let (_, parent_info) = self.walk_to_node(path).await?;
        let Some((dir_domain, dir_obj, entry)) = parent_info else {
            return Err(VfsError::InvalidPath);
        };
        let op = DirOpV1::RemoveEntry {
            entry_subkey: entry.entry_subkey,
        };
        let parents = BoundedCanonicalSet::try_new(entry.active_records.as_slice().to_vec())
            .map_err(|_| VfsError::InvalidInput("active records exceed parent cap".into()))?;
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(op.to_canonical_bytes())
                .map_err(|e| VfsError::Backend(format!("{e:?}")))?,
        );
        // Empty retained_refs O(1)-supersedes target object ref under RefScope::Subkey(entry_subkey)!
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents,
                subkey: Some(entry.entry_subkey),
                payload,
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .map_err(Self::map_err)
    }

    pub async fn create_log(&self, path: &VfsPath, flags: NodeFlags) -> Result<ObjectId, VfsError> {
        let (parent, name) = self.resolve_parent(path).await?;
        let user = self.fabric.local_user().await.map_err(Self::map_err)?;
        let log_type = TypeId::new(TYPE_CORE_LOG).map_err(|e| VfsError::Backend(e.to_string()))?;
        let dag_policy = DagPolicy::author_chained(MAX_LOG_PARENTS)
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: log_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: BaseWritePolicy::DomainEditors,
            },
            dag_policy,
            flags: flags.to_object_flags(),
            creator_user: user,
            creation_nonce: self.next_nonce(path.as_str().as_bytes()),
            initial_content_root: None,
        };
        let (log_obj, _) = self
            .fabric
            .create_object(parent.domain, spec, None, BoundedCanonicalSet::empty())
            .await
            .map_err(Self::map_err)?;
        self.link_child_in_dir(
            parent.domain,
            parent.object,
            name,
            parent.domain,
            log_obj,
            NodeKind::AppendLog,
            flags,
        )
        .await?;
        Ok(log_obj)
    }

    pub async fn append_log(
        &self,
        path: &VfsPath,
        body: Vec<u8>,
        attachments: Vec<RetentionRef>,
    ) -> Result<(SubkeyClaimV1, RecordId), VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::AppendLog {
            return Err(VfsError::Unsupported);
        }
        let user = self.fabric.local_user().await.map_err(Self::map_err)?;
        let recs = self
            .fabric
            .list_object_records(stat.domain, stat.object)
            .await
            .map_err(Self::map_err)?;
        // AuthorChained parent: latest record by this user, or genesis record.
        let parent_id = recs
            .iter()
            .rev()
            .find(|r| r.signed.context.author.user == user)
            .or_else(|| recs.first())
            .map(|r| r.record_id)
            .ok_or(VfsError::MissingObject)?;
        let event_subkey = SubkeyClaimV1 {
            owner_user: user,
            nonce: self.next_nonce(&body),
        };
        let payload = LogPayloadV1::AppendEvent { event_subkey, body };
        let inline = InlinePayload::new(payload.to_canonical_bytes())
            .map_err(|e| VfsError::InvalidInput(format!("log payload invalid: {e:?}")))?;
        let parents = BoundedCanonicalSet::singleton(parent_id)
            .map_err(|_| VfsError::Backend("parent cap error".into()))?;
        let retained_refs = BoundedCanonicalSet::try_new(attachments).map_err(|_| {
            VfsError::InvalidInput("retained attachment refs exceed record limit".into())
        })?;
        let rid = self
            .fabric
            .append_record(AppendRecordRequest {
                domain: stat.domain,
                object: stat.object,
                parents,
                subkey: Some(event_subkey),
                payload: RecordPayloadV1::Inline(inline),
                retained_refs,
            })
            .await
            .map_err(Self::map_err)?;
        Ok((event_subkey, rid))
    }

    pub async fn mutate_log(
        &self,
        path: &VfsPath,
        target_subkey: SubkeyClaimV1,
        target_parents: Vec<RecordId>,
        op: LogMutationOp,
        attachments: Vec<RetentionRef>,
    ) -> Result<RecordId, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::AppendLog {
            return Err(VfsError::Unsupported);
        }
        let parents = BoundedCanonicalSet::try_new(target_parents)
            .map_err(|_| VfsError::InvalidInput("target parents exceed record limit".into()))?;
        let payload = LogPayloadV1::MutateEvent { target_subkey, op };
        let inline = InlinePayload::new(payload.to_canonical_bytes())
            .map_err(|e| VfsError::InvalidInput(format!("log mutation payload invalid: {e:?}")))?;
        let retained_refs = BoundedCanonicalSet::try_new(attachments).map_err(|_| {
            VfsError::InvalidInput("retained attachment refs exceed record limit".into())
        })?;
        self.fabric
            .append_record(AppendRecordRequest {
                domain: stat.domain,
                object: stat.object,
                parents,
                subkey: Some(target_subkey),
                payload: RecordPayloadV1::Inline(inline),
                retained_refs,
            })
            .await
            .map_err(Self::map_err)
    }

    pub async fn read_log(&self, path: &VfsPath) -> Result<Vec<LogEventView>, VfsError> {
        let (stat, _) = self.walk_to_node(path).await?;
        if stat.kind != NodeKind::AppendLog {
            return Err(VfsError::Unsupported);
        }
        let recs = self
            .fabric
            .list_object_records(stat.domain, stat.object)
            .await
            .map_err(Self::map_err)?;
        Ok(project_log(stat.domain, stat.object, &recs).events)
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
    struct SampleSnakeDoc {
        name: String,
    }

    #[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SampleCamelDoc {
        count: u32,
    }

    #[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
    struct SampleExtraDoc {
        icon: Option<String>,
        #[serde(flatten)]
        extra: BTreeMap<String, serde_json::Value>,
    }

    #[test]
    fn versioned_json_envelope_roundtrips_and_distinguishes_too_new_from_corrupt() {
        let encoded = VersionedJson::encode_v1(&SampleSnakeDoc {
            name: "ok".to_owned(),
        })
        .expect("encode");
        let raw_val: serde_json::Value = serde_json::from_slice(&encoded).expect("json");
        assert_eq!(raw_val["schema_version"], 1);
        assert_eq!(raw_val["name"], "ok");

        let ok_snake: SampleSnakeDoc =
            VersionedJson::decode_v1(&encoded, "test").expect("v1 roundtrip");
        assert_eq!(ok_snake.name, "ok");

        let ok_camel: SampleCamelDoc =
            VersionedJson::decode_v1(br#"{"schemaVersion":1,"count":7}"#, "test")
                .expect("v1 camel");
        assert_eq!(ok_camel.count, 7);

        // `schema_version` must be consumed by the envelope and never leak into `extra`.
        let ok_extra: SampleExtraDoc = VersionedJson::decode_v1(
            br#"{"schema_version":1,"icon":"/share/icons/logo.svg","theme":"cobalt"}"#,
            "test",
        )
        .expect("v1 extra");
        assert_eq!(ok_extra.icon.as_deref(), Some("/share/icons/logo.svg"));
        assert!(!ok_extra.extra.contains_key("schema_version"));
        assert_eq!(ok_extra.extra["theme"], "cobalt");

        let v2 = NonZeroU64::new(2).expect("nz");
        // Future v2 payloads may radically change field shapes; version probe still triggers TooNew.
        let err_snake = VersionedJson::<SampleSnakeDoc>::decode_v1(
            br#"{"schema_version":2,"redesigned":[1,2,3]}"#,
            "test",
        )
        .expect_err("v2 snake");
        assert_eq!(
            err_snake,
            VfsError::VersionTooNew {
                found: Some(v2),
                supported: STORAGE_VERSION_V1,
            }
        );

        let err_camel = VersionedJson::<SampleCamelDoc>::decode_v1(
            br#"{"schemaVersion":2,"newShape":{"nested":true}}"#,
            "test",
        )
        .expect_err("v2 camel");
        assert_eq!(
            err_camel,
            VfsError::VersionTooNew {
                found: Some(v2),
                supported: STORAGE_VERSION_V1,
            }
        );

        // Version 0 and invalid JSON fail as Backend (corrupt), not VersionTooNew.
        let err_zero = VersionedJson::<SampleSnakeDoc>::decode_v1(
            br#"{"schema_version":0,"name":"bad"}"#,
            "test",
        )
        .expect_err("v0");
        assert!(matches!(err_zero, VfsError::Backend(_)));

        let err_garbage = VersionedJson::<SampleSnakeDoc>::decode_v1(b"{not valid json", "test")
            .expect_err("bad");
        assert!(matches!(err_garbage, VfsError::Backend(_)));
    }
}
