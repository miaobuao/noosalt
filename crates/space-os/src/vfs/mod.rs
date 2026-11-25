//! Unified Plan 9 9P Capability VFS (`File | Dir | AppendLog + TMP`, LayeredKernel ).
//! Strictly isolated: imports ONLY `crate::projectors`, `peer_fabric`, and `space_vfs`
//! (MUST NOT import `crate::runtime_services`).

pub mod backends;
pub mod local_fs;

pub use backends::{
    MultiSpaceBackend, ResolvedObjectRef, SpaceResourceBackend, SpaceStreamingWriteTarget,
    SpaceVfsBackend, base_policy_to_vfs, map_fabric_err, node_kind_to_vfs, vfs_policy_to_base,
};
pub use local_fs::LocalFsBackend;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use peer_fabric::{
    AccessDomainId, AppendRecordRequest, BaseWritePolicy, BlobCompressionPolicy, CanonicalSet,
    DagPolicy, FabricError, FabricFacade, MAX_INLINE_RECORD_BYTES, MAX_LOG_PARENTS,
    MAX_MERGEABLE_PARENTS, ObjectGenesisV1, ObjectId, RecordId, RecordPayloadV1, RecordSummaryPage,
    RetentionRef, SubkeyClaimV1, TipsQuery, TypeId, WireValue, WritePolicy,
};
use space_vfs::{VfsCapability, VfsError, VfsPath};

use crate::projectors::{
    DirEntryView, DirOpV1, FileContentView, LogEventView, LogMutationOp, LogPayloadV1, NodeFlags,
    NodeKind, TYPE_CORE_DIR, TYPE_CORE_FILE, TYPE_CORE_LOG, project_dir, project_file, project_log,
};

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
    revocation_epoch: u64,
    mounts: BTreeMap<VfsPath, MountSpec>,
}

/// Per-process 9P capability namespace bound to a `mount_revocation_epoch`.
#[derive(Clone)]
pub struct ProcessNamespace {
    vfs: Arc<SpaceVfs>,
    bound_epoch: u64,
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
    nonce_counter: Mutex<u64>,
}

impl SpaceVfs {
    pub fn new(fabric: Arc<dyn FabricFacade>) -> Arc<Self> {
        Arc::new(Self {
            fabric,
            mounts: Mutex::new(MountTable {
                revocation_epoch: 1,
                mounts: BTreeMap::new(),
            }),
            nonce_counter: Mutex::new(1),
        })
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

    pub fn current_revocation_epoch(&self) -> u64 {
        self.mounts.lock().map(|m| m.revocation_epoch).unwrap_or(0)
    }

    pub fn revoke_all_namespaces(&self) {
        if let Ok(mut m) = self.mounts.lock() {
            m.revocation_epoch = m.revocation_epoch.saturating_add(1);
        }
    }

    pub fn mount(&self, spec: MountSpec) {
        if let Ok(mut m) = self.mounts.lock() {
            m.mounts.insert(spec.mount_path.clone(), spec);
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
            FabricError::Rejected(k) | FabricError::RoutedToLocalWork(k) => {
                VfsError::Backend(format!("{k:?}"))
            }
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

        for seg in segments {
            if cur_kind != NodeKind::Dir {
                return Err(VfsError::NotADirectory);
            }
            let recs = self
                .fabric
                .list_object_records(cur_domain, cur_obj)
                .await
                .map_err(Self::map_err)?;
            let proj = project_dir(cur_domain, cur_obj, &recs);
            let matches: Vec<DirEntryView> =
                proj.entries.into_iter().filter(|e| e.name == seg).collect();
            if matches.is_empty() {
                return Err(VfsError::NotFound);
            }
            if matches.len() > 1 {
                return Err(VfsError::Conflict);
            }
            let entry = matches[0].clone();
            if entry.target_domain != mount.domain {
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

    async fn resolve_parent(&self, path: &VfsPath) -> Result<(VfsNodeStat, String), VfsError> {
        let parent_path = path.parent().ok_or(VfsError::InvalidPath)?;
        let name = path.file_name().ok_or(VfsError::InvalidPath)?.to_owned();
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
        name: String,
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
                limit: 64,
            })
            .await
            .map_err(Self::map_err)?;
        let parents = CanonicalSet::new(tips_page.items.into_iter().map(|s| s.record_id).collect());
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
        let retained = CanonicalSet::new(vec![RetentionRef::Object {
            domain: target_domain,
            object: target_object,
        }]);
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents,
                subkey: Some(entry_subkey),
                payload: RecordPayloadV1::Inline(op.to_canonical_bytes()),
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
    ) -> Result<(RecordPayloadV1, CanonicalSet<RetentionRef>), VfsError> {
        if !data.is_empty()
            && data.len() <= MAX_INLINE_RECORD_BYTES
            && compression == BlobCompressionPolicy::default()
        {
            return Ok((
                RecordPayloadV1::Inline(data.to_vec()),
                CanonicalSet::default(),
            ));
        }
        if data.is_empty() {
            // Empty byte file stored as 0-chunk BlobRef (Inline forbids empty bytes).
            let blob = peer_fabric::BlobRef {
                domain,
                total_logical_length: 0,
                total_physical_length: 0,
                chunks: Vec::new(),
            };
            return Ok((
                RecordPayloadV1::External(blob.clone()),
                CanonicalSet::new(vec![RetentionRef::Blob(blob)]),
            ));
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
        let retained = CanonicalSet::new(vec![RetentionRef::Blob(blob.clone())]);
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
        Ok(project_dir(stat.domain, stat.object, &recs).entries)
    }

    pub async fn mkdir(&self, path: &VfsPath, flags: NodeFlags) -> Result<ObjectId, VfsError> {
        let (parent, name) = self.resolve_parent(path).await?;
        let user = self.fabric.local_user().await.map_err(Self::map_err)?;
        let dir_type = TypeId::new(TYPE_CORE_DIR).map_err(|e| VfsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: dir_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: BaseWritePolicy::DomainEditors,
            },
            dag_policy: DagPolicy::Mergeable {
                max_parents_per_record: MAX_MERGEABLE_PARENTS,
            },
            flags: flags.to_object_flags(),
            creator_user: user,
            creation_nonce: self.next_nonce(path.as_str().as_bytes()),
            initial_content_root: None,
        };
        let (dir_obj, _) = self
            .fabric
            .create_object(parent.domain, spec, None, CanonicalSet::default())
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
                        limit: 64,
                    })
                    .await
                    .map_err(Self::map_err)?;
                let parents =
                    CanonicalSet::new(tips_page.items.into_iter().map(|s| s.record_id).collect());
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
                let spec = ObjectGenesisV1 {
                    type_id: file_type,
                    write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy: DagPolicy::Mergeable {
                        max_parents_per_record: MAX_MERGEABLE_PARENTS,
                    },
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
        match proj.content {
            FileContentView::Empty => Ok(Vec::new()),
            FileContentView::Inline(bytes) => Ok(bytes),
            FileContentView::External(blob) => self
                .fabric
                .read_blob_range(&blob, 0, blob.total_logical_length)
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
        match proj.content {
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
        self.fabric
            .read_tips(TipsQuery {
                domain: stat.domain,
                object: stat.object,
                cursor,
                limit,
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
        let (_, parent_info) = self.walk_to_node(from).await?;
        let Some((dir_domain, dir_obj, entry)) = parent_info else {
            return Err(VfsError::InvalidPath);
        };
        let op = DirOpV1::RenameEntry {
            entry_subkey: entry.entry_subkey,
            name: new_name.to_owned(),
        };
        let retained = CanonicalSet::new(vec![RetentionRef::Object {
            domain: entry.target_domain,
            object: entry.target_object,
        }]);
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents: entry.active_records,
                subkey: Some(entry.entry_subkey),
                payload: RecordPayloadV1::Inline(op.to_canonical_bytes()),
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
        // Empty retained_refs O(1)-supersedes target object ref under RefScope::Subkey(entry_subkey)!
        self.fabric
            .append_record(AppendRecordRequest {
                domain: dir_domain,
                object: dir_obj,
                parents: entry.active_records,
                subkey: Some(entry.entry_subkey),
                payload: RecordPayloadV1::Inline(op.to_canonical_bytes()),
                retained_refs: CanonicalSet::default(),
            })
            .await
            .map_err(Self::map_err)
    }

    pub async fn create_log(&self, path: &VfsPath, flags: NodeFlags) -> Result<ObjectId, VfsError> {
        let (parent, name) = self.resolve_parent(path).await?;
        let user = self.fabric.local_user().await.map_err(Self::map_err)?;
        let log_type = TypeId::new(TYPE_CORE_LOG).map_err(|e| VfsError::Backend(e.to_string()))?;
        let spec = ObjectGenesisV1 {
            type_id: log_type,
            write_policy: WritePolicy::SubkeyAuthorOnly {
                base: BaseWritePolicy::DomainEditors,
            },
            dag_policy: DagPolicy::AuthorChained {
                max_parents: MAX_LOG_PARENTS,
            },
            flags: flags.to_object_flags(),
            creator_user: user,
            creation_nonce: self.next_nonce(path.as_str().as_bytes()),
            initial_content_root: None,
        };
        let (log_obj, _) = self
            .fabric
            .create_object(parent.domain, spec, None, CanonicalSet::default())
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
        let rid = self
            .fabric
            .append_record(AppendRecordRequest {
                domain: stat.domain,
                object: stat.object,
                parents: CanonicalSet::new(vec![parent_id]),
                subkey: Some(event_subkey),
                payload: RecordPayloadV1::Inline(payload.to_canonical_bytes()),
                retained_refs: CanonicalSet::new(attachments),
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
        let parents = CanonicalSet::new(target_parents);
        let payload = LogPayloadV1::MutateEvent { target_subkey, op };
        self.fabric
            .append_record(AppendRecordRequest {
                domain: stat.domain,
                object: stat.object,
                parents,
                subkey: Some(target_subkey),
                payload: RecordPayloadV1::Inline(payload.to_canonical_bytes()),
                retained_refs: CanonicalSet::new(attachments),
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
