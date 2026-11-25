use std::collections::BTreeMap;

use crdt_doc::{CrdtDoc, DocEdit};
use peer_runtime::{FileImportOrigin, OsEntropy, RuntimeError, RuntimeHandle};
use peer_workflows::product::{DirectoryEntrySummary, DirectoryListing};
use peer_workflows::{HostError, IntentError, ProductError};
use protocol_crypto::EntropySource;
use protocol_types::{
    CanonicalSet, EntryId, EntryName, FactId, FileImportId, FileVersionId, ObjectId, OperationId,
    ResourceId, ResourceKind, ResourceRef, ResourceWritePolicy, SpaceId, UserId,
};
use replica_kernel::RuleError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository, RepositoryError};
use replica_kernel::retention::RetentionError;

use space_vfs::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsFileTip, VfsFileVersion, VfsNodeKind,
    VfsPath, VfsReadChunk, VfsStat, VfsWritePolicy,
};

fn to_vfs_write_policy(policy: ResourceWritePolicy) -> VfsWritePolicy {
    match policy {
        ResourceWritePolicy::ManagersOnly => VfsWritePolicy::ManagersOnly,
        ResourceWritePolicy::AuthorOnly => VfsWritePolicy::AuthorOnly,
        ResourceWritePolicy::DomainEditors => VfsWritePolicy::DomainEditors,
        ResourceWritePolicy::Group(group) => VfsWritePolicy::Group(*group.as_bytes()),
    }
}

fn from_vfs_write_policy(policy: VfsWritePolicy) -> ResourceWritePolicy {
    match policy {
        VfsWritePolicy::ManagersOnly => ResourceWritePolicy::ManagersOnly,
        VfsWritePolicy::AuthorOnly => ResourceWritePolicy::AuthorOnly,
        VfsWritePolicy::DomainEditors => ResourceWritePolicy::DomainEditors,
        VfsWritePolicy::Group(bytes) => {
            ResourceWritePolicy::Group(protocol_types::GroupId::from_bytes(bytes))
        }
    }
}

fn version_hex(version: FileVersionId) -> String {
    hex::encode(version.fact_id().object_id().as_bytes())
}

fn parse_version_hex(raw: &str) -> Option<FileVersionId> {
    let bytes = hex::decode(raw).ok()?;
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(FileVersionId::from_fact_id(FactId::from_object_id(
        ObjectId::from_bytes(arr),
    )))
}

fn random_bytes() -> Result<[u8; 32], VfsError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| VfsError::Backend(format!("open entropy: {e}")))?;
    let mut out = [0_u8; 32];
    entropy
        .fill_256_bits(&mut out)
        .map_err(|_| VfsError::Backend("entropy unavailable".into()))?;
    Ok(out)
}

async fn file_meta_summary_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
) -> Result<(u64, Option<String>), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let batch = runtime
        .batch_file_current_meta_committed(vec![target])
        .await
        .map_err(map_runtime_err)?;
    match batch.into_iter().next().and_then(|(_, meta)| meta) {
        Some((size, current)) => Ok((size, Some(version_hex(current)))),
        None => Ok((0, None)),
    }
}

async fn file_history_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
) -> Result<Vec<VfsFileVersion>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let listing = runtime
        .list_file_history_committed(target)
        .await
        .map_err(map_runtime_err)?;
    Ok(listing
        .versions
        .into_iter()
        .map(|v| VfsFileVersion {
            version_hex: version_hex(v.version),
            author_user_hex: hex::encode(v.author.user.as_bytes()),
            author_device_hex: hex::encode(v.author.device.as_bytes()),
            total_length: v.total_length,
            parent_count: v.parents.as_slice().len() as u64,
        })
        .collect())
}

async fn open_crdt_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
) -> Result<OpenedCrdtDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let tips = runtime
        .list_file_tips_committed(target)
        .await
        .map_err(map_runtime_err)?;
    let mut blobs = Vec::with_capacity(tips.len());
    for tip in &tips {
        let read = runtime
            .read_file_version_committed(target, *tip)
            .await
            .map_err(map_runtime_err)?;
        if !read.bytes.is_empty() {
            blobs.push(read.bytes);
        }
    }
    let doc = CrdtDoc::from_blobs(&blobs).map_err(|e| VfsError::Backend(e.to_string()))?;
    Ok(OpenedCrdtDoc {
        doc,
        tips,
        target: Some(target),
    })
}

async fn read_range_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunk, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let batch = runtime
        .batch_file_current_meta_committed(vec![target])
        .await
        .map_err(map_runtime_err)?;
    let Some((total_size, version)) = batch.into_iter().next().and_then(|(_, meta)| meta) else {
        let _ = runtime
            .list_file_history_committed(target)
            .await
            .map_err(map_runtime_err)?;
        return Err(VfsError::MissingObject);
    };
    let start = offset.min(total_size);
    let end = if len == 0 {
        total_size
    } else {
        start.saturating_add(len).min(total_size)
    };
    if start == end {
        return Ok(VfsReadChunk {
            data: Vec::new(),
            total_size,
            eof: end >= total_size,
        });
    }
    let data = runtime
        .read_file_range_on_demand(target, version, start, end - start)
        .await
        .map_err(map_runtime_err)?;
    Ok(VfsReadChunk {
        data,
        total_size,
        eof: end >= total_size,
    })
}

#[derive(Clone, Debug)]
pub struct SpaceStreamingWriteTarget {
    pub import_id: FileImportId,
    pub target: ResourceRef,
    pub base_version: Option<FileVersionId>,
    pub mount_parent: Option<(ResourceRef, EntryName)>,
    pub expected_version: Option<FileVersionId>,
}

async fn begin_streaming_write_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
    expected_version_hex: Option<&str>,
) -> Result<SpaceStreamingWriteTarget, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let expected_version = match expected_version_hex {
        Some(raw) => Some(parse_version_hex(raw).ok_or(VfsError::Conflict)?),
        None => None,
    };
    let tips = runtime
        .list_file_tips_committed(target)
        .await
        .map_err(map_runtime_err)?;
    if let Some(expected) = expected_version
        && (tips.len() != 1 || tips[0] != expected)
    {
        return Err(VfsError::Conflict);
    }
    let (origin, base_version) = if tips.len() > 1 {
        (
            FileImportOrigin::WholeMerge {
                parents: CanonicalSet::new(tips),
            },
            None,
        )
    } else if let Some(base) = tips.first().copied() {
        (FileImportOrigin::Whole { base: Some(base) }, Some(base))
    } else {
        (FileImportOrigin::Whole { base: None }, None)
    };
    let import_id = FileImportId::from_bytes(random_bytes()?);
    runtime
        .begin_streaming_file_import_committed(import_id, target, origin)
        .await
        .map_err(map_runtime_err)?;
    Ok(SpaceStreamingWriteTarget {
        import_id,
        target,
        base_version,
        mount_parent: None,
        expected_version,
    })
}

async fn write_target_with_cas<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
    data: &[u8],
    expected_version_hex: Option<&str>,
) -> Result<Option<String>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let expected_tip = match expected_version_hex {
        Some(raw) => Some(parse_version_hex(raw).ok_or(VfsError::Conflict)?),
        None => None,
    };
    let import_id = FileImportId::from_bytes(random_bytes()?);
    let receipt = runtime
        .write_file_cas_committed(import_id, target, expected_tip, data)
        .await
        .map_err(map_runtime_err)?;
    Ok(Some(version_hex(receipt.version)))
}

async fn read_tips_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
) -> Result<Vec<VfsFileTip>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let tips = runtime
        .list_file_tips_committed(target)
        .await
        .map_err(map_runtime_err)?;
    let history = runtime
        .list_file_history_committed(target)
        .await
        .map_err(map_runtime_err)?;
    let mut size_by_ver = BTreeMap::new();
    for entry in history.versions {
        size_by_ver.insert(version_hex(entry.version), entry.total_length);
    }
    Ok(tips
        .into_iter()
        .map(|tip| {
            let hex = version_hex(tip);
            let size = size_by_ver.get(&hex).copied().unwrap_or(0);
            VfsFileTip {
                version_hex: hex,
                size,
            }
        })
        .collect())
}

async fn read_version_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
    version_hex_str: &str,
) -> Result<Vec<u8>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let ver = parse_version_hex(version_hex_str).ok_or(VfsError::NotFound)?;
    let read = runtime
        .read_file_version_committed(target, ver)
        .await
        .map_err(map_runtime_err)?;
    Ok(read.bytes)
}

async fn merge_write_by_ref<R, O>(
    runtime: &RuntimeHandle<R, O>,
    target: ResourceRef,
    parent_version_hexes: &[String],
    data: &[u8],
) -> Result<Option<String>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    if parent_version_hexes.is_empty() {
        return Err(VfsError::InvalidInput(
            "merge write requires non-empty parent versions".into(),
        ));
    }
    let mut selected = Vec::with_capacity(parent_version_hexes.len());
    let mut seen = BTreeMap::new();
    for parent_hex in parent_version_hexes {
        if seen.insert(parent_hex.as_str(), ()).is_some() {
            return Err(VfsError::InvalidInput(format!(
                "duplicate parent version '{parent_hex}'"
            )));
        }
        let tip = parse_version_hex(parent_hex).ok_or(VfsError::Conflict)?;
        selected.push(tip);
    }
    let import_id = FileImportId::from_bytes(random_bytes()?);
    let receipt = runtime
        .merge_file_cas_committed(import_id, target, &selected, data)
        .await
        .map_err(map_runtime_err)?;
    Ok(Some(version_hex(receipt.version)))
}

async fn persist_crdt_edit<R, O>(
    runtime: &RuntimeHandle<R, O>,
    mut opened: OpenedCrdtDoc,
    edit: DocEdit,
    create_parent: Option<(SpaceId, ResourceRef, EntryName)>,
) -> Result<(CrdtDoc, ResourceRef, Vec<FileVersionId>), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let status = runtime.status().map_err(map_runtime_err)?;
    if status.subject.is_none() {
        return Err(VfsError::PermissionDenied);
    }

    let delta = opened
        .doc
        .apply_edit(edit)
        .map_err(|e| VfsError::InvalidInput(e.to_string()))?;
    let snap = opened
        .doc
        .export_snapshot()
        .map_err(|e| VfsError::Backend(e.to_string()))?;

    let target = match opened.target {
        Some(target) => {
            let import_id = FileImportId::from_bytes(random_bytes()?);
            if opened.tips.len() > 1 {
                runtime
                    .merge_file(import_id, target, opened.tips.clone(), &snap)
                    .map_err(map_runtime_err)?;
            } else if let Some(base) = opened.tips.first().copied() {
                runtime
                    .save_file(import_id, target, base, &snap)
                    .map_err(map_runtime_err)?;
            } else {
                return Err(VfsError::Backend("file has no base tip".into()));
            }
            target
        }
        None => {
            let (space, parent_ref, entry_name) =
                create_parent.ok_or_else(|| VfsError::Backend("file has no base tip".into()))?;
            let import_id = FileImportId::from_bytes(random_bytes()?);
            let mount_op = OperationId::from_bytes(random_bytes()?);
            let target = ResourceRef {
                domain: space.default_domain(),
                resource: ResourceId::from_bytes(random_bytes()?),
            };
            runtime
                .create_mounted_file(import_id, mount_op, parent_ref, entry_name, target, &snap)
                .map_err(map_runtime_err)?;
            target
        }
    };

    #[expect(
        clippy::let_underscore_must_use,
        reason = "CRDT delta is already durably committed; realtime peer broadcast is best-effort"
    )]
    let _ = runtime.broadcast_crdt_delta(target, delta).await;
    let tips = runtime
        .list_file_tips_committed(target)
        .await
        .map_err(map_runtime_err)?;
    Ok((opened.doc, target, tips))
}

#[derive(Clone)]
struct ResolvedChild {
    virtual_name: String,
    entry_id: EntryId,
    target: ResourceRef,
    kind: VfsNodeKind,
    write_policy: Option<ResourceWritePolicy>,
    creator: UserId,
}

enum ResolvedTarget {
    Root(ResourceRef),
    Entry {
        parent: ResourceRef,
        child: ResolvedChild,
    },
}

pub struct OpenedCrdtDoc {
    pub doc: CrdtDoc,
    pub tips: Vec<FileVersionId>,
    pub target: Option<ResourceRef>,
}

/// VFS backend mapping a collaborative `SpaceId` onto `/space`.
/// Duplicate entry names within a directory are deterministically disambiguated
/// with `#<short_entry_hex>`, and `.noocrdt` files surface as `VfsNodeKind::CrdtDoc`.
pub struct SpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    runtime: RuntimeHandle<R, O>,
    space: SpaceId,
}

impl<R, O> Clone for SpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
            space: self.space,
        }
    }
}

impl<R, O> SpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn new(runtime: RuntimeHandle<R, O>, space: SpaceId) -> Self {
        Self { runtime, space }
    }

    pub fn runtime(&self) -> &RuntimeHandle<R, O> {
        &self.runtime
    }

    pub fn space(&self) -> SpaceId {
        self.space
    }

    fn entry_kind(name: &str, raw: Option<ResourceKind>) -> VfsNodeKind {
        match raw {
            Some(ResourceKind::Directory) => VfsNodeKind::Directory,
            Some(ResourceKind::File) | None if name.ends_with(".noocrdt") => VfsNodeKind::CrdtDoc,
            Some(ResourceKind::File | ResourceKind::AppendLog) | None => VfsNodeKind::File,
        }
    }

    fn disambiguate_listing(listing: &DirectoryListing) -> Vec<ResolvedChild> {
        let mut active: Vec<&DirectoryEntrySummary> =
            listing.entries.iter().filter(|e| !e.is_removed()).collect();
        active.sort_by(|a, b| {
            let na = a.names.iter().map(|n| n.name.as_str()).min().unwrap_or("");
            let nb = b.names.iter().map(|n| n.name.as_str()).min().unwrap_or("");
            na.cmp(nb).then_with(|| a.id.cmp(&b.id))
        });

        let mut base_counts: BTreeMap<String, usize> = BTreeMap::new();
        for entry in &active {
            if let Some(raw_name) = entry.names.iter().map(|n| n.name.as_str()).min() {
                *base_counts.entry(raw_name.to_owned()).or_insert(0) += 1;
            }
        }

        let mut out = Vec::with_capacity(active.len());
        let mut used_names = BTreeMap::new();
        for entry in active {
            let Some(raw_name) = entry.names.iter().map(|n| n.name.as_str()).min() else {
                continue;
            };
            let full_hex = hex::encode(entry.id.as_bytes());
            let candidate = if base_counts.get(raw_name).copied().unwrap_or(0) <= 1 {
                raw_name.to_owned()
            } else {
                let short_name = format!("{raw_name}#{}", &full_hex[..8]);
                if used_names.contains_key(&short_name) {
                    format!("{raw_name}#{full_hex}")
                } else {
                    short_name
                }
            };
            used_names.insert(candidate.clone(), ());
            out.push(ResolvedChild {
                virtual_name: candidate.clone(),
                entry_id: entry.id,
                target: entry.target,
                kind: Self::entry_kind(&candidate, entry.kind),
                write_policy: entry.write_policy,
                creator: entry.creator,
            });
        }
        out
    }

    async fn resolve_target(&self, path: &VfsPath) -> Result<ResolvedTarget, VfsError> {
        if path.is_root() {
            return Ok(ResolvedTarget::Root(self.space.root_ref()));
        }
        let segments: Vec<&str> = path.segments().collect();
        let mut current_dir = self.space.root_ref();
        for (idx, seg) in segments.iter().enumerate() {
            let listing = self
                .runtime
                .list_directory_committed(current_dir)
                .await
                .map_err(map_runtime_err)?;
            let children = Self::disambiguate_listing(&listing);
            let child = children
                .into_iter()
                .find(|c| c.virtual_name == *seg)
                .ok_or(VfsError::NotFound)?;
            if idx + 1 == segments.len() {
                return Ok(ResolvedTarget::Entry {
                    parent: current_dir,
                    child,
                });
            }
            if child.kind != VfsNodeKind::Directory {
                return Err(VfsError::NotADirectory);
            }
            current_dir = child.target;
        }
        unreachable!("non-root VfsPath always has >=1 segment")
    }

    async fn resolve_parent_dir(
        &self,
        path: &VfsPath,
    ) -> Result<(ResourceRef, EntryName), VfsError> {
        let parent_path = path.parent().ok_or(VfsError::InvalidPath)?;
        let raw_name = path.file_name().ok_or(VfsError::InvalidPath)?;
        let entry_name = EntryName::new(raw_name)
            .map_err(|_| VfsError::InvalidInput(format!("invalid entry name '{raw_name}'")))?;
        let parent_ref = match self.resolve_target(&parent_path).await? {
            ResolvedTarget::Root(root) => root,
            ResolvedTarget::Entry { child, .. } => {
                if child.kind != VfsNodeKind::Directory {
                    return Err(VfsError::NotADirectory);
                }
                child.target
            }
        };
        Ok((parent_ref, entry_name))
    }

    pub async fn resolve_resource_ref(
        &self,
        path: &VfsPath,
    ) -> Result<(ResourceRef, VfsNodeKind, Option<EntryId>), VfsError> {
        match self.resolve_target(path).await? {
            ResolvedTarget::Root(root) => Ok((root, VfsNodeKind::Directory, None)),
            ResolvedTarget::Entry { child, .. } => {
                Ok((child.target, child.kind, Some(child.entry_id)))
            }
        }
    }

    async fn file_meta_summary(
        &self,
        target: ResourceRef,
    ) -> Result<(u64, Option<String>), VfsError> {
        file_meta_summary_by_ref(&self.runtime, target).await
    }

    async fn resolve_file_ref(&self, path: &VfsPath) -> Result<ResourceRef, VfsError> {
        match self.resolve_target(path).await? {
            ResolvedTarget::Root(_) => Err(VfsError::IsADirectory),
            ResolvedTarget::Entry { child, .. } => {
                if child.kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                Ok(child.target)
            }
        }
    }

    /// Return the linear/mergeable version history of a Space file resolved via `path`.
    pub async fn file_history(&self, path: &VfsPath) -> Result<Vec<VfsFileVersion>, VfsError> {
        let target = self.resolve_file_ref(path).await?;
        file_history_by_ref(&self.runtime, target).await
    }

    pub async fn read_tips(&self, path: &VfsPath) -> Result<Vec<VfsFileTip>, VfsError> {
        let target = self.resolve_file_ref(path).await?;
        read_tips_by_ref(&self.runtime, target).await
    }

    pub async fn read_version(
        &self,
        path: &VfsPath,
        version_hex: &str,
    ) -> Result<Vec<u8>, VfsError> {
        let target = self.resolve_file_ref(path).await?;
        read_version_by_ref(&self.runtime, target, version_hex).await
    }

    pub async fn merge_write(
        &self,
        path: &VfsPath,
        parent_version_hexes: &[String],
        data: &[u8],
    ) -> Result<Option<String>, VfsError> {
        let target = self.resolve_file_ref(path).await?;
        merge_write_by_ref(&self.runtime, target, parent_version_hexes, data).await
    }

    async fn mkdir_inner(
        &self,
        path: &VfsPath,
        policy: Option<VfsWritePolicy>,
    ) -> Result<(), VfsError> {
        if path.is_root() {
            return Err(VfsError::AlreadyExists);
        }
        match self.resolve_target(path).await {
            Ok(_) => return Err(VfsError::AlreadyExists),
            Err(VfsError::NotFound) => {}
            Err(e) => return Err(e),
        }
        let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
        let create_op = OperationId::from_bytes(random_bytes()?);
        let mount_op = OperationId::from_bytes(random_bytes()?);
        let child = ResourceRef {
            domain: self.space.default_domain(),
            resource: ResourceId::from_bytes(random_bytes()?),
        };
        self.runtime
            .create_mounted_directory_with_policy(
                create_op,
                mount_op,
                parent_ref,
                entry_name,
                child,
                policy.map(from_vfs_write_policy),
            )
            .map_err(map_runtime_err)?;
        Ok(())
    }

    async fn write_inner(
        &self,
        path: &VfsPath,
        data: &[u8],
        expected_version_hex: Option<&str>,
        policy: Option<VfsWritePolicy>,
    ) -> Result<Option<String>, VfsError> {
        match self.resolve_target(path).await {
            Ok(ResolvedTarget::Root(_)) => Err(VfsError::IsADirectory),
            Ok(ResolvedTarget::Entry { child, .. }) => {
                if child.kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                if let Some(requested) = policy {
                    let Some((existing, _)) = self
                        .runtime
                        .resource_write_policy_committed(child.target)
                        .await
                        .map_err(map_runtime_err)?
                    else {
                        return Err(VfsError::PermissionDenied);
                    };
                    if to_vfs_write_policy(existing) != requested {
                        return Err(VfsError::PermissionDenied);
                    }
                }
                write_target_with_cas(&self.runtime, child.target, data, expected_version_hex).await
            }
            Err(VfsError::NotFound) => {
                if expected_version_hex.is_some() {
                    return Err(VfsError::Conflict);
                }
                let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
                let import_id = FileImportId::from_bytes(random_bytes()?);
                let mount_op = OperationId::from_bytes(random_bytes()?);
                let target = ResourceRef {
                    domain: self.space.default_domain(),
                    resource: ResourceId::from_bytes(random_bytes()?),
                };
                let (receipt, _, _) = self
                    .runtime
                    .create_mounted_file_with_policy(
                        import_id,
                        mount_op,
                        parent_ref,
                        entry_name,
                        target,
                        policy.map(from_vfs_write_policy),
                        data,
                    )
                    .map_err(map_runtime_err)?;
                Ok(Some(version_hex(receipt.version)))
            }
            Err(e) => Err(e),
        }
    }

    /// Open a `.noocrdt` file across all eligible DAG tips, automatically
    /// converging diverged branches into one deterministic `CrdtDoc`.
    pub async fn open_crdt_doc(&self, path: &VfsPath) -> Result<OpenedCrdtDoc, VfsError> {
        match self.resolve_target(path).await {
            Err(VfsError::NotFound) => {
                let _ = self.resolve_parent_dir(path).await?;
                Ok(OpenedCrdtDoc {
                    doc: CrdtDoc::new(),
                    tips: Vec::new(),
                    target: None,
                })
            }
            Err(e) => Err(e),
            Ok(ResolvedTarget::Root(_)) => Err(VfsError::IsADirectory),
            Ok(ResolvedTarget::Entry { child, .. }) => {
                if child.kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                open_crdt_by_ref(&self.runtime, child.target).await
            }
        }
    }

    pub async fn apply_crdt_edit(
        &self,
        path: &VfsPath,
        edit: DocEdit,
    ) -> Result<(CrdtDoc, ResourceRef, Vec<FileVersionId>), VfsError> {
        let opened = self.open_crdt_doc(path).await?;
        let create_parent = if opened.target.is_none() {
            let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
            Some((self.space, parent_ref, entry_name))
        } else {
            None
        };
        persist_crdt_edit(&self.runtime, opened, edit, create_parent).await
    }

    pub async fn export_crdt_shallow_snapshot(
        &self,
        path: &VfsPath,
        dest_path: &VfsPath,
    ) -> Result<(CrdtDoc, Vec<u8>), VfsError> {
        let opened = self.open_crdt_doc(path).await?;
        let shallow = opened
            .doc
            .export_shallow_snapshot(&opened.doc.frontiers())
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        self.write(dest_path, &shallow).await?;
        let shallow_doc =
            CrdtDoc::from_snapshot(&shallow).map_err(|e| VfsError::Backend(e.to_string()))?;
        Ok((shallow_doc, shallow))
    }

    pub async fn export_crdt_clean_snapshot(
        &self,
        path: &VfsPath,
        dest_path: &VfsPath,
    ) -> Result<(CrdtDoc, Vec<u8>), VfsError> {
        let opened = self.open_crdt_doc(path).await?;
        let clean = opened
            .doc
            .export_clean_snapshot()
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        self.write(dest_path, &clean).await?;
        let clean_doc =
            CrdtDoc::from_snapshot(&clean).map_err(|e| VfsError::Backend(e.to_string()))?;
        Ok((clean_doc, clean))
    }

    pub async fn begin_streaming_write(
        &self,
        path: &VfsPath,
        expected_version_hex: Option<&str>,
    ) -> Result<SpaceStreamingWriteTarget, VfsError> {
        match self.resolve_target(path).await {
            Ok(ResolvedTarget::Root(_)) => Err(VfsError::IsADirectory),
            Ok(ResolvedTarget::Entry { child, .. }) => {
                if child.kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                begin_streaming_write_by_ref(&self.runtime, child.target, expected_version_hex)
                    .await
            }
            Err(VfsError::NotFound) => {
                if expected_version_hex.is_some() {
                    return Err(VfsError::Conflict);
                }
                let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
                let import_id = FileImportId::from_bytes(random_bytes()?);
                let target = ResourceRef {
                    domain: self.space.default_domain(),
                    resource: ResourceId::from_bytes(random_bytes()?),
                };
                self.runtime
                    .begin_streaming_file_import_committed(
                        import_id,
                        target,
                        FileImportOrigin::Whole { base: None },
                    )
                    .await
                    .map_err(map_runtime_err)?;
                Ok(SpaceStreamingWriteTarget {
                    import_id,
                    target,
                    base_version: None,
                    mount_parent: Some((parent_ref, entry_name)),
                    expected_version: None,
                })
            }
            Err(e) => Err(e),
        }
    }

    pub async fn feed_streaming_write_chunk(
        &self,
        stream: &SpaceStreamingWriteTarget,
        offset: u64,
        chunk: &[u8],
    ) -> Result<(), VfsError> {
        self.runtime
            .feed_streaming_file_chunk_committed(stream.import_id, offset, chunk)
            .await
            .map_err(map_runtime_err)?;
        Ok(())
    }

    pub async fn commit_streaming_write(
        &self,
        stream: &SpaceStreamingWriteTarget,
    ) -> Result<String, VfsError> {
        if stream.mount_parent.is_none()
            && let Some(expected) = stream.expected_version
        {
            let tips = self
                .runtime
                .list_file_tips_committed(stream.target)
                .await
                .map_err(map_runtime_err)?;
            if tips.len() != 1 || tips[0] != expected {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "abort stale streaming import on CAS conflict"
                )]
                let _ = self
                    .runtime
                    .abort_streaming_file_import_committed(stream.import_id)
                    .await;
                return Err(VfsError::Conflict);
            }
        }
        let receipt = self
            .runtime
            .commit_streaming_file_import_committed(stream.import_id, stream.base_version)
            .await
            .map_err(map_runtime_err)?;
        if let Some((parent_ref, ref entry_name)) = stream.mount_parent {
            let mount_op = OperationId::from_bytes(random_bytes()?);
            self.runtime
                .add_directory_entry(mount_op, parent_ref, entry_name.clone(), stream.target)
                .map_err(map_runtime_err)?;
        }
        Ok(version_hex(receipt.version))
    }

    pub async fn abort_streaming_write(
        &self,
        stream: &SpaceStreamingWriteTarget,
    ) -> Result<(), VfsError> {
        self.runtime
            .abort_streaming_file_import_committed(stream.import_id)
            .await
            .map_err(map_runtime_err)
    }
}

/// Capability-scoped backend bound directly to an immutable `ResourceRef`.
/// Mounted behind `/open/<handle>` so opened file handles continue working
/// across concurrent Space directory renames and moves.
pub struct SpaceResourceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    runtime: RuntimeHandle<R, O>,
    target: ResourceRef,
    kind: VfsNodeKind,
}

impl<R, O> SpaceResourceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn new(runtime: RuntimeHandle<R, O>, target: ResourceRef, kind: VfsNodeKind) -> Self {
        Self {
            runtime,
            target,
            kind,
        }
    }

    pub fn resource_ref(&self) -> ResourceRef {
        self.target
    }

    pub fn kind(&self) -> VfsNodeKind {
        self.kind
    }

    pub async fn file_history(&self) -> Result<Vec<VfsFileVersion>, VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        file_history_by_ref(&self.runtime, self.target).await
    }

    pub async fn read_tips(&self) -> Result<Vec<VfsFileTip>, VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        read_tips_by_ref(&self.runtime, self.target).await
    }

    pub async fn read_version(&self, version_hex: &str) -> Result<Vec<u8>, VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        read_version_by_ref(&self.runtime, self.target, version_hex).await
    }

    pub async fn merge_write(
        &self,
        parent_version_hexes: &[String],
        data: &[u8],
    ) -> Result<Option<String>, VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        merge_write_by_ref(&self.runtime, self.target, parent_version_hexes, data).await
    }

    pub async fn open_crdt_doc(&self) -> Result<OpenedCrdtDoc, VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        open_crdt_by_ref(&self.runtime, self.target).await
    }

    pub async fn apply_crdt_edit(
        &self,
        edit: DocEdit,
    ) -> Result<(CrdtDoc, ResourceRef, Vec<FileVersionId>), VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        let opened = self.open_crdt_doc().await?;
        persist_crdt_edit(&self.runtime, opened, edit, None).await
    }

    pub async fn begin_streaming_write(
        &self,
        expected_version_hex: Option<&str>,
    ) -> Result<SpaceStreamingWriteTarget, VfsError> {
        if self.kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        begin_streaming_write_by_ref(&self.runtime, self.target, expected_version_hex).await
    }
}

impl<R, O> VfsBackend for SpaceResourceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            let (size, version_hex) = if self.kind == VfsNodeKind::Directory {
                (0, None)
            } else {
                file_meta_summary_by_ref(&self.runtime, self.target).await?
            };
            let policy_meta = self
                .runtime
                .resource_write_policy_committed(self.target)
                .await
                .map_err(map_runtime_err)?;
            Ok(VfsStat {
                path: path.clone(),
                kind: self.kind,
                size,
                readonly: false,
                version_hex,
                resource_hex: Some(hex::encode(self.target.resource.as_bytes())),
                entry_hex: None,
                write_policy: policy_meta.map(|(p, _)| to_vfs_write_policy(p)),
                creator_user_hex: policy_meta.map(|(_, c)| hex::encode(c.as_bytes())),
            })
        })
    }

    fn readdir<'a>(
        &'a self,
        _path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async { Err(VfsError::NotADirectory) })
    }

    fn read<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if self.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            let res = self
                .runtime
                .read_file_committed(self.target)
                .await
                .map_err(map_runtime_err)?;
            Ok(res.bytes)
        })
    }

    fn read_range<'a>(
        &'a self,
        _path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            if self.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            read_range_by_ref(&self.runtime, self.target, offset, len).await
        })
    }

    fn write<'a>(
        &'a self,
        _path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if self.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            let _ = write_target_with_cas(&self.runtime, self.target, data, None).await?;
            Ok(())
        })
    }

    fn write_cas<'a>(
        &'a self,
        _path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if self.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            write_target_with_cas(&self.runtime, self.target, data, expected_version_hex).await
        })
    }

    fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        _policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn write_with_policy<'a>(
        &'a self,
        _path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if self.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            let Some((existing, _)) = self
                .runtime
                .resource_write_policy_committed(self.target)
                .await
                .map_err(map_runtime_err)?
            else {
                return Err(VfsError::PermissionDenied);
            };
            if to_vfs_write_policy(existing) != policy {
                return Err(VfsError::PermissionDenied);
            }
            write_target_with_cas(&self.runtime, self.target, data, None).await
        })
    }

    fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::PermissionDenied) })
    }

    fn file_history<'a>(
        &'a self,
        _path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        Box::pin(async move { SpaceResourceBackend::file_history(self).await })
    }

    fn read_tips<'a>(
        &'a self,
        _path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        Box::pin(async move { SpaceResourceBackend::read_tips(self).await })
    }

    fn read_version<'a>(
        &'a self,
        _path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move { SpaceResourceBackend::read_version(self, version_hex).await })
    }

    fn merge_write<'a>(
        &'a self,
        _path: &'a VfsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            SpaceResourceBackend::merge_write(self, parent_version_hexes, data).await
        })
    }
}

impl<R, O> VfsBackend for SpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            match self.resolve_target(path).await? {
                ResolvedTarget::Root(root) => {
                    let listing = self
                        .runtime
                        .list_directory_committed(root)
                        .await
                        .map_err(map_runtime_err)?;
                    Ok(VfsStat {
                        path: path.clone(),
                        kind: VfsNodeKind::Directory,
                        size: 0,
                        readonly: false,
                        version_hex: None,
                        resource_hex: Some(hex::encode(root.resource.as_bytes())),
                        entry_hex: None,
                        write_policy: Some(to_vfs_write_policy(listing.write_policy)),
                        creator_user_hex: listing.creator.map(|u| hex::encode(u.as_bytes())),
                    })
                }
                ResolvedTarget::Entry { child, .. } => {
                    let (size, version_hex) = if child.kind == VfsNodeKind::Directory {
                        (0, None)
                    } else {
                        self.file_meta_summary(child.target).await?
                    };
                    let policy_meta = self
                        .runtime
                        .resource_write_policy_committed(child.target)
                        .await
                        .map_err(map_runtime_err)?;
                    let write_policy = policy_meta
                        .map(|(p, _)| p)
                        .or(child.write_policy)
                        .map(to_vfs_write_policy);
                    let creator_user_hex = Some(hex::encode(
                        policy_meta
                            .map(|(_, creator)| creator)
                            .unwrap_or(child.creator)
                            .as_bytes(),
                    ));
                    Ok(VfsStat {
                        path: path.clone(),
                        kind: child.kind,
                        size,
                        readonly: false,
                        version_hex,
                        resource_hex: Some(hex::encode(child.target.resource.as_bytes())),
                        entry_hex: Some(hex::encode(child.entry_id.as_bytes())),
                        write_policy,
                        creator_user_hex,
                    })
                }
            }
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            let dir_ref = match self.resolve_target(path).await? {
                ResolvedTarget::Root(root) => root,
                ResolvedTarget::Entry { child, .. } => {
                    if child.kind != VfsNodeKind::Directory {
                        return Err(VfsError::NotADirectory);
                    }
                    child.target
                }
            };
            let listing = self
                .runtime
                .list_directory_committed(dir_ref)
                .await
                .map_err(map_runtime_err)?;
            let children = Self::disambiguate_listing(&listing);
            let file_targets: Vec<ResourceRef> = children
                .iter()
                .filter(|c| c.kind != VfsNodeKind::Directory)
                .map(|c| c.target)
                .collect();
            let batch_meta = if file_targets.is_empty() {
                Vec::new()
            } else {
                self.runtime
                    .batch_file_current_meta_committed(file_targets)
                    .await
                    .map_err(map_runtime_err)?
            };
            let mut meta_iter = batch_meta.into_iter();
            let mut out = Vec::with_capacity(children.len());
            for child in children {
                let (size, file_version_hex) = if child.kind == VfsNodeKind::Directory {
                    (0, None)
                } else {
                    match meta_iter.next().and_then(|(_, meta)| meta) {
                        Some((size, version_id)) => (size, Some(version_hex(version_id))),
                        None => (0, None),
                    }
                };
                out.push(VfsDirEntry {
                    name: child.virtual_name,
                    kind: child.kind,
                    size,
                    readonly: false,
                    version_hex: file_version_hex,
                    resource_hex: Some(hex::encode(child.target.resource.as_bytes())),
                    entry_hex: Some(hex::encode(child.entry_id.as_bytes())),
                    write_policy: child.write_policy.map(to_vfs_write_policy),
                    creator_user_hex: Some(hex::encode(child.creator.as_bytes())),
                });
            }
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            let target = self.resolve_file_ref(path).await?;
            let res = self
                .runtime
                .read_file_committed(target)
                .await
                .map_err(map_runtime_err)?;
            Ok(res.bytes)
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            let target = self.resolve_file_ref(path).await?;
            read_range_by_ref(&self.runtime, target, offset, len).await
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let _ = self.write_cas(path, data, None).await?;
            Ok(())
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            self.write_inner(path, data, expected_version_hex, None)
                .await
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.mkdir_inner(path, None).await })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move { self.mkdir_inner(path, Some(policy)).await })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move { self.write_inner(path, data, None, Some(policy)).await })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            let ResolvedTarget::Entry { parent, child } = self.resolve_target(path).await? else {
                return Err(VfsError::PermissionDenied);
            };
            if child.kind == VfsNodeKind::Directory {
                let listing = self
                    .runtime
                    .list_directory_committed(child.target)
                    .await
                    .map_err(map_runtime_err)?;
                if listing.entries.iter().any(|e| !e.is_removed()) {
                    return Err(VfsError::InvalidInput("directory not empty".into()));
                }
            }
            let op = OperationId::from_bytes(random_bytes()?);
            self.runtime
                .remove_directory_entry(op, parent, child.entry_id)
                .map_err(map_runtime_err)?;
            Ok(())
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if from.is_root() || to.is_root() {
                return Err(VfsError::InvalidPath);
            }
            if from == to {
                return Ok(());
            }
            if to.strip_prefix(from).is_some() {
                return Err(VfsError::InvalidPath);
            }
            let ResolvedTarget::Entry {
                parent: src_parent,
                child: src_child,
            } = self.resolve_target(from).await?
            else {
                return Err(VfsError::PermissionDenied);
            };
            match self.resolve_target(to).await {
                Ok(_) => return Err(VfsError::AlreadyExists),
                Err(VfsError::NotFound) => {}
                Err(e) => return Err(e),
            }
            let (dst_parent, dst_name) = self.resolve_parent_dir(to).await?;
            if src_parent == dst_parent {
                let op = OperationId::from_bytes(random_bytes()?);
                self.runtime
                    .rename_directory_entry(op, src_parent, src_child.entry_id, dst_name)
                    .map_err(map_runtime_err)?;
            } else {
                let add_op = OperationId::from_bytes(random_bytes()?);
                let rm_op = OperationId::from_bytes(random_bytes()?);
                self.runtime
                    .add_directory_entry(add_op, dst_parent, dst_name, src_child.target)
                    .map_err(map_runtime_err)?;
                self.runtime
                    .remove_directory_entry(rm_op, src_parent, src_child.entry_id)
                    .map_err(map_runtime_err)?;
            }
            Ok(())
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        Box::pin(async move { SpaceBackend::file_history(self, path).await })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        Box::pin(async move { SpaceBackend::read_tips(self, path).await })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move { SpaceBackend::read_version(self, path, version_hex).await })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a VfsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(
            async move { SpaceBackend::merge_write(self, path, parent_version_hexes, data).await },
        )
    }
}

pub fn map_runtime_err(err: RuntimeError) -> VfsError {
    match err {
        RuntimeError::Product(ProductError::MissingEntry)
        | RuntimeError::Rule(RuleError::MissingResource(_)) => VfsError::NotFound,
        RuntimeError::Rule(
            RuleError::NotAuthorized | RuleError::WrongSubject | RuleError::StaleGeneration,
        )
        | RuntimeError::Product(ProductError::Rule(
            RuleError::NotAuthorized | RuleError::WrongSubject | RuleError::StaleGeneration,
        ))
        | RuntimeError::Product(ProductError::Intent(IntentError::Rule(
            RuleError::NotAuthorized | RuleError::WrongSubject | RuleError::StaleGeneration,
        )))
        | RuntimeError::Intent(IntentError::Rule(
            RuleError::NotAuthorized | RuleError::WrongSubject | RuleError::StaleGeneration,
        ))
        | RuntimeError::Host(HostError::Locked | HostError::NoLocalDeviceKey)
        | RuntimeError::Product(ProductError::Host(
            HostError::Locked | HostError::NoLocalDeviceKey,
        )) => VfsError::PermissionDenied,
        RuntimeError::Rule(RuleError::WrongResourceKind) => VfsError::IsADirectory,
        RuntimeError::Product(ProductError::InvalidInput) => {
            VfsError::InvalidInput("invalid input".into())
        }
        RuntimeError::Product(ProductError::Intent(
            IntentError::FileImportConflict | IntentError::OperationConflict,
        ))
        | RuntimeError::Intent(IntentError::FileImportConflict | IntentError::OperationConflict)
        | RuntimeError::Repository(RepositoryError::Conflict) => VfsError::Conflict,
        RuntimeError::Product(ProductError::Intent(
            IntentError::Retention(RetentionError::MissingObject(_))
            | IntentError::MissingWorkObject
            | IntentError::MissingFileObject(_),
        ))
        | RuntimeError::Intent(
            IntentError::Retention(RetentionError::MissingObject(_))
            | IntentError::MissingWorkObject
            | IntentError::MissingFileObject(_),
        ) => VfsError::MissingObject,
        other => VfsError::Backend(other.to_string()),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::net::Ipv4Addr;

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use protocol_crypto::EntropySource;
    use protocol_types::{EntryName, IdentityProfileId, OperationId, ProtocolProfileId};
    use replica_kernel::files::ResourceMetadata;
    use test_harness::{
        MemInstallationRepository, MemObjectRepository, MemRecoveryMaterialHost, MemStoreKeyHost,
    };

    use super::*;

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xe3; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xd4; 32]);

    fn rand_32(entropy: &mut OsEntropy) -> [u8; 32] {
        let mut b = [0_u8; 32];
        entropy.fill_256_bits(&mut b).unwrap();
        b
    }

    async fn spawn_rt(
        tag: &str,
    ) -> (
        (),
        RuntimeHandle<MemInstallationRepository, MemObjectRepository>,
    ) {
        let mut entropy = OsEntropy::open().unwrap();
        let mut key_host = MemStoreKeyHost::new();
        let mut rec_host = MemRecoveryMaterialHost::new(tag);
        let builder = iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap();
        let endpoint = TransportEndpoint::bind(builder).await.unwrap();
        let repo = MemInstallationRepository::new();
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(rand_32(&mut entropy)),
            profile: ID_PROFILE,
        };
        let host = Host::create_installation(
            repo,
            |store| Ok(MemObjectRepository::create(store)),
            &mut key_host,
            &mut rec_host,
            setup,
            endpoint.id(),
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
        let handle = RuntimeHandle::spawn(
            host,
            endpoint,
            RuntimeConfig::new(ID_PROFILE, PROTO_PROFILE),
        )
        .unwrap();
        ((), handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stat_and_readdir_succeed_from_metadata_without_body_objects() {
        let (_dir, rt) = spawn_rt("meta-only").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("MetaSpace").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);
        let path = VfsPath::parse("/note.txt").unwrap();
        let payload = b"hello metadata-only stat and readdir!";
        vfs.write(&path, payload).await.unwrap();

        let expected_stat = vfs.stat(&path).await.unwrap();
        assert_eq!(expected_stat.size, payload.len() as u64);
        assert!(expected_stat.version_hex.is_some());

        // Remove the encrypted body root object while leaving all metadata intact.
        let (target, _, _) = vfs.resolve_resource_ref(&path).await.unwrap();
        let body_root_id = rt
            .with_host(|host, _| {
                host.with_session_and_objects(|session, objects, caller| {
                    let proofs = session.cached_resource_seal_proofs(target)?;
                    let kernel = session.kernel()?;
                    let handle =
                        kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                    let current = kernel
                        .file_history(&handle)?
                        .current()
                        .ok_or(peer_workflows::ProductError::MissingEntry)?;
                    let fact = kernel.read_fact(&handle, current)?;
                    let ResourceMetadata::File(file) = &fact.body().metadata else {
                        return Err(RuleError::WrongResourceKind.into());
                    };
                    let root_id = file.content.root_id();
                    objects.remove(root_id)?;
                    Ok(root_id)
                })
                .map_err(peer_runtime::RuntimeError::Product)
            })
            .unwrap();
        let _ = body_root_id;

        assert_eq!(vfs.read(&path).await, Err(VfsError::MissingObject));

        let stat_without_body = vfs.stat(&path).await.unwrap();
        assert_eq!(stat_without_body.size, payload.len() as u64);
        assert_eq!(stat_without_body.version_hex, expected_stat.version_hex);

        let entries = vfs.readdir(&VfsPath::root()).await.unwrap();
        let note = entries.iter().find(|e| e.name == "note.txt").unwrap();
        assert_eq!(note.size, payload.len() as u64);
        assert_eq!(note.kind, VfsNodeKind::File);

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn read_range_cas_and_immutable_resource_backend_survive_renames() {
        let (_dir, rt) = spawn_rt("cas-range-resref").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("CasSpace").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);
        vfs.mkdir(&VfsPath::parse("/docs").unwrap()).await.unwrap();
        vfs.mkdir(&VfsPath::parse("/archive").unwrap())
            .await
            .unwrap();
        let doc_path = VfsPath::parse("/docs/story.txt").unwrap();
        let v1 = vfs
            .write_cas(&doc_path, b"0123456789abcdef", None)
            .await
            .unwrap()
            .expect("v1 version hex");

        // Partial range reads & EOF boundary.
        let c1 = vfs.read_range(&doc_path, 4, 6).await.unwrap();
        assert_eq!(c1.data, b"456789");
        assert_eq!(c1.total_size, 16);
        assert!(!c1.eof);
        let c2 = vfs.read_range(&doc_path, 12, 10).await.unwrap();
        assert_eq!(c2.data, b"cdef");
        assert!(c2.eof);

        // Stale CAS check fails with Conflict; matching CAS advances version.
        let v2 = vfs
            .write_cas(&doc_path, b"hello world v2!", Some(&v1))
            .await
            .unwrap()
            .expect("v2 version hex");
        assert_ne!(v1, v2);
        assert_eq!(
            vfs.write_cas(&doc_path, b"stale write", Some(&v1)).await,
            Err(VfsError::Conflict)
        );

        // Bind a SingleFileBackend over SpaceResourceBackend by immutable ResourceRef.
        let (target, kind, _) = vfs.resolve_resource_ref(&doc_path).await.unwrap();
        let res_backend = std::sync::Arc::new(SpaceResourceBackend::new(rt.clone(), target, kind));
        let single = std::sync::Arc::new(space_vfs::SingleFileBackend::new(
            res_backend,
            VfsPath::root(),
            "story.txt",
            true,
        ));

        // Move/rename the underlying file into another directory.
        let moved_path = VfsPath::parse("/archive/renamed.txt").unwrap();
        vfs.rename(&doc_path, &moved_path).await.unwrap();

        // Single-file capability handle still reads and writes the moved resource seamlessly!
        let handle_file = VfsPath::parse("/story.txt").unwrap();
        assert_eq!(single.read(&handle_file).await.unwrap(), b"hello world v2!");
        let v3 = single
            .write_cas(&handle_file, b"written after move", Some(&v2))
            .await
            .unwrap()
            .expect("v3 version hex");
        assert_ne!(v3, v2);
        assert_eq!(vfs.read(&moved_path).await.unwrap(), b"written after move");

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn crdt_shallow_snapshot_stays_mergeable_while_clean_strips_history() {
        let (_dir, rt) = spawn_rt("crdt-shallow-clean").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("CrdtSpace").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);
        let live_path = VfsPath::parse("/doc.noocrdt").unwrap();
        vfs.apply_crdt_edit(
            &live_path,
            DocEdit::TextInsert {
                pos: 0,
                text: "SECRET_".to_owned(),
            },
        )
        .await
        .unwrap();
        vfs.apply_crdt_edit(
            &live_path,
            DocEdit::TextInsert {
                pos: 7,
                text: "public".to_owned(),
            },
        )
        .await
        .unwrap();
        vfs.apply_crdt_edit(&live_path, DocEdit::TextDelete { pos: 0, len: 7 })
            .await
            .unwrap();

        // Shallow snapshot keeps causal frontiers so later delta from the original doc still merges.
        let shallow_path = VfsPath::parse("/shallow.noocrdt").unwrap();
        let (mut shallow_doc, shallow_bytes) = vfs
            .export_crdt_shallow_snapshot(&live_path, &shallow_path)
            .await
            .unwrap();
        assert!(shallow_doc.is_shallow());
        assert!(!shallow_bytes.windows(6).any(|w| w == b"SECRET"));

        // Clean snapshot produces an anonymous non-shallow snapshot stripped of history/peer IDs.
        let clean_path = VfsPath::parse("/clean.noocrdt").unwrap();
        let (clean_doc, clean_bytes) = vfs
            .export_crdt_clean_snapshot(&live_path, &clean_path)
            .await
            .unwrap();
        assert!(!clean_doc.is_shallow());
        assert!(!clean_bytes.windows(6).any(|w| w == b"SECRET"));
        assert_eq!(clean_doc.to_json_summary()["text"].as_str(), Some("public"));

        // New edit on live_path creates delta that can still apply to shallow_doc!
        let opened_live = vfs.open_crdt_doc(&live_path).await.unwrap();
        let vv_before = opened_live.doc.version_vector();
        let (live_after, _, _) = vfs
            .apply_crdt_edit(
                &live_path,
                DocEdit::TextInsert {
                    pos: 6,
                    text: "!".to_owned(),
                },
            )
            .await
            .unwrap();
        let delta = live_after.export_delta_since(&vv_before).unwrap();
        shallow_doc.apply_update(&delta).unwrap();
        assert_eq!(
            shallow_doc.to_json_summary()["text"].as_str(),
            Some("public!")
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_write_cas_allows_exactly_one_winner_without_toctou() {
        let (_dir, rt) = spawn_rt("cas-concurrency").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("CasRace").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);
        let path = VfsPath::parse("/shared.txt").unwrap();
        let base_ver = vfs
            .write_cas(&path, b"v0", None)
            .await
            .unwrap()
            .expect("base version");

        let workers = 8_usize;
        let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(workers));
        let mut handles = Vec::with_capacity(workers);
        for i in 0..workers {
            let vfs_i = vfs.clone();
            let path_i = path.clone();
            let ver_i = base_ver.clone();
            let barrier_i = std::sync::Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                barrier_i.wait().await;
                let payload = format!("writer-{i}");
                vfs_i
                    .write_cas(&path_i, payload.as_bytes(), Some(&ver_i))
                    .await
            }));
        }

        let mut winners = 0_usize;
        let mut conflicts = 0_usize;
        for h in handles {
            match h.await.unwrap() {
                Ok(Some(_)) => winners += 1,
                Err(VfsError::Conflict) => conflicts += 1,
                other => panic!("unexpected CAS outcome: {other:?}"),
            }
        }
        assert_eq!(winners, 1, "exactly one concurrent CAS writer may succeed");
        assert_eq!(conflicts, workers - 1);

        let tips = vfs.read_tips(&path).await.unwrap();
        assert_eq!(tips.len(), 1, "atomic CAS must not fork file tips");

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn write_policy_inheritance_sticky_checks_and_stat_metadata() {
        let (_dir, rt) = spawn_rt("write-policy-adapter").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("PolicySpace").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);
        let root_stat = vfs.stat(&VfsPath::root()).await.unwrap();
        assert_eq!(root_stat.write_policy, Some(VfsWritePolicy::DomainEditors));
        assert!(root_stat.creator_user_hex.is_some());

        let author_dir = VfsPath::parse("/author").unwrap();
        vfs.mkdir_with_policy(&author_dir, VfsWritePolicy::AuthorOnly)
            .await
            .unwrap();
        vfs.mkdir(&VfsPath::parse("/author/nested").unwrap())
            .await
            .unwrap();
        let file_path = VfsPath::parse("/author/nested/note.txt").unwrap();
        vfs.write(&file_path, b"v1").await.unwrap();

        let file_stat = vfs.stat(&file_path).await.unwrap();
        assert_eq!(file_stat.write_policy, Some(VfsWritePolicy::AuthorOnly));
        assert_eq!(file_stat.creator_user_hex, root_stat.creator_user_hex);

        let entries = vfs
            .readdir(&VfsPath::parse("/author/nested").unwrap())
            .await
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].write_policy, Some(VfsWritePolicy::AuthorOnly));
        assert_eq!(entries[0].creator_user_hex, root_stat.creator_user_hex);

        let (target, kind, _) = vfs.resolve_resource_ref(&file_path).await.unwrap();
        let res_backend = SpaceResourceBackend::new(rt.clone(), target, kind);
        let res_stat = res_backend.stat(&VfsPath::root()).await.unwrap();
        assert_eq!(res_stat.write_policy, Some(VfsWritePolicy::AuthorOnly));

        assert_eq!(
            vfs.write_with_policy(&file_path, b"v2", VfsWritePolicy::DomainEditors)
                .await,
            Err(VfsError::PermissionDenied)
        );
        vfs.write_with_policy(&file_path, b"v2", VfsWritePolicy::AuthorOnly)
            .await
            .unwrap();
        assert_eq!(vfs.read(&file_path).await.unwrap(), b"v2");

        assert_eq!(
            map_runtime_err(RuntimeError::Product(ProductError::Rule(
                RuleError::NotAuthorized
            ))),
            VfsError::PermissionDenied
        );
        assert_eq!(
            map_runtime_err(RuntimeError::Product(ProductError::Intent(
                IntentError::Rule(RuleError::NotAuthorized)
            ))),
            VfsError::PermissionDenied
        );

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_race_24_workers_cas_mkdir_and_rename_preserve_consistency() {
        let (_dir, rt) = spawn_rt("vfs-race-24").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("VfsRace24").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);
        let shared = VfsPath::parse("/counter.txt").unwrap();
        let mut tip = vfs
            .write_cas(&shared, b"init", None)
            .await
            .unwrap()
            .expect("initial version");

        // 24 concurrent workers fight over CAS on `/counter.txt` across 3 rounds while
        // creating isolated directories & renaming independent files in parallel.
        for round in 0..3_usize {
            let workers = 24_usize;
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(workers));
            let mut tasks = Vec::with_capacity(workers);
            for i in 0..workers {
                let v = vfs.clone();
                let p = shared.clone();
                let expected = tip.clone();
                let b = std::sync::Arc::clone(&barrier);
                tasks.push(tokio::spawn(async move {
                    b.wait().await;
                    let cas = v
                        .write_cas(&p, format!("r{round}-w{i}").as_bytes(), Some(&expected))
                        .await;
                    let dir = VfsPath::parse(&format!("/r{round}-d{i}")).unwrap();
                    v.mkdir(&dir).await.unwrap();
                    let src = dir.join_segment("a.txt").unwrap();
                    let dst = dir.join_segment("b.txt").unwrap();
                    let body = format!("body-{round}-{i}");
                    v.write(&src, body.as_bytes()).await.unwrap();
                    v.rename(&src, &dst).await.unwrap();
                    assert_eq!(v.read(&dst).await.unwrap(), body.as_bytes());
                    cas
                }));
            }
            let mut winners = Vec::new();
            let mut conflicts = 0_usize;
            for t in tasks {
                match t.await.unwrap() {
                    Ok(Some(new_ver)) => winners.push(new_ver),
                    Err(VfsError::Conflict) => conflicts += 1,
                    other => panic!("unexpected CAS race result: {other:?}"),
                }
            }
            assert_eq!(winners.len(), 1, "exactly 1 winner per round");
            assert_eq!(conflicts, workers - 1);
            tip = winners.pop().unwrap();
            assert_eq!(vfs.read_tips(&shared).await.unwrap().len(), 1);
        }

        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn streaming_write_multi_chunk_zero_byte_cas_abort_and_range_read() {
        let (_dir, rt) = spawn_rt("vfs-streaming-write").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_op = OperationId::from_bytes(rand_32(&mut entropy));
        let space = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(space_op, space, EntryName::new("StreamVfs").unwrap())
            .unwrap();

        let vfs = SpaceBackend::new(rt.clone(), space);

        // 1. Create new file via multi-chunk streaming write.
        let path = VfsPath::parse("/docs/multi.bin").unwrap();
        vfs.mkdir(&VfsPath::parse("/docs").unwrap()).await.unwrap();
        let expected: Vec<u8> = (0_usize..250_000)
            .map(|i| u8::try_from((i * 17 + 3) % 251).unwrap())
            .collect();
        let stream = vfs.begin_streaming_write(&path, None).await.unwrap();
        vfs.feed_streaming_write_chunk(&stream, 0, &expected[..90_000])
            .await
            .unwrap();
        vfs.feed_streaming_write_chunk(&stream, 90_000, &expected[90_000..180_000])
            .await
            .unwrap();
        vfs.feed_streaming_write_chunk(&stream, 180_000, &expected[180_000..])
            .await
            .unwrap();
        let v1 = vfs.commit_streaming_write(&stream).await.unwrap();
        assert_eq!(vfs.read(&path).await.unwrap(), expected);
        assert_eq!(
            vfs.stat(&path).await.unwrap().version_hex.as_deref(),
            Some(v1.as_str())
        );

        // Verify read_range uses on-demand range reader accurately.
        let mid = vfs.read_range(&path, 90_000, 16_384).await.unwrap();
        assert_eq!(mid.data, &expected[90_000..106_384]);
        assert_eq!(mid.total_size, expected.len() as u64);
        assert!(!mid.eof);
        let tail = vfs
            .read_range(&path, expected.len() as u64, 1024)
            .await
            .unwrap();
        assert!(tail.data.is_empty());
        assert!(tail.eof);

        // 2. Overwrite existing file with CAS conflict check + winning CAS streaming overwrite.
        let stale_ver = "00".repeat(32);
        assert_eq!(
            vfs.begin_streaming_write(&path, Some(&stale_ver))
                .await
                .unwrap_err(),
            VfsError::Conflict
        );
        let stream2 = vfs.begin_streaming_write(&path, Some(&v1)).await.unwrap();
        vfs.feed_streaming_write_chunk(&stream2, 0, b"replaced-v2")
            .await
            .unwrap();
        let v2 = vfs.commit_streaming_write(&stream2).await.unwrap();
        assert_ne!(v1, v2);
        assert_eq!(vfs.read(&path).await.unwrap(), b"replaced-v2");

        // 3. 0-byte streaming write creates an empty file cleanly.
        let zero_path = VfsPath::parse("/docs/empty.bin").unwrap();
        let zero_stream = vfs.begin_streaming_write(&zero_path, None).await.unwrap();
        let _v0 = vfs.commit_streaming_write(&zero_stream).await.unwrap();
        assert!(vfs.read(&zero_path).await.unwrap().is_empty());

        // 4. Aborted streaming write leaves no mounted file and rejects commit.
        let abort_path = VfsPath::parse("/docs/aborted.bin").unwrap();
        let abort_stream = vfs.begin_streaming_write(&abort_path, None).await.unwrap();
        vfs.feed_streaming_write_chunk(&abort_stream, 0, b"partial")
            .await
            .unwrap();
        vfs.abort_streaming_write(&abort_stream).await.unwrap();
        assert!(vfs.commit_streaming_write(&abort_stream).await.is_err());
        assert_eq!(vfs.stat(&abort_path).await, Err(VfsError::NotFound));

        rt.shutdown().await;
    }
}
