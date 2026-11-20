use std::collections::BTreeMap;

use crdt_doc::{CrdtDoc, DocEdit, ReplicaId};
use net_transport::ScopedFuture;
use peer_runtime::{OsEntropy, RuntimeError, RuntimeHandle};
use peer_workflows::product::{DirectoryEntrySummary, DirectoryListing};
use peer_workflows::{HostError, IntentError, ProductError};
use protocol_crypto::EntropySource;
use protocol_types::{
    EntryId, EntryName, FileImportId, FileVersionId, OperationId, ResourceId, ResourceKind,
    ResourceRef, SpaceId,
};
use replica_kernel::RuleError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::retention::RetentionError;

use crate::{VfsBackend, VfsDirEntry, VfsError, VfsFileVersion, VfsNodeKind, VfsPath, VfsStat};

#[derive(Clone)]
struct ResolvedChild {
    virtual_name: String,
    entry_id: EntryId,
    target: ResourceRef,
    kind: VfsNodeKind,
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

    fn random_bytes() -> Result<[u8; 32], VfsError> {
        let mut entropy =
            OsEntropy::open().map_err(|e| VfsError::Backend(format!("open entropy: {e}")))?;
        let mut out = [0_u8; 32];
        entropy
            .fill_256_bits(&mut out)
            .map_err(|_| VfsError::Backend("entropy unavailable".into()))?;
        Ok(out)
    }

    fn entry_kind(name: &str, raw: Option<ResourceKind>) -> VfsNodeKind {
        match raw {
            Some(ResourceKind::Directory) => VfsNodeKind::Directory,
            Some(ResourceKind::File) | None if name.ends_with(".noocrdt") => VfsNodeKind::CrdtDoc,
            Some(ResourceKind::File) | None => VfsNodeKind::File,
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

    /// Return the linear/mergeable version history of a Space file resolved via `path`.
    pub async fn file_history(&self, path: &VfsPath) -> Result<Vec<VfsFileVersion>, VfsError> {
        let target = match self.resolve_target(path).await? {
            ResolvedTarget::Root(_) => return Err(VfsError::IsADirectory),
            ResolvedTarget::Entry { child, .. } => {
                if child.kind == VfsNodeKind::Directory {
                    return Err(VfsError::IsADirectory);
                }
                child.target
            }
        };
        let listing = self
            .runtime
            .list_file_history_committed(target)
            .await
            .map_err(map_runtime_err)?;
        Ok(listing
            .versions
            .into_iter()
            .map(|v| VfsFileVersion {
                version_hex: hex::encode(v.version.fact_id().object_id().as_bytes()),
                author_user_hex: hex::encode(v.author.user.as_bytes()),
                author_device_hex: hex::encode(v.author.device.as_bytes()),
                total_length: v.total_length,
                parent_count: v.parents.as_slice().len() as u64,
            })
            .collect())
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
                let tips = self
                    .runtime
                    .list_file_tips_committed(child.target)
                    .await
                    .map_err(map_runtime_err)?;
                let mut doc = CrdtDoc::new();
                for tip in &tips {
                    let read = self
                        .runtime
                        .read_file_version_committed(child.target, *tip)
                        .await
                        .map_err(map_runtime_err)?;
                    if !read.bytes.is_empty() {
                        let branch = CrdtDoc::from_snapshot(&read.bytes)
                            .map_err(|e| VfsError::Backend(e.to_string()))?;
                        doc.merge(&branch)
                            .map_err(|e| VfsError::Backend(e.to_string()))?;
                    }
                }
                Ok(OpenedCrdtDoc {
                    doc,
                    tips,
                    target: Some(child.target),
                })
            }
        }
    }

    pub async fn apply_crdt_edit(
        &self,
        path: &VfsPath,
        edit: DocEdit,
    ) -> Result<(CrdtDoc, ResourceRef, Vec<FileVersionId>), VfsError> {
        let status = self.runtime.status().map_err(map_runtime_err)?;
        let replica = status
            .subject
            .map(|s| ReplicaId::from_device(s.device))
            .ok_or(VfsError::PermissionDenied)?;

        let mut opened = self.open_crdt_doc(path).await?;
        let delta = opened
            .doc
            .apply_edit(replica, edit)
            .map_err(|e| VfsError::InvalidInput(e.to_string()))?;
        let snap = opened.doc.export_snapshot();

        let target = match opened.target {
            Some(target) => {
                let import_id = FileImportId::from_bytes(Self::random_bytes()?);
                if opened.tips.len() > 1 {
                    self.runtime
                        .merge_file(import_id, target, opened.tips.clone(), &snap)
                        .map_err(map_runtime_err)?;
                } else if let Some(base) = opened.tips.first().copied() {
                    self.runtime
                        .save_file(import_id, target, base, &snap)
                        .map_err(map_runtime_err)?;
                } else {
                    return Err(VfsError::Backend("file has no base tip".into()));
                }
                target
            }
            None => {
                let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
                let import_id = FileImportId::from_bytes(Self::random_bytes()?);
                let mount_op = OperationId::from_bytes(Self::random_bytes()?);
                let target = ResourceRef {
                    domain: self.space.default_domain(),
                    resource: ResourceId::from_bytes(Self::random_bytes()?),
                };
                self.runtime
                    .create_mounted_file(import_id, mount_op, parent_ref, entry_name, target, &snap)
                    .map_err(map_runtime_err)?;
                target
            }
        };

        let _ = self.runtime.broadcast_crdt_delta(target, delta).await;
        let tips = self
            .runtime
            .list_file_tips_committed(target)
            .await
            .map_err(map_runtime_err)?;
        Ok((opened.doc, target, tips))
    }

    pub async fn export_crdt_shallow_snapshot(
        &self,
        path: &VfsPath,
        dest_path: &VfsPath,
    ) -> Result<(CrdtDoc, Vec<u8>), VfsError> {
        let opened = self.open_crdt_doc(path).await?;
        let fresh = ReplicaId::from_bytes(Self::random_bytes()?);
        let shallow = opened
            .doc
            .export_shallow_snapshot(fresh)
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        self.write(dest_path, &shallow).await?;
        let clean_doc =
            CrdtDoc::from_snapshot(&shallow).map_err(|e| VfsError::Backend(e.to_string()))?;
        Ok((clean_doc, shallow))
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
                    let _ = self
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
                    })
                }
                ResolvedTarget::Entry { child, .. } => {
                    let (size, version_hex) = if child.kind == VfsNodeKind::Directory {
                        (0, None)
                    } else {
                        match self
                            .runtime
                            .read_file_committed(child.target)
                            .await
                            .map_err(map_runtime_err)
                        {
                            Ok(read) => (
                                read.total_length,
                                Some(hex::encode(read.version.fact_id().object_id().as_bytes())),
                            ),
                            Err(VfsError::MissingObject) => (0, None),
                            Err(e) => return Err(e),
                        }
                    };
                    Ok(VfsStat {
                        path: path.clone(),
                        kind: child.kind,
                        size,
                        readonly: false,
                        version_hex,
                        resource_hex: Some(hex::encode(child.target.resource.as_bytes())),
                        entry_hex: Some(hex::encode(child.entry_id.as_bytes())),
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
            let mut out = Vec::with_capacity(children.len());
            for child in children {
                let size = if child.kind == VfsNodeKind::Directory {
                    0
                } else {
                    self.runtime
                        .read_file_committed(child.target)
                        .await
                        .map(|r| r.total_length)
                        .unwrap_or(0)
                };
                out.push(VfsDirEntry {
                    name: child.virtual_name,
                    kind: child.kind,
                    size,
                    readonly: false,
                    resource_hex: Some(hex::encode(child.target.resource.as_bytes())),
                    entry_hex: Some(hex::encode(child.entry_id.as_bytes())),
                });
            }
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            let target = match self.resolve_target(path).await? {
                ResolvedTarget::Root(_) => return Err(VfsError::IsADirectory),
                ResolvedTarget::Entry { child, .. } => {
                    if child.kind == VfsNodeKind::Directory {
                        return Err(VfsError::IsADirectory);
                    }
                    child.target
                }
            };
            let res = self
                .runtime
                .read_file_committed(target)
                .await
                .map_err(map_runtime_err)?;
            Ok(res.bytes)
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.resolve_target(path).await {
                Ok(ResolvedTarget::Root(_)) => Err(VfsError::IsADirectory),
                Ok(ResolvedTarget::Entry { child, .. }) => {
                    if child.kind == VfsNodeKind::Directory {
                        return Err(VfsError::IsADirectory);
                    }
                    let tips = self
                        .runtime
                        .list_file_tips_committed(child.target)
                        .await
                        .map_err(map_runtime_err)?;
                    let import_id = FileImportId::from_bytes(Self::random_bytes()?);
                    if tips.len() > 1 {
                        self.runtime
                            .merge_file(import_id, child.target, tips, data)
                            .map_err(map_runtime_err)?;
                    } else if let Some(base) = tips.first().copied() {
                        self.runtime
                            .save_file(import_id, child.target, base, data)
                            .map_err(map_runtime_err)?;
                    } else {
                        self.runtime
                            .create_file(import_id, child.target, data)
                            .map_err(map_runtime_err)?;
                    }
                    Ok(())
                }
                Err(VfsError::NotFound) => {
                    let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
                    let import_id = FileImportId::from_bytes(Self::random_bytes()?);
                    let mount_op = OperationId::from_bytes(Self::random_bytes()?);
                    let target = ResourceRef {
                        domain: self.space.default_domain(),
                        resource: ResourceId::from_bytes(Self::random_bytes()?),
                    };
                    self.runtime
                        .create_mounted_file(
                            import_id, mount_op, parent_ref, entry_name, target, data,
                        )
                        .map_err(map_runtime_err)?;
                    Ok(())
                }
                Err(e) => Err(e),
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::AlreadyExists);
            }
            match self.resolve_target(path).await {
                Ok(_) => return Err(VfsError::AlreadyExists),
                Err(VfsError::NotFound) => {}
                Err(e) => return Err(e),
            }
            let (parent_ref, entry_name) = self.resolve_parent_dir(path).await?;
            let create_op = OperationId::from_bytes(Self::random_bytes()?);
            let mount_op = OperationId::from_bytes(Self::random_bytes()?);
            let child = ResourceRef {
                domain: self.space.default_domain(),
                resource: ResourceId::from_bytes(Self::random_bytes()?),
            };
            self.runtime
                .create_mounted_directory(create_op, mount_op, parent_ref, entry_name, child)
                .map_err(map_runtime_err)?;
            Ok(())
        })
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
            let op = OperationId::from_bytes(Self::random_bytes()?);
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
                let op = OperationId::from_bytes(Self::random_bytes()?);
                self.runtime
                    .rename_directory_entry(op, src_parent, src_child.entry_id, dst_name)
                    .map_err(map_runtime_err)?;
            } else {
                let add_op = OperationId::from_bytes(Self::random_bytes()?);
                let rm_op = OperationId::from_bytes(Self::random_bytes()?);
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
}

pub fn map_runtime_err(err: RuntimeError) -> VfsError {
    match err {
        RuntimeError::Product(ProductError::MissingEntry)
        | RuntimeError::Rule(RuleError::MissingResource(_)) => VfsError::NotFound,
        RuntimeError::Rule(
            RuleError::NotAuthorized | RuleError::WrongSubject | RuleError::StaleGeneration,
        )
        | RuntimeError::Host(HostError::Locked | HostError::NoLocalDeviceKey)
        | RuntimeError::Product(ProductError::Host(
            HostError::Locked | HostError::NoLocalDeviceKey,
        )) => VfsError::PermissionDenied,
        RuntimeError::Rule(RuleError::WrongResourceKind) => VfsError::IsADirectory,
        RuntimeError::Product(ProductError::InvalidInput) => {
            VfsError::InvalidInput("invalid input".into())
        }
        RuntimeError::Product(ProductError::Intent(
            IntentError::Retention(RetentionError::MissingObject(_))
            | IntentError::MissingWorkObject,
        ))
        | RuntimeError::Intent(
            IntentError::Retention(RetentionError::MissingObject(_))
            | IntentError::MissingWorkObject,
        ) => VfsError::MissingObject,
        other => VfsError::Backend(other.to_string()),
    }
}
