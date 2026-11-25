use std::sync::Arc;

use peer_runtime::RuntimeHandle;
use protocol_types::SpaceId;
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use space_vfs::{
    Namespace, ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsFileTip, VfsFileVersion,
    VfsNodeKind, VfsPath, VfsReadChunk, VfsStat, VfsWritePolicy,
};

use crate::space::{SpaceBackend, map_runtime_err};

/// Outer multi-space virtual filesystem backend mounting all committed,
/// key-ready Spaces at `/<space_hex>/...` (typically bound at `/spaces` for
/// the trusted host only, never exposed inside untrusted child app sandboxes).
pub struct MultiSpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    runtime: RuntimeHandle<R, O>,
    writable: bool,
}

impl<R, O> Clone for MultiSpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    fn clone(&self) -> Self {
        Self {
            runtime: self.runtime.clone(),
            writable: self.writable,
        }
    }
}

enum MultiSpaceTarget {
    Root,
    SpaceEntry {
        space: SpaceId,
        writable: bool,
        rel: VfsPath,
    },
}

fn parse_space_id_hex(seg: &str) -> Result<SpaceId, VfsError> {
    let bytes = hex::decode(seg).map_err(|_| VfsError::NotFound)?;
    let arr: [u8; 32] = bytes.try_into().map_err(|_| VfsError::NotFound)?;
    Ok(SpaceId::from_bytes(arr))
}

impl<R, O> MultiSpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn new(runtime: RuntimeHandle<R, O>, writable: bool) -> Self {
        Self { runtime, writable }
    }

    pub fn read_only(runtime: RuntimeHandle<R, O>) -> Self {
        Self::new(runtime, false)
    }

    async fn resolve(&self, path: &VfsPath) -> Result<MultiSpaceTarget, VfsError> {
        if path.is_root() {
            return Ok(MultiSpaceTarget::Root);
        }
        let mut segments = path.segments();
        let Some(first) = segments.next() else {
            return Ok(MultiSpaceTarget::Root);
        };
        let space = parse_space_id_hex(first)?;
        let spaces = self
            .runtime
            .list_spaces_committed()
            .await
            .map_err(map_runtime_err)?;
        let summary = spaces
            .into_iter()
            .find(|s| s.space == space && s.crypto_ready)
            .ok_or(VfsError::NotFound)?;
        let effective_writable =
            self.writable && matches!(summary.role, Some(role) if role != Role::Viewer);
        let rest: Vec<&str> = segments.collect();
        let rel = if rest.is_empty() {
            VfsPath::root()
        } else {
            VfsPath::parse(&format!("/{}", rest.join("/")))?
        };
        Ok(MultiSpaceTarget::SpaceEntry {
            space,
            writable: effective_writable,
            rel,
        })
    }

    fn reject_root_or_readonly(&self, writable: bool, rel_is_root: bool) -> Result<(), VfsError> {
        if !self.writable || !writable {
            return Err(VfsError::ReadOnly);
        }
        if rel_is_root {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }
}

impl<R, O> VfsBackend for MultiSpaceBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => Ok(VfsStat {
                    path: VfsPath::root(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    readonly: !self.writable,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    let mut st = SpaceBackend::new(self.runtime.clone(), space)
                        .stat(&rel)
                        .await?;
                    st.path = path.clone();
                    if !writable {
                        st.readonly = true;
                    }
                    Ok(st)
                }
            }
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => {
                    let mut spaces = self
                        .runtime
                        .list_spaces_committed()
                        .await
                        .map_err(map_runtime_err)?;
                    spaces.retain(|s| s.crypto_ready);
                    let mut entries: Vec<(String, VfsDirEntry)> = spaces
                        .into_iter()
                        .map(|s| {
                            let space_hex = hex::encode(s.space.as_bytes());
                            let entry = VfsDirEntry {
                                name: space_hex.clone(),
                                kind: VfsNodeKind::Directory,
                                size: 0,
                                readonly: !self.writable
                                    || !matches!(s.role, Some(role) if role != Role::Viewer),
                                version_hex: None,
                                resource_hex: Some(hex::encode(s.root_directory.as_bytes())),
                                entry_hex: None,
                                write_policy: None,
                                creator_user_hex: None,
                            };
                            (space_hex, entry)
                        })
                        .collect();
                    entries.sort_by(|a, b| a.0.cmp(&b.0));
                    Ok(entries.into_iter().map(|(_, e)| e).collect())
                }
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    let mut items = SpaceBackend::new(self.runtime.clone(), space)
                        .readdir(&rel)
                        .await?;
                    if !writable {
                        for item in &mut items {
                            item.readonly = true;
                        }
                    }
                    Ok(items)
                }
            }
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => Err(VfsError::IsADirectory),
                MultiSpaceTarget::SpaceEntry { space, rel, .. } => {
                    SpaceBackend::new(self.runtime.clone(), space)
                        .read(&rel)
                        .await
                }
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => Err(VfsError::IsADirectory),
                MultiSpaceTarget::SpaceEntry { space, rel, .. } => {
                    SpaceBackend::new(self.runtime.clone(), space)
                        .read_range(&rel, offset, len)
                        .await
                }
            }
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => {
                    self.reject_root_or_readonly(self.writable, true)?;
                    unreachable!()
                }
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    self.reject_root_or_readonly(writable, rel.is_root())?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .write(&rel, data)
                        .await
                }
            }
        })
    }

    fn write_cas<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => {
                    self.reject_root_or_readonly(self.writable, true)?;
                    unreachable!()
                }
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    self.reject_root_or_readonly(writable, rel.is_root())?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .write_cas(&rel, data, expected_version_hex)
                        .await
                }
            }
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            let Some(parent) = path.parent() else {
                return Err(VfsError::InvalidPath);
            };
            if parent.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            match self.resolve(&parent).await? {
                MultiSpaceTarget::Root => Err(VfsError::PermissionDenied),
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    if !writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let name = path.file_name().ok_or(VfsError::InvalidPath)?;
                    let full_rel = rel.join_segment(name)?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .mkdir(&full_rel)
                        .await
                }
            }
        })
    }

    fn mkdir_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            if path.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            let Some(parent) = path.parent() else {
                return Err(VfsError::InvalidPath);
            };
            if parent.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            match self.resolve(&parent).await? {
                MultiSpaceTarget::Root => Err(VfsError::PermissionDenied),
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    if !writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let name = path.file_name().ok_or(VfsError::InvalidPath)?;
                    let full_rel = rel.join_segment(name)?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .mkdir_with_policy(&full_rel, policy)
                        .await
                }
            }
        })
    }

    fn write_with_policy<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
        policy: VfsWritePolicy,
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => {
                    self.reject_root_or_readonly(self.writable, true)?;
                    unreachable!()
                }
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    self.reject_root_or_readonly(writable, rel.is_root())?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .write_with_policy(&rel, data, policy)
                        .await
                }
            }
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => {
                    self.reject_root_or_readonly(self.writable, true)?;
                    unreachable!()
                }
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    self.reject_root_or_readonly(writable, rel.is_root())?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .remove(&rel)
                        .await
                }
            }
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if !self.writable {
                return Err(VfsError::ReadOnly);
            }
            let src = self.resolve(from).await?;
            let MultiSpaceTarget::SpaceEntry {
                space: src_space,
                writable: src_writable,
                rel: src_rel,
            } = src
            else {
                return Err(VfsError::PermissionDenied);
            };
            if src_rel.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            if !src_writable {
                return Err(VfsError::ReadOnly);
            }
            let mut to_segs = to.segments();
            let Some(dst_first) = to_segs.next() else {
                return Err(VfsError::PermissionDenied);
            };
            let dst_space = parse_space_id_hex(dst_first)?;
            let rest: Vec<&str> = to_segs.collect();
            if rest.is_empty() {
                return Err(VfsError::PermissionDenied);
            }
            if dst_space != src_space {
                return Err(VfsError::InvalidInput(
                    "cannot rename across different spaces".into(),
                ));
            }
            let dst_rel = VfsPath::parse(&format!("/{}", rest.join("/")))?;
            SpaceBackend::new(self.runtime.clone(), src_space)
                .rename(&src_rel, &dst_rel)
                .await
        })
    }

    fn file_history<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileVersion>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => Err(VfsError::IsADirectory),
                MultiSpaceTarget::SpaceEntry { space, rel, .. } => {
                    SpaceBackend::new(self.runtime.clone(), space)
                        .file_history(&rel)
                        .await
                }
            }
        })
    }

    fn read_tips<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsFileTip>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => Err(VfsError::IsADirectory),
                MultiSpaceTarget::SpaceEntry { space, rel, .. } => {
                    SpaceBackend::new(self.runtime.clone(), space)
                        .read_tips(&rel)
                        .await
                }
            }
        })
    }

    fn read_version<'a>(
        &'a self,
        path: &'a VfsPath,
        version_hex: &'a str,
    ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => Err(VfsError::IsADirectory),
                MultiSpaceTarget::SpaceEntry { space, rel, .. } => {
                    SpaceBackend::new(self.runtime.clone(), space)
                        .read_version(&rel, version_hex)
                        .await
                }
            }
        })
    }

    fn merge_write<'a>(
        &'a self,
        path: &'a VfsPath,
        parent_version_hexes: &'a [String],
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            match self.resolve(path).await? {
                MultiSpaceTarget::Root => {
                    self.reject_root_or_readonly(self.writable, true)?;
                    unreachable!()
                }
                MultiSpaceTarget::SpaceEntry {
                    space,
                    writable,
                    rel,
                } => {
                    self.reject_root_or_readonly(writable, rel.is_root())?;
                    SpaceBackend::new(self.runtime.clone(), space)
                        .merge_write(&rel, parent_version_hexes, data)
                        .await
                }
            }
        })
    }
}

/// Build the trusted host namespace indexing all mounted Spaces at `/spaces/<space_hex>/...`.
pub fn build_host_spaces_namespace<R, O>(
    runtime: RuntimeHandle<R, O>,
    writable: bool,
) -> Result<Namespace, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let ns = Namespace::new();
    ns.bind(
        VfsPath::parse("/spaces")?,
        Arc::new(MultiSpaceBackend::new(runtime, writable)),
        writable,
        "spaces",
    )?;
    Ok(ns)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use protocol_crypto::EntropySource;
    use protocol_types::{EntryName, IdentityProfileId, OperationId, ProtocolProfileId};
    use std::net::Ipv4Addr;
    use test_harness::{
        MemInstallationRepository, MemObjectRepository, MemRecoveryMaterialHost, MemStoreKeyHost,
    };

    use super::*;

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xe7; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xd8; 32]);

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
    async fn multi_space_backend_lists_reads_and_enforces_boundaries() {
        let (_dir, rt) = spawn_rt("multi-space").await;
        let mut entropy = OsEntropy::open().unwrap();
        let space_a = SpaceId::from_bytes(rand_32(&mut entropy));
        let space_b = SpaceId::from_bytes(rand_32(&mut entropy));
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_a,
            EntryName::new("Alpha").unwrap(),
        )
        .unwrap();
        rt.create_space(
            OperationId::from_bytes(rand_32(&mut entropy)),
            space_b,
            EntryName::new("Beta").unwrap(),
        )
        .unwrap();

        let a_hex = hex::encode(space_a.as_bytes());
        let b_hex = hex::encode(space_b.as_bytes());
        SpaceBackend::new(rt.clone(), space_a)
            .write(&VfsPath::parse("/a.txt").unwrap(), b"alpha-body")
            .await
            .unwrap();
        SpaceBackend::new(rt.clone(), space_b)
            .write(&VfsPath::parse("/b.txt").unwrap(), b"beta-body")
            .await
            .unwrap();

        let host_ro = build_host_spaces_namespace(rt.clone(), false).unwrap();
        let spaces_root = host_ro
            .readdir(&VfsPath::parse("/spaces").unwrap())
            .await
            .unwrap();
        assert_eq!(spaces_root.len(), 2);
        assert!(spaces_root.iter().any(|e| e.name == a_hex && e.readonly));
        assert!(spaces_root.iter().any(|e| e.name == b_hex && e.readonly));

        let a_path = VfsPath::parse(&format!("/spaces/{a_hex}/a.txt")).unwrap();
        let b_path = VfsPath::parse(&format!("/spaces/{b_hex}/b.txt")).unwrap();
        assert_eq!(host_ro.read(&a_path).await.unwrap(), b"alpha-body");
        assert_eq!(host_ro.read(&b_path).await.unwrap(), b"beta-body");
        assert_eq!(
            host_ro.write(&a_path, b"denied").await,
            Err(VfsError::ReadOnly)
        );
        assert_eq!(
            host_ro
                .stat(&VfsPath::parse(&format!("/spaces/{}", hex::encode([0x99; 32]))).unwrap())
                .await,
            Err(VfsError::NotFound)
        );
        assert_eq!(
            host_ro
                .stat(&VfsPath::parse("/spaces/not-a-hex").unwrap())
                .await,
            Err(VfsError::NotFound)
        );

        let host_rw = build_host_spaces_namespace(rt.clone(), true).unwrap();
        assert_eq!(
            host_rw
                .remove(&VfsPath::parse(&format!("/spaces/{a_hex}")).unwrap())
                .await,
            Err(VfsError::PermissionDenied)
        );
        assert!(matches!(
            host_rw
                .rename(
                    &a_path,
                    &VfsPath::parse(&format!("/spaces/{b_hex}/moved.txt")).unwrap()
                )
                .await,
            Err(VfsError::InvalidInput(_))
        ));
        host_rw.write(&b_path, b"updated-via-spaces").await.unwrap();
        assert_eq!(
            SpaceBackend::new(rt.clone(), space_b)
                .read(&VfsPath::parse("/b.txt").unwrap())
                .await
                .unwrap(),
            b"updated-via-spaces"
        );

        rt.shutdown().await;
    }
}
