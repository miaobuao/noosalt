use std::collections::BTreeMap;

use peer_runtime::RuntimeHandle;
use protocol_types::SpaceId;
use protocol_types::local::LocalRecordPurpose;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use space_vfs::{ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsStat};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct LocalEntryMeta {
    kind: VfsNodeKind,
    size: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct LocalIndexDoc {
    schema_version: u64,
    entries: BTreeMap<String, LocalEntryMeta>,
}

/// Unified encrypted local filesystem backend stored in the device's
/// anti-rollback `EncryptedStore`. Backs both user-wide `$HOME`-style `/local`
/// storage (`LocalRecordPurpose::LocalFsEntry`) and isolated per-`(SpaceId, AppId)`
/// `/var` state (`LocalRecordPurpose::AppVarEntry`).
pub struct LocalFsBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    runtime: RuntimeHandle<R, O>,
    purpose: LocalRecordPurpose,
    key_prefix: String,
    write_guard: Mutex<()>,
}

impl<R, O> LocalFsBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    pub fn new(
        runtime: RuntimeHandle<R, O>,
        purpose: LocalRecordPurpose,
        key_prefix: impl Into<String>,
    ) -> Self {
        Self {
            runtime,
            purpose,
            key_prefix: key_prefix.into(),
            write_guard: Mutex::new(()),
        }
    }

    pub fn for_user_local(runtime: RuntimeHandle<R, O>) -> Self {
        Self::new(
            runtime,
            LocalRecordPurpose::LocalFsEntry,
            "noosalt-localfs-v1",
        )
    }

    pub fn for_app_var(
        runtime: RuntimeHandle<R, O>,
        space: SpaceId,
        app_id: impl AsRef<str>,
    ) -> Self {
        Self::for_app_var_scoped(runtime, space, None, app_id)
    }

    pub fn for_app_var_scoped(
        runtime: RuntimeHandle<R, O>,
        space: SpaceId,
        source_space_hex: Option<&str>,
        app_id: impl AsRef<str>,
    ) -> Self {
        let key_prefix = match source_space_hex {
            Some(src) => format!(
                "noosalt-var-v1:{}:{src}:{}",
                hex::encode(space.as_bytes()),
                app_id.as_ref()
            ),
            None => format!(
                "noosalt-var-v1:{}:{}",
                hex::encode(space.as_bytes()),
                app_id.as_ref()
            ),
        };
        Self::new(runtime, LocalRecordPurpose::AppVarEntry, key_prefix)
    }

    fn index_record_key(&self) -> Vec<u8> {
        format!("{}:index", self.key_prefix).into_bytes()
    }

    fn entry_record_key(&self, path: &VfsPath) -> Vec<u8> {
        format!("{}:entry:{}", self.key_prefix, path.as_str()).into_bytes()
    }

    async fn load_index(&self) -> Result<LocalIndexDoc, VfsError> {
        let raw = self
            .runtime
            .get_local_app_record_committed(self.purpose, &self.index_record_key())
            .await
            .map_err(|e| VfsError::Backend(e.to_string()))?;
        let Some(bytes) = raw else {
            return Ok(LocalIndexDoc {
                schema_version: 1,
                entries: BTreeMap::new(),
            });
        };
        serde_json::from_slice(&bytes).map_err(|e| VfsError::Backend(e.to_string()))
    }

    fn save_index(&self, doc: &LocalIndexDoc) -> Result<(), VfsError> {
        let bytes = serde_json::to_vec(doc).map_err(|e| VfsError::Backend(e.to_string()))?;
        self.runtime
            .put_local_app_record(self.purpose, &self.index_record_key(), &bytes)
            .map_err(|e| VfsError::Backend(e.to_string()))
    }

    fn node_kind_for(path: &VfsPath, stored_kind: VfsNodeKind) -> VfsNodeKind {
        match stored_kind {
            VfsNodeKind::Directory => VfsNodeKind::Directory,
            _ if path.as_str().ends_with(".noocrdt") => VfsNodeKind::CrdtDoc,
            _ => VfsNodeKind::File,
        }
    }

    /// Create `dir` and any missing parent directories atomically under `write_guard`.
    pub async fn ensure_dir_all(&self, dir: &VfsPath) -> Result<(), VfsError> {
        if dir.is_root() {
            return Ok(());
        }
        let _guard = self.write_guard.lock().await;
        let mut index = self.load_index().await?;
        let mut cur = VfsPath::root();
        let mut changed = false;
        for seg in dir.segments() {
            cur = cur.join_segment(seg)?;
            match index.entries.get(cur.as_str()) {
                Some(meta) if meta.kind == VfsNodeKind::Directory => {}
                Some(_) => return Err(VfsError::NotADirectory),
                None => {
                    index.entries.insert(
                        cur.as_str().to_owned(),
                        LocalEntryMeta {
                            kind: VfsNodeKind::Directory,
                            size: 0,
                        },
                    );
                    changed = true;
                }
            }
        }
        if changed {
            self.save_index(&index)?;
        }
        Ok(())
    }

    /// Recursively delete `path` (file or directory subtree) and tombstone all
    /// underlying encrypted records. Succeeds cleanly if `path` does not exist.
    pub async fn remove_tree(&self, path: &VfsPath) -> Result<(), VfsError> {
        if path.is_root() {
            return Err(VfsError::PermissionDenied);
        }
        let _guard = self.write_guard.lock().await;
        let mut index = self.load_index().await?;
        let keys_to_remove: Vec<(String, VfsNodeKind)> = index
            .entries
            .iter()
            .filter_map(|(k, meta)| {
                let kp = VfsPath::parse(k).ok()?;
                if kp.strip_prefix(path).is_some() {
                    Some((k.clone(), meta.kind))
                } else {
                    None
                }
            })
            .collect();
        if keys_to_remove.is_empty() {
            return Ok(());
        }
        for (raw_key, kind) in keys_to_remove {
            if kind != VfsNodeKind::Directory
                && let Ok(entry_path) = VfsPath::parse(&raw_key)
            {
                self.runtime
                    .delete_local_app_record(self.purpose, &self.entry_record_key(&entry_path))
                    .map_err(|e| VfsError::Backend(e.to_string()))?;
            }
            index.entries.remove(&raw_key);
        }
        self.save_index(&index)
    }
}

impl<R, O> VfsBackend for LocalFsBackend<R, O>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Ok(VfsStat {
                    path: VfsPath::root(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                });
            }
            let index = self.load_index().await?;
            let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
            Ok(VfsStat {
                path: path.clone(),
                kind: Self::node_kind_for(path, meta.kind),
                size: meta.size,
                readonly: false,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            })
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            let index = self.load_index().await?;
            if !path.is_root() {
                let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
                if meta.kind != VfsNodeKind::Directory {
                    return Err(VfsError::NotADirectory);
                }
            }
            let mut out = Vec::new();
            for (raw_child, meta) in &index.entries {
                if let Ok(child_path) = VfsPath::parse(raw_child)
                    && let Some(rel) = child_path.strip_prefix(path)
                    && !rel.is_root()
                    && rel.segments().count() == 1
                    && let Some(name) = rel.segments().next()
                {
                    out.push(VfsDirEntry {
                        name: name.to_owned(),
                        kind: Self::node_kind_for(&child_path, meta.kind),
                        size: meta.size,
                        readonly: false,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    });
                }
            }
            Ok(out)
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            let index = self.load_index().await?;
            let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
            if meta.kind == VfsNodeKind::Directory {
                return Err(VfsError::IsADirectory);
            }
            let raw = self
                .runtime
                .get_local_app_record_committed(self.purpose, &self.entry_record_key(path))
                .await
                .map_err(|e| VfsError::Backend(e.to_string()))?;
            let Some(bytes) = raw else {
                return Err(VfsError::Backend(format!(
                    "missing encrypted storage record for indexed entry '{}'",
                    path.as_str()
                )));
            };
            Ok(bytes)
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::IsADirectory);
            }
            let _guard = self.write_guard.lock().await;
            let parent = path.parent().ok_or(VfsError::InvalidPath)?;
            let mut index = self.load_index().await?;
            if !parent.is_root() {
                match index.entries.get(parent.as_str()) {
                    Some(m) if m.kind == VfsNodeKind::Directory => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if matches!(
                index.entries.get(path.as_str()),
                Some(LocalEntryMeta {
                    kind: VfsNodeKind::Directory,
                    ..
                })
            ) {
                return Err(VfsError::IsADirectory);
            }
            self.runtime
                .put_local_app_record(self.purpose, &self.entry_record_key(path), data)
                .map_err(|e| VfsError::Backend(e.to_string()))?;
            index.entries.insert(
                path.as_str().to_owned(),
                LocalEntryMeta {
                    kind: Self::node_kind_for(path, VfsNodeKind::File),
                    size: data.len() as u64,
                },
            );
            self.save_index(&index)
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::AlreadyExists);
            }
            let _guard = self.write_guard.lock().await;
            let parent = path.parent().ok_or(VfsError::InvalidPath)?;
            let mut index = self.load_index().await?;
            if !parent.is_root() {
                match index.entries.get(parent.as_str()) {
                    Some(m) if m.kind == VfsNodeKind::Directory => {}
                    Some(_) => return Err(VfsError::NotADirectory),
                    None => return Err(VfsError::NotFound),
                }
            }
            if index.entries.contains_key(path.as_str()) {
                return Err(VfsError::AlreadyExists);
            }
            index.entries.insert(
                path.as_str().to_owned(),
                LocalEntryMeta {
                    kind: VfsNodeKind::Directory,
                    size: 0,
                },
            );
            self.save_index(&index)
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if path.is_root() {
                return Err(VfsError::PermissionDenied);
            }
            let _guard = self.write_guard.lock().await;
            let mut index = self.load_index().await?;
            let meta = index.entries.get(path.as_str()).ok_or(VfsError::NotFound)?;
            if meta.kind == VfsNodeKind::Directory
                && index.entries.keys().any(|k| {
                    k != path.as_str()
                        && VfsPath::parse(k)
                            .ok()
                            .is_some_and(|kp| kp.strip_prefix(path).is_some())
                })
            {
                return Err(VfsError::InvalidInput("directory not empty".into()));
            }
            if meta.kind != VfsNodeKind::Directory {
                self.runtime
                    .delete_local_app_record(self.purpose, &self.entry_record_key(path))
                    .map_err(|e| VfsError::Backend(e.to_string()))?;
            }
            index.entries.remove(path.as_str());
            self.save_index(&index)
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
            let _guard = self.write_guard.lock().await;
            let to_parent = to.parent().ok_or(VfsError::InvalidPath)?;
            let mut index = self.load_index().await?;
            if !to_parent.is_root()
                && !matches!(
                    index.entries.get(to_parent.as_str()),
                    Some(LocalEntryMeta {
                        kind: VfsNodeKind::Directory,
                        ..
                    })
                )
            {
                return Err(VfsError::NotFound);
            }
            let moving: Vec<(VfsPath, String, LocalEntryMeta)> = index
                .entries
                .iter()
                .filter_map(|(k, v)| {
                    let kp = VfsPath::parse(k).ok()?;
                    kp.strip_prefix(from).map(|rel| (rel, k.clone(), v.clone()))
                })
                .collect();
            if moving.is_empty() {
                return Err(VfsError::NotFound);
            }
            for (rel, old_key, meta) in moving {
                let old_path = VfsPath::parse(&old_key)?;
                let new_path = if rel.is_root() {
                    to.clone()
                } else {
                    to.join(rel.as_str().trim_start_matches('/'))?
                };
                if meta.kind != VfsNodeKind::Directory {
                    let data = self
                        .runtime
                        .get_local_app_record_committed(
                            self.purpose,
                            &self.entry_record_key(&old_path),
                        )
                        .await
                        .map_err(|e| VfsError::Backend(e.to_string()))?
                        .ok_or_else(|| {
                            VfsError::Backend(format!(
                                "missing encrypted storage record for indexed entry '{}'",
                                old_path.as_str()
                            ))
                        })?;
                    self.runtime
                        .put_local_app_record(
                            self.purpose,
                            &self.entry_record_key(&new_path),
                            &data,
                        )
                        .map_err(|e| VfsError::Backend(e.to_string()))?;
                    self.runtime
                        .delete_local_app_record(self.purpose, &self.entry_record_key(&old_path))
                        .map_err(|e| VfsError::Backend(e.to_string()))?;
                }
                index.entries.remove(&old_key);
                index.entries.insert(
                    new_path.as_str().to_owned(),
                    LocalEntryMeta {
                        kind: Self::node_kind_for(&new_path, meta.kind),
                        size: meta.size,
                    },
                );
            }
            self.save_index(&index)
        })
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use iroh::RelayMode;
    use iroh::endpoint::presets;
    use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
    use peer_runtime::{OsEntropy, RuntimeConfig, RuntimeHandle};
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
    use protocol_crypto::EntropySource;
    use protocol_types::{IdentityProfileId, OperationId, ProtocolProfileId, SpaceId};

    use super::*;

    const ID_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xe1; 32]);
    const PROTO_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xd2; 32]);
    static NEXT_SEQ: AtomicU64 = AtomicU64::new(1);

    struct ScratchDir(PathBuf);
    impl ScratchDir {
        fn new(tag: &str) -> Self {
            let seq = NEXT_SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "noosalt-localfs-test-{}-{tag}-{seq}",
                std::process::id()
            ));
            if let Err(_err) = std::fs::remove_dir_all(&p) {}
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for ScratchDir {
        fn drop(&mut self) {
            if let Err(_err) = std::fs::remove_dir_all(&self.0) {}
        }
    }

    fn rand_32(entropy: &mut OsEntropy) -> [u8; 32] {
        let mut b = [0_u8; 32];
        entropy.fill_256_bits(&mut b).unwrap();
        b
    }

    async fn spawn_rt(
        tag: &str,
    ) -> (
        ScratchDir,
        RuntimeHandle<SqliteInstallationRepository, FileObjectRepository>,
    ) {
        let dir = ScratchDir::new(tag);
        let mut entropy = OsEntropy::open().unwrap();
        let mut key_host = FileStoreKeyHost::approve_target(dir.0.join("store.key")).unwrap();
        let mut rec_host =
            FileRecoveryMaterialHost::approve_target(dir.0.join("recovery.card")).unwrap();
        let builder = iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap();
        let endpoint = TransportEndpoint::bind(builder).await.unwrap();
        let repo = SqliteRepository::discover(dir.0.join("store.sqlite"))
            .unwrap()
            .into_repository();
        let obj_path = dir.0.join("objects");
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(rand_32(&mut entropy)),
            profile: ID_PROFILE,
        };
        let host = Host::create_installation(
            repo,
            |store| FileObjectRepository::create(&obj_path, store),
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
        (dir, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn local_fs_isolates_user_local_and_app_var_and_cleans_trees() {
        let (_dir, rt) = spawn_rt("isolation").await;
        let local = LocalFsBackend::for_user_local(rt.clone());
        let space = SpaceId::from_bytes([0x11; 32]);
        let app_var = LocalFsBackend::for_app_var(rt.clone(), space, "editor");

        local
            .ensure_dir_all(&VfsPath::parse("/apps/pkg/demo").unwrap())
            .await
            .unwrap();
        local
            .write(
                &VfsPath::parse("/apps/pkg/demo/index.html").unwrap(),
                b"<h1>Pkg</h1>",
            )
            .await
            .unwrap();
        assert_eq!(
            local
                .read(&VfsPath::parse("/apps/pkg/demo/index.html").unwrap())
                .await
                .unwrap(),
            b"<h1>Pkg</h1>"
        );
        assert_eq!(
            app_var
                .read(&VfsPath::parse("/apps/pkg/demo/index.html").unwrap())
                .await,
            Err(VfsError::NotFound)
        );

        local
            .remove_tree(&VfsPath::parse("/apps/pkg/demo").unwrap())
            .await
            .unwrap();
        assert_eq!(
            local
                .stat(&VfsPath::parse("/apps/pkg/demo/index.html").unwrap())
                .await,
            Err(VfsError::NotFound)
        );
        assert_eq!(
            local.stat(&VfsPath::parse("/apps/pkg/demo").unwrap()).await,
            Err(VfsError::NotFound)
        );
        // Safe idempotency on non-existent subtree.
        local
            .remove_tree(&VfsPath::parse("/apps/pkg/demo").unwrap())
            .await
            .unwrap();

        // Legitimate 0-byte file still reads and renames cleanly.
        let empty_path = VfsPath::parse("/empty.txt").unwrap();
        let renamed_empty = VfsPath::parse("/empty2.txt").unwrap();
        local.write(&empty_path, b"").await.unwrap();
        assert_eq!(local.read(&empty_path).await.unwrap(), Vec::<u8>::new());
        local.rename(&empty_path, &renamed_empty).await.unwrap();
        assert_eq!(local.read(&renamed_empty).await.unwrap(), Vec::<u8>::new());

        // Missing encrypted storage record for an indexed entry must error, never silently return empty bytes.
        let orphan_path = VfsPath::parse("/orphan.txt").unwrap();
        local.write(&orphan_path, b"secret-bytes").await.unwrap();
        rt.delete_local_app_record(
            LocalRecordPurpose::LocalFsEntry,
            &local.entry_record_key(&orphan_path),
        )
        .unwrap();
        assert!(matches!(
            local.read(&orphan_path).await,
            Err(VfsError::Backend(_))
        ));
        assert!(matches!(
            local
                .rename(&orphan_path, &VfsPath::parse("/orphan-moved.txt").unwrap())
                .await,
            Err(VfsError::Backend(_))
        ));

        rt.shutdown().await;
    }
}
