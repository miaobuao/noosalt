use std::sync::{Arc, Weak};

use serde::Serialize;

use crate::{
    FsBackend, FsBackendWatchEvent, FsDirEntry, FsError, FsNodeKind, FsPath, FsReadChunk,
    FsSegment, FsStat, FsWatchCallback, FsWatchGuard, Namespace, ScopedFuture, clamp_byte_range,
};

#[derive(Serialize)]
struct DevSessionInfo<'a> {
    schema_version: u64,
    pid: u64,
    session_id: u64,
    space_hex: &'a str,
    app_id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DevMountWire {
    mount_point: String,
    writable: bool,
    readonly: bool,
    source: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DevMountsDoc {
    schema_version: u64,
    mounts: Vec<DevMountWire>,
}

/// Virtual device backend exposing `/dev/null`, `/dev/random`, `/dev/session`, and `/dev/mounts`.
pub struct DevBackend {
    session_info_json: Vec<u8>,
    namespace: Weak<Namespace>,
}

impl DevBackend {
    pub fn new(pid: u64, space_hex: &str, app_id: &str) -> Self {
        Self::with_namespace(pid, space_hex, app_id, Weak::new())
    }

    pub fn with_namespace(
        pid: u64,
        space_hex: &str,
        app_id: &str,
        namespace: Weak<Namespace>,
    ) -> Self {
        let info = DevSessionInfo {
            schema_version: 1,
            pid,
            session_id: pid,
            space_hex,
            app_id,
        };
        Self {
            session_info_json: serde_json::to_vec(&info).unwrap_or_default(),
            namespace,
        }
    }

    fn render_mounts_json(&self) -> Result<Vec<u8>, FsError> {
        let mounts = match self.namespace.upgrade() {
            Some(ns) => ns
                .mounts()?
                .into_iter()
                .map(|m| DevMountWire {
                    mount_point: m.mount_point.as_str().to_owned(),
                    writable: m.writable,
                    readonly: !m.writable,
                    source: m.label,
                })
                .collect(),
            None => Vec::new(),
        };
        serde_json::to_vec(&DevMountsDoc {
            schema_version: 1,
            mounts,
        })
        .map_err(|e| FsError::Backend(format!("encode /dev/mounts: {e}")))
    }
}

impl FsBackend for DevBackend {
    fn stat<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<FsStat, FsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/" => Ok(FsStat {
                    path: path.clone(),
                    kind: FsNodeKind::Directory,
                    size: 0,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/null" => Ok(FsStat {
                    path: path.clone(),
                    kind: FsNodeKind::File,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/random" => Ok(FsStat {
                    path: path.clone(),
                    kind: FsNodeKind::File,
                    size: 32,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/session" => Ok(FsStat {
                    path: path.clone(),
                    kind: FsNodeKind::File,
                    size: self.session_info_json.len() as u64,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/mounts" => {
                    let bytes = self.render_mounts_json()?;
                    Ok(FsStat {
                        path: path.clone(),
                        kind: FsNodeKind::File,
                        size: bytes.len() as u64,
                        readonly: true,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    })
                }
                _ => Err(FsError::NotFound),
            }
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a FsPath,
    ) -> ScopedFuture<'a, Result<Vec<FsDirEntry>, FsError>> {
        Box::pin(async move {
            if !path.is_root() {
                return if matches!(path.as_str(), "/null" | "/random" | "/session" | "/mounts") {
                    Err(FsError::NotADirectory)
                } else {
                    Err(FsError::NotFound)
                };
            }
            let mounts_len = self
                .render_mounts_json()
                .map(|b| b.len() as u64)
                .unwrap_or(0);
            Ok(vec![
                FsDirEntry {
                    name: FsSegment::parse("mounts")?,
                    kind: FsNodeKind::File,
                    size: mounts_len,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                FsDirEntry {
                    name: FsSegment::parse("null")?,
                    kind: FsNodeKind::File,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                FsDirEntry {
                    name: FsSegment::parse("random")?,
                    kind: FsNodeKind::File,
                    size: 32,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                FsDirEntry {
                    name: FsSegment::parse("session")?,
                    kind: FsNodeKind::File,
                    size: self.session_info_json.len() as u64,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
            ])
        })
    }

    fn read<'a>(&'a self, path: &'a FsPath) -> ScopedFuture<'a, Result<Vec<u8>, FsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/" => Err(FsError::IsADirectory),
                "/null" => Ok(Vec::new()),
                "/random" => {
                    let mut bytes = [0_u8; 32];
                    getrandom::fill(&mut bytes)
                        .map_err(|_| FsError::Backend("entropy unavailable".into()))?;
                    Ok(bytes.to_vec())
                }
                "/session" => Ok(self.session_info_json.clone()),
                "/mounts" => self.render_mounts_json(),
                _ => Err(FsError::NotFound),
            }
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a FsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<FsReadChunk, FsError>> {
        Box::pin(async move {
            let bytes = self.read(path).await?;
            let total_size = bytes.len() as u64;
            let (start, end, eof) = clamp_byte_range(total_size, offset, len);
            let s = usize::try_from(start).unwrap_or(bytes.len());
            let e = usize::try_from(end).unwrap_or(bytes.len());
            FsReadChunk::new(bytes[s..e].to_vec(), total_size, eof)
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a FsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/null" => Ok(()),
                "/" => Err(FsError::IsADirectory),
                "/random" | "/session" | "/mounts" => Err(FsError::ReadOnly),
                _ => Err(FsError::NotFound),
            }
        })
    }

    fn mkdir<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a FsPath) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a FsPath,
        _to: &'a FsPath,
    ) -> ScopedFuture<'a, Result<(), FsError>> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }

    fn watch<'a>(
        &'a self,
        path: &'a FsPath,
        _recursive: bool,
        on_event: FsWatchCallback,
    ) -> ScopedFuture<'a, Result<Box<dyn FsWatchGuard>, FsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/" | "/mounts" => {
                    let ns = self
                        .namespace
                        .upgrade()
                        .ok_or(FsError::SessionInvalidated)?;
                    let mounts_rel = FsPath::parse("/mounts")?;
                    ns.subscribe_mounts(Arc::new(move || {
                        on_event(FsBackendWatchEvent {
                            rel_path: mounts_rel.clone(),
                            lagged: false,
                        });
                    }))
                }
                "/null" | "/random" | "/session" => Err(FsError::Unsupported),
                _ => Err(FsError::NotFound),
            }
        })
    }
}
