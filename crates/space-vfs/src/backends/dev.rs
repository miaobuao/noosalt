use serde::Serialize;

use crate::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsReadChunk,
    VfsSegment, VfsStat, clamp_byte_range,
};

#[derive(Serialize)]
struct DevSessionInfo<'a> {
    schema_version: u64,
    pid: u64,
    session_id: u64,
    space_hex: &'a str,
    app_id: &'a str,
}

/// Virtual device backend exposing `/dev/null`, `/dev/random`, and `/dev/session`.
pub struct DevBackend {
    session_info_json: Vec<u8>,
}

impl DevBackend {
    pub fn new(pid: u64, space_hex: &str, app_id: &str) -> Self {
        let info = DevSessionInfo {
            schema_version: 1,
            pid,
            session_id: pid,
            space_hex,
            app_id,
        };
        Self {
            session_info_json: serde_json::to_vec(&info).unwrap_or_default(),
        }
    }
}

impl VfsBackend for DevBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/" => Ok(VfsStat {
                    path: path.clone(),
                    kind: VfsNodeKind::Directory,
                    size: 0,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/null" => Ok(VfsStat {
                    path: path.clone(),
                    kind: VfsNodeKind::File,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/random" => Ok(VfsStat {
                    path: path.clone(),
                    kind: VfsNodeKind::File,
                    size: 32,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                "/session" => Ok(VfsStat {
                    path: path.clone(),
                    kind: VfsNodeKind::File,
                    size: self.session_info_json.len() as u64,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                }),
                _ => Err(VfsError::NotFound),
            }
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            if !path.is_root() {
                return if matches!(path.as_str(), "/null" | "/random" | "/session") {
                    Err(VfsError::NotADirectory)
                } else {
                    Err(VfsError::NotFound)
                };
            }
            Ok(vec![
                VfsDirEntry {
                    name: VfsSegment::parse("null")?,
                    kind: VfsNodeKind::File,
                    size: 0,
                    readonly: false,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                VfsDirEntry {
                    name: VfsSegment::parse("random")?,
                    kind: VfsNodeKind::File,
                    size: 32,
                    readonly: true,
                    version_hex: None,
                    resource_hex: None,
                    entry_hex: None,
                    write_policy: None,
                    creator_user_hex: None,
                },
                VfsDirEntry {
                    name: VfsSegment::parse("session")?,
                    kind: VfsNodeKind::File,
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

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/" => Err(VfsError::IsADirectory),
                "/null" => Ok(Vec::new()),
                "/random" => {
                    let mut bytes = [0_u8; 32];
                    getrandom::fill(&mut bytes)
                        .map_err(|_| VfsError::Backend("entropy unavailable".into()))?;
                    Ok(bytes.to_vec())
                }
                "/session" => Ok(self.session_info_json.clone()),
                _ => Err(VfsError::NotFound),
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
            let bytes = self.read(path).await?;
            let total_size = bytes.len() as u64;
            let (start, end, eof) = clamp_byte_range(total_size, offset, len);
            let s = usize::try_from(start).unwrap_or(bytes.len());
            let e = usize::try_from(end).unwrap_or(bytes.len());
            VfsReadChunk::new(bytes[s..e].to_vec(), total_size, eof)
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        _data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            match path.as_str() {
                "/null" => Ok(()),
                "/" => Err(VfsError::IsADirectory),
                "/random" | "/session" => Err(VfsError::ReadOnly),
                _ => Err(VfsError::NotFound),
            }
        })
    }

    fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }

    fn rename<'a>(
        &'a self,
        _from: &'a VfsPath,
        _to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async { Err(VfsError::ReadOnly) })
    }
}
