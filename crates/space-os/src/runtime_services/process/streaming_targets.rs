use std::sync::Arc;

use peer_fabric::{BlobWriteSessionId, SpaceId};
use space_vfs::{VfsError, VfsPath, VfsSegment};

use super::AppProcess;
use crate::vfs::{SpaceStreamingWriteTarget, SpaceVfsBackend};

pub const SAVE_AS_HEADER_SNIFF_BYTES: usize = 4096;

pub enum ProcessStreamingWriteTarget {
    Space {
        space_backend: Arc<SpaceVfsBackend>,
        stream: Box<SpaceStreamingWriteTarget>,
        mount_revocation_epoch: u64,
    },
    NonSpaceBuffered {
        vfs_path: VfsPath,
        mount_revocation_epoch: u64,
        buffer: Vec<u8>,
    },
}

impl ProcessStreamingWriteTarget {
    pub fn mount_revocation_epoch(&self) -> u64 {
        match self {
            Self::Space {
                mount_revocation_epoch,
                ..
            }
            | Self::NonSpaceBuffered {
                mount_revocation_epoch,
                ..
            } => *mount_revocation_epoch,
        }
    }

    pub fn session_id(&self) -> Option<BlobWriteSessionId> {
        match self {
            Self::Space { stream, .. } => Some(stream.session_id()),
            Self::NonSpaceBuffered { .. } => None,
        }
    }

    pub async fn write_chunk(
        &mut self,
        offset: u64,
        chunk: &[u8],
        max_non_space_bytes: usize,
    ) -> Result<(), VfsError> {
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => {
                space_backend
                    .feed_streaming_write_chunk(stream, chunk)
                    .await
            }
            Self::NonSpaceBuffered { buffer, .. } => {
                if offset != buffer.len() as u64 {
                    return Err(VfsError::Conflict);
                }
                let next_len = buffer
                    .len()
                    .checked_add(chunk.len())
                    .ok_or_else(|| VfsError::InvalidInput("write exceeds size limit".into()))?;
                if next_len > max_non_space_bytes {
                    return Err(VfsError::InvalidInput(
                        "non-space write exceeds maximum buffer size".into(),
                    ));
                }
                buffer.extend_from_slice(chunk);
                Ok(())
            }
        }
    }

    /// Consumes this streaming target by value to commit it, preventing double-commit or post-commit reuse.
    pub async fn commit(self, proc_ref: &AppProcess) -> Result<Option<String>, VfsError> {
        if let Err(err) = proc_ref.verify_streaming_epoch(self.mount_revocation_epoch()) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort abort of invalidated streaming write after mount epoch change"
            )]
            let _ = self.abort().await;
            return Err(err);
        }
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => space_backend
                .commit_streaming_write(*stream)
                .await
                .map(Some),
            Self::NonSpaceBuffered {
                vfs_path, buffer, ..
            } => {
                proc_ref.namespace.write(&vfs_path, &buffer).await?;
                Ok(None)
            }
        }
    }

    /// Consumes this streaming target by value to abort it, preventing post-abort reuse.
    pub async fn abort(self) -> Result<(), VfsError> {
        match self {
            Self::Space {
                space_backend,
                stream,
                ..
            } => space_backend.abort_streaming_write(*stream).await,
            Self::NonSpaceBuffered { .. } => Ok(()),
        }
    }
}

pub struct SaveAsStreamTarget {
    pub target_space: SpaceId,
    pub space_backend: Arc<SpaceVfsBackend>,
    pub target_space_path: VfsPath,
    pub file_name: VfsSegment,
    pub stream: SpaceStreamingWriteTarget,
    pub header_preview: Vec<u8>,
}

impl SaveAsStreamTarget {
    pub fn capture_header_bytes(&mut self, chunk: &[u8]) {
        if self.header_preview.len() >= SAVE_AS_HEADER_SNIFF_BYTES {
            return;
        }
        let remaining = SAVE_AS_HEADER_SNIFF_BYTES - self.header_preview.len();
        let take = remaining.min(chunk.len());
        self.header_preview.extend_from_slice(&chunk[..take]);
    }

    pub async fn abort(self) -> Result<(), VfsError> {
        self.space_backend.abort_streaming_write(self.stream).await
    }
}
