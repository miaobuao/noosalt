use space_vfs::{VfsError, VfsPath, VfsWriteStream};

use super::AppProcess;

pub enum ProcessStreamingWriteTarget {
    /// Direct bounded-memory stream (Space encrypted chunk pipeline or Plan 9 `HostFileBackend`).
    Stream {
        stream: Box<dyn VfsWriteStream>,
        mount_revocation_epoch: u64,
    },
    /// Small-backend fallback (`/local`, `/var`, `MemoryBackend`) bounded by `max_small_buffered_bytes`.
    SmallBuffered {
        vfs_path: VfsPath,
        mount_revocation_epoch: u64,
        buffer: Vec<u8>,
    },
}

impl ProcessStreamingWriteTarget {
    pub fn mount_revocation_epoch(&self) -> u64 {
        match self {
            Self::Stream {
                mount_revocation_epoch,
                ..
            }
            | Self::SmallBuffered {
                mount_revocation_epoch,
                ..
            } => *mount_revocation_epoch,
        }
    }

    pub async fn write_chunk(
        &mut self,
        offset: u64,
        chunk: &[u8],
        max_small_buffered_bytes: usize,
    ) -> Result<(), VfsError> {
        match self {
            Self::Stream { stream, .. } => stream.write_chunk(offset, chunk).await,
            Self::SmallBuffered { buffer, .. } => {
                if offset != buffer.len() as u64 {
                    return Err(VfsError::Conflict);
                }
                let next_len = buffer
                    .len()
                    .checked_add(chunk.len())
                    .ok_or_else(|| VfsError::InvalidInput("write exceeds size limit".into()))?;
                if next_len > max_small_buffered_bytes {
                    return Err(VfsError::InvalidInput(
                        "buffered write exceeds maximum small-backend limit".into(),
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
            Self::Stream { stream, .. } => stream.commit().await,
            Self::SmallBuffered {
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
            Self::Stream { stream, .. } => stream.abort().await,
            Self::SmallBuffered { .. } => Ok(()),
        }
    }
}
