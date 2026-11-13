use fastcdc::v2020::{Normalization, cut_gear, get_gear_with_seed, select_masks};
use resource_crypto::DomainIndexKey;
use resource_types::AccessDomainId;
use zeroize::{Zeroize, Zeroizing};

use super::{AVERAGE_CHUNK_BYTES, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, ObjectError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkBoundary {
    pub offset: u64,
    pub length: u64,
}

/// Push-based v2020 chunking with one maximum-sized private window. Short host
/// reads are not EOF. Pending bytes stay intact until explicitly consumed;
/// consumption is not a persistence acknowledgement.
pub struct FileChunker {
    domain: AccessDomainId,
    buffer: Zeroizing<Vec<u8>>,
    gear: Zeroizing<Vec<u64>>,
    gear_ls: Zeroizing<Vec<u64>>,
    mask_s: u64,
    mask_l: u64,
    processed: u64,
    ready: Option<usize>,
    eof: bool,
}

impl FileChunker {
    pub fn new(index: &DomainIndexKey) -> Self {
        let (gear, gear_ls) = get_gear_with_seed(index.chunking_seed());
        let (mask_s, mask_l) = select_masks(AVERAGE_CHUNK_BYTES as usize, Normalization::Level2);
        Self {
            domain: index.domain(),
            buffer: Zeroizing::new(Vec::with_capacity(MAX_CHUNK_BYTES as usize)),
            gear: Zeroizing::new(gear.into_owned()),
            gear_ls: Zeroizing::new(gear_ls.into_owned()),
            mask_s,
            mask_l,
            processed: 0,
            ready: None,
            eof: false,
        }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    /// Accept only the returned prefix. The host retains any remainder and
    /// must process pending output before pushing more, including retries.
    pub fn push(&mut self, input: &[u8]) -> Result<usize, ObjectError> {
        if self.eof {
            return Err(ObjectError::InputFinished);
        }
        if self.ready.is_some() {
            return Err(ObjectError::PendingOutput);
        }
        let count = input
            .len()
            .min(MAX_CHUNK_BYTES as usize - self.buffer.len());
        self.processed
            .checked_add(self.buffer.len() as u64)
            .and_then(|length| length.checked_add(count as u64))
            .ok_or(ObjectError::LengthOverflow)?;
        self.buffer.extend_from_slice(&input[..count]);
        if self.buffer.len() == MAX_CHUNK_BYTES as usize {
            self.find_boundary();
        }
        Ok(count)
    }

    /// EOF is explicit and idempotent. Already pending output is not replaced.
    pub fn finish_input(&mut self) {
        self.eof = true;
        if self.ready.is_none() {
            self.find_boundary();
        }
    }

    pub fn boundary(&self) -> Option<ChunkBoundary> {
        self.ready.map(|length| ChunkBoundary {
            offset: self.processed,
            length: length as u64,
        })
    }

    pub fn pending_bytes(&self) -> Option<&[u8]> {
        self.ready.map(|length| &self.buffer[..length])
    }

    pub fn received_length(&self) -> u64 {
        // push() checked this sum before changing the window.
        self.processed + self.buffer.len() as u64
    }

    pub fn is_complete(&self) -> bool {
        self.eof && self.buffer.is_empty()
    }

    pub fn consume_chunk(&mut self) -> Result<ChunkBoundary, ObjectError> {
        let boundary = self.boundary().ok_or(ObjectError::NoPendingOutput)?;
        let count = self.ready.unwrap();
        self.processed += boundary.length;
        self.buffer.copy_within(count.., 0);
        let remaining = self.buffer.len() - count;
        self.buffer[remaining..].zeroize();
        self.buffer.truncate(remaining);
        self.ready = None;
        if self.eof {
            self.find_boundary();
        }
        Ok(boundary)
    }

    fn find_boundary(&mut self) {
        if self.buffer.is_empty() {
            return;
        }
        let (_, count) = cut_gear(
            &self.buffer,
            MIN_CHUNK_BYTES as usize,
            AVERAGE_CHUNK_BYTES as usize,
            MAX_CHUNK_BYTES as usize,
            self.mask_s,
            self.mask_l,
            self.mask_s << 1,
            self.mask_l << 1,
            &self.gear,
            &self.gear_ls,
        );
        self.ready = Some(count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn overflow_rejects_input_before_changing_the_private_window() {
        let key = DomainIndexKey::from_bytes(AccessDomainId::from_bytes([1; 32]), [2; 32]);
        let mut chunker = FileChunker::new(&key);
        chunker.processed = u64::MAX - 1;
        assert_eq!(chunker.push(b"x"), Ok(1));
        assert_eq!(chunker.received_length(), u64::MAX);
        assert_eq!(chunker.push(b"y"), Err(ObjectError::LengthOverflow));
        assert_eq!(&*chunker.buffer, b"x");
        chunker.finish_input();
        assert_eq!(chunker.pending_bytes(), Some(&b"x"[..]));
        assert_eq!(chunker.consume_chunk().unwrap().offset, u64::MAX - 1);
        assert_eq!(chunker.processed, u64::MAX);
        assert!(chunker.is_complete());
    }
}
