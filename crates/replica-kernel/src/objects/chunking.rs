use fastcdc::v2020::{Normalization, cut_gear, get_gear_with_seed, select_masks};
use protocol_crypto::{ChunkFingerprint, DomainIndexKey};
use protocol_types::AccessDomainId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use zeroize::{Zeroize, Zeroizing};

use super::{AVERAGE_CHUNK_BYTES, MAX_CHUNK_BYTES, MIN_CHUNK_BYTES, ObjectError};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkBoundary {
    pub offset: u64,
    pub length: u64,
}

/// Secret-bearing local state. Encode only inside protected storage; decoding
/// grants no authority, body validation or persistence acknowledgement.
pub struct ChunkingCheckpoint {
    domain: AccessDomainId,
    index: ChunkFingerprint,
    buffer: Zeroizing<Vec<u8>>,
    processed: u64,
    eof: bool,
}

impl ChunkingCheckpoint {
    pub(super) fn context(&self) -> (AccessDomainId, ChunkFingerprint) {
        (self.domain, self.index)
    }

    pub(super) fn received_length(&self) -> u64 {
        self.processed + self.buffer.len() as u64
    }

    pub(super) fn processed_length(&self) -> u64 {
        self.processed
    }

    pub(super) fn is_input_finished(&self) -> bool {
        self.eof
    }
}

impl WireValue for ChunkingCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.index.encode(encoder);
        encoder.unsigned(self.processed);
        encoder.unsigned(u64::from(self.eof));
        encoder.bytes(&self.buffer);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let index = ChunkFingerprint::decode(decoder)?;
        let processed = decoder.unsigned()?;
        let eof = match decoder.unsigned()? {
            0 => false,
            1 => true,
            _ => return Err(DecodeError::InvalidValue),
        };
        let bytes = decoder.bytes()?;
        if bytes.len() as u64 > MAX_CHUNK_BYTES
            || processed.checked_add(bytes.len() as u64).is_none()
            || (!eof && processed != 0 && processed < MIN_CHUNK_BYTES)
        {
            return Err(DecodeError::InvalidValue);
        }
        // Reserve before copying plaintext, so later pushes do not reallocate
        // and leave an unzeroized former window in the allocator.
        let mut buffer = Zeroizing::new(Vec::with_capacity(
            usize::try_from(MAX_CHUNK_BYTES).unwrap_or(usize::MAX),
        ));
        buffer.extend_from_slice(bytes);
        Ok(Self {
            domain,
            index,
            buffer,
            processed,
            eof,
        })
    }
}

/// Push-based v2020 chunking with one maximum-sized private window. Short host
/// reads are not EOF. Pending bytes stay intact until explicitly consumed;
/// consumption is not a persistence acknowledgement.
pub struct FileChunker {
    state: ChunkingCheckpoint,
    gear: Zeroizing<Vec<u64>>,
    gear_ls: Zeroizing<Vec<u64>>,
    mask_s: u64,
    mask_l: u64,
    ready: Option<usize>,
}

impl FileChunker {
    pub fn new(index: &DomainIndexKey) -> Self {
        Self::with_state(
            ChunkingCheckpoint {
                domain: index.domain(),
                // Empty chunks are forbidden; this private empty fingerprint
                // binds the exact index key without storing another key copy.
                index: index.fingerprint(&[]),
                buffer: Zeroizing::new(Vec::with_capacity(
                    usize::try_from(MAX_CHUNK_BYTES).unwrap_or(usize::MAX),
                )),
                processed: 0,
                eof: false,
            },
            index,
        )
    }

    /// Recompute derived tables and any pending boundary. No serialized gear
    /// tables, cut offsets or caller-supplied boundary are trusted.
    pub fn resume(
        checkpoint: ChunkingCheckpoint,
        index: &DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        if checkpoint.domain != index.domain() {
            return Err(ObjectError::WrongDomain);
        }
        if !index.verify(&[], checkpoint.index) {
            return Err(ObjectError::FingerprintMismatch);
        }
        Ok(Self::with_state(checkpoint, index))
    }

    fn with_state(state: ChunkingCheckpoint, index: &DomainIndexKey) -> Self {
        let (gear, gear_ls) = get_gear_with_seed(index.chunking_seed());
        let (mask_s, mask_l) = select_masks(
            usize::try_from(AVERAGE_CHUNK_BYTES).unwrap_or(usize::MAX),
            Normalization::Level2,
        );
        let mut chunker = Self {
            state,
            gear: Zeroizing::new(gear.into_owned()),
            gear_ls: Zeroizing::new(gear_ls.into_owned()),
            mask_s,
            mask_l,
            ready: None,
        };
        if chunker.state.eof
            || chunker.state.buffer.len() == usize::try_from(MAX_CHUNK_BYTES).unwrap_or(usize::MAX)
        {
            chunker.find_boundary();
        }
        chunker
    }

    /// Borrowed state avoids copying the private window merely to encode it.
    pub fn checkpoint(&self) -> &ChunkingCheckpoint {
        &self.state
    }

    pub fn into_checkpoint(self) -> ChunkingCheckpoint {
        self.state
    }

    pub fn domain(&self) -> AccessDomainId {
        self.state.domain
    }

    pub fn matches_index(&self, index: &DomainIndexKey) -> bool {
        self.state.domain == index.domain() && index.verify(&[], self.state.index)
    }

    /// Accept only the returned prefix. The host retains any remainder and
    /// must process pending output before pushing more, including retries.
    pub fn push(&mut self, input: &[u8]) -> Result<usize, ObjectError> {
        if self.state.eof {
            return Err(ObjectError::InputFinished);
        }
        if self.ready.is_some() {
            return Err(ObjectError::PendingOutput);
        }
        let max_chunk_bytes = usize::try_from(MAX_CHUNK_BYTES).unwrap_or(usize::MAX);
        let count = input
            .len()
            .min(max_chunk_bytes.saturating_sub(self.state.buffer.len()));
        self.state
            .processed
            .checked_add(self.state.buffer.len() as u64)
            .and_then(|length| length.checked_add(count as u64))
            .ok_or(ObjectError::LengthOverflow)?;
        self.state.buffer.extend_from_slice(&input[..count]);
        if self.state.buffer.len() == max_chunk_bytes {
            self.find_boundary();
        }
        Ok(count)
    }

    /// EOF is explicit and idempotent. Already pending output is not replaced.
    pub fn finish_input(&mut self) {
        self.state.eof = true;
        if self.ready.is_none() {
            self.find_boundary();
        }
    }

    pub fn boundary(&self) -> Option<ChunkBoundary> {
        self.ready.map(|length| ChunkBoundary {
            offset: self.state.processed,
            length: length as u64,
        })
    }

    pub fn pending_bytes(&self) -> Option<&[u8]> {
        self.ready.map(|length| &self.state.buffer[..length])
    }

    pub fn received_length(&self) -> u64 {
        // push() checked this sum before changing the window.
        self.state.received_length()
    }

    pub fn processed_length(&self) -> u64 {
        self.state.processed_length()
    }

    pub fn is_input_finished(&self) -> bool {
        self.state.is_input_finished()
    }

    pub fn is_complete(&self) -> bool {
        self.state.eof && self.state.buffer.is_empty()
    }

    pub fn consume_chunk(&mut self) -> Result<ChunkBoundary, ObjectError> {
        let boundary = self.boundary().ok_or(ObjectError::NoPendingOutput)?;
        let count = self.ready.ok_or(ObjectError::NoPendingOutput)?;
        self.state.processed += boundary.length;
        self.state.buffer.copy_within(count.., 0);
        let remaining = self.state.buffer.len() - count;
        self.state.buffer[remaining..].zeroize();
        self.state.buffer.truncate(remaining);
        self.ready = None;
        if self.state.eof {
            self.find_boundary();
        }
        Ok(boundary)
    }

    fn find_boundary(&mut self) {
        if self.state.buffer.is_empty() {
            return;
        }
        let (_, count) = cut_gear(
            &self.state.buffer,
            usize::try_from(MIN_CHUNK_BYTES).unwrap_or(usize::MAX),
            usize::try_from(AVERAGE_CHUNK_BYTES).unwrap_or(usize::MAX),
            usize::try_from(MAX_CHUNK_BYTES).unwrap_or(usize::MAX),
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
        chunker.state.processed = u64::MAX - 1;
        assert_eq!(chunker.push(b"x"), Ok(1));
        assert_eq!(chunker.received_length(), u64::MAX);
        assert_eq!(chunker.push(b"y"), Err(ObjectError::LengthOverflow));
        assert_eq!(&*chunker.state.buffer, b"x");
        chunker.finish_input();
        assert_eq!(chunker.pending_bytes(), Some(&b"x"[..]));
        assert_eq!(chunker.consume_chunk().unwrap().offset, u64::MAX - 1);
        assert_eq!(chunker.state.processed, u64::MAX);
        assert!(chunker.is_complete());
    }
}
