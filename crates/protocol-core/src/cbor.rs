//! Restricted deterministic RFC 8949 CBOR encoder/decoder (Schema version strictly locked to 1).

use crate::error::DecodeError;

pub const MAX_DECODE_PREALLOC_BYTES: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchemaVersion;

impl WireValue for SchemaVersion {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(1);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let schema_version = decoder.unsigned()?;
        if schema_version != 1 {
            return Err(DecodeError::UnsupportedSchemaVersion);
        }
        Ok(Self)
    }
}

pub trait WireValue: Sized {
    fn encode(&self, encoder: &mut Encoder);
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError>;

    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::with_capacity(64);
        self.encode(&mut encoder);
        encoder.into_bytes()
    }

    fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut decoder = Decoder::new(bytes);
        let value = Self::decode(&mut decoder)?;
        decoder.finish()?;
        Ok(value)
    }
}

#[derive(Clone, Debug)]
enum EncoderSink {
    Vec(Vec<u8>),
    Blake3(Box<blake3::Hasher>),
}

#[derive(Clone, Debug)]
pub struct Encoder {
    sink: EncoderSink,
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            sink: EncoderSink::Vec(Vec::new()),
        }
    }
}

impl Encoder {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            sink: EncoderSink::Vec(Vec::with_capacity(capacity)),
        }
    }

    /// Creates a streaming BLAKE3 hashing encoder pre-seeded with `prefix`, avoiding
    /// intermediate canonical CBOR byte-vector allocations for large values.
    pub fn blake3_with_prefix(prefix: &[u8]) -> Self {
        let mut h = Box::new(blake3::Hasher::new());
        h.update(prefix);
        Self {
            sink: EncoderSink::Blake3(h),
        }
    }

    pub fn update_raw(&mut self, bytes: &[u8]) {
        match &mut self.sink {
            EncoderSink::Vec(buf) => buf.extend_from_slice(bytes),
            EncoderSink::Blake3(h) => {
                h.update(bytes);
            }
        }
    }

    pub fn push_raw(&mut self, byte: u8) {
        match &mut self.sink {
            EncoderSink::Vec(buf) => buf.push(byte),
            EncoderSink::Blake3(h) => {
                h.update(&[byte]);
            }
        }
    }

    pub fn finalize_blake3(self) -> [u8; 32] {
        match self.sink {
            EncoderSink::Blake3(h) => *h.finalize().as_bytes(),
            EncoderSink::Vec(buf) => *blake3::hash(&buf).as_bytes(),
        }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        match self.sink {
            EncoderSink::Vec(buf) => buf,
            EncoderSink::Blake3(_) => Vec::new(),
        }
    }

    fn write_head(&mut self, major: u8, value: u64) {
        let prefix = major << 5;
        let mut tmp = [0u8; 9];
        let n = if value <= 23 {
            let low = u8::try_from(value).unwrap_or(0);
            tmp[0] = prefix | low;
            1
        } else if let Ok(v) = u8::try_from(value) {
            tmp[0] = prefix | 24;
            tmp[1] = v;
            2
        } else if let Ok(v) = u16::try_from(value) {
            tmp[0] = prefix | 25;
            tmp[1..3].copy_from_slice(&v.to_be_bytes());
            3
        } else if let Ok(v) = u32::try_from(value) {
            tmp[0] = prefix | 26;
            tmp[1..5].copy_from_slice(&v.to_be_bytes());
            5
        } else {
            tmp[0] = prefix | 27;
            tmp[1..9].copy_from_slice(&value.to_be_bytes());
            9
        };
        self.update_raw(&tmp[..n]);
    }

    pub fn unsigned(&mut self, value: u64) {
        self.write_head(0, value);
    }

    pub fn integer(&mut self, value: i64) {
        if value >= 0 {
            self.write_head(0, value.cast_unsigned());
        } else {
            // CBOR major type 1 encodes `-1 - n`, computed without i64::MIN overflow.
            let n = u64::MAX - value.cast_unsigned();
            self.write_head(1, n);
        }
    }

    pub fn boolean(&mut self, value: bool) {
        self.push_raw(if value { 0xf5 } else { 0xf4 });
    }

    pub fn null(&mut self) {
        self.push_raw(0xf6);
    }

    pub fn bytes(&mut self, value: &[u8]) {
        self.write_head(2, value.len() as u64);
        self.update_raw(value);
    }

    pub fn text(&mut self, value: &str) {
        self.write_head(3, value.len() as u64);
        self.update_raw(value.as_bytes());
    }

    pub fn array(&mut self, len: u64) {
        self.write_head(4, len);
    }

    pub fn option<T: WireValue>(&mut self, value: Option<&T>) {
        match value {
            None => self.array(0),
            Some(inner) => {
                self.array(1);
                inner.encode(self);
            }
        }
    }
}

pub struct Decoder<'a> {
    input: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    pub const fn remaining_len(&self) -> usize {
        self.input.len()
    }

    pub fn finish(self) -> Result<(), DecodeError> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingBytes)
        }
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        let (head, tail) = self
            .input
            .split_at_checked(len)
            .ok_or(DecodeError::Truncated)?;
        self.input = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        let slice = self.take(1)?;
        slice.first().copied().ok_or(DecodeError::Truncated)
    }

    fn head(&mut self, expected_major: u8) -> Result<u64, DecodeError> {
        let initial = self.byte()?;
        if (initial >> 5) != expected_major {
            return Err(DecodeError::UnexpectedType);
        }
        let ai = initial & 0x1f;
        match ai {
            0..=23 => Ok(u64::from(ai)),
            24 => {
                let v = self.byte()?;
                if v < 24 {
                    return Err(DecodeError::NonCanonical);
                }
                Ok(u64::from(v))
            }
            25 => {
                let b = self.take(2)?;
                let arr: [u8; 2] = b.try_into().map_err(|_| DecodeError::Truncated)?;
                let v = u16::from_be_bytes(arr);
                if v <= u16::from(u8::MAX) {
                    return Err(DecodeError::NonCanonical);
                }
                Ok(u64::from(v))
            }
            26 => {
                let b = self.take(4)?;
                let arr: [u8; 4] = b.try_into().map_err(|_| DecodeError::Truncated)?;
                let v = u32::from_be_bytes(arr);
                if v <= u32::from(u16::MAX) {
                    return Err(DecodeError::NonCanonical);
                }
                Ok(u64::from(v))
            }
            27 => {
                let b = self.take(8)?;
                let arr: [u8; 8] = b.try_into().map_err(|_| DecodeError::Truncated)?;
                let v = u64::from_be_bytes(arr);
                if v <= u64::from(u32::MAX) {
                    return Err(DecodeError::NonCanonical);
                }
                Ok(v)
            }
            _ => Err(DecodeError::NonCanonical),
        }
    }

    pub fn unsigned(&mut self) -> Result<u64, DecodeError> {
        self.head(0)
    }

    pub fn integer(&mut self) -> Result<i64, DecodeError> {
        let initial = self.input.first().copied().ok_or(DecodeError::Truncated)?;
        match initial >> 5 {
            0 => i64::try_from(self.head(0)?).map_err(|_| DecodeError::InvalidValue),
            1 => {
                let n = self.head(1)?;
                if n > i64::MAX.cast_unsigned() {
                    return Err(DecodeError::InvalidValue);
                }
                Ok((u64::MAX - n).cast_signed())
            }
            _ => Err(DecodeError::UnexpectedType),
        }
    }

    pub fn boolean(&mut self) -> Result<bool, DecodeError> {
        match self.byte()? {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => Err(DecodeError::UnexpectedType),
        }
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = usize::try_from(self.head(2)?).map_err(|_| DecodeError::Truncated)?;
        self.take(len)
    }

    pub fn bounded_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, DecodeError> {
        let slice = self.bytes()?;
        if slice.len() > max_len {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(slice.to_vec())
    }

    pub fn fixed_bytes<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let slice = self.bytes()?;
        slice.try_into().map_err(|_| DecodeError::InvalidValue)
    }

    pub fn text(&mut self, max_len: usize) -> Result<String, DecodeError> {
        let len = usize::try_from(self.head(3)?).map_err(|_| DecodeError::Truncated)?;
        if len > max_len {
            return Err(DecodeError::LimitExceeded);
        }
        let slice = self.take(len)?;
        std::str::from_utf8(slice)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8)
    }

    pub fn optional_text(&mut self, max_len: usize) -> Result<Option<String>, DecodeError> {
        if self.input.first().copied() == Some(0xf6) {
            let _ = self.byte()?;
            return Ok(None);
        }
        self.text(max_len).map(Some)
    }

    pub fn array(&mut self, expected: u64) -> Result<(), DecodeError> {
        let len = self.head(4)?;
        if len != expected {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }

    pub fn prealloc_capacity<T>(declared: usize) -> usize {
        let elem = std::mem::size_of::<T>().max(1);
        let max_elems = MAX_DECODE_PREALLOC_BYTES / elem;
        declared.min(max_elems)
    }

    pub fn bounded_array_len(&mut self) -> Result<usize, DecodeError> {
        let raw = self.head(4)?;
        let len = usize::try_from(raw).map_err(|_| DecodeError::LimitExceeded)?;
        if len > self.remaining_len() {
            return Err(DecodeError::Truncated);
        }
        Ok(len)
    }

    pub fn bounded_array_len_max(&mut self, max_items: usize) -> Result<usize, DecodeError> {
        let raw = self.head(4)?;
        let len = usize::try_from(raw).map_err(|_| DecodeError::LimitExceeded)?;
        if len > max_items {
            return Err(DecodeError::LimitExceeded);
        }
        if len > self.remaining_len() {
            return Err(DecodeError::Truncated);
        }
        Ok(len)
    }

    pub fn option<T: WireValue>(&mut self) -> Result<Option<T>, DecodeError> {
        match self.head(4)? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}
