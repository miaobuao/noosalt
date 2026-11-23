//! The definite-length, shortest-form subset of deterministic CBOR.
//!
//! Decoding borrows input. Declared lengths never authorize allocation, and
//! record decoders explicitly check their field counts and schema version.

use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    UnsupportedProfile,
    NonCanonical,
    UnexpectedType,
    Truncated,
    TrailingData,
    InvalidUtf8,
    IntegerOverflow,
    InvalidValue,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedProfile => "unsupported schema or record shape",
            Self::NonCanonical => "non-canonical CBOR",
            Self::UnexpectedType => "unexpected CBOR type",
            Self::Truncated => "truncated CBOR",
            Self::TrailingData => "trailing CBOR data",
            Self::InvalidUtf8 => "invalid UTF-8",
            Self::IntegerOverflow => "integer cannot be represented",
            Self::InvalidValue => "invalid field value",
        })
    }
}

impl std::error::Error for DecodeError {}

pub trait WireValue: Sized {
    fn encode(&self, encoder: &mut Encoder);
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError>;

    fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SchemaVersion;

impl WireValue for SchemaVersion {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(1);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            1 => Ok(Self),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

pub struct Encoder {
    output: EncoderOutput,
}

enum EncoderOutput {
    Bytes(Vec<u8>),
    // Keep ordinary encoders small; the hash state must not scale with input.
    Hash(Box<blake3::Hasher>),
}

impl Default for Encoder {
    fn default() -> Self {
        Self {
            output: EncoderOutput::Bytes(Vec::new()),
        }
    }
}

impl Encoder {
    pub(crate) fn hash(value: &impl WireValue, hasher: blake3::Hasher) -> blake3::Hash {
        let mut encoder = Self {
            output: EncoderOutput::Hash(Box::new(hasher)),
        };
        value.encode(&mut encoder);
        match encoder.output {
            EncoderOutput::Hash(hasher) => hasher.finalize(),
            EncoderOutput::Bytes(_) => unreachable!("hash output is internal and immutable"),
        }
    }

    fn write(&mut self, bytes: &[u8]) {
        match &mut self.output {
            EncoderOutput::Bytes(output) => {
                #[cfg(test)]
                tests::BUFFERED_BYTES.with(|count| count.set(count.get() + bytes.len()));
                output.extend_from_slice(bytes);
            }
            EncoderOutput::Hash(hasher) => {
                hasher.update(bytes);
            }
        }
    }

    fn head(&mut self, major: u8, value: u64) {
        let major = major << 5;
        let mut bytes = [0; 9];
        let length = match value {
            0..=23 => {
                bytes[0] = major | value.to_be_bytes()[7];
                1
            }
            24..=0xff => {
                bytes[..2].copy_from_slice(&[major | 24, value.to_be_bytes()[7]]);
                2
            }
            0x100..=0xffff => {
                bytes[0] = major | 25;
                bytes[1..3].copy_from_slice(&value.to_be_bytes()[6..]);
                3
            }
            0x10000..=0xffffffff => {
                bytes[0] = major | 26;
                bytes[1..5].copy_from_slice(&value.to_be_bytes()[4..]);
                5
            }
            _ => {
                bytes[0] = major | 27;
                bytes[1..].copy_from_slice(&value.to_be_bytes());
                9
            }
        };
        self.write(&bytes[..length]);
    }

    pub fn unsigned(&mut self, value: u64) {
        self.head(0, value);
    }

    pub fn integer(&mut self, value: i64) {
        if value >= 0 {
            self.unsigned(value.unsigned_abs());
        } else {
            self.head(1, value.unsigned_abs() - 1);
        }
    }

    pub fn array(&mut self, length: u64) {
        self.head(4, length);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.head(2, bytes.len() as u64);
        self.write(bytes);
    }

    pub fn text(&mut self, text: &str) {
        self.head(3, text.len() as u64);
        self.write(text.as_bytes());
    }

    pub fn boolean(&mut self, value: bool) {
        self.write(&[if value { 0xf5 } else { 0xf4 }]);
    }

    pub fn null(&mut self) {
        self.write(&[0xf6]);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        match self.output {
            EncoderOutput::Bytes(bytes) => bytes,
            EncoderOutput::Hash(_) => unreachable!("hash output is internal"),
        }
    }
}

#[cfg(test)]
mod tests;

pub struct Decoder<'a> {
    remaining: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { remaining: bytes }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], DecodeError> {
        let (value, rest) = self
            .remaining
            .split_at_checked(length)
            .ok_or(DecodeError::Truncated)?;
        self.remaining = rest;
        Ok(value)
    }

    fn byte(&mut self) -> Result<u8, DecodeError> {
        Ok(self.take(1)?[0])
    }

    fn argument(&mut self, additional: u8) -> Result<u64, DecodeError> {
        let (width, minimum) = match additional {
            0..=23 => return Ok(u64::from(additional)),
            24 => (1, 24),
            25 => (2, 0x100),
            26 => (4, 0x10000),
            27 => (8, 0x100000000),
            _ => return Err(DecodeError::NonCanonical),
        };
        let mut value = 0_u64;
        for byte in self.take(width)? {
            value = (value << 8) | u64::from(*byte);
        }
        if value < minimum {
            return Err(DecodeError::NonCanonical);
        }
        Ok(value)
    }

    fn head(&mut self, expected_major: u8) -> Result<u64, DecodeError> {
        let initial = self.byte()?;
        if initial >> 5 != expected_major {
            return Err(DecodeError::UnexpectedType);
        }
        self.argument(initial & 31)
    }

    pub fn unsigned(&mut self) -> Result<u64, DecodeError> {
        self.head(0)
    }

    pub fn integer(&mut self) -> Result<i64, DecodeError> {
        let initial = self.byte()?;
        let major = initial >> 5;
        if major > 1 {
            return Err(DecodeError::UnexpectedType);
        }
        let value = i64::try_from(self.argument(initial & 31)?)
            .map_err(|_| DecodeError::IntegerOverflow)?;
        Ok(if major == 0 { value } else { -1 - value })
    }

    pub fn array(&mut self, expected_fields: u64) -> Result<(), DecodeError> {
        if self.array_len()? != expected_fields {
            return Err(DecodeError::UnsupportedProfile);
        }
        Ok(())
    }

    pub const MAX_DECODE_PREALLOC_BYTES: usize = 64 * 1024;

    pub fn array_len(&mut self) -> Result<u64, DecodeError> {
        self.head(4)
    }

    /// Computes a safe upfront `Vec::with_capacity` hint bounded both by
    /// `declared_count` and by `MAX_DECODE_PREALLOC_BYTES / size_of::<T>()`
    /// so untrusted wire lengths can never trigger OOM amplification while
    /// still permitting arbitrarily large valid payloads to grow dynamically.
    pub fn prealloc_capacity<T>(declared_count: usize) -> usize {
        if declared_count == 0 {
            return 0;
        }
        let item_size = std::mem::size_of::<T>().max(1);
        let cap = (Self::MAX_DECODE_PREALLOC_BYTES / item_size).max(1);
        declared_count.min(cap)
    }

    /// Decodes a CBOR array length guaranteed to fit in `usize` and not exceed
    /// `self.remaining_len()` (every CBOR item requires at least 1 wire byte).
    pub fn bounded_array_len(&mut self) -> Result<usize, DecodeError> {
        let len = self.array_len()?;
        let count = usize::try_from(len).map_err(|_| DecodeError::Truncated)?;
        if count > self.remaining.len() {
            return Err(DecodeError::Truncated);
        }
        Ok(count)
    }

    /// Decodes a CBOR array length bounded by a protocol-defined `max_items`
    /// (`InvalidValue`) and remaining wire bytes (`Truncated`).
    pub fn bounded_array_len_max(&mut self, max_items: usize) -> Result<usize, DecodeError> {
        let len = self.array_len()?;
        if len > max_items as u64 {
            return Err(DecodeError::InvalidValue);
        }
        let count = usize::try_from(len).map_err(|_| DecodeError::InvalidValue)?;
        if count > self.remaining.len() {
            return Err(DecodeError::Truncated);
        }
        Ok(count)
    }

    /// Decodes a CBOR array length and returns `(count, Vec::with_capacity(prealloc))`
    /// using `prealloc_capacity::<T>(count)`.
    pub fn bounded_vec<T>(&mut self) -> Result<(usize, Vec<T>), DecodeError> {
        let count = self.bounded_array_len()?;
        Ok((
            count,
            Vec::with_capacity(Self::prealloc_capacity::<T>(count)),
        ))
    }

    /// Decodes a CBOR array length bounded by `max_items` and returns
    /// `(count, Vec::with_capacity(prealloc))`.
    pub fn bounded_vec_max<T>(&mut self, max_items: usize) -> Result<(usize, Vec<T>), DecodeError> {
        let count = self.bounded_array_len_max(max_items)?;
        Ok((
            count,
            Vec::with_capacity(Self::prealloc_capacity::<T>(count)),
        ))
    }

    /// Decodes a CBOR array of items into a `Vec<T>` with bounded upfront preallocation.
    pub fn decode_vec<T>(
        &mut self,
        mut decode_item: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let (count, mut items) = self.bounded_vec::<T>()?;
        for _ in 0..count {
            items.push(decode_item(self)?);
        }
        Ok(items)
    }

    /// Decodes a CBOR array of at most `max_items` items into a `Vec<T>` with
    /// bounded upfront preallocation.
    pub fn decode_vec_max<T>(
        &mut self,
        max_items: usize,
        mut decode_item: impl FnMut(&mut Self) -> Result<T, DecodeError>,
    ) -> Result<Vec<T>, DecodeError> {
        let (count, mut items) = self.bounded_vec_max::<T>(max_items)?;
        for _ in 0..count {
            items.push(decode_item(self)?);
        }
        Ok(items)
    }

    fn string(&mut self, major: u8) -> Result<&'a [u8], DecodeError> {
        let length =
            usize::try_from(self.head(major)?).map_err(|_| DecodeError::IntegerOverflow)?;
        self.take(length)
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], DecodeError> {
        self.string(2)
    }

    pub fn fixed_bytes<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        self.bytes()?
            .try_into()
            .map_err(|_| DecodeError::InvalidValue)
    }

    pub fn text(&mut self) -> Result<&'a str, DecodeError> {
        std::str::from_utf8(self.string(3)?).map_err(|_| DecodeError::InvalidUtf8)
    }

    pub fn boolean(&mut self) -> Result<bool, DecodeError> {
        match self.byte()? {
            0xf4 => Ok(false),
            0xf5 => Ok(true),
            _ => Err(DecodeError::UnexpectedType),
        }
    }

    pub fn null(&mut self) -> Result<(), DecodeError> {
        match self.byte()? {
            0xf6 => Ok(()),
            _ => Err(DecodeError::UnexpectedType),
        }
    }

    pub fn optional<T: WireValue>(&mut self) -> Result<Option<T>, DecodeError> {
        if self.remaining.first() == Some(&0xf6) {
            self.null()?;
            Ok(None)
        } else {
            T::decode(self).map(Some)
        }
    }

    pub fn optional_unsigned(&mut self) -> Result<Option<u64>, DecodeError> {
        if self.remaining.first() == Some(&0xf6) {
            self.null()?;
            Ok(None)
        } else {
            self.unsigned().map(Some)
        }
    }

    pub fn optional_text(&mut self) -> Result<Option<&'a str>, DecodeError> {
        if self.remaining.first() == Some(&0xf6) {
            self.null()?;
            Ok(None)
        } else {
            self.text().map(Some)
        }
    }

    pub fn remaining_len(&self) -> usize {
        self.remaining.len()
    }

    pub fn peek_byte(&self) -> Result<u8, DecodeError> {
        self.remaining
            .first()
            .copied()
            .ok_or(DecodeError::Truncated)
    }

    pub fn finish(self) -> Result<(), DecodeError> {
        if self.remaining.is_empty() {
            Ok(())
        } else {
            Err(DecodeError::TrailingData)
        }
    }
}
