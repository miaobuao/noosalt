use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    Truncated,
    TrailingBytes,
    UnexpectedType,
    NonCanonical,
    UnsupportedSchemaVersion,
    UnsupportedProfile,
    InvalidUtf8,
    InvalidValue,
    LimitExceeded,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for DecodeError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreError {
    Decode(DecodeError),
    InvalidSignature,
    AeadDecryptFailed,
    AeadEncryptFailed,
    InvalidKeyMaterial,
    InvalidChunkLength,
    UnsupportedCompressionCodec(u8),
    CompressionFailed,
    DecompressionFailed,
    DecompressedLengthMismatch,
    TrailingCompressedBytes,
    FingerprintMismatch,
}

impl From<DecodeError> for CoreError {
    fn from(value: DecodeError) -> Self {
        Self::Decode(value)
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for CoreError {}
