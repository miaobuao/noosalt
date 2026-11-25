use std::fmt;

use unicode_normalization::{UnicodeNormalization, is_nfc};

use crate::codec::{DecodeError, Decoder, Encoder, WireValue};
use crate::{AccessDomainId, ResourceId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    File,
    Directory,
    AppendLog,
}

impl WireValue for ResourceKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::File => 0,
            Self::Directory => 1,
            Self::AppendLog => 2,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::File),
            1 => Ok(Self::Directory),
            2 => Ok(Self::AppendLog),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Hard upper bound on causal parents carried by one authored log segment fact.
pub const MAX_LOG_SEGMENT_PARENTS: usize = 8;

/// Maximum inline payload size inside a single authored log segment fact (`64 KiB`).
pub const MAX_INLINE_LOG_SEGMENT_BYTES: usize = 64 * 1024;

/// Hard upper bound on the uncompressed byte length of one authored log segment (`16 MiB`).
pub const MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// Deterministic coarse-grained storage partition index (purely for storage
/// indexing and range queries, carrying zero authorization semantics).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StorageEpoch(pub u32);

impl StorageEpoch {
    pub const UTC_DAY_MS: u64 = 86_400_000;

    pub const fn new(value: u32) -> Self {
        Self(value)
    }

    pub const fn as_u32(self) -> u32 {
        self.0
    }

    pub fn from_unix_ms_utc_day(unix_ms: u64) -> Option<Self> {
        u32::try_from(unix_ms / Self::UTC_DAY_MS).ok().map(Self)
    }
}

impl WireValue for StorageEpoch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        u32::try_from(decoder.unsigned()?)
            .map(Self)
            .map_err(|_| DecodeError::IntegerOverflow)
    }
}

/// Visibility model anchored immutably at `AccessDomain` genesis.
/// Only governs read key distribution; resource writes always require an
/// authenticated signer authorized by domain control and write policy.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum DomainVisibility {
    /// Members-only read secrecy via encrypted phase/index key envelopes (default).
    #[default]
    PrivateEncrypted,
    /// Encrypted envelopes with publicly disclosed key material for non-member reads.
    PublicRead,
}

impl WireValue for DomainVisibility {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::PrivateEncrypted => 0,
            Self::PublicRead => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::PrivateEncrypted),
            1 => Ok(Self::PublicRead),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Cryptographic write policy anchored immutably at resource genesis.
/// Governs write authorization within an `AccessDomain`; read secrecy
/// remains strictly bounded by `AccessDomain`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum ResourceWritePolicy {
    /// Only domain `Owner` or `Manager` may create or modify this resource.
    ManagersOnly,
    /// Files: only genesis creator or `Owner`/`Manager` may write new versions.
    /// Directories: any `Editor`+ may `Create` entries, but only an entry's
    /// creator or `Owner`/`Manager` may `Rename` or `Remove` that entry.
    AuthorOnly,
    /// Any `Editor`+ in the domain may write (default).
    #[default]
    DomainEditors,
    /// Only active members of `GroupId` (or `Owner`/`Manager`) may write.
    Group(crate::GroupId),
}

impl WireValue for ResourceWritePolicy {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::ManagersOnly => encoder.unsigned(0),
            Self::AuthorOnly => encoder.unsigned(1),
            Self::DomainEditors => encoder.unsigned(2),
            Self::Group(group) => {
                encoder.array(2);
                encoder.unsigned(3);
                group.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        if decoder.peek_byte()? >> 5 == 4 {
            decoder.array(2)?;
            if decoder.unsigned()? != 3 {
                return Err(DecodeError::UnsupportedProfile);
            }
            return Ok(Self::Group(crate::GroupId::decode(decoder)?));
        }
        match decoder.unsigned()? {
            0 => Ok(Self::ManagersOnly),
            1 => Ok(Self::AuthorOnly),
            2 => Ok(Self::DomainEditors),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// A location-independent reference, never evidence of access to its target.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResourceRef {
    pub domain: AccessDomainId,
    pub resource: ResourceId,
}

impl WireValue for ResourceRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.domain.encode(encoder);
        self.resource.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            resource: ResourceId::decode(decoder)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidEntryName;

impl fmt::Display for InvalidEntryName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid directory entry name")
    }
}

impl std::error::Error for InvalidEntryName {}

/// NFC UTF-8, without path syntax. Export adapters still enforce host-specific
/// path rules; a valid protocol name is not an authorized filesystem path.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct EntryName(String);

impl EntryName {
    /// Normalize local input before signing. Decoding signed input never repairs it.
    pub fn new(input: &str) -> Result<Self, InvalidEntryName> {
        let name: String = input.nfc().collect();
        if !Self::valid(&name) {
            return Err(InvalidEntryName);
        }
        Ok(Self(name))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn valid(name: &str) -> bool {
        !name.is_empty() && name != "." && name != ".." && !name.contains(['/', '\\', '\0'])
    }
}

impl WireValue for EntryName {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.text(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let name = decoder.text()?;
        if !Self::valid(name) {
            return Err(DecodeError::InvalidValue);
        }
        if !is_nfc(name) {
            return Err(DecodeError::NonCanonical);
        }
        Ok(Self(name.to_owned()))
    }
}
