use std::fmt;

use unicode_normalization::{UnicodeNormalization, is_nfc};

use crate::codec::{DecodeError, Decoder, Encoder, WireValue};
use crate::{AccessDomainId, ResourceId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceKind {
    File,
    Directory,
}

impl WireValue for ResourceKind {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(match self {
            Self::File => 0,
            Self::Directory => 1,
        });
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::File),
            1 => Ok(Self::Directory),
            _ => Err(DecodeError::InvalidValue),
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
