use crate::FactId;
use crate::codec::{DecodeError, Decoder, Encoder, WireValue};

/// A canonical high-bit prefix of a 256-bit fact ID. Unused bits are zero;
/// the width bounds tree depth, not the number of facts in an inventory.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct InventoryPrefix {
    bits: [u8; 32],
    depth: u16,
}

fn masked(mut bits: [u8; 32], depth: u16) -> [u8; 32] {
    let byte = usize::from(depth / 8);
    let remaining = depth % 8;
    if remaining == 0 {
        bits[byte..].fill(0);
    } else {
        bits[byte] &= 0xff << (8 - remaining);
        bits[byte + 1..].fill(0);
    }
    bits
}

impl InventoryPrefix {
    pub const fn root() -> Self {
        Self {
            bits: [0; 32],
            depth: 0,
        }
    }

    pub fn new(bits: [u8; 32], depth: u16) -> Result<Self, DecodeError> {
        if depth > 256 {
            return Err(DecodeError::InvalidValue);
        }
        if masked(bits, depth) != bits {
            return Err(DecodeError::NonCanonical);
        }
        Ok(Self { bits, depth })
    }

    /// Derive a prefix from a key, explicitly clearing its unused bits.
    pub fn for_fact(fact: FactId, depth: u16) -> Result<Self, DecodeError> {
        if depth > 256 {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            bits: masked(*fact.object_id().as_bytes(), depth),
            depth,
        })
    }

    pub fn bits(&self) -> &[u8; 32] {
        &self.bits
    }

    pub fn depth(self) -> u16 {
        self.depth
    }

    pub fn contains(self, fact: FactId) -> bool {
        masked(*fact.object_id().as_bytes(), self.depth) == self.bits
    }

    pub fn contains_prefix(self, prefix: Self) -> bool {
        self.depth <= prefix.depth && masked(prefix.bits, self.depth) == self.bits
    }

    pub fn children(self) -> Option<[Self; 2]> {
        if self.depth == 256 {
            return None;
        }
        let mut right = self.bits;
        right[usize::from(self.depth / 8)] |= 0x80 >> (self.depth % 8);
        Some([
            Self {
                bits: self.bits,
                depth: self.depth + 1,
            },
            Self {
                bits: right,
                depth: self.depth + 1,
            },
        ])
    }
}

impl WireValue for InventoryPrefix {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        encoder.unsigned(u64::from(self.depth));
        encoder.bytes(&self.bits);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let depth = u16::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        Self::new(decoder.fixed_bytes()?, depth)
    }
}
