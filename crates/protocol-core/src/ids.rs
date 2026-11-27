//! Strong typed protocol identifiers, canonical sets, and storage epochs.

use std::fmt;

use crate::cbor::{Decoder, Encoder, WireValue};
use crate::error::DecodeError;

mod sealed {
    pub trait ByteOrderedId {}
    pub trait Ed25519VerifyingId {}
}

pub trait ByteOrderedId: sealed::ByteOrderedId + Ord + WireValue {}

/// Marker trait restricted strictly to Ed25519 verifying public-key identities (`UserId`, `DeviceId`).
/// Prevents passing arbitrary 32-byte IDs (`ObjectId`, `HpkePublicKey`, `ContentHash`, etc.)
/// to `verify_ed25519`.
pub trait Ed25519VerifyingId: sealed::Ed25519VerifyingId {
    fn verifying_bytes(&self) -> &[u8; 32];
}

/// Converts a 32-byte big-endian identifier into a `(hi, lo)` pair of `u128` values.
/// Comparing `(hi, lo)` is mathematically identical to lexicographical `[u8; 32]` order
/// while avoiding byte-by-byte `memcmp` loops in both runtime hot paths and symbolic verification.
#[inline]
const fn id32_be_u128_pair(b: &[u8; 32]) -> (u128, u128) {
    let hi = u128::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15],
    ]);
    let lo = u128::from_be_bytes([
        b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27], b[28],
        b[29], b[30], b[31],
    ]);
    (hi, lo)
}

macro_rules! define_id32 {
    ($name:ident) => {
        #[derive(Clone, Copy)]
        pub struct $name([u8; 32]);

        impl PartialEq for $name {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                id32_be_u128_pair(&self.0) == id32_be_u128_pair(&other.0)
            }
        }

        impl Eq for $name {}

        impl Ord for $name {
            #[inline]
            fn cmp(&self, other: &Self) -> std::cmp::Ordering {
                id32_be_u128_pair(&self.0).cmp(&id32_be_u128_pair(&other.0))
            }
        }

        impl PartialOrd for $name {
            #[inline]
            fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
                Some(self.cmp(other))
            }
        }

        impl $name {
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            pub fn to_hex(&self) -> String {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                let mut out = String::with_capacity(64);
                for &b in &self.0 {
                    out.push(char::from(HEX[usize::from(b >> 4)]));
                    out.push(char::from(HEX[usize::from(b & 0x0f)]));
                }
                out
            }

            pub fn from_hex(hex_str: &str) -> Result<Self, DecodeError> {
                let s = hex_str.trim();
                if s.len() != 64 {
                    return Err(DecodeError::InvalidValue);
                }
                let mut out = [0u8; 32];
                for (i, slot) in out.iter_mut().enumerate() {
                    let pair = s.get(i * 2..i * 2 + 2).ok_or(DecodeError::InvalidValue)?;
                    *slot = u8::from_str_radix(pair, 16).map_err(|_| DecodeError::InvalidValue)?;
                }
                Ok(Self(out))
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({}..)", stringify!($name), &self.to_hex()[..12])
            }
        }

        impl sealed::ByteOrderedId for $name {}
        impl ByteOrderedId for $name {}

        impl WireValue for $name {
            fn encode(&self, encoder: &mut Encoder) {
                encoder.bytes(&self.0);
            }

            fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
                Ok(Self(decoder.fixed_bytes()?))
            }
        }
    };
}

define_id32!(UserId);
define_id32!(DeviceId);

impl sealed::Ed25519VerifyingId for UserId {}
impl Ed25519VerifyingId for UserId {
    fn verifying_bytes(&self) -> &[u8; 32] {
        self.as_bytes()
    }
}

impl sealed::Ed25519VerifyingId for DeviceId {}
impl Ed25519VerifyingId for DeviceId {
    fn verifying_bytes(&self) -> &[u8; 32] {
        self.as_bytes()
    }
}
define_id32!(SpaceId);
define_id32!(AccessDomainId);
define_id32!(DomainControlId);
define_id32!(ObjectId);
define_id32!(RecordId);
define_id32!(SubkeyId);
define_id32!(GroupId);
define_id32!(HpkePublicKey);
define_id32!(WriteGrantId);
define_id32!(EndpointId);
define_id32!(TopicId);
define_id32!(BlobChunkId);
define_id32!(ContentHash);
define_id32!(ChunkFingerprint);
define_id32!(OperationId);
define_id32!(IdentityProfileId);
define_id32!(ProtocolProfileId);
define_id32!(RecoveryCardId);
define_id32!(RecoveryPublicKey);
define_id32!(PairingCeremonyId);
define_id32!(InvitationId);

impl SpaceId {
    /// Deterministic Personal Space identifier derived from the user's root identity.
    pub fn personal(user: UserId) -> Self {
        Self(crate::crypto::domain_separated_hash(
            b"spacekernel/personal-space/v1",
            &[user.as_bytes()],
        ))
    }

    /// 1:1 bijection between a root Space and its default `AccessDomain`.
    pub const fn default_domain(self) -> AccessDomainId {
        AccessDomainId::from_bytes(self.0)
    }

    pub const fn from_domain(domain: AccessDomainId) -> Self {
        Self(*domain.as_bytes())
    }
}

impl RecoveryCardId {
    pub fn for_card(card_bytes: &[u8]) -> Self {
        Self(crate::crypto::domain_separated_hash(
            b"spacekernel/recovery-card-id/v1",
            &[card_bytes],
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct ObjectNonce([u8; 24]);

impl ObjectNonce {
    pub const fn from_bytes(bytes: [u8; 24]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 24] {
        &self.0
    }
}

impl WireValue for ObjectNonce {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Ed25519Signature([u8; 64]);

impl Ed25519Signature {
    pub const fn from_bytes(bytes: [u8; 64]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 64] {
        &self.0
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature(..64B)")
    }
}

impl WireValue for Ed25519Signature {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DeviceRef {
    pub user: UserId,
    pub device: DeviceId,
}

impl WireValue for DeviceRef {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.user.encode(encoder);
        self.device.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        Ok(Self {
            user: UserId::decode(decoder)?,
            device: DeviceId::decode(decoder)?,
        })
    }
}

/// Deterministic UTC-day storage time bucket (zero authorization semantics).
#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct StorageEpoch(pub u32);

impl StorageEpoch {
    pub fn from_unix_ms(unix_ms: u64) -> Self {
        let days = unix_ms / 86_400_000;
        Self(u32::try_from(days).unwrap_or(u32::MAX))
    }
}

impl WireValue for StorageEpoch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(self.0));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let raw = decoder.unsigned()?;
        u32::try_from(raw)
            .map(Self)
            .map_err(|_| DecodeError::InvalidValue)
    }
}

/// Opaque versioned internal projector type tag (e.g. `core.file@1`, `core.dir@1`, `core.log@1`).
/// L1 kernel never interprets its payload semantics.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct TypeId(String);

impl TypeId {
    pub const MAX_LEN: usize = 64;

    pub fn new(raw: impl Into<String>) -> Result<Self, DecodeError> {
        let s = raw.into();
        if s.is_empty()
            || s.len() > Self::MAX_LEN
            || !s
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'@' | b'-' | b'_'))
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl WireValue for TypeId {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.text(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let s = decoder.text(Self::MAX_LEN)?;
        Self::new(s)
    }
}

/// Strictly sorted, duplicate-free canonical set encoded as a deterministic CBOR array.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CanonicalSet<T: Ord + WireValue>(Vec<T>);

impl<T: Ord + WireValue> Default for CanonicalSet<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Ord + WireValue> CanonicalSet<T> {
    pub fn new(mut members: Vec<T>) -> Self {
        match members.len() {
            0 | 1 => {}
            2 => {
                if members[0] > members[1] {
                    members.swap(0, 1);
                }
                if members[0] == members[1] {
                    members.pop();
                }
            }
            _ => {
                members.sort();
                members.dedup();
            }
        }
        Self(members)
    }

    pub fn singleton(member: T) -> Self {
        Self(vec![member])
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, value: &T) -> bool {
        match self.0.as_slice() {
            [] => false,
            [a] => a == value,
            [a, b] => a == value || b == value,
            slice => slice.binary_search(value).is_ok(),
        }
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }

    /// Computes the set intersection of two strictly sorted, duplicate-free `CanonicalSet`s
    /// in `O(|self| + |other|)` time while preserving strict ascending order without re-sorting.
    pub fn intersect(&self, other: &Self) -> Self
    where
        T: Copy,
    {
        let sa = self.as_slice();
        let sb = other.as_slice();
        match (sa, sb) {
            ([], _) | (_, []) => return Self(Vec::new()),
            ([a], _) => {
                return if other.contains(a) {
                    Self(vec![*a])
                } else {
                    Self(Vec::new())
                };
            }
            (_, [b]) => {
                return if self.contains(b) {
                    Self(vec![*b])
                } else {
                    Self(Vec::new())
                };
            }
            ([a0, a1], [b0, b1]) => {
                let m0 = *a0 == *b0 || *a0 == *b1;
                let m1 = *a1 == *b0 || *a1 == *b1;
                return match (m0, m1) {
                    (false, false) => Self(Vec::new()),
                    (true, false) => Self(vec![*a0]),
                    (false, true) => Self(vec![*a1]),
                    (true, true) => Self(vec![*a0, *a1]),
                };
            }
            _ => {}
        }
        let mut common = Vec::with_capacity(sa.len().min(sb.len()));
        let (mut i, mut j) = (0usize, 0usize);
        while i < sa.len() && j < sb.len() {
            match sa[i].cmp(&sb[j]) {
                std::cmp::Ordering::Less => i += 1,
                std::cmp::Ordering::Greater => j += 1,
                std::cmp::Ordering::Equal => {
                    common.push(sa[i]);
                    i += 1;
                    j += 1;
                }
            }
        }
        Self(common)
    }

    pub fn decode_bounded(
        decoder: &mut Decoder<'_>,
        max_items: usize,
    ) -> Result<Self, DecodeError> {
        let count = decoder.bounded_array_len_max(max_items)?;
        let mut members = Vec::with_capacity(Decoder::prealloc_capacity::<T>(count));
        for _ in 0..count {
            let member = T::decode(decoder)?;
            if members.last().is_some_and(|last| last >= &member) {
                return Err(DecodeError::NonCanonical);
            }
            members.push(member);
        }
        Ok(Self(members))
    }
}

impl<T: Ord + WireValue> WireValue for CanonicalSet<T> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(self.0.len() as u64);
        for member in &self.0 {
            member.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Self::decode_bounded(decoder, 4096)
    }
}

/// Strictly sorted, duplicate-free, capacity-bounded canonical set encoded as a deterministic CBOR array.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BoundedCanonicalSet<T: Ord + WireValue, const MAX: usize>(Vec<T>);

impl<T: Ord + WireValue, const MAX: usize> Default for BoundedCanonicalSet<T, MAX> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Ord + WireValue, const MAX: usize> BoundedCanonicalSet<T, MAX> {
    pub fn empty() -> Self {
        Self(Vec::new())
    }

    pub fn try_new(mut members: Vec<T>) -> Result<Self, DecodeError> {
        if members.len() > 1 {
            members.sort();
            members.dedup();
        }
        if members.len() > MAX {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self(members))
    }

    pub fn singleton(member: T) -> Result<Self, DecodeError> {
        if MAX == 0 {
            return Err(DecodeError::LimitExceeded);
        }
        Ok(Self(vec![member]))
    }

    pub fn as_slice(&self) -> &[T] {
        &self.0
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn contains(&self, value: &T) -> bool {
        self.0.binary_search(value).is_ok()
    }

    pub fn iter(&self) -> std::slice::Iter<'_, T> {
        self.0.iter()
    }

    pub fn into_vec(self) -> Vec<T> {
        self.0
    }
}

impl<T: Ord + WireValue, const MAX: usize> WireValue for BoundedCanonicalSet<T, MAX> {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(self.0.len() as u64);
        for member in &self.0 {
            member.encode(encoder);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let inner = CanonicalSet::<T>::decode_bounded(decoder, MAX)?;
        Ok(Self(inner.0))
    }
}
