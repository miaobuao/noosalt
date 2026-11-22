use protocol_types::AccessDomainId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, WireValue};
use protocol_types::envelope::DomainIndexCommitment;
use zeroize::Zeroizing;

use crate::{CryptoError, EntropySource};

/// Private reuse evidence, never a public content address or encryption key.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ChunkFingerprint([u8; 32]);

impl ChunkFingerprint {
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl WireValue for ChunkFingerprint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.bytes(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.fixed_bytes()?))
    }
}

/// Independent domain K_index. Possession does not grant access or derive DEKs.
/// Import/export is only for authenticated, encrypted key material.
///
/// ```compile_fail
/// use protocol_crypto::DomainIndexKey;
/// fn leak(key: &DomainIndexKey) { println!("{key:?}"); }
/// ```
pub struct DomainIndexKey {
    domain: AccessDomainId,
    key: Zeroizing<[u8; 32]>,
}

impl DomainIndexKey {
    pub fn generate(
        domain: AccessDomainId,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, CryptoError> {
        let mut value = Self::from_bytes(domain, [0; 32]);
        entropy
            .fill_256_bits(&mut value.key)
            .map_err(|_| CryptoError::EntropyUnavailable)?;
        Ok(value)
    }

    pub fn from_bytes(domain: AccessDomainId, bytes: [u8; 32]) -> Self {
        Self {
            domain,
            key: Zeroizing::new(bytes),
        }
    }

    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn commitment(&self) -> DomainIndexCommitment {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(b"resource-domain-index-commitment-v1");
        hasher.update(self.domain.as_bytes());
        DomainIndexCommitment::from_bytes(*hasher.finalize().as_bytes())
    }

    pub fn verify_commitment(&self, expected: DomainIndexCommitment) -> bool {
        blake3::Hash::from_bytes(*self.commitment().as_bytes())
            == blake3::Hash::from_bytes(*expected.as_bytes())
    }

    pub fn fingerprint(&self, plaintext: &[u8]) -> ChunkFingerprint {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(b"resource-chunk-fingerprint-v1");
        hasher.update(self.domain.as_bytes());
        hasher.update(&(plaintext.len() as u64).to_be_bytes());
        hasher.update(plaintext);
        ChunkFingerprint(*hasher.finalize().as_bytes())
    }

    /// Private v2020 gear-table seed, not a fingerprint, DEK or public tag.
    pub fn chunking_seed(&self) -> u64 {
        let mut hasher = blake3::Hasher::new_keyed(&self.key);
        hasher.update(b"resource-fastcdc-v2020-seed-v1");
        hasher.update(self.domain.as_bytes());
        let digest = hasher.finalize();
        let &[b0, b1, b2, b3, b4, b5, b6, b7, ..] = digest.as_bytes();
        u64::from_be_bytes([b0, b1, b2, b3, b4, b5, b6, b7])
    }

    pub fn verify(&self, plaintext: &[u8], expected: ChunkFingerprint) -> bool {
        // BLAKE3 Hash equality is constant-time, unlike byte-array equality.
        blake3::Hash::from_bytes(*self.fingerprint(plaintext).as_bytes())
            == blake3::Hash::from_bytes(*expected.as_bytes())
    }
}
