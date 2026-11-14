use chacha20::ChaCha20Rng;
use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::SeedableRng;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use resource_types::codec::{Encoder, WireValue};
use resource_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1, PhaseSecretCommitment,
};
use zeroize::Zeroizing;

use crate::{CryptoError, EntropySource};

type SuiteKem = X25519HkdfSha256;
type SuiteAead = ChaCha20Poly1305;
type PrivateKey = <SuiteKem as Kem>::PrivateKey;

/// Fresh device receiving key, independent of device signing and transport.
///
/// ```compile_fail
/// use resource_crypto::HpkeReceivingKey;
/// fn copy(key: &HpkeReceivingKey) -> HpkeReceivingKey { key.clone() }
/// ```
pub struct HpkeReceivingKey(PrivateKey);

impl HpkeReceivingKey {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        let ikm = random_seed(entropy)?;
        Ok(Self(SuiteKem::derive_keypair(ikm.as_ref()).0))
    }

    pub fn public_key(&self) -> [u8; 32] {
        SuiteKem::sk_to_pk(&self.0).to_bytes().into()
    }
}

/// A new random phase secret; deliberately not derived from an older phase.
///
/// ```compile_fail
/// use resource_crypto::PhaseSecret;
/// fn log(key: &PhaseSecret) { println!("{key:?}"); }
/// ```
pub struct PhaseSecret(Zeroizing<[u8; 32]>);

impl PhaseSecret {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        Ok(Self(random_seed(entropy)?))
    }

    /// Import only from authenticated protected storage, never a public packet.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn same_secret(&self, other: &Self) -> bool {
        // Use the library's constant-time 32-byte equality, not array equality.
        blake3::Hash::from_bytes(*self.expose_secret())
            == blake3::Hash::from_bytes(*other.expose_secret())
    }

    pub fn commitment(&self, context: &EnvelopeContextV1) -> PhaseSecretCommitment {
        let mut hasher = blake3::Hasher::new_keyed(self.expose_secret());
        hasher.update(b"resource-phase-secret-commitment-v1");
        hasher.update(&context.to_canonical_bytes());
        PhaseSecretCommitment::from_bytes(*hasher.finalize().as_bytes())
    }

    pub fn verify_commitment(
        &self,
        context: &EnvelopeContextV1,
        expected: PhaseSecretCommitment,
    ) -> bool {
        blake3::Hash::from_bytes(*self.commitment(context).as_bytes())
            == blake3::Hash::from_bytes(*expected.as_bytes())
    }

    /// Only for protected persistence or purpose-separated content encryption.
    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Base mode authenticates the ciphertext, not the sender. The kernel must
/// verify the signed control's exact plan and complete envelope commitment.
pub fn seal_key_envelope(
    context: &EnvelopeContextV1,
    recipient: &EnvelopeRecipientV1,
    secret: &PhaseSecret,
    entropy: &mut impl EntropySource,
) -> Result<KeyEnvelopeV1, CryptoError> {
    let public_key = <SuiteKem as Kem>::PublicKey::from_bytes(&recipient.public_key)
        .map_err(|_| CryptoError::InvalidReceivingKey)?;
    // Acquire fallible host entropy before entering the infallible RNG API.
    let seed = random_seed(entropy)?;
    let mut rng = ChaCha20Rng::from_seed(*seed);
    let (info, aad) = binding(context, recipient);
    let (encapsulated, ciphertext) =
        hpke::single_shot_seal_with_rng::<SuiteAead, HkdfSha256, SuiteKem>(
            &OpModeS::Base,
            &public_key,
            &info,
            secret.expose_secret(),
            &aad,
            &mut rng,
        )
        .map_err(|error| match error {
            hpke::HpkeError::EncapError => CryptoError::InvalidReceivingKey,
            _ => CryptoError::EncryptionFailed,
        })?;
    Ok(KeyEnvelopeV1 {
        recipient: recipient.clone(),
        encapsulated_key: encapsulated.to_bytes().into(),
        ciphertext: ciphertext
            .try_into()
            .map_err(|_| CryptoError::EncryptionFailed)?,
    })
}

/// The expected recipient comes from verified identity/policy, not the packet.
/// Successful opening alone establishes neither policy nor current authority.
pub fn open_key_envelope(
    context: &EnvelopeContextV1,
    expected: &EnvelopeRecipientV1,
    key: &HpkeReceivingKey,
    envelope: &KeyEnvelopeV1,
) -> Result<PhaseSecret, CryptoError> {
    if &envelope.recipient != expected || key.public_key() != expected.public_key {
        return Err(CryptoError::EnvelopeMismatch);
    }
    let encapsulated = <SuiteKem as Kem>::EncappedKey::from_bytes(&envelope.encapsulated_key)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let tag = AeadTag::<SuiteAead>::from_bytes(&envelope.ciphertext[32..])
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut plaintext = Zeroizing::new([0; 32]);
    plaintext.copy_from_slice(&envelope.ciphertext[..32]);
    let (info, aad) = binding(context, expected);
    hpke::single_shot_open_inout_detached::<SuiteAead, HkdfSha256, SuiteKem>(
        &OpModeR::Base,
        &key.0,
        &encapsulated,
        &info,
        (&mut plaintext[..]).into(),
        &aad,
        &tag,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(PhaseSecret(plaintext))
}

fn random_seed(entropy: &mut impl EntropySource) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let mut bytes = Zeroizing::new([0; 32]);
    entropy
        .fill_256_bits(&mut bytes)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    Ok(bytes)
}

fn binding(context: &EnvelopeContextV1, recipient: &EnvelopeRecipientV1) -> (Vec<u8>, Vec<u8>) {
    let mut encoder = Encoder::default();
    encoder.array(3);
    encoder.bytes(b"resource-hpke-info-v1");
    context.encode(&mut encoder);
    recipient.encode(&mut encoder);
    let info = encoder.into_bytes();
    let mut encoder = Encoder::default();
    encoder.array(2);
    encoder.bytes(b"resource-hpke-aad-v1");
    encoder.bytes(&info);
    (info, encoder.into_bytes())
}
