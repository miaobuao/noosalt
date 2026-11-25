use chacha20::ChaCha20Rng;
use hpke::aead::{AeadTag, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::rand_core::SeedableRng;
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use protocol_types::codec::{Encoder, WireValue};
use protocol_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1, PhaseSecretCommitment, SecretPurpose,
};
use protocol_types::local::{EncryptedLocalRecordV1, LocalPrivateKeyId, LocalRecordBinding};
use zeroize::Zeroizing;

use crate::{CryptoError, DomainIndexKey, EntropySource, LocalStoreKey, ProtectablePrivateKey};

type SuiteKem = X25519HkdfSha256;
type SuiteAead = ChaCha20Poly1305;
type PrivateKey = <SuiteKem as Kem>::PrivateKey;

mod recovery;
pub use recovery::{
    RecoveryBundleKey, RecoveryMaterialBinding, RecoveryMaterialCheck, RecoveryReceivingKey,
    VerifiedRecoveryMaterial, open_recovery_key_envelope, seal_recovery_key_envelope,
};

/// Fresh device receiving key, independent of device signing and transport.
///
/// ```compile_fail
/// use protocol_crypto::HpkeReceivingKey;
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

    pub(crate) fn open_raw_dek(
        &self,
        encapsulated: &[u8; 32],
        ciphertext: &[u8; 48],
        info: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        open_secret_bytes(&self.0, encapsulated, ciphertext, info, aad)
    }
}

pub(crate) fn seal_raw_dek(
    public_key: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    dek: &[u8; 32],
    entropy: &mut impl EntropySource,
) -> Result<([u8; 32], [u8; 48]), CryptoError> {
    seal_secret_bytes(public_key, info, aad, dek, entropy)
}

impl ProtectablePrivateKey for HpkeReceivingKey {
    fn local_key_id(&self) -> LocalPrivateKeyId {
        LocalPrivateKeyId::Receiving(self.public_key())
    }

    fn seal_local(
        &self,
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        entropy: &mut impl EntropySource,
    ) -> Result<EncryptedLocalRecordV1, CryptoError> {
        let mut secret = Zeroizing::new([0; 32]);
        self.0.write_exact(&mut secret[..]);
        crate::private_keys::seal(wrapping, binding, self.local_key_id(), &secret, entropy)
    }

    fn open_local(
        wrapping: &LocalStoreKey,
        binding: LocalRecordBinding,
        expected: LocalPrivateKeyId,
        record: &EncryptedLocalRecordV1,
    ) -> Result<Self, CryptoError> {
        if !matches!(expected, LocalPrivateKeyId::Receiving(_)) {
            return Err(CryptoError::InvalidPrivateKey);
        }
        let secret = crate::private_keys::open(wrapping, binding, expected, record)?;
        // RFC 9180 deserialization clamps; do not silently repair a different
        // private encoding. These are canonicality bits, not secret equality.
        if secret[0] & 7 != 0 || secret[31] & 0xc0 != 0x40 {
            return Err(CryptoError::InvalidPrivateKey);
        }
        let private =
            PrivateKey::from_bytes(&secret[..]).map_err(|_| CryptoError::InvalidPrivateKey)?;
        let key = Self(private);
        if key.local_key_id() != expected {
            return Err(CryptoError::InvalidPrivateKey);
        }
        Ok(key)
    }
}

/// A new random phase secret; deliberately not derived from an older phase.
///
/// ```compile_fail
/// use protocol_crypto::PhaseSecret;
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
    if context.purpose != SecretPurpose::DomainPhase {
        return Err(CryptoError::EnvelopeMismatch);
    }
    seal_secret(context, recipient, secret.expose_secret(), entropy)
}

/// Rewrap an original phase secret under an explicit history-grant context.
/// The kernel must separately verify the grant and the original commitment.
pub fn seal_history_key_envelope(
    context: &EnvelopeContextV1,
    recipient: &EnvelopeRecipientV1,
    secret: &PhaseSecret,
    entropy: &mut impl EntropySource,
) -> Result<KeyEnvelopeV1, CryptoError> {
    if context.purpose != SecretPurpose::DomainHistory {
        return Err(CryptoError::EnvelopeMismatch);
    }
    seal_secret(context, recipient, secret.expose_secret(), entropy)
}

/// Same RFC 9180 primitive, but never interpret index material as a phase key.
pub fn seal_index_envelope(
    context: &EnvelopeContextV1,
    recipient: &EnvelopeRecipientV1,
    key: &DomainIndexKey,
    entropy: &mut impl EntropySource,
) -> Result<KeyEnvelopeV1, CryptoError> {
    if context.purpose != SecretPurpose::DomainIndex || context.domain != key.domain() {
        return Err(CryptoError::EnvelopeMismatch);
    }
    seal_secret(context, recipient, key.expose_secret(), entropy)
}

fn seal_secret(
    context: &EnvelopeContextV1,
    recipient: &EnvelopeRecipientV1,
    secret: &[u8; 32],
    entropy: &mut impl EntropySource,
) -> Result<KeyEnvelopeV1, CryptoError> {
    let (info, aad) = binding(context, recipient);
    let (encapsulated_key, ciphertext) =
        seal_secret_bytes(&recipient.public_key, &info, &aad, secret, entropy)?;
    Ok(KeyEnvelopeV1 {
        recipient: recipient.clone(),
        encapsulated_key,
        ciphertext,
    })
}

fn seal_secret_bytes(
    public_key: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    secret: &[u8; 32],
    entropy: &mut impl EntropySource,
) -> Result<([u8; 32], [u8; 48]), CryptoError> {
    let public_key = <SuiteKem as Kem>::PublicKey::from_bytes(public_key)
        .map_err(|_| CryptoError::InvalidReceivingKey)?;
    // Acquire fallible host entropy before entering the infallible RNG API.
    let seed = random_seed(entropy)?;
    let mut rng = ChaCha20Rng::from_seed(*seed);
    let (encapsulated, ciphertext) = hpke::single_shot_seal_with_rng::<
        SuiteAead,
        HkdfSha256,
        SuiteKem,
    >(&OpModeS::Base, &public_key, info, secret, aad, &mut rng)
    .map_err(|error| match error {
        hpke::HpkeError::EncapError => CryptoError::InvalidReceivingKey,
        _ => CryptoError::EncryptionFailed,
    })?;
    Ok((
        encapsulated.to_bytes().into(),
        ciphertext
            .try_into()
            .map_err(|_| CryptoError::EncryptionFailed)?,
    ))
}

/// The expected recipient comes from verified identity/policy, not the packet.
/// Successful opening alone establishes neither policy nor current authority.
pub fn open_key_envelope(
    context: &EnvelopeContextV1,
    expected: &EnvelopeRecipientV1,
    key: &HpkeReceivingKey,
    envelope: &KeyEnvelopeV1,
) -> Result<PhaseSecret, CryptoError> {
    if context.purpose != SecretPurpose::DomainPhase {
        return Err(CryptoError::EnvelopeMismatch);
    }
    Ok(PhaseSecret(open_secret(context, expected, key, envelope)?))
}

pub fn open_history_key_envelope(
    context: &EnvelopeContextV1,
    expected: &EnvelopeRecipientV1,
    key: &HpkeReceivingKey,
    envelope: &KeyEnvelopeV1,
) -> Result<PhaseSecret, CryptoError> {
    if context.purpose != SecretPurpose::DomainHistory {
        return Err(CryptoError::EnvelopeMismatch);
    }
    Ok(PhaseSecret(open_secret(context, expected, key, envelope)?))
}

pub fn open_index_envelope(
    context: &EnvelopeContextV1,
    expected: &EnvelopeRecipientV1,
    key: &HpkeReceivingKey,
    envelope: &KeyEnvelopeV1,
) -> Result<DomainIndexKey, CryptoError> {
    if context.purpose != SecretPurpose::DomainIndex {
        return Err(CryptoError::EnvelopeMismatch);
    }
    let secret = open_secret(context, expected, key, envelope)?;
    Ok(DomainIndexKey::from_bytes(context.domain, *secret))
}

fn open_secret(
    context: &EnvelopeContextV1,
    expected: &EnvelopeRecipientV1,
    key: &HpkeReceivingKey,
    envelope: &KeyEnvelopeV1,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    if &envelope.recipient != expected || key.public_key() != expected.public_key {
        return Err(CryptoError::EnvelopeMismatch);
    }
    let (info, aad) = binding(context, expected);
    open_secret_bytes(
        &key.0,
        &envelope.encapsulated_key,
        &envelope.ciphertext,
        &info,
        &aad,
    )
}

fn open_secret_bytes(
    key: &PrivateKey,
    encapsulated: &[u8; 32],
    ciphertext: &[u8; 48],
    info: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let encapsulated = <SuiteKem as Kem>::EncappedKey::from_bytes(encapsulated)
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let tag = AeadTag::<SuiteAead>::from_bytes(&ciphertext[32..])
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let mut plaintext = Zeroizing::new([0; 32]);
    plaintext.copy_from_slice(&ciphertext[..32]);
    hpke::single_shot_open_inout_detached::<SuiteAead, HkdfSha256, SuiteKem>(
        &OpModeR::Base,
        key,
        &encapsulated,
        info,
        (&mut plaintext[..]).into(),
        aad,
        &tag,
    )
    .map_err(|_| CryptoError::AuthenticationFailed)?;
    Ok(plaintext)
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
