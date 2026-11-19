use hpke::{Kem, Serializable};
use protocol_types::codec::{Encoder, WireValue};
use protocol_types::recovery::{
    RecoveryEnvelopeContextV1, RecoveryKeyEnvelopeV1, RecoveryPublicKey,
};
use zeroize::Zeroizing;

use super::{PrivateKey, SuiteKem, open_secret_bytes, random_seed, seal_secret_bytes};
use crate::{CryptoError, EntropySource};

mod check;
pub use check::{RecoveryMaterialBinding, RecoveryMaterialCheck, VerifiedRecoveryMaterial};

/// Derived only during a recovery ceremony from purpose-separated root IKM.
/// Not a daily device key, protected local key record, or access credential.
///
/// ```compile_fail
/// use protocol_crypto::{HpkeReceivingKey, RecoveryReceivingKey};
/// fn daily_key(key: RecoveryReceivingKey) -> HpkeReceivingKey { key }
/// ```
///
/// ```compile_fail
/// use protocol_crypto::{ProtectablePrivateKey, RecoveryReceivingKey};
/// fn require_local_key<K: ProtectablePrivateKey>() {}
/// fn persist_root() { require_local_key::<RecoveryReceivingKey>(); }
/// ```
pub struct RecoveryReceivingKey(PrivateKey);

impl RecoveryReceivingKey {
    /// RFC 9180 DeriveKeyPair, not raw X25519 import or signing-key conversion.
    /// The caller supplies independently derived, high-entropy recovery IKM.
    pub fn derive(ikm: &[u8; 32]) -> Self {
        Self(SuiteKem::derive_keypair(ikm).0)
    }

    pub fn public_key(&self) -> RecoveryPublicKey {
        RecoveryPublicKey::from_bytes(SuiteKem::sk_to_pk(&self.0).to_bytes().into())
    }
}

/// Random DEK for one recovery bundle, never a phase or installation key.
/// Opening it alone says nothing about backup completeness or current access.
pub struct RecoveryBundleKey(Zeroizing<[u8; 32]>);

impl RecoveryBundleKey {
    pub fn generate(entropy: &mut impl EntropySource) -> Result<Self, CryptoError> {
        Ok(Self(random_seed(entropy)?))
    }

    /// Import only from authenticated protected bundle construction state.
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    pub fn expose_secret(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The recipient must come from the verified user genesis. No recovery secret
/// is needed to refresh a backup; base mode does not authenticate the sender.
pub fn seal_recovery_key_envelope(
    context: &RecoveryEnvelopeContextV1,
    recipient: RecoveryPublicKey,
    secret: &RecoveryBundleKey,
    entropy: &mut impl EntropySource,
) -> Result<RecoveryKeyEnvelopeV1, CryptoError> {
    let (info, aad) = binding(context, recipient);
    let (encapsulated_key, ciphertext) = seal_secret_bytes(
        recipient.as_bytes(),
        &info,
        &aad,
        secret.expose_secret(),
        entropy,
    )?;
    Ok(RecoveryKeyEnvelopeV1 {
        recipient,
        encapsulated_key,
        ciphertext,
    })
}

pub fn open_recovery_key_envelope(
    context: &RecoveryEnvelopeContextV1,
    expected: RecoveryPublicKey,
    key: &RecoveryReceivingKey,
    envelope: &RecoveryKeyEnvelopeV1,
) -> Result<RecoveryBundleKey, CryptoError> {
    if envelope.recipient != expected || key.public_key() != expected {
        return Err(CryptoError::EnvelopeMismatch);
    }
    let (info, aad) = binding(context, expected);
    Ok(RecoveryBundleKey(open_secret_bytes(
        &key.0,
        &envelope.encapsulated_key,
        &envelope.ciphertext,
        &info,
        &aad,
    )?))
}

fn binding(
    context: &RecoveryEnvelopeContextV1,
    recipient: RecoveryPublicKey,
) -> (Vec<u8>, Vec<u8>) {
    let mut encoder = Encoder::default();
    encoder.array(3);
    encoder.bytes(b"resource-recovery-hpke-info-v1");
    context.encode(&mut encoder);
    recipient.encode(&mut encoder);
    let info = encoder.into_bytes();
    let mut encoder = Encoder::default();
    encoder.array(2);
    encoder.bytes(b"resource-recovery-hpke-aad-v1");
    encoder.bytes(&info);
    (info, encoder.into_bytes())
}
