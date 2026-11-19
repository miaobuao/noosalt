use protocol_types::cipher::{CipherProfile, ObjectNonce};
use protocol_types::envelope::EnvelopeContextV1;
use protocol_types::fact::{EncryptedFactMetadataV1, FactCipherHeaderV1};
use protocol_types::{Ed25519Signature, KeyContextId, ObjectId};

use super::*;

/// Synthetic query state only: no cryptography, authority or IO is exercised.
/// Keeping this inside the private view's test module exposes no runtime bypass.
pub(in crate::files) fn query_fact(body: ResourceFact, ordinal: u64) -> OpenedResourceFact {
    let mut nonce = [0; 24];
    nonce[..8].copy_from_slice(&ordinal.to_be_bytes());
    let context = EnvelopeContextV1 {
        profile: body.profile,
        domain: body.domain,
        phase: 0,
        plan: KeyContextId::from_bytes([0; 32]),
        purpose: SecretPurpose::DomainPhase,
    };
    let original = SignedResourceFact {
        encrypted: EncryptedFactMetadataV1 {
            header: FactCipherHeaderV1 {
                context: body.context(),
                cipher_profile: CipherProfile::from_canonical_bytes(&[1]).unwrap(),
                plaintext_length: 0,
                nonce: ObjectNonce::from_bytes(nonce),
            },
            ciphertext: vec![0; 16],
        },
        signature: Ed25519Signature::from_bytes([0; 64]),
    };
    OpenedResourceFact {
        id: original.id(),
        body,
        source: PhaseSecretBinding {
            commitment: PhaseSecret::from_bytes([0; 32]).commitment(&context),
            context,
            distribution: ObjectId::from_bytes([0; 32]),
        },
        original: Arc::new(original),
    }
}
