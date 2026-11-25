use std::collections::BTreeSet;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use protocol_types::AccessDomainId;
use protocol_types::cipher::ObjectNonce;
use protocol_types::codec::{Encoder, SchemaVersion, WireValue};
use protocol_types::conversation::{
    MAX_SEALED_INVITE_CIPHERTEXT_BYTES, MAX_SEALED_INVITE_RECIPIENTS, SealedConversationInviteV1,
    SealedConversationRecipientV1,
};
use zeroize::Zeroizing;

use crate::hpke::seal_raw_dek;
use crate::{CryptoError, EntropySource, HpkeReceivingKey};

fn invite_body_aad(parent_domain: AccessDomainId, invite_id: &[u8; 32]) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(4);
    SchemaVersion.encode(&mut enc);
    enc.bytes(b"noosalt-conv-invite-body-v1");
    parent_domain.encode(&mut enc);
    enc.bytes(invite_id);
    enc.into_bytes()
}

fn invite_dek_info(parent_domain: AccessDomainId, invite_id: &[u8; 32]) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(4);
    SchemaVersion.encode(&mut enc);
    enc.bytes(b"noosalt-conv-invite-dek-v1");
    parent_domain.encode(&mut enc);
    enc.bytes(invite_id);
    enc.into_bytes()
}

const INVITE_DEK_AAD: &[u8] = b"noosalt-conv-invite-dek-aad-v1";

/// Seal `plaintext` into a key-private multi-recipient [`SealedConversationInviteV1`].
/// Recipient entries carry zero plaintext user, device, or receiving key identifiers.
pub fn seal_conversation_invite(
    parent_domain: AccessDomainId,
    invite_id: [u8; 32],
    recipient_public_keys: &[[u8; 32]],
    plaintext: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<SealedConversationInviteV1, CryptoError> {
    let unique_keys: BTreeSet<[u8; 32]> = recipient_public_keys.iter().copied().collect();
    if unique_keys.is_empty() || unique_keys.len() > MAX_SEALED_INVITE_RECIPIENTS {
        return Err(CryptoError::EncryptionFailed);
    }
    if plaintext.len().saturating_add(16) > MAX_SEALED_INVITE_CIPHERTEXT_BYTES {
        return Err(CryptoError::EncryptionFailed);
    }

    let mut dek = Zeroizing::new([0_u8; 32]);
    entropy
        .fill_256_bits(&mut dek)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce_raw = Zeroizing::new([0_u8; 32]);
    entropy
        .fill_256_bits(&mut nonce_raw)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce_bytes = [0_u8; 24];
    nonce_bytes.copy_from_slice(&nonce_raw[..24]);
    let nonce = ObjectNonce::from_bytes(nonce_bytes);

    let body_aad = invite_body_aad(parent_domain, &invite_id);
    let cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce.as_bytes()),
            Payload {
                msg: plaintext,
                aad: &body_aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let dek_info = invite_dek_info(parent_domain, &invite_id);
    let mut recipients = Vec::with_capacity(unique_keys.len());
    for pk in unique_keys {
        let (encapsulated_key, wrapped_dek) =
            seal_raw_dek(&pk, &dek_info, INVITE_DEK_AAD, &dek, entropy)?;
        recipients.push(SealedConversationRecipientV1 {
            encapsulated_key,
            wrapped_dek,
        });
    }

    let invite = SealedConversationInviteV1 {
        invite_id,
        parent_domain,
        nonce,
        recipients,
        ciphertext,
    };
    invite
        .validate()
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(invite)
}

/// Attempt to unwrap `invite` with `receiving_key`.
///
/// Returns `Ok(None)` if none of the anonymous HPKE recipient entries matches `receiving_key`.
/// If an entry unwraps the DEK, body AEAD authentication failure returns `Err(CryptoError::AuthenticationFailed)`.
pub fn open_conversation_invite(
    expected_parent_domain: AccessDomainId,
    receiving_key: &HpkeReceivingKey,
    invite: &SealedConversationInviteV1,
) -> Result<Option<Zeroizing<Vec<u8>>>, CryptoError> {
    if invite.parent_domain != expected_parent_domain {
        return Err(CryptoError::DomainMismatch);
    }
    invite
        .validate()
        .map_err(|_| CryptoError::InvalidCipherObject)?;

    let dek_info = invite_dek_info(expected_parent_domain, &invite.invite_id);
    let mut unwrapped_dek = None;
    for recipient in &invite.recipients {
        if let Ok(dek) = receiving_key.open_raw_dek(
            &recipient.encapsulated_key,
            &recipient.wrapped_dek,
            &dek_info,
            INVITE_DEK_AAD,
        ) {
            unwrapped_dek = Some(dek);
            break;
        }
    }
    let Some(dek) = unwrapped_dek else {
        return Ok(None);
    };

    let body_aad = invite_body_aad(expected_parent_domain, &invite.invite_id);
    let cipher = XChaCha20Poly1305::new(dek.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(invite.nonce.as_bytes()),
                Payload {
                    msg: &invite.ciphertext,
                    aad: &body_aad,
                },
            )
            .map_err(|_| CryptoError::AuthenticationFailed)?,
    );
    Ok(Some(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EntropyUnavailable;

    struct SeqEntropy(u8);
    impl EntropySource for SeqEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            for b in output.iter_mut() {
                *b = self.0;
                self.0 = self.0.wrapping_add(17);
            }
            Ok(())
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn sealed_conversation_invite_unwraps_only_for_targeted_keys_and_binds_aad() {
        let mut entropy = SeqEntropy(3);
        let alice_key = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let bob_key = HpkeReceivingKey::generate(&mut entropy).unwrap();
        let charlie_key = HpkeReceivingKey::generate(&mut entropy).unwrap();

        let parent_domain = AccessDomainId::from_bytes([0x10; 32]);
        let wrong_domain = AccessDomainId::from_bytes([0x11; 32]);
        let invite_id = [0x42; 32];
        let secret_payload = b"private-dm-domain-anchor-and-keys";

        let invite = seal_conversation_invite(
            parent_domain,
            invite_id,
            &[alice_key.public_key(), bob_key.public_key()],
            secret_payload,
            &mut entropy,
        )
        .unwrap();

        // Key-private: neither plaintext nor recipient public keys appear in canonical bytes.
        let wire = invite.to_canonical_bytes();
        assert!(
            !wire
                .windows(alice_key.public_key().len())
                .any(|w| w == alice_key.public_key())
        );
        assert!(
            !wire
                .windows(bob_key.public_key().len())
                .any(|w| w == bob_key.public_key())
        );
        assert!(
            !wire
                .windows(secret_payload.len())
                .any(|w| w == secret_payload)
        );

        assert_eq!(
            open_conversation_invite(parent_domain, &alice_key, &invite)
                .unwrap()
                .map(|z| z.to_vec()),
            Some(secret_payload.to_vec())
        );
        assert_eq!(
            open_conversation_invite(parent_domain, &bob_key, &invite)
                .unwrap()
                .map(|z| z.to_vec()),
            Some(secret_payload.to_vec())
        );
        assert_eq!(
            open_conversation_invite(parent_domain, &charlie_key, &invite).unwrap(),
            None
        );

        assert_eq!(
            open_conversation_invite(wrong_domain, &bob_key, &invite),
            Err(CryptoError::DomainMismatch)
        );

        let mut tampered_ct = invite.clone();
        tampered_ct.ciphertext[0] ^= 0x01;
        assert_eq!(
            open_conversation_invite(parent_domain, &bob_key, &tampered_ct),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered_nonce = invite.clone();
        let mut n = *tampered_nonce.nonce.as_bytes();
        n[0] ^= 0x80;
        tampered_nonce.nonce = ObjectNonce::from_bytes(n);
        assert_eq!(
            open_conversation_invite(parent_domain, &bob_key, &tampered_nonce),
            Err(CryptoError::AuthenticationFailed)
        );

        let mut tampered_id = invite;
        tampered_id.invite_id[0] ^= 0xff;
        assert_eq!(
            open_conversation_invite(parent_domain, &bob_key, &tampered_id),
            Ok(None)
        );
    }
}
