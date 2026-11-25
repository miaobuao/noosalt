//! Cryptographic sealing, opening, signature verification, and rendezvous placement
//! for bidirectional-anonymous `BlindDepot` custody over unified `PeerLink`.

use std::borrow::Cow;
use std::collections::BTreeSet;

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use protocol_types::PayloadCompressionV1;
use protocol_types::blind_mailbox::{
    BLIND_BUCKET_ROTATION_WINDOW_MS, BLIND_ENVELOPE_INNER_HEADER_BYTES,
    BLIND_PADDING_BUCKETS_BYTES, BlindAudienceV1, BlindBucketTag, BlindEnvelopeAccessV1,
    BlindEnvelopeBodyV1, BlindEnvelopeId, BlindEnvelopeV1, BlindPayloadV1,
    MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES, MAX_BLIND_ENVELOPE_KEY_SLOTS, SealedEnvelopeKeySlotV1,
    SignedBlindEnvelopeInnerV1,
};
use protocol_types::codec::{Encoder, WireValue};
use protocol_types::{AccessDomainId, DeviceId, UserId};
use zeroize::Zeroizing;

use crate::compression::{decompress_payload_bounded, try_compress_payload};
use crate::hpke::{HpkeReceivingKey, PhaseSecret, seal_raw_dek};
use crate::signature::{SigningDomain, verify_ed25519_signature};
use crate::{CryptoError, DeviceSigner, DeviceSigningPurpose, EntropySource};

const BLIND_ENVELOPE_HPKE_INFO: &[u8] = b"noosalt:blind-envelope-hpke:v1";
const BLIND_ROUTING_SHARDS: u8 = 8;
const MAX_BLIND_ENVELOPE_PADDED_BYTES: usize = MAX_BLIND_ENVELOPE_CIPHERTEXT_BYTES - 16;
const MAX_BLIND_ENVELOPE_UNCOMPRESSED_BYTES: usize =
    MAX_BLIND_ENVELOPE_PADDED_BYTES - BLIND_ENVELOPE_INNER_HEADER_BYTES;

/// Derives a one-way symmetric bucket key bound to `(conversation_domain, phase_secret)`
/// so revealing blind mailbox material never exposes the underlying kernel `PhaseSecret`.
pub fn derive_domain_blind_bucket_key(
    conversation_domain: AccessDomainId,
    phase_secret: &PhaseSecret,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(phase_secret.expose_secret());
    hasher.update(b"noosalt:domain-blind-bucket-key:v1");
    hasher.update(conversation_domain.as_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

/// Derives a rotating anonymous bucket tag for `(parent_domain, conversation_domain, key_epoch, window)`.
pub fn derive_blind_bucket_tag(
    parent_domain: AccessDomainId,
    conversation_domain: AccessDomainId,
    bucket_key: &[u8; 32],
    key_epoch: u64,
    window: u64,
) -> BlindBucketTag {
    let mut hasher = blake3::Hasher::new_keyed(bucket_key);
    hasher.update(b"noosalt:blind-bucket-tag:v1");
    hasher.update(parent_domain.as_bytes());
    hasher.update(conversation_domain.as_bytes());
    hasher.update(&key_epoch.to_le_bytes());
    hasher.update(&window.to_le_bytes());
    BlindBucketTag::from_bytes(*hasher.finalize().as_bytes())
}

/// Derives a k-anonymous shard routing seed for `(parent_domain, recipient_user)`.
///
/// The seed never appears on the wire; it groups `BLIND_ROUTING_SHARDS` cohorts of
/// members onto overlapping custodian sets so polling stays sublinear in large Spaces
/// without revealing individual recipient identities.
pub fn blind_envelope_routing_key(
    parent_domain: AccessDomainId,
    recipient_user: UserId,
) -> [u8; 32] {
    let mut shard_hasher = blake3::Hasher::new();
    shard_hasher.update(b"noosalt:blind-shard:v1");
    shard_hasher.update(parent_domain.as_bytes());
    shard_hasher.update(recipient_user.as_bytes());
    let shard = shard_hasher.finalize().as_bytes()[0] % BLIND_ROUTING_SHARDS;

    let mut route_hasher = blake3::Hasher::new();
    route_hasher.update(b"noosalt:blind-shard-route:v1");
    route_hasher.update(parent_domain.as_bytes());
    route_hasher.update(&[shard]);
    *route_hasher.finalize().as_bytes()
}

/// Derives a deterministic custodian placement seed for one anonymous group `bucket_tag`.
pub fn blind_bucket_routing_key(
    parent_domain: AccessDomainId,
    bucket_tag: BlindBucketTag,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt:blind-bucket-route:v1");
    hasher.update(parent_domain.as_bytes());
    hasher.update(bucket_tag.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Ranks unique candidate custodian devices deterministically via Rendezvous Hashing (HRW).
pub fn select_rendezvous_peers(
    parent_domain: AccessDomainId,
    routing_key: &[u8; 32],
    candidates: &[DeviceId],
    replication_factor: usize,
) -> Vec<DeviceId> {
    if replication_factor == 0 || candidates.is_empty() {
        return Vec::new();
    }
    let unique: BTreeSet<DeviceId> = candidates.iter().copied().collect();
    let mut scored: Vec<([u8; 32], DeviceId)> = unique
        .into_iter()
        .map(|device| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"noosalt:blind-rendezvous:v1");
            hasher.update(parent_domain.as_bytes());
            hasher.update(routing_key);
            hasher.update(device.as_bytes());
            (*hasher.finalize().as_bytes(), device)
        })
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    scored
        .into_iter()
        .take(replication_factor)
        .map(|(_, device)| device)
        .collect()
}

fn derive_bucket_envelope_dek(
    bucket_key: &[u8; 32],
    envelope_id: BlindEnvelopeId,
    parent_domain: AccessDomainId,
    bucket_tag: BlindBucketTag,
    key_epoch: u64,
) -> Zeroizing<[u8; 32]> {
    let mut hasher = blake3::Hasher::new_keyed(bucket_key);
    hasher.update(b"noosalt:blind-bucket-dek:v1");
    hasher.update(envelope_id.as_bytes());
    hasher.update(parent_domain.as_bytes());
    hasher.update(bucket_tag.as_bytes());
    hasher.update(&key_epoch.to_le_bytes());
    Zeroizing::new(*hasher.finalize().as_bytes())
}

fn key_slot_aad(
    envelope_id: BlindEnvelopeId,
    parent_domain: AccessDomainId,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(4);
    encoder.bytes(b"noosalt:blind-envelope-slot:v1");
    envelope_id.encode(&mut encoder);
    parent_domain.encode(&mut encoder);
    encoder.unsigned(expires_at_ms);
    encoder.into_bytes()
}

fn envelope_aead_aad(
    envelope_id: BlindEnvelopeId,
    parent_domain: AccessDomainId,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(5);
    encoder.bytes(b"noosalt:blind-envelope-aead:v1");
    envelope_id.encode(&mut encoder);
    parent_domain.encode(&mut encoder);
    encoder.unsigned(created_at_ms);
    encoder.unsigned(expires_at_ms);
    encoder.into_bytes()
}

fn bucket_envelope_aead_aad(
    envelope_id: BlindEnvelopeId,
    parent_domain: AccessDomainId,
    bucket_tag: BlindBucketTag,
    key_epoch: u64,
    created_at_ms: u64,
    expires_at_ms: u64,
) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(7);
    encoder.bytes(b"noosalt:blind-bucket-envelope-aead:v1");
    envelope_id.encode(&mut encoder);
    parent_domain.encode(&mut encoder);
    bucket_tag.encode(&mut encoder);
    encoder.unsigned(key_epoch);
    encoder.unsigned(created_at_ms);
    encoder.unsigned(expires_at_ms);
    encoder.into_bytes()
}

fn envelope_bucket_len(encoded_len: usize) -> Result<usize, CryptoError> {
    let total_needed = BLIND_ENVELOPE_INNER_HEADER_BYTES
        .checked_add(encoded_len)
        .ok_or(CryptoError::InvalidCipherObject)?;
    if total_needed > MAX_BLIND_ENVELOPE_PADDED_BYTES {
        return Err(CryptoError::InvalidCipherObject);
    }
    Ok(BLIND_PADDING_BUCKETS_BYTES
        .iter()
        .copied()
        .find(|bucket| *bucket >= total_needed && *bucket <= MAX_BLIND_ENVELOPE_PADDED_BYTES)
        .unwrap_or_else(|| {
            let align = 64 * 1024;
            let rounded = total_needed.div_ceil(align).saturating_mul(align);
            rounded.min(MAX_BLIND_ENVELOPE_PADDED_BYTES)
        }))
}

fn pad_envelope_plaintext(
    compression: PayloadCompressionV1,
    encoded_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let target_len = envelope_bucket_len(encoded_bytes.len())?;
    let total_needed = BLIND_ENVELOPE_INNER_HEADER_BYTES
        .checked_add(encoded_bytes.len())
        .ok_or(CryptoError::InvalidCipherObject)?;
    let len_u32 =
        u32::try_from(encoded_bytes.len()).map_err(|_| CryptoError::InvalidCipherObject)?;
    let mut out = Zeroizing::new(vec![0u8; target_len]);
    out[0] = compression.tag();
    out[1..BLIND_ENVELOPE_INNER_HEADER_BYTES].copy_from_slice(&len_u32.to_be_bytes());
    out[BLIND_ENVELOPE_INNER_HEADER_BYTES..total_needed].copy_from_slice(encoded_bytes);
    Ok(out)
}

fn unpad_envelope_plaintext(padded: &[u8]) -> Result<(PayloadCompressionV1, &[u8]), CryptoError> {
    if padded.len() < BLIND_ENVELOPE_INNER_HEADER_BYTES {
        return Err(CryptoError::InvalidCipherObject);
    }
    let compression =
        PayloadCompressionV1::from_tag(padded[0]).map_err(|_| CryptoError::UnsupportedProfile)?;
    let len_bytes: [u8; 4] = padded[1..BLIND_ENVELOPE_INNER_HEADER_BYTES]
        .try_into()
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let encoded_len = usize::try_from(u32::from_be_bytes(len_bytes))
        .map_err(|_| CryptoError::InvalidCipherObject)?;
    let end = BLIND_ENVELOPE_INNER_HEADER_BYTES
        .checked_add(encoded_len)
        .ok_or(CryptoError::InvalidCipherObject)?;
    if end > padded.len() {
        return Err(CryptoError::InvalidCipherObject);
    }
    if padded[end..].iter().any(|b| *b != 0) {
        return Err(CryptoError::InvalidCipherObject);
    }
    Ok((compression, &padded[BLIND_ENVELOPE_INNER_HEADER_BYTES..end]))
}

fn random_envelope_ids(
    entropy: &mut impl EntropySource,
) -> Result<(BlindEnvelopeId, [u8; 24]), CryptoError> {
    let mut envelope_id_bytes = [0u8; 32];
    entropy
        .fill_256_bits(&mut envelope_id_bytes)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce_entropy = Zeroizing::new([0u8; 32]);
    entropy
        .fill_256_bits(&mut nonce_entropy)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_entropy[..24]);
    Ok((BlindEnvelopeId::from_bytes(envelope_id_bytes), nonce))
}

#[expect(
    clippy::too_many_arguments,
    reason = "shared AEAD sealing primitive for KeySlots and Bucket blind envelopes"
)]
fn seal_signed_body_with_dek(
    envelope_id: BlindEnvelopeId,
    parent_domain: AccessDomainId,
    sender_user: UserId,
    sender_signer: &impl DeviceSigner,
    audience: BlindAudienceV1,
    payload: BlindPayloadV1,
    created_at_ms: u64,
    nonce: [u8; 24],
    dek: &[u8; 32],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let body = BlindEnvelopeBodyV1 {
        envelope_id,
        parent_domain,
        sender_user,
        sender_device: sender_signer.device_id(),
        audience,
        created_at_ms,
        payload,
    };
    let sender_signature = sender_signer.sign_device(
        DeviceSigningPurpose::BlindEnvelope,
        &body.to_canonical_bytes(),
    )?;
    let inner = SignedBlindEnvelopeInnerV1 {
        body,
        sender_signature,
    };
    let inner_bytes = Zeroizing::new(inner.to_canonical_bytes());
    let raw_bucket = envelope_bucket_len(inner_bytes.len())?;
    let (compression, encoded) = if raw_bucket <= BLIND_PADDING_BUCKETS_BYTES[0] {
        (
            PayloadCompressionV1::None,
            Cow::Borrowed(inner_bytes.as_slice()),
        )
    } else {
        try_compress_payload(&inner_bytes, 1, |_raw_len, comp_len| {
            envelope_bucket_len(comp_len).is_ok_and(|comp_bucket| comp_bucket < raw_bucket)
        })
    };
    let mut ciphertext = match encoded {
        Cow::Borrowed(slice) => pad_envelope_plaintext(compression, slice)?,
        Cow::Owned(vec) => {
            let owned = Zeroizing::new(vec);
            pad_envelope_plaintext(compression, &owned)?
        }
    };
    XChaCha20Poly1305::new(dek.into())
        .encrypt_in_place(XNonce::from_slice(&nonce), aad, &mut *ciphertext)
        .map_err(|_| CryptoError::EncryptionFailed)?;
    Ok(std::mem::take(&mut *ciphertext))
}

fn decrypt_and_verify_signed_inner(
    envelope: &BlindEnvelopeV1,
    dek: &[u8; 32],
    aad: &[u8],
) -> Result<SignedBlindEnvelopeInnerV1, CryptoError> {
    let tag_start = envelope
        .ciphertext
        .len()
        .checked_sub(16)
        .ok_or(CryptoError::InvalidCipherObject)?;
    let (cipher_body, tag) = envelope.ciphertext.split_at(tag_start);
    let mut padded = Zeroizing::new(cipher_body.to_vec());
    XChaCha20Poly1305::new(dek.into())
        .decrypt_in_place_detached(
            XNonce::from_slice(&envelope.nonce),
            aad,
            &mut padded,
            Tag::from_slice(tag),
        )
        .map_err(|_| CryptoError::AuthenticationFailed)?;

    let (compression, encoded_slice) = unpad_envelope_plaintext(&padded)?;
    let inner = match compression {
        PayloadCompressionV1::None => {
            SignedBlindEnvelopeInnerV1::from_canonical_bytes(encoded_slice)
                .map_err(|_| CryptoError::InvalidCipherObject)?
        }
        PayloadCompressionV1::Zstd => {
            let decompressed = decompress_payload_bounded(
                compression,
                encoded_slice,
                MAX_BLIND_ENVELOPE_UNCOMPRESSED_BYTES,
            )?;
            SignedBlindEnvelopeInnerV1::from_canonical_bytes(&decompressed)
                .map_err(|_| CryptoError::InvalidCipherObject)?
        }
    };
    if inner.body.envelope_id != envelope.envelope_id
        || inner.body.parent_domain != envelope.parent_domain
        || inner.body.created_at_ms != envelope.created_at_ms
    {
        return Err(CryptoError::EnvelopeMismatch);
    }

    verify_ed25519_signature(
        inner.body.sender_device.as_bytes(),
        SigningDomain::BlindEnvelope,
        &inner.body.to_canonical_bytes(),
        &inner.sender_signature,
    )?;

    Ok(inner)
}

/// Attempts to unwrap one key slot using `receiving_key`, returning the symmetric envelope DEK if owned.
///
/// Custodians and non-intended recipients fail AEAD authentication without learning anything.
pub fn try_open_envelope_key_slots(
    receiving_key: &HpkeReceivingKey,
    envelope_id: BlindEnvelopeId,
    parent_domain: AccessDomainId,
    expires_at_ms: u64,
    key_slots: &[SealedEnvelopeKeySlotV1],
) -> Option<Zeroizing<[u8; 32]>> {
    let aad = key_slot_aad(envelope_id, parent_domain, expires_at_ms);
    for slot in key_slots {
        if let Ok(dek) = receiving_key.open_raw_dek(
            &slot.encapsulated,
            &slot.wrapped_dek,
            BLIND_ENVELOPE_HPKE_INFO,
            &aad,
        ) {
            return Some(dek);
        }
    }
    None
}

/// Signs and seals `payload` into a bidirectional-anonymous unicast `BlindEnvelopeV1` (`KeySlots`).
#[expect(
    clippy::too_many_arguments,
    reason = "explicit cryptographic inputs avoid transient parameter structs"
)]
pub fn seal_blind_envelope(
    parent_domain: AccessDomainId,
    sender_user: UserId,
    sender_signer: &impl DeviceSigner,
    recipient_user: UserId,
    recipient_receiving_keys: &[[u8; 32]],
    payload: BlindPayloadV1,
    created_at_ms: u64,
    ttl_ms: u64,
    entropy: &mut impl EntropySource,
) -> Result<BlindEnvelopeV1, CryptoError> {
    let unique_keys: Vec<[u8; 32]> = recipient_receiving_keys
        .iter()
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    if unique_keys.is_empty() || unique_keys.len() > MAX_BLIND_ENVELOPE_KEY_SLOTS {
        return Err(CryptoError::InvalidCipherObject);
    }

    let (envelope_id, nonce) = random_envelope_ids(entropy)?;
    let mut dek = Zeroizing::new([0u8; 32]);
    entropy
        .fill_256_bits(&mut dek)
        .map_err(|_| CryptoError::EntropyUnavailable)?;
    let expires_at_ms = created_at_ms.saturating_add(ttl_ms.max(1));

    let aad = envelope_aead_aad(envelope_id, parent_domain, created_at_ms, expires_at_ms);
    let ciphertext = seal_signed_body_with_dek(
        envelope_id,
        parent_domain,
        sender_user,
        sender_signer,
        BlindAudienceV1::User(recipient_user),
        payload,
        created_at_ms,
        nonce,
        &dek,
        &aad,
    )?;

    let slot_aad = key_slot_aad(envelope_id, parent_domain, expires_at_ms);
    let mut key_slots = Vec::with_capacity(unique_keys.len());
    for pk in &unique_keys {
        let (encapsulated, wrapped_dek) =
            seal_raw_dek(pk, BLIND_ENVELOPE_HPKE_INFO, &slot_aad, &dek, entropy)?;
        key_slots.push(SealedEnvelopeKeySlotV1 {
            encapsulated,
            wrapped_dek,
        });
    }

    Ok(BlindEnvelopeV1 {
        envelope_id,
        parent_domain,
        access: BlindEnvelopeAccessV1::KeySlots(key_slots),
        created_at_ms,
        expires_at_ms,
        nonce,
        ciphertext,
    })
}

/// Opens a unicast `BlindEnvelopeV1` (`KeySlots`) with `receiving_key`, verifying AEAD + bindings + signature.
pub fn open_blind_envelope(
    receiving_key: &HpkeReceivingKey,
    envelope: &BlindEnvelopeV1,
) -> Result<SignedBlindEnvelopeInnerV1, CryptoError> {
    let BlindEnvelopeAccessV1::KeySlots(ref key_slots) = envelope.access else {
        return Err(CryptoError::EnvelopeMismatch);
    };
    let dek = try_open_envelope_key_slots(
        receiving_key,
        envelope.envelope_id,
        envelope.parent_domain,
        envelope.expires_at_ms,
        key_slots,
    )
    .ok_or(CryptoError::EnvelopeMismatch)?;

    let aad = envelope_aead_aad(
        envelope.envelope_id,
        envelope.parent_domain,
        envelope.created_at_ms,
        envelope.expires_at_ms,
    );
    let inner = decrypt_and_verify_signed_inner(envelope, &dek, &aad)?;
    if !matches!(inner.body.audience, BlindAudienceV1::User(_)) {
        return Err(CryptoError::EnvelopeMismatch);
    }
    Ok(inner)
}

/// Signs and seals `payload` into a single O(1) group ciphertext addressed by a rotating `BlindBucketTag`.
#[expect(
    clippy::too_many_arguments,
    reason = "explicit cryptographic inputs avoid transient parameter structs"
)]
pub fn seal_group_blind_envelope(
    parent_domain: AccessDomainId,
    conversation_domain: AccessDomainId,
    sender_user: UserId,
    sender_signer: &impl DeviceSigner,
    bucket_key: &[u8; 32],
    key_epoch: u64,
    payload: BlindPayloadV1,
    created_at_ms: u64,
    ttl_ms: u64,
    entropy: &mut impl EntropySource,
) -> Result<BlindEnvelopeV1, CryptoError> {
    let (envelope_id, nonce) = random_envelope_ids(entropy)?;
    let expires_at_ms = created_at_ms.saturating_add(ttl_ms.max(1));
    let window = created_at_ms / BLIND_BUCKET_ROTATION_WINDOW_MS;
    let bucket_tag = derive_blind_bucket_tag(
        parent_domain,
        conversation_domain,
        bucket_key,
        key_epoch,
        window,
    );
    let dek = derive_bucket_envelope_dek(
        bucket_key,
        envelope_id,
        parent_domain,
        bucket_tag,
        key_epoch,
    );
    let aad = bucket_envelope_aead_aad(
        envelope_id,
        parent_domain,
        bucket_tag,
        key_epoch,
        created_at_ms,
        expires_at_ms,
    );
    let ciphertext = seal_signed_body_with_dek(
        envelope_id,
        parent_domain,
        sender_user,
        sender_signer,
        BlindAudienceV1::Domain(conversation_domain),
        payload,
        created_at_ms,
        nonce,
        &dek,
        &aad,
    )?;

    Ok(BlindEnvelopeV1 {
        envelope_id,
        parent_domain,
        access: BlindEnvelopeAccessV1::Bucket {
            bucket_tag,
            key_epoch,
        },
        created_at_ms,
        expires_at_ms,
        nonce,
        ciphertext,
    })
}

/// Opens a group `BlindEnvelopeV1` (`Bucket`) using the conversation's `(bucket_key, expected_key_epoch)`.
pub fn open_group_blind_envelope(
    conversation_domain: AccessDomainId,
    bucket_key: &[u8; 32],
    expected_key_epoch: u64,
    envelope: &BlindEnvelopeV1,
) -> Result<SignedBlindEnvelopeInnerV1, CryptoError> {
    let BlindEnvelopeAccessV1::Bucket {
        bucket_tag,
        key_epoch,
    } = envelope.access
    else {
        return Err(CryptoError::EnvelopeMismatch);
    };
    if key_epoch != expected_key_epoch {
        return Err(CryptoError::EnvelopeMismatch);
    }
    let window = envelope.created_at_ms / BLIND_BUCKET_ROTATION_WINDOW_MS;
    let expected_tag = derive_blind_bucket_tag(
        envelope.parent_domain,
        conversation_domain,
        bucket_key,
        key_epoch,
        window,
    );
    if expected_tag != bucket_tag {
        return Err(CryptoError::EnvelopeMismatch);
    }

    let dek = derive_bucket_envelope_dek(
        bucket_key,
        envelope.envelope_id,
        envelope.parent_domain,
        bucket_tag,
        key_epoch,
    );
    let aad = bucket_envelope_aead_aad(
        envelope.envelope_id,
        envelope.parent_domain,
        bucket_tag,
        key_epoch,
        envelope.created_at_ms,
        envelope.expires_at_ms,
    );
    let inner = decrypt_and_verify_signed_inner(envelope, &dek, &aad)?;
    if inner.body.audience != BlindAudienceV1::Domain(conversation_domain) {
        return Err(CryptoError::EnvelopeMismatch);
    }
    Ok(inner)
}

#[cfg(test)]
mod tests {
    use protocol_types::blind_mailbox::{BlindNamespaceV1, SYS_TOPIC_DOMAIN_DELTA_CAPSULE};

    use super::*;
    use crate::{DeviceSigningKey, EntropyUnavailable};

    struct TestEntropy(u64);

    impl EntropySource for TestEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            self.0 += 1;
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"test-entropy");
            hasher.update(&self.0.to_le_bytes());
            output.copy_from_slice(hasher.finalize().as_bytes());
            Ok(())
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn seal_open_blind_envelope_verifies_signature_and_hides_identity() {
        let mut entropy = TestEntropy(1);
        let sender_signer = DeviceSigningKey::generate(&mut entropy).expect("signer");
        let recipient_key = HpkeReceivingKey::generate(&mut entropy).expect("key");
        let bystander_key = HpkeReceivingKey::generate(&mut entropy).expect("bystander");
        let domain = AccessDomainId::from_bytes([0x22; 32]);
        let sender_user = UserId::from_bytes([0x33; 32]);
        let recipient_user = UserId::from_bytes([0x44; 32]);

        let envelope = seal_blind_envelope(
            domain,
            sender_user,
            &sender_signer,
            recipient_user,
            &[recipient_key.public_key()],
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.sync".into()),
                topic: "state".into(),
                data: b"secret-update".to_vec(),
            },
            10_000,
            60_000,
            &mut entropy,
        )
        .expect("seal");

        let BlindEnvelopeAccessV1::KeySlots(ref slots) = envelope.access else {
            panic!("expected key slots");
        };
        assert!(
            try_open_envelope_key_slots(
                &bystander_key,
                envelope.envelope_id,
                envelope.parent_domain,
                envelope.expires_at_ms,
                slots,
            )
            .is_none()
        );
        assert_eq!(
            open_blind_envelope(&bystander_key, &envelope),
            Err(CryptoError::EnvelopeMismatch)
        );

        let opened = open_blind_envelope(&recipient_key, &envelope).expect("open");
        assert_eq!(opened.body.sender_user, sender_user);
        assert_eq!(opened.body.sender_device, sender_signer.device_id());
        assert_eq!(opened.body.audience, BlindAudienceV1::User(recipient_user));
        assert_eq!(
            opened.body.payload,
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.sync".into()),
                topic: "state".into(),
                data: b"secret-update".to_vec(),
            }
        );

        let mut tampered = envelope.clone();
        tampered.expires_at_ms += 1;
        assert!(open_blind_envelope(&recipient_key, &tampered).is_err());

        let mut tampered_created = envelope;
        tampered_created.created_at_ms += 1;
        assert!(open_blind_envelope(&recipient_key, &tampered_created).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn seal_open_group_blind_envelope_uses_single_bucket_ciphertext() {
        let mut entropy = TestEntropy(50);
        let sender_signer = DeviceSigningKey::generate(&mut entropy).expect("signer");
        let parent_domain = AccessDomainId::from_bytes([0x11; 32]);
        let conv_domain = AccessDomainId::from_bytes([0x22; 32]);
        let sender_user = UserId::from_bytes([0x33; 32]);
        let phase_secret = PhaseSecret::from_bytes([0x7a; 32]);
        let bucket_key = derive_domain_blind_bucket_key(conv_domain, &phase_secret);

        let env = seal_group_blind_envelope(
            parent_domain,
            conv_domain,
            sender_user,
            &sender_signer,
            &bucket_key,
            4,
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::System,
                topic: SYS_TOPIC_DOMAIN_DELTA_CAPSULE.into(),
                data: b"group-capsule".to_vec(),
            },
            1_700_000_000_000,
            60_000,
            &mut entropy,
        )
        .expect("seal group");

        let opened =
            open_group_blind_envelope(conv_domain, &bucket_key, 4, &env).expect("open group");
        assert_eq!(opened.body.sender_user, sender_user);
        assert_eq!(opened.body.audience, BlindAudienceV1::Domain(conv_domain));

        // Wrong epoch, wrong domain, or wrong key must fail.
        assert!(open_group_blind_envelope(conv_domain, &bucket_key, 5, &env).is_err());
        let other_domain = AccessDomainId::from_bytes([0x99; 32]);
        assert!(open_group_blind_envelope(other_domain, &bucket_key, 4, &env).is_err());
        let wrong_key = [0x01; 32];
        assert!(open_group_blind_envelope(conv_domain, &wrong_key, 4, &env).is_err());
        let mut tampered_ts = env;
        tampered_ts.created_at_ms += 1;
        assert!(open_group_blind_envelope(conv_domain, &bucket_key, 4, &tampered_ts).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn rendezvous_hashing_is_deterministic_across_candidate_order() {
        let domain = AccessDomainId::from_bytes([0x77; 32]);
        let peers: Vec<DeviceId> = (1..=8).map(|i| DeviceId::from_bytes([i; 32])).collect();
        let route = blind_envelope_routing_key(domain, UserId::from_bytes([0x44; 32]));
        let pick1 = select_rendezvous_peers(domain, &route, &peers, 3);
        let mut reversed = peers.clone();
        reversed.reverse();
        let pick2 = select_rendezvous_peers(domain, &route, &reversed, 3);
        assert_eq!(pick1, pick2);
        assert_eq!(pick1.len(), 3);
    }

    fn pseudo_random_bytes(len: usize, seed: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut hasher = blake3::Hasher::new();
        hasher.update(seed);
        hasher.finalize_xof().fill(&mut out);
        out
    }

    fn raw_zstd_compress(input: &[u8]) -> Vec<u8> {
        use std::io::Write;
        let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).expect("encoder");
        enc.include_checksum(false).expect("checksum");
        enc.write_all(input).expect("write");
        enc.finish().expect("finish")
    }

    fn seal_raw_group_inner_for_test(
        parent_domain: AccessDomainId,
        conv_domain: AccessDomainId,
        bucket_key: &[u8; 32],
        key_epoch: u64,
        (created_at_ms, ttl_ms): (u64, u64),
        entropy: &mut TestEntropy,
        padded_plaintext: &[u8],
    ) -> BlindEnvelopeV1 {
        let (envelope_id, nonce) = random_envelope_ids(entropy).expect("ids");
        let expires_at_ms = created_at_ms.saturating_add(ttl_ms.max(1));
        let window = created_at_ms / BLIND_BUCKET_ROTATION_WINDOW_MS;
        let bucket_tag =
            derive_blind_bucket_tag(parent_domain, conv_domain, bucket_key, key_epoch, window);
        let dek = derive_bucket_envelope_dek(
            bucket_key,
            envelope_id,
            parent_domain,
            bucket_tag,
            key_epoch,
        );
        let aad = bucket_envelope_aead_aad(
            envelope_id,
            parent_domain,
            bucket_tag,
            key_epoch,
            created_at_ms,
            expires_at_ms,
        );
        let mut ciphertext = padded_plaintext.to_vec();
        XChaCha20Poly1305::new((&*dek).into())
            .encrypt_in_place(XNonce::from_slice(&nonce), &aad, &mut ciphertext)
            .expect("encrypt");
        BlindEnvelopeV1 {
            envelope_id,
            parent_domain,
            access: BlindEnvelopeAccessV1::Bucket {
                bucket_tag,
                key_epoch,
            },
            created_at_ms,
            expires_at_ms,
            nonce,
            ciphertext,
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn blind_envelope_compresses_across_bucket_boundaries_and_rejects_adversarial_inner() {
        let mut entropy = TestEntropy(300);
        let sender_signer = DeviceSigningKey::generate(&mut entropy).expect("signer");
        let recipient_key = HpkeReceivingKey::generate(&mut entropy).expect("recipient");
        let parent_domain = AccessDomainId::from_bytes([0x11; 32]);
        let conv_domain = AccessDomainId::from_bytes([0x22; 32]);
        let sender_user = UserId::from_bytes([0x33; 32]);
        let recipient_user = UserId::from_bytes([0x44; 32]);
        let phase_secret = PhaseSecret::from_bytes([0x7a; 32]);
        let bucket_key = derive_domain_blind_bucket_key(conv_domain, &phase_secret);

        // 1. Small envelope stays in 1 KiB bucket (+16 byte AEAD tag).
        let small_env = seal_blind_envelope(
            parent_domain,
            sender_user,
            &sender_signer,
            recipient_user,
            &[recipient_key.public_key()],
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.chat".into()),
                topic: "ping".into(),
                data: b"tiny".to_vec(),
            },
            1_700_000_000_000,
            60_000,
            &mut entropy,
        )
        .expect("seal small");
        assert_eq!(small_env.ciphertext.len(), 1024 + 16);
        assert_eq!(
            open_blind_envelope(&recipient_key, &small_env)
                .expect("open small")
                .body
                .payload,
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.chat".into()),
                topic: "ping".into(),
                data: b"tiny".to_vec(),
            }
        );

        // 2. Large 80 KiB compressible payload drops from 256 KiB bucket to <= 4 KiB bucket
        // for both KeySlots and Bucket envelopes.
        let big_text = b"{\"line\":\"compressible blind payload\"}\n".repeat(2200);
        assert!(big_text.len() >= 80 * 1024);
        let ks_big = seal_blind_envelope(
            parent_domain,
            sender_user,
            &sender_signer,
            recipient_user,
            &[recipient_key.public_key()],
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.log".into()),
                topic: "logs".into(),
                data: big_text.clone(),
            },
            1_700_000_000_000,
            60_000,
            &mut entropy,
        )
        .expect("seal big keyslots");
        assert!(ks_big.ciphertext.len() <= 4096 + 16);
        let ks_opened = open_blind_envelope(&recipient_key, &ks_big).expect("open big keyslots");
        match ks_opened.body.payload {
            BlindPayloadV1::Inline { data, .. } => assert_eq!(data, big_text),
        }

        let bucket_big = seal_group_blind_envelope(
            parent_domain,
            conv_domain,
            sender_user,
            &sender_signer,
            &bucket_key,
            4,
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.log".into()),
                topic: "logs".into(),
                data: big_text.clone(),
            },
            1_700_000_000_000,
            60_000,
            &mut entropy,
        )
        .expect("seal big bucket");
        assert!(bucket_big.ciphertext.len() <= 4096 + 16);
        let bucket_opened =
            open_group_blind_envelope(conv_domain, &bucket_key, 4, &bucket_big).expect("open big");
        match bucket_opened.body.payload {
            BlindPayloadV1::Inline { data, .. } => assert_eq!(data, big_text),
        }

        // 3. Large incompressible random payload falls back cleanly to uncompressed None.
        let random_big = pseudo_random_bytes(80 * 1024, b"env-incompressible");
        let random_env = seal_group_blind_envelope(
            parent_domain,
            conv_domain,
            sender_user,
            &sender_signer,
            &bucket_key,
            4,
            BlindPayloadV1::Inline {
                namespace: BlindNamespaceV1::App("com.example.bin".into()),
                topic: "blob".into(),
                data: random_big.clone(),
            },
            1_700_000_000_000,
            60_000,
            &mut entropy,
        )
        .expect("seal random bucket");
        assert_eq!(random_env.ciphertext.len(), 256 * 1024 + 16);
        let random_opened = open_group_blind_envelope(conv_domain, &bucket_key, 4, &random_env)
            .expect("open random");
        match random_opened.body.payload {
            BlindPayloadV1::Inline { data, .. } => assert_eq!(data, random_big),
        }

        // 4a. Unknown inner codec tag -> UnsupportedProfile.
        let mut bad_tag = vec![0u8; 1024];
        bad_tag[0] = 99;
        bad_tag[1..5].copy_from_slice(&4u32.to_be_bytes());
        bad_tag[5..9].copy_from_slice(b"test");
        let bad_tag_env = seal_raw_group_inner_for_test(
            parent_domain,
            conv_domain,
            &bucket_key,
            4,
            (1_700_000_000_000, 60_000),
            &mut entropy,
            &bad_tag,
        );
        assert_eq!(
            open_group_blind_envelope(conv_domain, &bucket_key, 4, &bad_tag_env),
            Err(CryptoError::UnsupportedProfile)
        );

        // 4b. Non-zero padding byte -> InvalidCipherObject.
        let mut bad_pad = vec![0u8; 1024];
        bad_pad[0] = PayloadCompressionV1::None.tag();
        bad_pad[1..5].copy_from_slice(&4u32.to_be_bytes());
        bad_pad[5..9].copy_from_slice(b"test");
        bad_pad[9] = 0x01;
        let bad_pad_env = seal_raw_group_inner_for_test(
            parent_domain,
            conv_domain,
            &bucket_key,
            4,
            (1_700_000_000_000, 60_000),
            &mut entropy,
            &bad_pad,
        );
        assert_eq!(
            open_group_blind_envelope(conv_domain, &bucket_key, 4, &bad_pad_env),
            Err(CryptoError::InvalidCipherObject)
        );

        // 4c. Zip-bomb exceeding MAX_BLIND_ENVELOPE_UNCOMPRESSED_BYTES -> InvalidCipherObject.
        let bomb_plain = vec![0u8; MAX_BLIND_ENVELOPE_UNCOMPRESSED_BYTES + 1];
        let bomb_zstd = raw_zstd_compress(&bomb_plain);
        assert!(bomb_zstd.len() < 1000);
        let mut bomb_padded = vec![0u8; 1024];
        bomb_padded[0] = PayloadCompressionV1::Zstd.tag();
        let bomb_len_u32 = u32::try_from(bomb_zstd.len()).expect("len");
        bomb_padded[1..5].copy_from_slice(&bomb_len_u32.to_be_bytes());
        bomb_padded[5..5 + bomb_zstd.len()].copy_from_slice(&bomb_zstd);
        let bomb_env = seal_raw_group_inner_for_test(
            parent_domain,
            conv_domain,
            &bucket_key,
            4,
            (1_700_000_000_000, 60_000),
            &mut entropy,
            &bomb_padded,
        );
        assert_eq!(
            open_group_blind_envelope(conv_domain, &bucket_key, 4, &bomb_env),
            Err(CryptoError::InvalidCipherObject)
        );
    }
}
