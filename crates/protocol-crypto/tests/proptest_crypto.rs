#![cfg(not(target_arch = "wasm32"))]

use proptest::prelude::*;
use protocol_crypto::{
    EntropySource, EntropyUnavailable, HpkeReceivingKey, LocalStoreKey, ObjectBinding, PhaseSecret,
    open_key_envelope, open_local_record, open_object, seal_key_envelope, seal_local_record,
    seal_object,
};
use protocol_types::cipher::CipherKind;
use protocol_types::envelope::{EnvelopeContextV1, EnvelopeRecipientV1, SecretPurpose};
use protocol_types::local::{LocalRecordBinding, LocalRecordPurpose, RecordRevision};
use protocol_types::{
    AccessDomainId, CanonicalSet, DeviceId, KeyContextId, LocalRecordId, LocalStoreId,
    ProtocolProfileId, ReceivingKeyId, UserId,
};

struct SeededEntropy([u8; 32], u64);

impl EntropySource for SeededEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        let mut h = blake3::Hasher::new_keyed(&self.0);
        h.update(&self.1.to_le_bytes());
        self.1 = self.1.wrapping_add(1);
        *output = *h.finalize().as_bytes();
        Ok(())
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn proptest_object_aead_rejects_any_single_bit_flip_or_wrong_binding(
        seed in any::<[u8; 32]>(),
        domain_bytes in any::<[u8; 32]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..2048),
        bit_pos in any::<usize>(),
    ) {
        let mut entropy = SeededEntropy(seed, 0);
        let domain = AccessDomainId::from_bytes(domain_bytes);
        let sealed = seal_object(
            domain,
            CipherKind::DataChunk,
            CanonicalSet::new(Vec::new()),
            &plaintext,
            &mut entropy,
        )
        .expect("seal_object must succeed");

        let binding = ObjectBinding {
            object_id: sealed.object.id(),
            domain_id: domain,
            kind: CipherKind::DataChunk,
            plaintext_length: plaintext.len() as u64,
        };
        let opened = open_object(&sealed.object, binding, &sealed.key).expect("valid open");
        prop_assert_eq!(opened.as_bytes(), plaintext.as_slice());

        // Single-bit flip in ciphertext must fail authentication.
        let mut tampered_ct = sealed.object.clone();
        let idx = bit_pos % tampered_ct.ciphertext.len();
        tampered_ct.ciphertext[idx] ^= 1 << (bit_pos % 8);
        prop_assert!(open_object(&tampered_ct, binding, &sealed.key).is_err());

        // Wrong kind binding must fail authentication.
        let wrong_binding = ObjectBinding {
            object_id: sealed.object.id(),
            domain_id: domain,
            kind: CipherKind::ManifestBranch,
            plaintext_length: plaintext.len() as u64,
        };
        prop_assert!(open_object(&sealed.object, wrong_binding, &sealed.key).is_err());

        // Wrong domain binding must fail authentication.
        let mut other_dom = domain_bytes;
        other_dom[0] ^= 1;
        let wrong_dom = ObjectBinding {
            object_id: sealed.object.id(),
            domain_id: AccessDomainId::from_bytes(other_dom),
            kind: CipherKind::DataChunk,
            plaintext_length: plaintext.len() as u64,
        };
        prop_assert!(open_object(&sealed.object, wrong_dom, &sealed.key).is_err());
    }

    #[test]
    fn proptest_local_record_aead_rejects_bit_flips_and_key_or_id_swaps(
        seed in any::<[u8; 32]>(),
        key_bytes in any::<[u8; 32]>(),
        store_bytes in any::<[u8; 32]>(),
        rec_bytes in any::<[u8; 32]>(),
        plaintext in proptest::collection::vec(any::<u8>(), 0..1024),
        bit_pos in any::<usize>(),
    ) {
        let mut entropy = SeededEntropy(seed, 0);
        let key = LocalStoreKey::from_bytes(key_bytes);
        let binding = LocalRecordBinding {
            store: LocalStoreId::from_bytes(store_bytes),
            record: LocalRecordId::from_bytes(rec_bytes),
            revision: RecordRevision::from_u64(1).expect("rev 1"),
            purpose: LocalRecordPurpose::SessionFrontier,
        };

        let encrypted = seal_local_record(&key, binding, &plaintext, &mut entropy)
            .expect("seal local record");
        let opened = open_local_record(&key, binding, &encrypted)
            .expect("open local record");
        prop_assert_eq!(opened.as_bytes(), plaintext.as_slice());

        let mut flipped = encrypted.clone();
        let idx = bit_pos % flipped.ciphertext.len();
        flipped.ciphertext[idx] ^= 1 << (bit_pos % 8);
        prop_assert!(open_local_record(&key, binding, &flipped).is_err());

        let mut wrong_rec = rec_bytes;
        wrong_rec[0] ^= 0x80;
        let wrong_rec_binding = LocalRecordBinding {
            record: LocalRecordId::from_bytes(wrong_rec),
            ..binding
        };
        prop_assert!(open_local_record(&key, wrong_rec_binding, &encrypted).is_err());

        let mut wrong_key = key_bytes;
        wrong_key[31] ^= 0x01;
        prop_assert!(open_local_record(
            &LocalStoreKey::from_bytes(wrong_key),
            binding,
            &encrypted,
        ).is_err());
    }

    #[test]
    fn proptest_hpke_key_envelope_rejects_bit_flip_wrong_receiver_and_phase_swap(
        seed in any::<[u8; 32]>(),
        bit_pos in any::<usize>(),
        phase in 1_u64..10_000,
    ) {
        let mut entropy = SeededEntropy(seed, 0);
        let rx_good = HpkeReceivingKey::generate(&mut entropy).expect("hpke key");
        let rx_other = HpkeReceivingKey::generate(&mut entropy).expect("hpke key 2");
        let secret = PhaseSecret::generate(&mut entropy).expect("phase secret");

        let context = EnvelopeContextV1 {
            profile: ProtocolProfileId::from_bytes([0x33; 32]),
            domain: AccessDomainId::from_bytes([0x11; 32]),
            phase,
            plan: KeyContextId::from_bytes([0x55; 32]),
            purpose: SecretPurpose::DomainPhase,
        };
        let recipient = EnvelopeRecipientV1 {
            user: UserId::from_bytes([0x66; 32]),
            device: DeviceId::from_bytes([0x77; 32]),
            key_id: ReceivingKeyId::from_bytes(rx_good.public_key()),
            public_key: rx_good.public_key(),
        };

        let env = seal_key_envelope(&context, &recipient, &secret, &mut entropy)
            .expect("seal_key_envelope");
        let opened = open_key_envelope(&context, &recipient, &rx_good, &env)
            .expect("open_key_envelope");
        prop_assert_eq!(opened.expose_secret(), secret.expose_secret());

        // Wrong receiver secret key must fail.
        prop_assert!(open_key_envelope(&context, &recipient, &rx_other, &env).is_err());

        // Context phase mismatch must fail AAD binding.
        let mut wrong_ctx = context.clone();
        wrong_ctx.phase = phase.wrapping_add(1);
        prop_assert!(open_key_envelope(&wrong_ctx, &recipient, &rx_good, &env).is_err());

        // Single-bit flip in ciphertext or encapsulated key must fail.
        let mut bad_ct = env.clone();
        bad_ct.ciphertext[bit_pos % bad_ct.ciphertext.len()] ^= 1 << (bit_pos % 8);
        prop_assert!(open_key_envelope(&context, &recipient, &rx_good, &bad_ct).is_err());

        let mut bad_ek = env;
        bad_ek.encapsulated_key[bit_pos % bad_ek.encapsulated_key.len()] ^= 1 << (bit_pos % 8);
        prop_assert!(open_key_envelope(&context, &recipient, &rx_good, &bad_ek).is_err());
    }
}
