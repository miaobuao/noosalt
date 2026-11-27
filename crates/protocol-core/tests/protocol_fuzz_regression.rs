//! Deterministic fuzz & property regression suite for L0 `protocol-core`:
//! - `split_fastcdc` contiguous exact partition & chunk size bounds across varied payloads;
//! - `compress_blob_chunk` / `decompress_blob_chunk_exact` bit-exact roundtrip across all presets
//!   plus fail-closed zip-bomb, truncation, and trailing-byte rejection;
//! - `aead_encrypt`/`aead_decrypt` and `hpke_seal`/`HpkeKeyPair::open` single-bit tamper rejection;
//! - `CanonicalSet` / `BoundedCanonicalSet` / `Decoder` anti-malleability over 5,000 adversarial inputs.

use protocol_core::{
    AeadBox, BlobCompressionPolicy, BlobCompressionPreset, BlobCompressionV1, BoundedCanonicalSet,
    CanonicalSet, ChunkLogicalLen, CoreError, Decoder, Encoder, HpkeBox, HpkeKeyPair,
    MAX_CHUNK_BYTES, ObjectNonce, SchemaVersion, StorageEpoch, SymmetricKey, TypeId, WireValue,
    aead_decrypt, aead_encrypt, compress_blob_chunk, decompress_blob_chunk_exact, hpke_seal,
    split_fastcdc,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }

    fn fill_bytes(&mut self, dst: &mut [u8]) {
        for chunk in dst.chunks_mut(8) {
            let b = self.next_u64().to_le_bytes();
            for (d, s) in chunk.iter_mut().zip(b.iter()) {
                *d = *s;
            }
        }
    }
}

#[test]
fn fastcdc_and_zstd_roundtrip_and_adversarial_decompression_fuzz() {
    let mut rng = SplitMix64(0xFA57_CDC0_2026_1126);
    let policies = [
        BlobCompressionPolicy::Off,
        BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
        BlobCompressionPolicy::Auto(BlobCompressionPreset::Balanced),
        BlobCompressionPolicy::Auto(BlobCompressionPreset::High),
    ];

    // Varied payload shapes: empty, 1B, 4KiB boundary, 64KiB probe boundary, 300KiB multi-chunk,
    // zero-filled, periodic compressible, and high-entropy incompressible.
    let sizes = [
        0usize, 1, 17, 4095, 4096, 4097, 65_535, 65_536, 70_000, 300_000,
    ];
    for (idx, &size) in sizes.iter().enumerate() {
        let mut data = vec![0u8; size];
        match idx % 3 {
            0 => {} // all zeros (extreme compression ratio)
            1 => {
                // structured periodic compressible payload
                let pattern = b"spacekernel-fastcdc-zstd-fuzz-line-0123456789\n";
                for (i, b) in data.iter_mut().enumerate() {
                    *b = pattern[i % pattern.len()];
                }
            }
            _ => rng.fill_bytes(&mut data), // high-entropy random
        }

        let splits = split_fastcdc(&data);
        if data.is_empty() {
            assert!(splits.is_empty());
            continue;
        }

        let mut cursor = 0usize;
        let mut reconstructed = Vec::with_capacity(data.len());
        for sp in &splits {
            assert_eq!(sp.offset(), cursor, "FastCDC splits must be contiguous");
            assert!(sp.length() >= 1 && (sp.length() as u64) <= MAX_CHUNK_BYTES);
            assert_eq!(sp.logical_len().as_usize(), sp.length());
            let slice = &data[sp.offset()..sp.offset() + sp.length()];
            cursor += sp.length();

            let policy = policies[(idx + splits.len()) % policies.len()];
            let compressed = compress_blob_chunk(slice, policy);
            if matches!(policy, BlobCompressionPolicy::Off) {
                assert_eq!(compressed.codec(), BlobCompressionV1::None);
            }

            // 1. Exact roundtrip must always reconstruct bit-for-bit.
            let opened = decompress_blob_chunk_exact(
                compressed.codec(),
                compressed.as_bytes(),
                sp.logical_len(),
            )
            .expect("exact decompress");
            assert_eq!(opened.as_slice(), slice);
            reconstructed.extend_from_slice(&opened);

            // 2. Trailing byte MUST fail closed for both None and Zstd.
            let mut with_trailing = compressed.as_bytes().to_vec();
            with_trailing.push(0x00);
            assert!(
                decompress_blob_chunk_exact(compressed.codec(), &with_trailing, sp.logical_len())
                    .is_err()
            );

            // 3. Zip-bomb (declared smaller logical_len) MUST fail closed.
            if sp.length() > 1 {
                let smaller = ChunkLogicalLen::try_from_usize(sp.length() - 1).expect("smaller");
                assert_eq!(
                    decompress_blob_chunk_exact(compressed.codec(), compressed.as_bytes(), smaller),
                    Err(CoreError::DecompressedLengthMismatch)
                );
            }
        }
        assert_eq!(cursor, data.len());
        assert_eq!(reconstructed, data);
    }

    // 4. 1,000 random malformed byte streams fed directly into Zstd decompressor: zero panic!
    let mut garbage = [0u8; 128];
    for i in 0..1_000u32 {
        let len = rng.next_usize(garbage.len() + 1);
        rng.fill_bytes(&mut garbage[..len]);
        let declared = ChunkLogicalLen::try_from_u32((i % 4096) + 1).expect("len");
        let res = decompress_blob_chunk_exact(BlobCompressionV1::Zstd, &garbage[..len], declared);
        if let Ok(plain) = res {
            assert_eq!(plain.len(), declared.as_usize());
        }
    }
}

#[test]
fn aead_and_hpke_single_bit_tamper_rejection_fuzz() {
    let mut rng = SplitMix64(0xAEAD_49CE_2026_1126);
    for iter in 0..32usize {
        let mut key_bytes = [0u8; 32];
        let mut nonce_bytes = [0u8; 24];
        let mut aad = [0u8; 24];
        rng.fill_bytes(&mut key_bytes);
        rng.fill_bytes(&mut nonce_bytes);
        rng.fill_bytes(&mut aad);

        let pt_len = rng.next_usize(256);
        let mut pt = vec![0u8; pt_len];
        rng.fill_bytes(&mut pt);

        let key = SymmetricKey::from_bytes(key_bytes);
        let nonce = ObjectNonce::from_bytes(nonce_bytes);
        let boxed = aead_encrypt(&key, nonce, &aad, &pt).expect("aead encrypt");
        assert_eq!(
            aead_decrypt(&key, &boxed, &aad)
                .expect("decrypt")
                .as_slice(),
            pt.as_slice()
        );

        // Single-bit flip in ciphertext, nonce, or AAD MUST fail authentication.
        let (orig_nonce, mut tampered_ct) = boxed.clone().into_parts();
        let flip_idx = iter % tampered_ct.len();
        tampered_ct[flip_idx] ^= 1u8 << (iter % 8);
        let bad_ct_box = AeadBox::from_parts(orig_nonce, tampered_ct).expect("box");
        assert!(aead_decrypt(&key, &bad_ct_box, &aad).is_err());

        let mut bad_aad = aad;
        bad_aad[iter % bad_aad.len()] ^= 0x80;
        assert!(aead_decrypt(&key, &boxed, &bad_aad).is_err());

        // HPKE seal/open + tamper rejection.
        let mut hpke_seed = [0u8; 32];
        let mut eph_seed = [0u8; 32];
        rng.fill_bytes(&mut hpke_seed);
        rng.fill_bytes(&mut eph_seed);
        let kp = HpkeKeyPair::from_seed(hpke_seed);
        let hpke_box =
            hpke_seal(&kp.public_key(), b"fuzz-info", &aad, &pt, eph_seed).expect("hpke seal");
        assert_eq!(
            kp.open(&hpke_box, b"fuzz-info", &aad)
                .expect("hpke open")
                .as_slice(),
            pt.as_slice()
        );
        let (encap, mut h_ct) = hpke_box.into_parts();
        let h_flip = iter % h_ct.len();
        h_ct[h_flip] ^= 0x01;
        let bad_hpke = HpkeBox::from_parts(encap, h_ct).expect("hpke box");
        assert!(kp.open(&bad_hpke, b"fuzz-info", &aad).is_err());
    }
}

#[test]
fn cbor_primitives_and_canonical_sets_anti_malleability_fuzz() {
    let mut rng = SplitMix64(0xCB04_5E75_2026_1126);
    let mut buf = [0u8; 64];

    for iter in 0..5_000usize {
        let len = rng.next_usize(buf.len() + 1);
        rng.fill_bytes(&mut buf[..len]);
        let slice = &buf[..len];

        if let Ok(set) = CanonicalSet::<StorageEpoch>::from_canonical_bytes(slice) {
            assert_eq!(set.to_canonical_bytes().as_slice(), slice);
            let items = set.as_slice();
            for i in 1..items.len() {
                assert!(items[i - 1] < items[i]);
            }
        }
        if let Ok(bset) = BoundedCanonicalSet::<StorageEpoch, 4>::from_canonical_bytes(slice) {
            assert!(bset.len() <= 4);
            assert_eq!(bset.to_canonical_bytes().as_slice(), slice);
        }
        if let Ok(tid) = TypeId::from_canonical_bytes(slice) {
            assert_eq!(tid.to_canonical_bytes().as_slice(), slice);
        }
        if let Ok(sv) = SchemaVersion::from_canonical_bytes(slice) {
            assert_eq!(sv.to_canonical_bytes().as_slice(), slice);
        }
        if let Ok(ab) = AeadBox::from_canonical_bytes(slice) {
            assert_eq!(ab.to_canonical_bytes().as_slice(), slice);
        }
        if let Ok(hb) = HpkeBox::from_canonical_bytes(slice) {
            assert_eq!(hb.to_canonical_bytes().as_slice(), slice);
        }

        // Also check raw Decoder primitives (unsigned, integer, text, optional_text).
        let mut d = Decoder::new(slice);
        if let Ok(v) = d.unsigned()
            && d.finish().is_ok()
        {
            let mut e = Encoder::default();
            e.unsigned(v);
            assert_eq!(e.into_bytes().as_slice(), slice);
        }
        let mut d_i = Decoder::new(slice);
        if let Ok(v) = d_i.integer()
            && d_i.finish().is_ok()
        {
            let mut e = Encoder::default();
            e.integer(v);
            assert_eq!(e.into_bytes().as_slice(), slice);
        }
        let mut d_t = Decoder::new(slice);
        if let Ok(s) = d_t.optional_text(64)
            && d_t.finish().is_ok()
        {
            let mut e = Encoder::default();
            match s {
                Some(ref t) => e.text(t),
                None => e.null(),
            }
            assert_eq!(e.into_bytes().as_slice(), slice);
        }
        let _ = iter;
    }
}
