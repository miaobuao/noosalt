//! Tests for `NotificationHintV1` canonical CBOR validation, fixed-bucket binary framing,
//! byte-for-byte interoperability with `peer_fabric::BlindCipherEnvelopeV1`, and `blind-push/v1`
//! wire schema invariants.
#![cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]

use blind_push::{
    BlindPushChallengeV1, BlindPushRpcReq, BlindPushRpcResp, HintError, HintKind,
    MAX_HINT_EXCERPT_BYTES, MAX_HINT_ROUTE_REF_BYTES, MAX_HINT_SENDER_LABEL_BYTES,
    MAX_HINT_SPACE_TITLE_BYTES, MAX_NOTIFICATION_HINT_BYTES, MAX_PUSH_INLINE_ENVELOPE_BYTES,
    NotificationHintV1, PUSH_AEAD_TAG_BYTES, PUSH_BUCKET_HINT_LARGE_BYTES,
    PUSH_BUCKET_HINT_SMALL_BYTES, PUSH_BUCKET_TICKLE_BYTES, PUSH_FRAME_KIND_ENCRYPTED_HINT,
    PUSH_FRAME_KIND_TICKLE, PUSH_FRAME_VERSION_V1, PUSH_HINT_HEADER_BYTES,
    PUSH_TICKLE_HEADER_BYTES, PrivatePushAgentInvite, PublicPushAgentRecord, PushAgentMode,
    PushDeliveryTargetV1, PushFrameV1, PushMailboxWatchV1, PushRejectReason, VapidKeyPair,
    compute_push_pow_hash, decrypt_notify_hint_with_keys, decrypt_stripped_notify_hint,
    is_valid_p256_uncompressed_point, push_register_op_digest, solve_push_pow,
    unwrap_blind_notify_hint_plaintext, validate_route_ref, verify_push_pow,
    wrap_blind_notify_hint_plaintext,
};
use node_substrate::{
    AccessDomainId, DecodeError, Encoder, EndpointId, PhaseSecret, SchemaVersion, UserId, WireValue,
};
use peer_fabric::{
    BlindAccessTokenPair, BlindAdmissionCredentialV1, BlindCipherEnvelopeV1, BlindPayloadV1,
    DelegatedMailboxWatch, DropBucketId, DropSubDeliveryMode, derive_notify_blind_mailbox,
};
use zeroize::Zeroizing;

fn sample_valid_vapid_pk(seed_byte: u8) -> [u8; 65] {
    let kp = VapidKeyPair::from_sealed_seed(&[seed_byte; 32]).expect("vapid keypair");
    *kp.public_key_bytes()
}

#[test]
fn notification_hint_canonical_cbor_bounds_and_clamping() {
    let hint = NotificationHintV1::new(
        [0x12; 16],
        [0x34; 32],
        HintKind::DirectMessage,
        "Team Space".to_owned(),
        Some("general".to_owned()),
        "Alice".to_owned(),
        "Hello from end-to-end encrypted push!".to_owned(),
        Some("/spaces/abcd1234/chat/general?msg=42".to_owned()),
    )
    .expect("valid hint");

    let encoded = hint.to_canonical_bytes();
    assert!(encoded.len() <= MAX_NOTIFICATION_HINT_BYTES);
    let decoded = NotificationHintV1::from_canonical_bytes(&encoded).expect("decode hint");
    assert_eq!(decoded, hint);

    // Trailing bytes rejected.
    let mut trailing = encoded.clone();
    trailing.push(0x00);
    assert_eq!(
        NotificationHintV1::from_canonical_bytes(&trailing),
        Err(HintError::TrailingBytes)
    );

    // Non-canonical CBOR (version 1 encoded with 1-byte argument 0x18 0x01 instead of 0x01).
    let mut non_canon = encoded.clone();
    assert_eq!(non_canon[0], 0x89); // 9-element array
    assert_eq!(non_canon[1], 0x01); // version 1
    non_canon.splice(1..2, [0x18, 0x01]);
    assert_eq!(
        NotificationHintV1::from_canonical_bytes(&non_canon),
        Err(HintError::NonCanonicalCbor)
    );

    // Control characters and BiDi overrides rejected.
    assert_eq!(
        NotificationHintV1::new(
            [1; 16],
            [2; 32],
            HintKind::GroupMessage,
            "Bad\nTitle".to_owned(),
            None,
            "Bob".to_owned(),
            "ok".to_owned(),
            None,
        ),
        Err(HintError::InvalidText)
    );
    assert_eq!(
        NotificationHintV1::new(
            [1; 16],
            [2; 32],
            HintKind::GroupMessage,
            "Good".to_owned(),
            None,
            "Bob\u{202E}spoof".to_owned(),
            "ok".to_owned(),
            None,
        ),
        Err(HintError::InvalidText)
    );

    // Field byte length caps enforced strictly.
    assert_eq!(
        NotificationHintV1::new(
            [1; 16],
            [2; 32],
            HintKind::Mention,
            "a".repeat(MAX_HINT_SPACE_TITLE_BYTES + 1),
            None,
            "".to_owned(),
            "".to_owned(),
            None,
        ),
        Err(HintError::LimitExceeded)
    );
    assert_eq!(
        NotificationHintV1::new(
            [1; 16],
            [2; 32],
            HintKind::Mention,
            "Space".to_owned(),
            None,
            "a".repeat(MAX_HINT_SENDER_LABEL_BYTES + 1),
            "".to_owned(),
            None,
        ),
        Err(HintError::LimitExceeded)
    );
    assert_eq!(
        NotificationHintV1::new(
            [1; 16],
            [2; 32],
            HintKind::Mention,
            "Space".to_owned(),
            None,
            "Alice".to_owned(),
            "x".repeat(MAX_HINT_EXCERPT_BYTES + 1),
            None,
        ),
        Err(HintError::LimitExceeded)
    );

    // `new_clamped` safely truncates multi-byte UTF-8 without splitting code points, strips
    // disallowed control chars, and drops unsafe `route_ref`.
    let long_cjk = "你好世界".repeat(40);
    let clamped = NotificationHintV1::new_clamped(
        [9; 16],
        [8; 32],
        HintKind::InviteOrControl,
        &format!("\n\t{long_cjk}"),
        Some(&long_cjk),
        &format!("Alice\u{202E}{long_cjk}"),
        &format!("Line1\nLine2\r\t{long_cjk}"),
        Some("javascript:alert(1)"),
    );
    assert!(clamped.space_title().len() <= MAX_HINT_SPACE_TITLE_BYTES);
    assert!(clamped.sender_label().len() <= MAX_HINT_SENDER_LABEL_BYTES);
    assert!(clamped.excerpt().len() <= MAX_HINT_EXCERPT_BYTES);
    assert_eq!(clamped.route_ref(), None);
    let rt = NotificationHintV1::from_canonical_bytes(&clamped.to_canonical_bytes())
        .expect("clamped hint must always round-trip");
    assert_eq!(rt, clamped);
}

#[test]
fn route_ref_rejects_schemes_traversal_and_injections() {
    let valid_routes = [
        "/spaces/abcd/chat/general",
        "/space/0123456789abcdef?channel=announcements&msg=99",
        "/invite/token_123-abc",
    ];
    for r in valid_routes {
        assert_eq!(validate_route_ref(r), Ok(()), "expected valid route: {r}");
    }

    let invalid_routes = [
        "",
        "/",
        "spaces/abcd/chat/general",
        "invite/token_123-abc",
        "//evil.example/phish",
        "http://evil.example/phish",
        "https://evil.example/phish",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "blob:https://evil.example/123",
        "spaces/../admin",
        "../etc/passwd",
        "/spaces/./chat",
        "/spaces//chat",
        "/spaces/abc\\def",
        "/spaces/abc def",
        "/spaces/abc\ndef",
        "/spaces/abc#frag",
        "/spaces/%2e%2e/secret",
        "/spaces/日本語",
        "/spaces/abc?",
        "/spaces/abc?a=1?b=2",
        "/?a=1",
    ];
    for bad in invalid_routes {
        assert!(
            validate_route_ref(bad).is_err(),
            "route_ref MUST reject unsafe input: {bad:?}"
        );
    }
    let too_long = format!("/{}", "a".repeat(MAX_HINT_ROUTE_REF_BYTES));
    assert_eq!(validate_route_ref(&too_long), Err(HintError::LimitExceeded));
}

#[test]
fn fixed_bucket_binary_framing_padding_and_auto_downgrade() {
    let mailbox_id = [0xAA; 32];
    let pin_id = [0xBB; 32];
    let nonce = [0xCC; 24];

    // 1. Tickle exact 256 B bucket.
    let tickle = PushFrameV1::pack_tickle(mailbox_id, pin_id);
    assert_eq!(tickle.len(), PUSH_BUCKET_TICKLE_BYTES);
    assert_eq!(tickle[0], PUSH_FRAME_VERSION_V1);
    assert_eq!(tickle[1], PUSH_FRAME_KIND_TICKLE);
    assert!(tickle[PUSH_TICKLE_HEADER_BYTES..].iter().all(|&b| b == 0));
    assert_eq!(
        PushFrameV1::unpack(&tickle),
        Ok(PushFrameV1::Tickle { mailbox_id, pin_id })
    );

    // Non-zero padding byte in tickle must be rejected.
    let mut bad_tickle = tickle.clone();
    bad_tickle[PUSH_BUCKET_TICKLE_BYTES - 1] = 0x01;
    assert_eq!(
        PushFrameV1::unpack(&bad_tickle),
        Err(HintError::NonZeroPadding)
    );

    // 2. Small hint bucket (512 B exact) up to 512 - 92 = 420 B ciphertext.
    let small_ct = vec![0x5A; PUSH_BUCKET_HINT_SMALL_BYTES - PUSH_HINT_HEADER_BYTES];
    let small_frame = PushFrameV1::pack_hint_or_downgrade(mailbox_id, pin_id, nonce, &small_ct);
    assert_eq!(small_frame.len(), PUSH_BUCKET_HINT_SMALL_BYTES);
    assert_eq!(small_frame[1], PUSH_FRAME_KIND_ENCRYPTED_HINT);
    assert_eq!(
        PushFrameV1::unpack(&small_frame),
        Ok(PushFrameV1::EncryptedHint {
            mailbox_id,
            pin_id,
            nonce,
            ciphertext: small_ct,
        })
    );

    // 3. Large hint bucket (1536 B exact) for 421..=1444 B ciphertext.
    let med_ct = vec![0x77; (PUSH_BUCKET_HINT_SMALL_BYTES - PUSH_HINT_HEADER_BYTES) + 1];
    let large_frame = PushFrameV1::pack_hint_or_downgrade(mailbox_id, pin_id, nonce, &med_ct);
    assert_eq!(large_frame.len(), PUSH_BUCKET_HINT_LARGE_BYTES);
    assert_eq!(
        PushFrameV1::unpack(&large_frame),
        Ok(PushFrameV1::EncryptedHint {
            mailbox_id,
            pin_id,
            nonce,
            ciphertext: med_ct,
        })
    );

    // Non-zero padding in encrypted hint rejected.
    let mut bad_hint = large_frame.clone();
    bad_hint[PUSH_BUCKET_HINT_LARGE_BYTES - 1] = 0xFF;
    assert_eq!(
        PushFrameV1::unpack(&bad_hint),
        Err(HintError::NonZeroPadding)
    );

    // 4. Oversize ciphertext (> 1444 B) automatically downgrades to 256 B Tickle!
    let oversize_ct = vec![0x99; (PUSH_BUCKET_HINT_LARGE_BYTES - PUSH_HINT_HEADER_BYTES) + 1];
    let downgraded = PushFrameV1::pack_hint_or_downgrade(mailbox_id, pin_id, nonce, &oversize_ct);
    assert_eq!(downgraded.len(), PUSH_BUCKET_TICKLE_BYTES);
    assert_eq!(
        PushFrameV1::unpack(&downgraded),
        Ok(PushFrameV1::Tickle { mailbox_id, pin_id })
    );

    // Too-short ciphertext (< 16 B tag) also downgrades to Tickle.
    let short_ct = vec![0x11; PUSH_AEAD_TAG_BYTES - 1];
    let downgraded_short =
        PushFrameV1::pack_hint_or_downgrade(mailbox_id, pin_id, nonce, &short_ct);
    assert_eq!(
        PushFrameV1::unpack(&downgraded_short),
        Ok(PushFrameV1::Tickle { mailbox_id, pin_id })
    );

    // Arbitrary non-bucket frame lengths rejected.
    assert_eq!(
        PushFrameV1::unpack(&tickle[..255]),
        Err(HintError::InvalidLength)
    );
    let mut wrong_ver = tickle.clone();
    wrong_ver[0] = 0x02;
    assert_eq!(
        PushFrameV1::unpack(&wrong_ver),
        Err(HintError::InvalidVersion)
    );
    let mut wrong_kind = tickle;
    wrong_kind[1] = 0x09;
    assert_eq!(
        PushFrameV1::unpack(&wrong_kind),
        Err(HintError::InvalidKind)
    );
}

#[test]
fn blind_cipher_envelope_seal_interoperates_byte_for_byte_with_push_decryptor() {
    let domain = AccessDomainId::from_bytes([0x42; 32]);
    let phase_secret = PhaseSecret::from_bytes([0x7E; 32]);
    let recipient = UserId::from_bytes([0x91; 32]);
    let notify_keys = derive_notify_blind_mailbox(domain, &phase_secret, recipient);

    let hint = NotificationHintV1::new(
        [0x55; 16],
        *domain.as_bytes(),
        HintKind::Mention,
        "Core Protocol".to_owned(),
        Some("security".to_owned()),
        "Bob".to_owned(),
        "Please review the new patch".to_owned(),
        Some("/spaces/4242/chat/security".to_owned()),
    )
    .expect("valid hint");

    let hint_bytes = hint.to_canonical_bytes();
    let payload = BlindPayloadV1::NotifyHint(hint_bytes.clone());
    assert_eq!(
        payload.to_canonical_bytes(),
        wrap_blind_notify_hint_plaintext(&hint),
        "mini_cbor NotifyHint wrapper MUST match peer-fabric BlindPayloadV1 byte-for-byte"
    );

    let sealed_env = BlindCipherEnvelopeV1::seal(&notify_keys, &payload, 0).expect("seal envelope");
    let pin_id = [0xAB; 32];
    let wire_frame = PushFrameV1::pack_hint_or_downgrade(
        *notify_keys.mailbox_id.as_bytes(),
        pin_id,
        *sealed_env.ciphertext.nonce().as_bytes(),
        sealed_env.ciphertext.ciphertext(),
    );
    assert_eq!(wire_frame.len(), PUSH_BUCKET_HINT_SMALL_BYTES);

    // Unpack & decrypt using the zero-dependency Service Worker decryptor function.
    let unpacked = PushFrameV1::unpack(&wire_frame).expect("unpack frame");
    let PushFrameV1::EncryptedHint {
        mailbox_id,
        pin_id: unpacked_pin,
        nonce,
        ciphertext,
    } = unpacked
    else {
        panic!("expected EncryptedHint frame");
    };
    assert_eq!(mailbox_id, *notify_keys.mailbox_id.as_bytes());
    assert_eq!(unpacked_pin, pin_id);

    let aad = BlindCipherEnvelopeV1::aead_aad(
        notify_keys.mailbox_id,
        notify_keys.write_vk,
        notify_keys.read_vk,
    );
    let decrypted = decrypt_stripped_notify_hint(
        notify_keys.mailbox_secret.expose_secret(),
        &aad,
        &nonce,
        &ciphertext,
    )
    .expect("decrypt stripped hint");
    assert_eq!(decrypted, hint);

    // Cross-verify against runtime helper and peer_fabric::BlindCipherEnvelopeV1::open_notify_hint_ciphertext_with_key.
    let decrypted_runtime = decrypt_notify_hint_with_keys(
        notify_keys.mailbox_id,
        notify_keys.write_vk,
        notify_keys.read_vk,
        &notify_keys.mailbox_secret,
        &nonce,
        &ciphertext,
    )
    .expect("runtime decrypt");
    assert_eq!(decrypted_runtime, hint);

    let opened_raw = BlindCipherEnvelopeV1::open_notify_hint_ciphertext_with_key(
        notify_keys.mailbox_id,
        notify_keys.write_vk,
        notify_keys.read_vk,
        &notify_keys.mailbox_secret,
        &sealed_env.ciphertext,
    )
    .expect("peer-fabric open notify hint");
    assert_eq!(opened_raw, hint_bytes);

    // Non-NotifyHint outer CBOR variants (tags 0, 1, 2) must be rejected fail-closed.
    for bad_tag in [0u8, 1u8, 2u8, 4u8] {
        let mut fake_plain = vec![0x83, 0x01, bad_tag, 0x42, 0xAA, 0xBB];
        assert_eq!(
            unwrap_blind_notify_hint_plaintext(&fake_plain),
            Err(HintError::UnexpectedPayloadVariant)
        );
        fake_plain.clear();
    }
}

#[test]
fn public_record_vs_private_invite_separation_p256_validation_and_rpc_wire() {
    let ep = EndpointId::from_bytes([0x21; 32]);
    let vapid_pk = sample_valid_vapid_pk(0x33);
    assert!(is_valid_p256_uncompressed_point(&vapid_pk));

    // Compressed prefix, zero point, off-curve point, and coordinate >= p must fail validation.
    let mut compressed = vapid_pk;
    compressed[0] = 0x02;
    assert!(!is_valid_p256_uncompressed_point(&compressed));
    assert!(!is_valid_p256_uncompressed_point(&[0u8; 65]));
    let mut off_curve = vapid_pk;
    off_curve[64] ^= 0x01;
    assert!(!is_valid_p256_uncompressed_point(&off_curve));
    let mut x_ge_p = [0xFF; 65];
    x_ge_p[0] = 0x04;
    assert!(!is_valid_p256_uncompressed_point(&x_ge_p));

    let public_rec = PublicPushAgentRecord::new(
        ep,
        vec!["https://relay.example.org".to_owned()],
        vapid_pk,
        Some("Home Push Agent".to_owned()),
    )
    .expect("valid public record");
    let pub_uri = public_rec.to_public_uri();
    assert!(pub_uri.starts_with("push-agent://v1/"));
    assert_eq!(
        PublicPushAgentRecord::from_public_uri(&pub_uri).expect("decode public uri"),
        public_rec
    );

    let secret_bytes = [0xDE; 32];
    let token = BlindAccessTokenPair {
        token_id: [0x17; 16],
        token_secret: Zeroizing::new(secret_bytes),
    };
    let invite = PrivatePushAgentInvite {
        agent: public_rec.clone(),
        token: Some(token),
    };
    let invite_uri = invite.to_invite_uri();
    assert!(invite_uri.starts_with("push-invite://v1/"));
    assert_eq!(
        PrivatePushAgentInvite::from_invite_uri(&invite_uri).expect("decode invite uri"),
        invite
    );

    // Public URI parser MUST strictly reject private invite URIs.
    assert_eq!(
        PublicPushAgentRecord::from_public_uri(&invite_uri),
        Err(DecodeError::InvalidValue)
    );
    // Invite URI parser MUST strictly reject public agent URIs.
    assert_eq!(
        PrivatePushAgentInvite::from_invite_uri(&pub_uri),
        Err(DecodeError::InvalidValue)
    );
    // Redacted Debug must never expose token secret.
    let debug_str = format!("{invite:?}");
    assert!(!debug_str.contains("dedede"));
    assert!(!debug_str.contains("222, 222"));

    // PushMailboxWatchV1 rejects DropSubDeliveryMode::Full and InlineUpTo(> 1536).
    let notify_keys = derive_notify_blind_mailbox(
        AccessDomainId::from_bytes([1; 32]),
        &PhaseSecret::from_bytes([2; 32]),
        UserId::from_bytes([3; 32]),
    );
    let read_seed = [0x44; 32];
    let read_vk = node_substrate::SigningKeyPair::from_seed(read_seed).verifying_key();
    let mailbox_id = peer_fabric::derive_blind_mailbox_id(notify_keys.write_vk, read_vk);
    let watch = DelegatedMailboxWatch::try_from_parts(mailbox_id, notify_keys.write_vk, read_seed)
        .expect("self-certifying watch");

    let bad_full = PushMailboxWatchV1 {
        watch: watch.clone(),
        delivery_mode: DropSubDeliveryMode::Full,
    };
    assert_eq!(
        PushMailboxWatchV1::from_canonical_bytes(&bad_full.to_canonical_bytes()),
        Err(DecodeError::InvalidValue)
    );
    let bad_oversize_inline = PushMailboxWatchV1 {
        watch: watch.clone(),
        delivery_mode: DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES + 1),
    };
    assert_eq!(
        PushMailboxWatchV1::from_canonical_bytes(&bad_oversize_inline.to_canonical_bytes()),
        Err(DecodeError::InvalidValue)
    );

    // Valid RPC frames & challenge-bound PoW round-trip cleanly.
    let target = PushDeliveryTargetV1 {
        endpoint: "https://fcm.googleapis.com/fcm/send/token-abc".to_owned(),
        p256dh: sample_valid_vapid_pk(0x77),
        auth: [0x55; 16],
        use_vapid: true,
    };
    let good_watch = PushMailboxWatchV1 {
        watch,
        delivery_mode: DropSubDeliveryMode::InlineUpTo(MAX_PUSH_INLINE_ENVELOPE_BYTES),
    };
    let challenge = BlindPushChallengeV1 {
        nonce: [0xAB; 32],
        required_pow_bits: 8,
    };
    assert_eq!(
        BlindPushChallengeV1::from_canonical_bytes(&challenge.to_canonical_bytes()),
        Ok(challenge)
    );

    let caller_ep = EndpointId::from_bytes([0x99; 32]);
    let digest = push_register_op_digest(
        [0x10; 16],
        1,
        &target,
        true,
        std::slice::from_ref(&good_watch),
        &[ep],
    );
    let pow_nonce = solve_push_pow(ep, caller_ep, challenge.nonce, 1, digest, 8);
    assert!(verify_push_pow(
        ep,
        caller_ep,
        challenge.nonce,
        1,
        digest,
        pow_nonce,
        8
    ));
    let _hash = compute_push_pow_hash(ep, caller_ep, challenge.nonce, 1, digest, pow_nonce);
    // Changing revision invalidates PoW.
    assert!(!verify_push_pow(
        ep,
        caller_ep,
        challenge.nonce,
        2,
        digest,
        pow_nonce,
        8
    ));

    let req = BlindPushRpcReq::Register {
        client_reg_id: [0x10; 16],
        revision: 1,
        target,
        preview_enabled: true,
        watches: vec![good_watch],
        custodian_hints: vec![ep],
        credential: BlindAdmissionCredentialV1::Public,
        pow_nonce,
    };
    assert_eq!(
        BlindPushRpcReq::from_canonical_bytes(&req.to_canonical_bytes()),
        Ok(req)
    );

    let resp = BlindPushRpcResp::Registered {
        vapid_public_key: vapid_pk,
        lease_expires_at_wall_ms: 1_800_000_000_000,
        accepted_mailbox_ids: vec![DropBucketId::from_bytes([0xEE; 32])],
        truncated_count: 2,
    };
    assert_eq!(
        BlindPushRpcResp::from_canonical_bytes(&resp.to_canonical_bytes()),
        Ok(resp)
    );
    let caps = BlindPushRpcResp::Caps {
        mode: PushAgentMode::Public,
        vapid_public_key: vapid_pk,
        max_mailboxes_per_client: 64,
        allows_preview: true,
    };
    assert_eq!(
        BlindPushRpcResp::from_canonical_bytes(&caps.to_canonical_bytes()),
        Ok(caps)
    );
    let rej = BlindPushRpcResp::Rejected {
        reason: PushRejectReason::StaleRevision,
    };
    assert_eq!(
        BlindPushRpcResp::from_canonical_bytes(&rej.to_canonical_bytes()),
        Ok(rej)
    );
}

#[test]
fn wire_cbor_bijection_rejects_duplicate_addrs_untrimmed_labels_and_duplicate_hints() {
    let ep = EndpointId::from_bytes([0x41; 32]);
    let vapid_pk = sample_valid_vapid_pk(0x42);

    // Duplicate `addrs` in PublicPushAgentRecord rejected both in constructor and CBOR decode.
    assert_eq!(
        PublicPushAgentRecord::new(
            ep,
            vec![
                "https://relay.example.org".to_owned(),
                "https://relay.example.org".to_owned(),
            ],
            vapid_pk,
            None,
        ),
        Err(DecodeError::InvalidValue)
    );
    let mut enc_dup = Encoder::default();
    enc_dup.array(5);
    SchemaVersion.encode(&mut enc_dup);
    ep.encode(&mut enc_dup);
    enc_dup.array(2);
    enc_dup.text("https://relay.example.org");
    enc_dup.text("https://relay.example.org");
    enc_dup.bytes(&vapid_pk);
    enc_dup.null();
    assert_eq!(
        PublicPushAgentRecord::from_canonical_bytes(&enc_dup.into_bytes()),
        Err(DecodeError::InvalidValue)
    );

    // Untrimmed label rejected both in constructor and CBOR decode (preserves exact bijection).
    assert_eq!(
        PublicPushAgentRecord::new(ep, Vec::new(), vapid_pk, Some(" Leading".to_owned())),
        Err(DecodeError::InvalidValue)
    );
    let mut enc_untrimmed = Encoder::default();
    enc_untrimmed.array(5);
    SchemaVersion.encode(&mut enc_untrimmed);
    ep.encode(&mut enc_untrimmed);
    enc_untrimmed.array(0);
    enc_untrimmed.bytes(&vapid_pk);
    enc_untrimmed.text("Trailing ");
    assert_eq!(
        PublicPushAgentRecord::from_canonical_bytes(&enc_untrimmed.into_bytes()),
        Err(DecodeError::InvalidValue)
    );

    // Duplicate `custodian_hints` in Register RPC rejected at CBOR decode.
    let notify_keys = derive_notify_blind_mailbox(
        AccessDomainId::from_bytes([7; 32]),
        &PhaseSecret::from_bytes([8; 32]),
        UserId::from_bytes([9; 32]),
    );
    let read_seed = [0x45; 32];
    let read_vk = node_substrate::SigningKeyPair::from_seed(read_seed).verifying_key();
    let mailbox_id = peer_fabric::derive_blind_mailbox_id(notify_keys.write_vk, read_vk);
    let watch = DelegatedMailboxWatch::try_from_parts(mailbox_id, notify_keys.write_vk, read_seed)
        .expect("self-certifying watch");
    let dup_hints_req = BlindPushRpcReq::Register {
        client_reg_id: [0x11; 16],
        revision: 1,
        target: PushDeliveryTargetV1 {
            endpoint: "https://fcm.googleapis.com/fcm/send/token-dup".to_owned(),
            p256dh: sample_valid_vapid_pk(0x78),
            auth: [0x56; 16],
            use_vapid: true,
        },
        preview_enabled: false,
        watches: vec![PushMailboxWatchV1 {
            watch,
            delivery_mode: DropSubDeliveryMode::NotifyOnly,
        }],
        custodian_hints: vec![ep, ep],
        credential: BlindAdmissionCredentialV1::Public,
        pow_nonce: 0,
    };
    assert_eq!(
        BlindPushRpcReq::from_canonical_bytes(&dup_hints_req.to_canonical_bytes()),
        Err(DecodeError::InvalidValue)
    );
}
