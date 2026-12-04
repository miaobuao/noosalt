//! Official RFC 8291 Appendix A Known-Answer Test, RFC 8292 ES256 VAPID signature tests,
//! and zero-regex `PushTargetRule` URL validation + `proptest` fuzzing.
#![cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use blind_push::{
    DEFAULT_VAPID_JWT_TTL_SECS, MAX_PUSH_ENDPOINT_URL_BYTES, MAX_RFC8291_PLAINTEXT_BYTES,
    MAX_VAPID_JWT_TTL_SECS, PushAgentMode, PushDeliveryRequest, PushRuleError, PushTargetRule,
    RFC8291_HEADER_BYTES, VapidKeyPair, WebPushCryptoError, decrypt_webpush_aes128gcm,
    default_public_push_rules, derive_p256_secret_from_seed, encrypt_webpush_aes128gcm,
    encrypt_webpush_aes128gcm_with_ephemeral, has_disallowed_path_escape, is_reserved_local_host,
    is_valid_webpush_topic, p256_public_key_uncompressed, validate_push_target_url,
    verify_vapid_authorization_header,
};
use node_substrate::mem_hal::DeterministicEnv;
use proptest::prelude::*;

#[test]
fn rfc8291_appendix_a_official_known_answer_vector() {
    // Official IETF RFC 8291 Appendix A example test vector.
    let plaintext = b"When I grow up, I want to be a watermelon";
    let ua_private_raw = URL_SAFE_NO_PAD
        .decode("q1dXpw3UpT5VOmu_cf_v6ih07Aems3njxI-JWgLcM94")
        .expect("ua_private");
    let ua_public_raw = URL_SAFE_NO_PAD
        .decode("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4")
        .expect("ua_public");
    let as_private_raw = URL_SAFE_NO_PAD
        .decode("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw")
        .expect("as_private");
    let as_public_raw = URL_SAFE_NO_PAD
        .decode("BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")
        .expect("as_public");
    let auth_secret_raw = URL_SAFE_NO_PAD
        .decode("BTBZMqHH6r4Tts7J_aSIgg")
        .expect("auth_secret");
    let salt_raw = URL_SAFE_NO_PAD
        .decode("DGv6ra1nlYgDCS1FRnbzlw")
        .expect("salt");
    let expected_body = URL_SAFE_NO_PAD
        .decode("DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")
        .expect("expected body");

    let ua_secret = p256::SecretKey::from_slice(&ua_private_raw).expect("ua secret");
    let ua_pub_arr: [u8; 65] = ua_public_raw.try_into().expect("ua pub 65");
    assert_eq!(
        p256_public_key_uncompressed(&ua_secret.public_key()).expect("ua pub"),
        ua_pub_arr
    );

    let as_secret = p256::SecretKey::from_slice(&as_private_raw).expect("as secret");
    let as_pub_arr: [u8; 65] = as_public_raw.try_into().expect("as pub 65");
    assert_eq!(
        p256_public_key_uncompressed(&as_secret.public_key()).expect("as pub"),
        as_pub_arr
    );

    let auth_arr: [u8; 16] = auth_secret_raw.try_into().expect("auth 16");
    let salt_arr: [u8; 16] = salt_raw.try_into().expect("salt 16");

    let encrypted = encrypt_webpush_aes128gcm_with_ephemeral(
        &ua_pub_arr,
        &auth_arr,
        plaintext,
        &as_secret,
        salt_arr,
    )
    .expect("RFC 8291 encrypt");
    assert_eq!(
        encrypted, expected_body,
        "encrypted aes128gcm body MUST match RFC 8291 Appendix A byte-for-byte"
    );

    let decrypted =
        decrypt_webpush_aes128gcm(&ua_secret, &auth_arr, &encrypted).expect("RFC 8291 decrypt");
    assert_eq!(decrypted, plaintext);
}

#[test]
fn rfc8291_round_trip_fixed_buckets_and_size_cap() {
    let env = DeterministicEnv::new(42, 1_750_000_000_000);
    let ua_secret = derive_p256_secret_from_seed(&[0x19; 32], b"test-ua").expect("ua secret");
    let ua_pub = p256_public_key_uncompressed(&ua_secret.public_key()).expect("ua pub");
    let auth = [0xAB; 16];

    for size in [256usize, 512, 1536, MAX_RFC8291_PLAINTEXT_BYTES] {
        let msg = vec![0x3C; size];
        let body = encrypt_webpush_aes128gcm(&ua_pub, &auth, &msg, &env).expect("encrypt");
        assert_eq!(body.len(), RFC8291_HEADER_BYTES + size + 1 + 16);
        assert!(body.len() <= 4096);
        let pt = decrypt_webpush_aes128gcm(&ua_secret, &auth, &body).expect("decrypt");
        assert_eq!(pt, msg);
    }

    // Payload exceeding 3993 bytes must fail closed.
    let too_big = vec![0x00; MAX_RFC8291_PLAINTEXT_BYTES + 1];
    assert_eq!(
        encrypt_webpush_aes128gcm(&ua_pub, &auth, &too_big, &env),
        Err(WebPushCryptoError::PayloadTooLarge)
    );
}

#[test]
fn rfc8292_vapid_es256_jwt_format_and_verification() {
    let kp1 = VapidKeyPair::from_sealed_seed(&[0x4A; 32]).expect("vapid kp1");
    let kp2 = VapidKeyPair::from_sealed_seed(&[0x4A; 32]).expect("vapid kp2");
    assert_eq!(kp1.public_key_bytes(), kp2.public_key_bytes());
    assert_eq!(kp1.public_key_bytes()[0], 0x04);

    let now_secs = 1_760_000_000u64;
    let header = kp1
        .build_authorization_header(
            "https://fcm.googleapis.com",
            "mailto:ops@example.org",
            now_secs,
            DEFAULT_VAPID_JWT_TTL_SECS,
        )
        .expect("build vapid header");
    assert!(header.starts_with("vapid t="));
    assert!(header.contains(", k="));

    let (claims, sig_64) =
        verify_vapid_authorization_header(&header, kp1.public_key_bytes()).expect("verify ES256");
    assert_eq!(sig_64.len(), 64);
    assert!(claims.contains(r#""aud":"https://fcm.googleapis.com""#));
    assert!(claims.contains(r#""sub":"mailto:ops@example.org""#));
    assert!(claims.contains(&format!(
        r#""exp":{}"#,
        now_secs + DEFAULT_VAPID_JWT_TTL_SECS
    )));

    // TTL > 24h is clamped to 24h.
    let clamped_header = kp1
        .build_authorization_header(
            "https://web.push.apple.com",
            "https://ops.example.org/contact",
            now_secs,
            MAX_VAPID_JWT_TTL_SECS * 10,
        )
        .expect("build clamped header");
    let (clamped_claims, _) =
        verify_vapid_authorization_header(&clamped_header, kp1.public_key_bytes())
            .expect("verify clamped");
    assert!(clamped_claims.contains(&format!(r#""exp":{}"#, now_secs + MAX_VAPID_JWT_TTL_SECS)));

    // Verification against a different key fails closed.
    let other_kp = VapidKeyPair::from_sealed_seed(&[0x4B; 32]).expect("other kp");
    assert!(verify_vapid_authorization_header(&header, other_kp.public_key_bytes()).is_err());

    // Invalid subject or audience claims fail closed.
    assert_eq!(
        kp1.build_authorization_header(
            "http://insecure.example",
            "mailto:ops@example.org",
            now_secs,
            3600
        ),
        Err(WebPushCryptoError::InvalidClaims)
    );
    assert_eq!(
        kp1.build_authorization_header(
            "https://fcm.googleapis.com",
            "invalid-subject",
            now_secs,
            3600
        ),
        Err(WebPushCryptoError::InvalidClaims)
    );
}

#[test]
fn push_target_rules_public_defaults_wildcards_ports_and_private_lan_isolation() {
    let public_rules = default_public_push_rules();

    // Allowed major vendor endpoints in Public mode.
    for ok_url in [
        "https://fcm.googleapis.com/fcm/send/abc123",
        "https://web.push.apple.com/Q123456",
        "https://api.web.push.apple.com/Q123456",
        "https://us-east.push.apple.com/Q123456",
        "https://updates.push.services.mozilla.com/wpush/v2/token",
        "https://eu.push.services.mozilla.com/wpush/v2/token",
        "https://wns2-bl2p.notify.windows.com/w/?token=xyz",
    ] {
        let validated =
            validate_push_target_url(ok_url, PushAgentMode::Public, &public_rules, false)
                .unwrap_or_else(|e| panic!("expected valid public URL {ok_url}: {e}"));
        assert_eq!(validated.port().get(), 443);
    }

    // Wildcard `*.push.apple.com` does NOT match bare apex `push.apple.com` or spoofed suffix.
    assert_eq!(
        validate_push_target_url(
            "https://push.apple.com/token",
            PushAgentMode::Public,
            &public_rules,
            false
        ),
        Err(PushRuleError::TargetNotAllowed)
    );
    assert_eq!(
        validate_push_target_url(
            "https://evilpush.apple.com/token",
            PushAgentMode::Public,
            &public_rules,
            false
        ),
        Err(PushRuleError::TargetNotAllowed)
    );

    // `ntfy.sh` MUST NOT be allowed by default in Public mode.
    assert_eq!(
        validate_push_target_url(
            "https://ntfy.sh/up1234567890",
            PushAgentMode::Public,
            &public_rules,
            false
        ),
        Err(PushRuleError::TargetNotAllowed)
    );

    // Path prefix matching respects `/` boundary (`/up` matches `/up/x`, NOT `/upload`).
    let up_rules =
        vec![PushTargetRule::new("push.example.org", Some("/up"), Some(8443)).expect("rule")];
    assert!(
        validate_push_target_url(
            "https://push.example.org:8443/up/high-entropy-topic",
            PushAgentMode::Private,
            &up_rules,
            false
        )
        .is_ok()
    );
    assert_eq!(
        validate_push_target_url(
            "https://push.example.org:8443/upload/evil",
            PushAgentMode::Private,
            &up_rules,
            false
        ),
        Err(PushRuleError::TargetNotAllowed)
    );
    // Public mode rejects non-443 even if rule specifies 8443.
    assert_eq!(
        validate_push_target_url(
            "https://push.example.org:8443/up/high-entropy-topic",
            PushAgentMode::Public,
            &up_rules,
            false
        ),
        Err(PushRuleError::NonDefaultPortInPublicMode)
    );

    // Attack vectors rejected unconditionally.
    for bad_url in [
        "http://fcm.googleapis.com/fcm/send/abc",
        "https://127.0.0.1/push",
        "https://[::1]/push",
        "https://0177.0.0.1/push",
        "https://0x7f000001/push",
        "https://2130706433/push",
        "https://127.1/push",
        "https://fcm.googleapis.com./fcm/send/abc",
        "https://user:pass@fcm.googleapis.com/fcm/send/abc",
        "https://fcm.googleapis.com/fcm/send/abc#frag",
        "https://evil.example\\@fcm.googleapis.com/fcm/send/abc",
        "https://fcm.googleap\u{212a}s.com/fcm/send/abc",
        "https://fcm.googleapis.com/fcm/send/a b",
        "https://fcm.googleapis.com/fcm/send/a\nb",
    ] {
        assert!(
            validate_push_target_url(bad_url, PushAgentMode::Public, &public_rules, false).is_err(),
            "URL MUST be rejected: {bad_url:?}"
        );
    }

    // Excessive length rejected.
    let long_url = format!(
        "https://fcm.googleapis.com/{}",
        "a".repeat(MAX_PUSH_ENDPOINT_URL_BYTES)
    );
    assert_eq!(
        validate_push_target_url(&long_url, PushAgentMode::Public, &public_rules, false),
        Err(PushRuleError::UrlTooLong)
    );

    // Reserved local hosts blocked in Public mode even if `allow_private_lan_targets == true`,
    // blocked in Private mode when `allow_private_lan_targets == false`, and allowed ONLY in
    // Private mode when `allow_private_lan_targets == true` AND matched by an explicit rule.
    let lan_rules = vec![
        PushTargetRule::new("push.home.arpa", None, Some(8443)).expect("home.arpa"),
        PushTargetRule::new("localhost", None, Some(443)).expect("localhost"),
    ];
    assert_eq!(
        validate_push_target_url(
            "https://localhost/up",
            PushAgentMode::Public,
            &lan_rules,
            true
        ),
        Err(PushRuleError::ReservedLocalHost)
    );
    assert_eq!(
        validate_push_target_url(
            "https://push.home.arpa:8443/up",
            PushAgentMode::Private,
            &lan_rules,
            false
        ),
        Err(PushRuleError::ReservedLocalHost)
    );
    assert!(
        validate_push_target_url(
            "https://push.home.arpa:8443/up",
            PushAgentMode::Private,
            &lan_rules,
            true
        )
        .is_ok()
    );
}

#[test]
fn push_target_rules_reject_percent_encoded_and_dot_path_traversal_and_bare_local_hosts() {
    let up_rule = PushTargetRule::new("push.example.org", Some("/up"), Some(443)).expect("rule");
    let rules = vec![up_rule.clone()];

    // Percent-encoded traversal/separator escapes and dot segments MUST be rejected both by
    // full URL validation and direct `PushTargetRule::matches`.
    let traversal_paths = [
        "/up/%2e%2e/admin",
        "/up/%2E%2E/admin",
        "/up/%2e/secret",
        "/up/%2fsecret",
        "/up/%2Fsecret",
        "/up/%5cadmin",
        "/up/%5Cadmin",
        "/up/../admin",
        "/up/./secret",
    ];
    for path in traversal_paths {
        assert!(
            has_disallowed_path_escape(path),
            "expected disallowed path escape for {path}"
        );
        assert!(
            !up_rule.matches("push.example.org", path, 443),
            "PushTargetRule::matches MUST reject traversal path {path}"
        );
        let full_url = format!("https://push.example.org{path}");
        assert_eq!(
            validate_push_target_url(&full_url, PushAgentMode::Private, &rules, false),
            Err(PushRuleError::DisallowedCharacters),
            "validate_push_target_url MUST reject traversal URL {full_url}"
        );
    }

    // Bare "local" and "internal" are treated as reserved local hosts.
    assert!(is_reserved_local_host("local"));
    assert!(is_reserved_local_host("internal"));
    assert!(is_reserved_local_host("myhost.local"));
    assert!(is_reserved_local_host("svc.internal"));
    let bare_rules = vec![
        PushTargetRule::new("local", None, Some(443)).expect("local rule"),
        PushTargetRule::new("internal", None, Some(443)).expect("internal rule"),
    ];
    assert_eq!(
        validate_push_target_url(
            "https://local/up",
            PushAgentMode::Private,
            &bare_rules,
            false
        ),
        Err(PushRuleError::ReservedLocalHost)
    );
    assert_eq!(
        validate_push_target_url(
            "https://internal/up",
            PushAgentMode::Private,
            &bare_rules,
            false
        ),
        Err(PushRuleError::ReservedLocalHost)
    );
}

#[test]
fn webpush_crypto_and_delivery_hardening_invariants() {
    let env = DeterministicEnv::new(99, 1_760_000_000_000);
    let ua_secret = derive_p256_secret_from_seed(&[0x29; 32], b"ua-hardening").expect("ua sk");
    let ua_pub = p256_public_key_uncompressed(&ua_secret.public_key()).expect("ua pk");
    let valid_auth = [0x33; 16];
    let body = encrypt_webpush_aes128gcm(&ua_pub, &valid_auth, b"hello", &env).expect("encrypt");

    // 1. Zero auth secret rejected on decrypt.
    assert_eq!(
        decrypt_webpush_aes128gcm(&ua_secret, &[0u8; 16], &body),
        Err(WebPushCryptoError::InvalidAuthSecret)
    );

    // 2. Ciphertext exceeding header record size `rs` rejected fail-closed.
    let mut small_rs_body = body.clone();
    small_rs_body[16..20].copy_from_slice(&18u32.to_be_bytes());
    assert_eq!(
        decrypt_webpush_aes128gcm(&ua_secret, &valid_auth, &small_rs_body),
        Err(WebPushCryptoError::InvalidCiphertextFormat)
    );

    // 3. Strict VAPID audience validation rejects malformed origins.
    let kp = VapidKeyPair::from_sealed_seed(&[0x5A; 32]).expect("kp");
    for bad_aud in [
        "https://",
        "https://fcm.googleapis.com/path",
        "https://user:pass@fcm.googleapis.com",
        "https://fcm.googleapis.com?q=1",
        "https://fcm.googleapis.com#frag",
        "https://fcm.googleapis.com:443",
        "https://bad host.example",
    ] {
        assert_eq!(
            kp.build_authorization_header(bad_aud, "mailto:ops@example.org", 1_760_000_000, 3600),
            Err(WebPushCryptoError::InvalidClaims),
            "VAPID audience MUST reject {bad_aud:?}"
        );
    }

    // 4. Modified JWT header (e.g. wrong alg/typ) signed by the same key MUST be rejected!
    let valid_hdr = kp
        .build_authorization_header(
            "https://fcm.googleapis.com",
            "mailto:ops@example.org",
            1_760_000_000,
            3600,
        )
        .expect("valid vapid hdr");
    let (_, rest) = valid_hdr.split_once("vapid t=").expect("prefix");
    let (jwt, k_part) = rest.split_once(", k=").expect("k");
    let parts: Vec<&str> = jwt.split('.').collect();
    assert_eq!(parts.len(), 3);
    let spoofed_header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"none"}"#);
    let spoofed_auth = format!(
        "vapid t={spoofed_header}.{}.{}, k={k_part}",
        parts[1], parts[2]
    );
    assert!(verify_vapid_authorization_header(&spoofed_auth, kp.public_key_bytes()).is_err());

    // 5. RFC 8030 Topic validation + PushDeliveryRequest redacted Debug.
    assert!(is_valid_webpush_topic("abcXYZ_0123-"));
    assert!(!is_valid_webpush_topic(""));
    assert!(!is_valid_webpush_topic(&"a".repeat(33)));
    assert!(!is_valid_webpush_topic("bad topic!"));
    assert!(!is_valid_webpush_topic("bad\r\nheader"));

    let req = PushDeliveryRequest {
        endpoint: "https://fcm.googleapis.com/fcm/send/super-secret-sub-token".to_owned(),
        encrypted_body: vec![0xAA; 64],
        vapid_authorization: Some(valid_hdr.clone()),
        ttl_secs: 3600,
        topic: Some("valid-topic".to_owned()),
        mode: PushAgentMode::Public,
        allowed_rules: default_public_push_rules(),
        allow_private_lan_targets: false,
    };
    let dbg = format!("{req:?}");
    assert!(!dbg.contains("super-secret-sub-token"));
    assert!(!dbg.contains(&valid_hdr));
    assert!(dbg.contains("has_vapid_authorization: true"));
}

#[test]
fn push_target_rule_parse_handles_host_port_segment_and_prefix_wildcards() {
    let prefix_star = PushTargetRule::parse("ntfy.example.com/up*").expect("parse /up*");
    assert_eq!(prefix_star.to_rule_string(), "ntfy.example.com/up*");
    assert!(prefix_star.matches("ntfy.example.com", "/up1234567890", 443));
    assert!(prefix_star.matches("ntfy.example.com", "/up/topic", 443));
    assert!(!prefix_star.matches("ntfy.example.com", "/other", 443));
    assert!(!prefix_star.matches("ntfy.example.com", "/up/../admin", 443));

    let slash_star = PushTargetRule::parse("ntfy.example.com/up/*").expect("parse /up/*");
    assert_eq!(slash_star.to_rule_string(), "ntfy.example.com/up");
    assert!(slash_star.matches("ntfy.example.com", "/up/topic", 443));
    assert!(!slash_star.matches("ntfy.example.com", "/upload", 443));

    let with_port = PushTargetRule::parse("*.push.example.org:8443/v1").expect("parse port");
    assert_eq!(with_port.to_rule_string(), "*.push.example.org:8443/v1");
    assert!(with_port.matches("edge.push.example.org", "/v1/send", 8443));
    assert!(!with_port.matches("edge.push.example.org", "/v1/send", 443));

    assert!(PushTargetRule::parse("https://ntfy.example.com/up").is_err());
    assert!(PushTargetRule::parse("ntfy.example.com/a*b/c").is_err());
    assert!(PushTargetRule::parse("ntfy.example.com:0/up").is_err());
    assert!(PushTargetRule::parse("127.0.0.1/up").is_err());
}

proptest! {
    #[test]
    fn fuzz_validate_push_target_url_never_panics_and_enforces_public_invariants(
        raw in "\\PC{0,300}"
    ) {
        let rules = default_public_push_rules();
        if let Ok(validated) = validate_push_target_url(&raw, PushAgentMode::Public, &rules, true) {
            prop_assert_eq!(validated.url().scheme(), "https");
            prop_assert_eq!(validated.port().get(), 443);
            prop_assert!(validated.url().username().is_empty());
            prop_assert!(validated.url().password().is_none());
            prop_assert!(validated.url().fragment().is_none());
            prop_assert!(raw.is_ascii());
            prop_assert!(!raw.contains('\\'));
            prop_assert!(!validated.host().ends_with('.'));
            prop_assert!(!blind_push::is_reserved_local_host(validated.host()));
        }
    }
}
