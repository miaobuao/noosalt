//! Independent Blind Push Agent & Push Client ECS component crate.
//!
//! Feature & platform layering:
//! - `default-features = false`: compiles ONLY [`hint`] depending exclusively on
//!   `chacha20poly1305` and `zeroize` (shared by ultra-lightweight Service Worker WASM bundles
//!   and mobile native decryption bridges).
//! - `feature = "runtime"` (default): adds canonical `blind-push/v1` wire types, zero-regex target
//!   rules, version-gated sealed `ServiceKv` storage, delivery abstractions, and the cross-platform
//!   [`PushClientComponent`].
//! - Desktop/CLI native targets (`not(wasm32)`, `not(android)`, `not(ios)`): additionally enables
//!   SSRF-hardened outbound HTTP delivery, RFC 8291/8292 Web Push cryptography, and the
//!   [`BlindPushAgentComponent`] service handler.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod hint;

#[cfg(feature = "runtime")]
pub mod client;
#[cfg(feature = "runtime")]
pub mod delivery;
#[cfg(feature = "runtime")]
pub mod rules;
#[cfg(feature = "runtime")]
pub mod store;
#[cfg(feature = "runtime")]
pub mod wire;

#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub mod agent;
#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub mod ssrf_http;
#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub mod webpush_crypto;

pub use hint::{
    BLIND_PAYLOAD_TAG_NOTIFY_HINT, HintError, HintKind, MAX_HINT_CHANNEL_TITLE_BYTES,
    MAX_HINT_EXCERPT_BYTES, MAX_HINT_ROUTE_REF_BYTES, MAX_HINT_SENDER_LABEL_BYTES,
    MAX_HINT_SPACE_TITLE_BYTES, MAX_NOTIFICATION_HINT_BYTES, MAX_PUSH_HINT_CIPHERTEXT_BYTES,
    NOTIFICATION_HINT_SCHEMA_VERSION_V1, NotificationHintV1, PUSH_AEAD_TAG_BYTES,
    PUSH_BUCKET_HINT_LARGE_BYTES, PUSH_BUCKET_HINT_SMALL_BYTES, PUSH_BUCKET_TICKLE_BYTES,
    PUSH_FRAME_KIND_ENCRYPTED_HINT, PUSH_FRAME_KIND_TICKLE, PUSH_FRAME_VERSION_V1,
    PUSH_HINT_HEADER_BYTES, PUSH_TICKLE_HEADER_BYTES, PushFrameV1, clamp_utf8_hint_text,
    decrypt_stripped_notify_hint, unwrap_blind_notify_hint_plaintext, validate_route_ref,
    wrap_blind_notify_hint_plaintext,
};

#[cfg(feature = "runtime")]
pub use hint::decrypt_notify_hint_with_keys;

#[cfg(feature = "runtime")]
pub use client::{
    ActivePushRegistration, CollectedPushWatches, DEFAULT_PUSH_CLIENT_RPC_TIMEOUT_MS,
    PushAgentCapabilities, PushClientComponent, PushClientConfig, PushClientError,
    PushClientStatus,
};
#[cfg(feature = "runtime")]
pub use delivery::{
    MemoryPushDelivery, PushDeliveryFuture, PushDeliveryOutcome, PushDeliveryPort,
    PushDeliveryRequest, classify_push_http_status, is_valid_webpush_topic, parse_retry_after_ms,
};
#[cfg(feature = "runtime")]
pub use rules::{
    MAX_DNS_HOST_BYTES, MAX_DNS_LABEL_BYTES, MAX_PUSH_ENDPOINT_URL_BYTES,
    MAX_RULE_PATH_PREFIX_BYTES, PushHostPattern, PushRuleError, PushTargetRule, ValidatedPushUrl,
    default_public_push_rules, has_disallowed_path_escape, is_reserved_local_host,
    validate_push_target_url, validate_push_url_syntax,
};
#[cfg(feature = "runtime")]
pub use store::{
    BLIND_PUSH_SERVICE_NS, MAX_PUSH_TOMBSTONES, PUSH_REGISTRATION_TTL_MS, PersistedVerifiedCaller,
    PushOwnerPrincipal, PushRegKey, StoredPushClientState, StoredPushRegistration,
    StoredPushTombstone, agent_reg_kv_key, agent_tombstone_kv_key, clamp_lease_expiry_wall_ms,
    delete_push_kv, delete_push_kv_keys, ensure_push_storage_version, get_sealed_push_kv,
    load_active_push_registrations, load_active_push_tombstones, load_or_create_vapid_seed,
    load_push_client_state, put_sealed_push_kv, remove_registration_and_save_tombstone,
    remove_registration_and_save_tombstone_with_evictions, save_push_client_state,
    save_push_registration,
};
#[cfg(feature = "runtime")]
pub use wire::{
    BLIND_PUSH_SERVICE_CHANNEL, BlindPushChallengeV1, BlindPushRpcReq, BlindPushRpcResp,
    DEFAULT_MAX_MAILBOXES_PER_CLIENT, DEFAULT_PUBLIC_PUSH_POW_BITS, MAX_BLIND_PUSH_RPC_FRAME_BYTES,
    MAX_PUSH_AGENT_ADDR_BYTES, MAX_PUSH_AGENT_ADDRS, MAX_PUSH_AGENT_LABEL_BYTES,
    MAX_PUSH_ALLOWED_RULES, MAX_PUSH_CUSTODIAN_HINTS, MAX_PUSH_INLINE_ENVELOPE_BYTES,
    MAX_PUSH_INVITE_URI_BYTES, MAX_PUSH_WATCHES_PER_REG, MAX_VAPID_SUBJECT_BYTES,
    PUSH_AGENT_URI_PREFIX, PUSH_INVITE_URI_PREFIX, PrivatePushAgentInvite, PublicPushAgentRecord,
    PushAgentMode, PushAgentPolicy, PushDeliveryTargetV1, PushMailboxWatchV1, PushRejectReason,
    blind_push_service_channel_name, compute_push_pow_hash, is_valid_p256_uncompressed_point,
    is_valid_push_delivery_mode, is_valid_vapid_subject, push_register_op_digest,
    push_unregister_op_digest, solve_push_pow, verify_push_pow,
};

#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub use agent::{
    BlindPushAgentComponent, DEFAULT_PUSH_COALESCE_WINDOW_MS, DEFAULT_PUSH_TTL_SECS,
    MAX_PUBLIC_CUSTODIAN_HINTS_PER_REG, MAX_REMOTE_OBSERVERS, OBSERVER_HEALTH_CHECK_INTERVAL_MS,
    PushAgentError, PushAgentQuotas, PushAgentStats,
};
#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub use delivery::NativeHttpPushDelivery;
#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub use ssrf_http::{
    BoundedHttpResponse, MAX_PINNED_CLIENTS, MAX_PUSH_RESPONSE_BODY_BYTES,
    PUSH_HTTP_CONNECT_TIMEOUT, PUSH_HTTP_REQUEST_TIMEOUT, PinnedDnsResolver, PinnedHttpClientPool,
    PushDnsFuture, PushDnsResolver, SsrfHttpError, SystemPushDnsResolver,
    check_resolved_ip_allowed, resolve_and_validate_ips, resolve_and_validate_ips_with_timeout,
    send_pinned_post,
};
#[cfg(all(
    feature = "runtime",
    not(target_arch = "wasm32"),
    not(target_os = "android"),
    not(target_os = "ios")
))]
pub use webpush_crypto::{
    DEFAULT_VAPID_JWT_TTL_SECS, MAX_RFC8291_PLAINTEXT_BYTES, MAX_VAPID_JWT_TTL_SECS,
    RFC8291_HEADER_BYTES, RFC8291_RECORD_SIZE, VapidKeyPair, WebPushCryptoError,
    decrypt_webpush_aes128gcm, derive_p256_secret_from_seed, encrypt_webpush_aes128gcm,
    encrypt_webpush_aes128gcm_with_ephemeral, p256_public_key_uncompressed,
    verify_vapid_authorization_header,
};
