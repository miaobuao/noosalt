//! Canonical `NotificationHintV1` encoding, outer `BlindPayloadV1::NotifyHint` decryption,
//! and fixed-bucket binary push wire framing.
//!
//! This module compiles cleanly with `default-features = false` depending exclusively on
//! `chacha20poly1305` and `zeroize` so ultra-lightweight Service Worker WASM bundles and mobile
//! native bridges share one exact decryption and validation implementation with the full runtime.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

/// Canonical CBOR schema version for `NotificationHintV1` and `BlindPayloadV1`.
pub const NOTIFICATION_HINT_SCHEMA_VERSION_V1: u64 = 1;
/// `BlindPayloadV1::NotifyHint` variant discriminant in canonical CBOR `[1, 3, h'<hint>']`.
pub const BLIND_PAYLOAD_TAG_NOTIFY_HINT: u64 = 3;

/// Hard cap for a canonical encoded `NotificationHintV1` payload (matches `MAX_BLIND_NOTIFY_HINT_BYTES`).
pub const MAX_NOTIFICATION_HINT_BYTES: usize = 1024;
/// Maximum UTF-8 byte length for `NotificationHintV1::space_title`.
pub const MAX_HINT_SPACE_TITLE_BYTES: usize = 64;
/// Maximum UTF-8 byte length for `NotificationHintV1::channel_title`.
pub const MAX_HINT_CHANNEL_TITLE_BYTES: usize = 64;
/// Maximum UTF-8 byte length for `NotificationHintV1::sender_label`.
pub const MAX_HINT_SENDER_LABEL_BYTES: usize = 64;
/// Maximum UTF-8 byte length for `NotificationHintV1::excerpt`.
pub const MAX_HINT_EXCERPT_BYTES: usize = 180;
/// Maximum ASCII byte length for `NotificationHintV1::route_ref`.
pub const MAX_HINT_ROUTE_REF_BYTES: usize = 128;

/// Push wire frame version byte.
pub const PUSH_FRAME_VERSION_V1: u8 = 0x01;
/// Push wire frame kind byte: minimal tickle without inline ciphertext.
pub const PUSH_FRAME_KIND_TICKLE: u8 = 0x00;
/// Push wire frame kind byte: stripped outer AEAD hint ciphertext.
pub const PUSH_FRAME_KIND_ENCRYPTED_HINT: u8 = 0x01;

/// Exact fixed wire bucket size for a tickle push frame (`256 B`).
pub const PUSH_BUCKET_TICKLE_BYTES: usize = 256;
/// Exact fixed wire bucket size for a compact encrypted hint push frame (`512 B`).
pub const PUSH_BUCKET_HINT_SMALL_BYTES: usize = 512;
/// Exact fixed wire bucket size for a standard encrypted hint push frame (`1536 B`).
pub const PUSH_BUCKET_HINT_LARGE_BYTES: usize = 1536;

/// Header bytes for a tickle frame: `[version(1), kind(1), mailbox_id(32), pin_id(32)]`.
pub const PUSH_TICKLE_HEADER_BYTES: usize = 66;
/// Header bytes for an encrypted hint frame:
/// `[version(1), kind(1), mailbox_id(32), pin_id(32), nonce(24), ct_len_be(2)]`.
pub const PUSH_HINT_HEADER_BYTES: usize = 92;
/// Minimum valid XChaCha20-Poly1305 ciphertext length (16-byte authentication tag).
pub const PUSH_AEAD_TAG_BYTES: usize = 16;
/// Maximum ciphertext length that fits inside the largest hint bucket (`1536 - 92 = 1444 B`).
pub const MAX_PUSH_HINT_CIPHERTEXT_BYTES: usize =
    PUSH_BUCKET_HINT_LARGE_BYTES - PUSH_HINT_HEADER_BYTES;

/// Structured validation and decryption errors for push frames and `NotificationHintV1`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HintError {
    InvalidVersion,
    InvalidKind,
    InvalidLength,
    NonZeroPadding,
    NonCanonicalCbor,
    UnexpectedType,
    Truncated,
    TrailingBytes,
    InvalidUtf8,
    LimitExceeded,
    InvalidText,
    InvalidRouteRef,
    DecryptFailed,
    UnexpectedPayloadVariant,
    InvalidKeyOrAadLength,
}

impl fmt::Display for HintError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidVersion => f.write_str("unsupported push frame or hint schema version"),
            Self::InvalidKind => f.write_str("invalid push frame or notification hint kind"),
            Self::InvalidLength => f.write_str("invalid push frame or ciphertext length"),
            Self::NonZeroPadding => f.write_str("non-zero padding bytes in push wire frame"),
            Self::NonCanonicalCbor => f.write_str("non-canonical CBOR encoding"),
            Self::UnexpectedType => f.write_str("unexpected CBOR value type"),
            Self::Truncated => f.write_str("truncated CBOR or push frame input"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes after CBOR value"),
            Self::InvalidUtf8 => f.write_str("invalid UTF-8 sequence in notification hint"),
            Self::LimitExceeded => f.write_str("notification hint exceeded size limit"),
            Self::InvalidText => f.write_str("invalid text or disallowed control character"),
            Self::InvalidRouteRef => f.write_str("unsafe or malformed local route_ref"),
            Self::DecryptFailed => f.write_str("notification hint AEAD decryption failed"),
            Self::UnexpectedPayloadVariant => {
                f.write_str("decrypted outer payload is not BlindPayloadV1::NotifyHint")
            }
            Self::InvalidKeyOrAadLength => {
                f.write_str("notification key and envelope AAD must each be 32 bytes")
            }
        }
    }
}

impl std::error::Error for HintError {}

/// Classification of an end-to-end encrypted notification hint.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum HintKind {
    DirectMessage = 0,
    GroupMessage = 1,
    Mention = 2,
    InviteOrControl = 3,
}

impl HintKind {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::DirectMessage),
            1 => Some(Self::GroupMessage),
            2 => Some(Self::Mention),
            3 => Some(Self::InviteOrControl),
            _ => None,
        }
    }

    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DirectMessage => "direct_message",
            Self::GroupMessage => "group_message",
            Self::Mention => "mention",
            Self::InviteOrControl => "invite_or_control",
        }
    }
}

/// Minimal strict RFC 8949 canonical CBOR codec byte-for-byte compatible with `protocol-core::cbor`.
mod mini_cbor {
    use super::HintError;

    #[derive(Default)]
    pub(super) struct CborEncoder {
        buf: Vec<u8>,
    }

    impl CborEncoder {
        pub(super) fn with_capacity(cap: usize) -> Self {
            Self {
                buf: Vec::with_capacity(cap),
            }
        }

        pub(super) fn into_bytes(self) -> Vec<u8> {
            self.buf
        }

        fn write_head(&mut self, major: u8, value: u64) {
            let prefix = major << 5;
            let mut tmp = [0u8; 9];
            let n = if value <= 23 {
                let low = u8::try_from(value).unwrap_or(0);
                tmp[0] = prefix | low;
                1
            } else if let Ok(v) = u8::try_from(value) {
                tmp[0] = prefix | 24;
                tmp[1] = v;
                2
            } else if let Ok(v) = u16::try_from(value) {
                tmp[0] = prefix | 25;
                tmp[1..3].copy_from_slice(&v.to_be_bytes());
                3
            } else if let Ok(v) = u32::try_from(value) {
                tmp[0] = prefix | 26;
                tmp[1..5].copy_from_slice(&v.to_be_bytes());
                5
            } else {
                tmp[0] = prefix | 27;
                tmp[1..9].copy_from_slice(&value.to_be_bytes());
                9
            };
            self.buf.extend_from_slice(&tmp[..n]);
        }

        pub(super) fn unsigned(&mut self, value: u64) {
            self.write_head(0, value);
        }

        pub(super) fn bytes(&mut self, value: &[u8]) {
            self.write_head(2, value.len() as u64);
            self.buf.extend_from_slice(value);
        }

        pub(super) fn text(&mut self, value: &str) {
            self.write_head(3, value.len() as u64);
            self.buf.extend_from_slice(value.as_bytes());
        }

        pub(super) fn array(&mut self, len: u64) {
            self.write_head(4, len);
        }

        pub(super) fn null(&mut self) {
            self.buf.push(0xf6);
        }
    }

    pub(super) struct CborDecoder<'a> {
        input: &'a [u8],
    }

    impl<'a> CborDecoder<'a> {
        pub(super) const fn new(input: &'a [u8]) -> Self {
            Self { input }
        }

        pub(super) fn finish(self) -> Result<(), HintError> {
            if self.input.is_empty() {
                Ok(())
            } else {
                Err(HintError::TrailingBytes)
            }
        }

        fn take(&mut self, len: usize) -> Result<&'a [u8], HintError> {
            let (head, tail) = self
                .input
                .split_at_checked(len)
                .ok_or(HintError::Truncated)?;
            self.input = tail;
            Ok(head)
        }

        fn byte(&mut self) -> Result<u8, HintError> {
            let slice = self.take(1)?;
            slice.first().copied().ok_or(HintError::Truncated)
        }

        fn head(&mut self, expected_major: u8) -> Result<u64, HintError> {
            let initial = self.byte()?;
            if (initial >> 5) != expected_major {
                return Err(HintError::UnexpectedType);
            }
            let ai = initial & 0x1f;
            match ai {
                0..=23 => Ok(u64::from(ai)),
                24 => {
                    let v = self.byte()?;
                    if v < 24 {
                        return Err(HintError::NonCanonicalCbor);
                    }
                    Ok(u64::from(v))
                }
                25 => {
                    let b = self.take(2)?;
                    let arr: [u8; 2] = b.try_into().map_err(|_| HintError::Truncated)?;
                    let v = u16::from_be_bytes(arr);
                    if v <= u16::from(u8::MAX) {
                        return Err(HintError::NonCanonicalCbor);
                    }
                    Ok(u64::from(v))
                }
                26 => {
                    let b = self.take(4)?;
                    let arr: [u8; 4] = b.try_into().map_err(|_| HintError::Truncated)?;
                    let v = u32::from_be_bytes(arr);
                    if v <= u32::from(u16::MAX) {
                        return Err(HintError::NonCanonicalCbor);
                    }
                    Ok(u64::from(v))
                }
                27 => {
                    let b = self.take(8)?;
                    let arr: [u8; 8] = b.try_into().map_err(|_| HintError::Truncated)?;
                    let v = u64::from_be_bytes(arr);
                    if v <= u64::from(u32::MAX) {
                        return Err(HintError::NonCanonicalCbor);
                    }
                    Ok(v)
                }
                _ => Err(HintError::NonCanonicalCbor),
            }
        }

        pub(super) fn unsigned(&mut self) -> Result<u64, HintError> {
            self.head(0)
        }

        pub(super) fn array(&mut self, expected: u64) -> Result<(), HintError> {
            let len = self.head(4)?;
            if len != expected {
                return Err(HintError::InvalidLength);
            }
            Ok(())
        }

        pub(super) fn bytes(&mut self, max_len: usize) -> Result<&'a [u8], HintError> {
            let len = usize::try_from(self.head(2)?).map_err(|_| HintError::LimitExceeded)?;
            if len > max_len {
                return Err(HintError::LimitExceeded);
            }
            self.take(len)
        }

        pub(super) fn fixed_bytes<const N: usize>(&mut self) -> Result<[u8; N], HintError> {
            let len = usize::try_from(self.head(2)?).map_err(|_| HintError::InvalidLength)?;
            if len != N {
                return Err(HintError::InvalidLength);
            }
            let slice = self.take(N)?;
            slice.try_into().map_err(|_| HintError::InvalidLength)
        }

        pub(super) fn text(&mut self, max_len: usize) -> Result<String, HintError> {
            let len = usize::try_from(self.head(3)?).map_err(|_| HintError::LimitExceeded)?;
            if len > max_len {
                return Err(HintError::LimitExceeded);
            }
            let slice = self.take(len)?;
            std::str::from_utf8(slice)
                .map(str::to_owned)
                .map_err(|_| HintError::InvalidUtf8)
        }

        pub(super) fn optional_text(
            &mut self,
            max_len: usize,
        ) -> Result<Option<String>, HintError> {
            if self.input.first().copied() == Some(0xf6) {
                let _ = self.byte()?;
                return Ok(None);
            }
            self.text(max_len).map(Some)
        }
    }
}

fn is_disallowed_bidi_control(c: char) -> bool {
    matches!(
        c as u32,
        0x061c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069
    )
}

fn is_disallowed_hint_char(c: char) -> bool {
    c.is_control() || is_disallowed_bidi_control(c)
}

fn validate_hint_text(
    text: &str,
    min_bytes: usize,
    max_bytes: usize,
    require_non_blank: bool,
) -> Result<(), HintError> {
    if text.len() < min_bytes {
        return Err(HintError::InvalidText);
    }
    if text.len() > max_bytes {
        return Err(HintError::LimitExceeded);
    }
    if text.chars().any(is_disallowed_hint_char) {
        return Err(HintError::InvalidText);
    }
    if require_non_blank && text.trim().is_empty() {
        return Err(HintError::InvalidText);
    }
    Ok(())
}

/// Strictly validates a local relative route identifier.
///
/// Rejects schemes (`http:`, `https:`, `javascript:`, `data:`, any `:`), protocol-relative `//`,
/// path traversal (`..` or `.` segments), percent escapes, backslashes, fragments, whitespace,
/// control characters, and non-ASCII bytes.
pub fn validate_route_ref(raw: &str) -> Result<(), HintError> {
    if raw.is_empty() || !raw.starts_with('/') {
        return Err(HintError::InvalidRouteRef);
    }
    if raw.len() > MAX_HINT_ROUTE_REF_BYTES {
        return Err(HintError::LimitExceeded);
    }
    if raw.starts_with("//") || raw.contains("//") || raw.contains("..") {
        return Err(HintError::InvalidRouteRef);
    }
    let mut query_marks = 0usize;
    for b in raw.bytes() {
        if !b.is_ascii() || b <= 0x20 || b == 0x7f {
            return Err(HintError::InvalidRouteRef);
        }
        if b == b'?' {
            query_marks = query_marks.saturating_add(1);
            if query_marks > 1 {
                return Err(HintError::InvalidRouteRef);
            }
        }
        let allowed = b.is_ascii_alphanumeric()
            || matches!(b, b'/' | b'-' | b'_' | b'.' | b'?' | b'=' | b'&');
        if !allowed {
            return Err(HintError::InvalidRouteRef);
        }
    }
    let (path_part, query_part) = match raw.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw, None),
    };
    if let Some(q) = query_part
        && q.is_empty()
    {
        return Err(HintError::InvalidRouteRef);
    }
    if path_part.is_empty() || path_part == "/" {
        return Err(HintError::InvalidRouteRef);
    }
    let mut non_empty_segments = 0usize;
    for seg in path_part[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(HintError::InvalidRouteRef);
        }
        non_empty_segments = non_empty_segments.saturating_add(1);
    }
    if non_empty_segments == 0 {
        return Err(HintError::InvalidRouteRef);
    }
    Ok(())
}

/// Sanitizes control/BiDi characters and safely truncates UTF-8 text to at most `max_bytes`
/// without splitting multi-byte UTF-8 code points.
pub fn clamp_utf8_hint_text(raw: &str, max_bytes: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        let mapped = match ch {
            '\n' | '\r' | '\t' => Some(' '),
            c if is_disallowed_hint_char(c) => None,
            c => Some(c),
        };
        if let Some(c) = mapped {
            if out.len().saturating_add(c.len_utf8()) > max_bytes {
                break;
            }
            out.push(c);
        }
    }
    out
}

/// Compact end-to-end encrypted notification preview payload carried inside
/// `BlindPayloadV1::NotifyHint`.
///
/// All invariants (bounded UTF-8 strings, control-char exclusion, safe local `route_ref`, and
/// `<= 1024 B` total canonical CBOR size) are enforced at construction and decode boundaries.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NotificationHintV1 {
    hint_id: [u8; 16],
    domain: [u8; 32],
    kind: HintKind,
    space_title: String,
    channel_title: Option<String>,
    sender_label: String,
    excerpt: String,
    route_ref: Option<String>,
}

impl NotificationHintV1 {
    /// Constructs a strictly validated `NotificationHintV1`, failing closed on any bound or
    /// sanitization violation.
    #[expect(
        clippy::too_many_arguments,
        reason = "constructor binds every canonical NotificationHintV1 wire field atomically"
    )]
    pub fn new(
        hint_id: [u8; 16],
        domain: [u8; 32],
        kind: HintKind,
        space_title: String,
        channel_title: Option<String>,
        sender_label: String,
        excerpt: String,
        route_ref: Option<String>,
    ) -> Result<Self, HintError> {
        validate_hint_text(&space_title, 1, MAX_HINT_SPACE_TITLE_BYTES, true)?;
        if let Some(ref ch) = channel_title {
            validate_hint_text(ch, 1, MAX_HINT_CHANNEL_TITLE_BYTES, true)?;
        }
        validate_hint_text(&sender_label, 0, MAX_HINT_SENDER_LABEL_BYTES, false)?;
        validate_hint_text(&excerpt, 0, MAX_HINT_EXCERPT_BYTES, false)?;
        if let Some(ref route) = route_ref {
            validate_route_ref(route)?;
        }
        let hint = Self {
            hint_id,
            domain,
            kind,
            space_title,
            channel_title,
            sender_label,
            excerpt,
            route_ref,
        };
        if hint.to_canonical_bytes().len() > MAX_NOTIFICATION_HINT_BYTES {
            return Err(HintError::LimitExceeded);
        }
        Ok(hint)
    }

    /// Constructs a valid `NotificationHintV1` by sanitizing control/BiDi characters and clamping
    /// all text fields to UTF-8 code-point boundaries within protocol limits.
    ///
    /// Falls back to `"Space"` if `space_title` is empty after sanitization and omits any
    /// `channel_title` that becomes empty or any `route_ref` that fails local-route validation.
    #[expect(
        clippy::too_many_arguments,
        reason = "clamped constructor binds every canonical NotificationHintV1 wire field atomically"
    )]
    pub fn new_clamped(
        hint_id: [u8; 16],
        domain: [u8; 32],
        kind: HintKind,
        space_title: &str,
        channel_title: Option<&str>,
        sender_label: &str,
        excerpt: &str,
        route_ref: Option<&str>,
    ) -> Self {
        let clamped_space = clamp_utf8_hint_text(space_title, MAX_HINT_SPACE_TITLE_BYTES);
        let space_title = if clamped_space.trim().is_empty() {
            "Space".to_owned()
        } else {
            clamped_space
        };
        let channel_title = channel_title
            .map(|c| clamp_utf8_hint_text(c, MAX_HINT_CHANNEL_TITLE_BYTES))
            .filter(|c| !c.trim().is_empty());
        let sender_label = clamp_utf8_hint_text(sender_label, MAX_HINT_SENDER_LABEL_BYTES);
        let excerpt = clamp_utf8_hint_text(excerpt, MAX_HINT_EXCERPT_BYTES);
        let route_ref = route_ref
            .filter(|r| validate_route_ref(r).is_ok())
            .map(str::to_owned);
        Self {
            hint_id,
            domain,
            kind,
            space_title,
            channel_title,
            sender_label,
            excerpt,
            route_ref,
        }
    }

    pub const fn hint_id(&self) -> &[u8; 16] {
        &self.hint_id
    }

    pub const fn domain(&self) -> &[u8; 32] {
        &self.domain
    }

    pub const fn kind(&self) -> HintKind {
        self.kind
    }

    pub fn space_title(&self) -> &str {
        &self.space_title
    }

    pub fn channel_title(&self) -> Option<&str> {
        self.channel_title.as_deref()
    }

    pub fn sender_label(&self) -> &str {
        &self.sender_label
    }

    pub fn excerpt(&self) -> &str {
        &self.excerpt
    }

    pub fn route_ref(&self) -> Option<&str> {
        self.route_ref.as_deref()
    }

    /// Encodes this hint into strict RFC 8949 canonical CBOR (`<= 1024 B`).
    pub fn to_canonical_bytes(&self) -> Vec<u8> {
        let mut enc = mini_cbor::CborEncoder::with_capacity(128);
        enc.array(9);
        enc.unsigned(NOTIFICATION_HINT_SCHEMA_VERSION_V1);
        enc.bytes(&self.hint_id);
        enc.bytes(&self.domain);
        enc.unsigned(u64::from(self.kind.as_u8()));
        enc.text(&self.space_title);
        match &self.channel_title {
            None => enc.null(),
            Some(ch) => enc.text(ch),
        }
        enc.text(&self.sender_label);
        enc.text(&self.excerpt);
        match &self.route_ref {
            None => enc.null(),
            Some(route) => enc.text(route),
        }
        enc.into_bytes()
    }

    /// Strictly decodes and validates canonical CBOR bytes into a `NotificationHintV1`.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, HintError> {
        if bytes.len() > MAX_NOTIFICATION_HINT_BYTES {
            return Err(HintError::LimitExceeded);
        }
        let mut dec = mini_cbor::CborDecoder::new(bytes);
        dec.array(9)?;
        let version = dec.unsigned()?;
        if version != NOTIFICATION_HINT_SCHEMA_VERSION_V1 {
            return Err(HintError::InvalidVersion);
        }
        let hint_id: [u8; 16] = dec.fixed_bytes()?;
        let domain: [u8; 32] = dec.fixed_bytes()?;
        let kind_raw = u8::try_from(dec.unsigned()?).map_err(|_| HintError::InvalidKind)?;
        let kind = HintKind::from_u8(kind_raw).ok_or(HintError::InvalidKind)?;
        let space_title = dec.text(MAX_HINT_SPACE_TITLE_BYTES)?;
        let channel_title = dec.optional_text(MAX_HINT_CHANNEL_TITLE_BYTES)?;
        let sender_label = dec.text(MAX_HINT_SENDER_LABEL_BYTES)?;
        let excerpt = dec.text(MAX_HINT_EXCERPT_BYTES)?;
        let route_ref = dec.optional_text(MAX_HINT_ROUTE_REF_BYTES)?;
        dec.finish()?;
        Self::new(
            hint_id,
            domain,
            kind,
            space_title,
            channel_title,
            sender_label,
            excerpt,
            route_ref,
        )
    }

    #[cfg(feature = "runtime")]
    pub const fn domain_id(&self) -> node_substrate::AccessDomainId {
        node_substrate::AccessDomainId::from_bytes(self.domain)
    }
}

/// Encodes `NotificationHintV1` inside canonical `BlindPayloadV1::NotifyHint` CBOR `[1, 3, h'...']`.
pub fn wrap_blind_notify_hint_plaintext(hint: &NotificationHintV1) -> Vec<u8> {
    let inner = hint.to_canonical_bytes();
    let mut enc = mini_cbor::CborEncoder::with_capacity(inner.len().saturating_add(8));
    enc.array(3);
    enc.unsigned(NOTIFICATION_HINT_SCHEMA_VERSION_V1);
    enc.unsigned(BLIND_PAYLOAD_TAG_NOTIFY_HINT);
    enc.bytes(&inner);
    enc.into_bytes()
}

/// Parses canonical `BlindPayloadV1::NotifyHint` plaintext (`[1, 3, h'<hint_bytes>']`), rejecting
/// any non-`NotifyHint` payload variant, non-canonical CBOR, or trailing bytes.
pub fn unwrap_blind_notify_hint_plaintext(
    plaintext: &[u8],
) -> Result<NotificationHintV1, HintError> {
    let mut dec = mini_cbor::CborDecoder::new(plaintext);
    dec.array(3)?;
    let version = dec.unsigned()?;
    if version != NOTIFICATION_HINT_SCHEMA_VERSION_V1 {
        return Err(HintError::InvalidVersion);
    }
    let tag = dec.unsigned()?;
    if tag != BLIND_PAYLOAD_TAG_NOTIFY_HINT {
        return Err(HintError::UnexpectedPayloadVariant);
    }
    let hint_bytes = dec.bytes(MAX_NOTIFICATION_HINT_BYTES)?;
    if hint_bytes.is_empty() {
        return Err(HintError::InvalidLength);
    }
    dec.finish()?;
    NotificationHintV1::from_canonical_bytes(hint_bytes)
}

/// Decrypts a stripped outer `AeadBox` (from a `PushFrameV1::EncryptedHint` frame) using the
/// narrow per-recipient `notify_aead_key` and precomputed `BlindCipherEnvelopeV1::aead_aad`,
/// returning the validated `NotificationHintV1`.
///
/// Rejects any decrypted payload variant other than `BlindPayloadV1::NotifyHint`.
pub fn decrypt_stripped_notify_hint(
    notify_aead_key: &[u8; 32],
    envelope_aad: &[u8; 32],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<NotificationHintV1, HintError> {
    if ciphertext.len() < PUSH_AEAD_TAG_BYTES || ciphertext.len() > MAX_PUSH_HINT_CIPHERTEXT_BYTES {
        return Err(HintError::InvalidLength);
    }
    let cipher = XChaCha20Poly1305::new(notify_aead_key.into());
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: envelope_aad,
                },
            )
            .map_err(|_| HintError::DecryptFailed)?,
    );
    unwrap_blind_notify_hint_plaintext(&plain)
}

/// Runtime bridge verifying self-certifying `(write_vk, read_vk) -> mailbox_id`, computing
/// `BlindCipherEnvelopeV1::aead_aad`, and decrypting a stripped hint ciphertext.
#[cfg(feature = "runtime")]
pub fn decrypt_notify_hint_with_keys(
    mailbox_id: peer_fabric::DropBucketId,
    write_vk: node_substrate::Ed25519PublicKey,
    read_vk: node_substrate::Ed25519PublicKey,
    notify_aead_key: &node_substrate::SymmetricKey,
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<NotificationHintV1, HintError> {
    if peer_fabric::derive_blind_mailbox_id(write_vk, read_vk) != mailbox_id {
        return Err(HintError::DecryptFailed);
    }
    let aad = peer_fabric::BlindCipherEnvelopeV1::aead_aad(mailbox_id, write_vk, read_vk);
    decrypt_stripped_notify_hint(notify_aead_key.expose_secret(), &aad, nonce, ciphertext)
}

/// Fixed-bucket binary push wire frame transmitted inside RFC 8291 `aes128gcm` encryption.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushFrameV1 {
    Tickle {
        mailbox_id: [u8; 32],
        pin_id: [u8; 32],
    },
    EncryptedHint {
        mailbox_id: [u8; 32],
        pin_id: [u8; 32],
        nonce: [u8; 24],
        ciphertext: Vec<u8>,
    },
}

impl PushFrameV1 {
    pub const fn mailbox_id(&self) -> &[u8; 32] {
        match self {
            Self::Tickle { mailbox_id, .. } | Self::EncryptedHint { mailbox_id, .. } => mailbox_id,
        }
    }

    pub const fn pin_id(&self) -> &[u8; 32] {
        match self {
            Self::Tickle { pin_id, .. } | Self::EncryptedHint { pin_id, .. } => pin_id,
        }
    }

    /// Packs a minimal tickle frame padded with zeros to exactly `256` bytes.
    pub fn pack_tickle(mailbox_id: [u8; 32], pin_id: [u8; 32]) -> Vec<u8> {
        let mut out = vec![0u8; PUSH_BUCKET_TICKLE_BYTES];
        out[0] = PUSH_FRAME_VERSION_V1;
        out[1] = PUSH_FRAME_KIND_TICKLE;
        out[2..34].copy_from_slice(&mailbox_id);
        out[34..66].copy_from_slice(&pin_id);
        out
    }

    /// Packs a stripped AEAD hint ciphertext into a fixed `512 B` or `1536 B` bucket, or
    /// automatically downgrades to a `256 B` tickle frame if the ciphertext does not fit or is
    /// shorter than an AEAD tag.
    pub fn pack_hint_or_downgrade(
        mailbox_id: [u8; 32],
        pin_id: [u8; 32],
        nonce: [u8; 24],
        ciphertext: &[u8],
    ) -> Vec<u8> {
        let Some(total_len) = PUSH_HINT_HEADER_BYTES.checked_add(ciphertext.len()) else {
            return Self::pack_tickle(mailbox_id, pin_id);
        };
        let Ok(ct_len_u16) = u16::try_from(ciphertext.len()) else {
            return Self::pack_tickle(mailbox_id, pin_id);
        };
        if ciphertext.len() < PUSH_AEAD_TAG_BYTES || total_len > PUSH_BUCKET_HINT_LARGE_BYTES {
            return Self::pack_tickle(mailbox_id, pin_id);
        }
        let bucket_len = if total_len <= PUSH_BUCKET_HINT_SMALL_BYTES {
            PUSH_BUCKET_HINT_SMALL_BYTES
        } else {
            PUSH_BUCKET_HINT_LARGE_BYTES
        };
        let mut out = vec![0u8; bucket_len];
        out[0] = PUSH_FRAME_VERSION_V1;
        out[1] = PUSH_FRAME_KIND_ENCRYPTED_HINT;
        out[2..34].copy_from_slice(&mailbox_id);
        out[34..66].copy_from_slice(&pin_id);
        out[66..90].copy_from_slice(&nonce);
        out[90..92].copy_from_slice(&ct_len_u16.to_be_bytes());
        out[PUSH_HINT_HEADER_BYTES..PUSH_HINT_HEADER_BYTES + ciphertext.len()]
            .copy_from_slice(ciphertext);
        out
    }

    /// Packs this frame into its fixed-size binary bucket (`256 B`, `512 B`, or `1536 B`).
    pub fn pack(&self) -> Vec<u8> {
        match self {
            Self::Tickle { mailbox_id, pin_id } => Self::pack_tickle(*mailbox_id, *pin_id),
            Self::EncryptedHint {
                mailbox_id,
                pin_id,
                nonce,
                ciphertext,
            } => Self::pack_hint_or_downgrade(*mailbox_id, *pin_id, *nonce, ciphertext),
        }
    }

    /// Unpacks and strictly validates a fixed-bucket binary push frame, enforcing exact bucket
    /// length, valid `ct_len`, and all-zero trailing padding.
    pub fn unpack(bytes: &[u8]) -> Result<Self, HintError> {
        if bytes.len() < 2 {
            return Err(HintError::Truncated);
        }
        if bytes[0] != PUSH_FRAME_VERSION_V1 {
            return Err(HintError::InvalidVersion);
        }
        match bytes[1] {
            PUSH_FRAME_KIND_TICKLE => {
                if bytes.len() != PUSH_BUCKET_TICKLE_BYTES {
                    return Err(HintError::InvalidLength);
                }
                if bytes[PUSH_TICKLE_HEADER_BYTES..].iter().any(|&b| b != 0) {
                    return Err(HintError::NonZeroPadding);
                }
                let mailbox_id: [u8; 32] = bytes[2..34]
                    .try_into()
                    .map_err(|_| HintError::InvalidLength)?;
                let pin_id: [u8; 32] = bytes[34..66]
                    .try_into()
                    .map_err(|_| HintError::InvalidLength)?;
                Ok(Self::Tickle { mailbox_id, pin_id })
            }
            PUSH_FRAME_KIND_ENCRYPTED_HINT => {
                if bytes.len() != PUSH_BUCKET_HINT_SMALL_BYTES
                    && bytes.len() != PUSH_BUCKET_HINT_LARGE_BYTES
                {
                    return Err(HintError::InvalidLength);
                }
                let mailbox_id: [u8; 32] = bytes[2..34]
                    .try_into()
                    .map_err(|_| HintError::InvalidLength)?;
                let pin_id: [u8; 32] = bytes[34..66]
                    .try_into()
                    .map_err(|_| HintError::InvalidLength)?;
                let nonce: [u8; 24] = bytes[66..90]
                    .try_into()
                    .map_err(|_| HintError::InvalidLength)?;
                let ct_len = usize::from(u16::from_be_bytes([bytes[90], bytes[91]]));
                let ct_end = PUSH_HINT_HEADER_BYTES
                    .checked_add(ct_len)
                    .ok_or(HintError::InvalidLength)?;
                if ct_len < PUSH_AEAD_TAG_BYTES || ct_end > bytes.len() {
                    return Err(HintError::InvalidLength);
                }
                if bytes[ct_end..].iter().any(|&b| b != 0) {
                    return Err(HintError::NonZeroPadding);
                }
                Ok(Self::EncryptedHint {
                    mailbox_id,
                    pin_id,
                    nonce,
                    ciphertext: bytes[PUSH_HINT_HEADER_BYTES..ct_end].to_vec(),
                })
            }
            _ => Err(HintError::InvalidKind),
        }
    }

    /// Builds a fixed-bucket push frame from a `peer-fabric` observer event, stripping outer
    /// envelope metadata and downgrading to `Tickle` whenever `allow_encrypted_hint` is `false`
    /// or the ciphertext exceeds the `1536 B` hint bucket.
    #[cfg(feature = "runtime")]
    pub fn pack_from_external_event(
        ev: &peer_fabric::ExternalBlindDropEvent,
        allow_encrypted_hint: bool,
    ) -> Vec<u8> {
        let mailbox_id = *ev.bucket.as_bytes();
        let pin_id = *ev.pin_id.as_bytes();
        if !allow_encrypted_hint {
            return Self::pack_tickle(mailbox_id, pin_id);
        }
        match &ev.envelope {
            Some(env) => Self::pack_hint_or_downgrade(
                mailbox_id,
                pin_id,
                *env.ciphertext.nonce().as_bytes(),
                env.ciphertext.ciphertext(),
            ),
            None => Self::pack_tickle(mailbox_id, pin_id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_default_features_hint_and_frame_round_trip() {
        let hint = NotificationHintV1::new(
            [1; 16],
            [2; 32],
            HintKind::DirectMessage,
            "Inbox".to_owned(),
            None,
            "Alice".to_owned(),
            "Ping".to_owned(),
            Some("/spaces/01/chat/dm".to_owned()),
        )
        .expect("valid hint");
        let plain = wrap_blind_notify_hint_plaintext(&hint);
        let key = [0x33; 32];
        let aad = [0x44; 32];
        let nonce = [0x55; 24];
        let cipher = XChaCha20Poly1305::new((&key).into());
        let ct = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad,
                },
            )
            .expect("encrypt");
        let frame = PushFrameV1::pack_hint_or_downgrade([6; 32], [7; 32], nonce, &ct);
        assert_eq!(frame.len(), PUSH_BUCKET_HINT_SMALL_BYTES);
        let PushFrameV1::EncryptedHint {
            nonce: n2,
            ciphertext: ct2,
            ..
        } = PushFrameV1::unpack(&frame).expect("unpack")
        else {
            panic!("expected EncryptedHint");
        };
        assert_eq!(
            decrypt_stripped_notify_hint(&key, &aad, &n2, &ct2),
            Ok(hint)
        );
    }
}
