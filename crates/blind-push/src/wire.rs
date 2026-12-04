//! Single-ALPN `blind-push/v1` wire protocol, strict public vs private Push Agent record types,
//! policy DTOs, and challenge-bound BLAKE3 Proof-of-Work helpers.
//!
//! Compiles on all targets (including `wasm32`, Android, and iOS) without pulling in server-only
//! elliptic-curve or HTTP dependencies by implementing exact NIST P-256 on-curve validation in
//! constant-footprint prime-field arithmetic.

use std::collections::BTreeSet;
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use node_substrate::{
    DecodeError, Decoder, Encoder, EndpointId, SchemaVersion, WireValue, domain_separated_hash,
};
use peer_fabric::{
    BlindAccessTokenPair, BlindAdmissionCredentialV1, BlindCustodianAccessPolicy,
    DelegatedMailboxWatchWire, DropBucketId, DropSubDeliveryMode, MAX_BLIND_POW_DIFFICULTY_BITS,
    ServiceChannelName,
};

use crate::rules::{
    MAX_PUSH_ENDPOINT_URL_BYTES, PushTargetRule, default_public_push_rules,
    validate_push_url_syntax,
};

/// Single-ALPN service channel identifier registered on `FabricNode`.
pub const BLIND_PUSH_SERVICE_CHANNEL: &str = "blind-push/v1";
/// Maximum wire frame size accepted on `blind-push/v1` streams (`64 KiB`).
pub const MAX_BLIND_PUSH_RPC_FRAME_BYTES: usize = 64 * 1024;

/// Token-free public Push Agent connection URI prefix.
pub const PUSH_AGENT_URI_PREFIX: &str = "push-agent://v1/";
/// Private Push Agent invitation URI prefix (may carry a `PushAgent`-scoped `BlindAccessTokenPair`).
pub const PUSH_INVITE_URI_PREFIX: &str = "push-invite://v1/";
/// Maximum accepted URI length for both public agent URIs and private invite URIs (`4 KiB`).
pub const MAX_PUSH_INVITE_URI_BYTES: usize = 4096;

pub const MAX_PUSH_AGENT_ADDRS: usize = 8;
pub const MAX_PUSH_AGENT_ADDR_BYTES: usize = 256;
pub const MAX_PUSH_AGENT_LABEL_BYTES: usize = 128;
pub const MAX_VAPID_SUBJECT_BYTES: usize = 256;
pub const MAX_PUSH_ALLOWED_RULES: usize = 64;

/// Maximum inline envelope byte cap permitted for Push Agent mailbox subscriptions (`1536 B`).
pub const MAX_PUSH_INLINE_ENVELOPE_BYTES: u32 = 1536;
/// Maximum watched mailboxes per single client registration.
pub const MAX_PUSH_WATCHES_PER_REG: usize = 512;
/// Maximum custodian endpoint hints per single client registration.
pub const MAX_PUSH_CUSTODIAN_HINTS: usize = 16;
/// Default per-client mailbox quota enforced by Push Agents.
pub const DEFAULT_MAX_MAILBOXES_PER_CLIENT: u16 = 64;
/// Default baseline PoW difficulty in `PushAgentMode::Public` (`12` leading zero bits).
pub const DEFAULT_PUBLIC_PUSH_POW_BITS: u8 = 12;

const PURPOSE_BLIND_PUSH_OP_REGISTER: &[u8] = b"spacekernel/blind-push-op-register/v1";
const PURPOSE_BLIND_PUSH_OP_UNREGISTER: &[u8] = b"spacekernel/blind-push-op-unregister/v1";
const PURPOSE_BLIND_PUSH_POW: &[u8] = b"spacekernel/blind-push-pow/v1";

/// NIST P-256 prime field modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P256_P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
/// NIST P-256 curve constant `b` (little-endian limbs).
const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// Returns the validated `ServiceChannelName` for `blind-push/v1`.
pub fn blind_push_service_channel_name() -> Result<ServiceChannelName, DecodeError> {
    ServiceChannelName::new(BLIND_PUSH_SERVICE_CHANNEL)
}

fn fp_gte(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for idx in (0..4).rev() {
        if a[idx] != b[idx] {
            return a[idx] > b[idx];
        }
    }
    true
}

fn fp_from_be_bytes(bytes: &[u8; 32]) -> Option<[u64; 4]> {
    let limbs = [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ];
    if fp_gte(&limbs, &P256_P) {
        return None;
    }
    Some(limbs)
}

fn fp_add_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(u64::from(carry));
        out[i] = s2;
        carry = c1 || c2;
    }
    (out, carry)
}

fn fp_sub_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        out[i] = d2;
        borrow = b1 || b2;
    }
    (out, borrow)
}

fn fp_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = fp_add_raw(a, b);
    if carry || fp_gte(&sum, &P256_P) {
        fp_sub_raw(sum, P256_P).0
    } else {
        sum
    }
}

fn fp_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = fp_sub_raw(a, b);
    if borrow {
        fp_add_raw(diff, P256_P).0
    } else {
        diff
    }
}

fn fp_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    let mut base = a;
    for limb in b {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                acc = fp_add(acc, base);
            }
            base = fp_add(base, base);
        }
    }
    acc
}

/// Validates that `bytes` is a canonical uncompressed NIST P-256 point (`0x04 || X || Y`)
/// strictly on curve $y^2 \equiv x^3 - 3x + b \pmod{p}$ with $0 \le x, y < p$ and $y \ne 0$.
///
/// Works identically on desktop, mobile, and `wasm32` without requiring the `p256` crate.
pub fn is_valid_p256_uncompressed_point(bytes: &[u8; 65]) -> bool {
    if bytes[0] != 0x04 {
        return false;
    }
    let Ok(x_bytes): Result<&[u8; 32], _> = bytes[1..33].try_into() else {
        return false;
    };
    let Ok(y_bytes): Result<&[u8; 32], _> = bytes[33..65].try_into() else {
        return false;
    };
    let (Some(x), Some(y)) = (fp_from_be_bytes(x_bytes), fp_from_be_bytes(y_bytes)) else {
        return false;
    };
    if y == [0u64; 4] {
        return false;
    }
    let y2 = fp_mul(y, y);
    let x2 = fp_mul(x, x);
    let x3 = fp_mul(x2, x);
    let three_x = fp_add(fp_add(x, x), x);
    let rhs = fp_add(fp_sub(x3, three_x), P256_B);
    y2 == rhs
}

fn is_valid_agent_addr(addr: &str) -> bool {
    !addr.is_empty()
        && addr.len() <= MAX_PUSH_AGENT_ADDR_BYTES
        && addr.is_ascii()
        && !addr.bytes().any(|b| b <= 0x20 || b == 0x7f)
}

fn is_valid_agent_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_PUSH_AGENT_LABEL_BYTES
        && !label.trim().is_empty()
        && !label.chars().any(char::is_control)
}

/// Validates an RFC 8292 VAPID `sub` operator contact URI (`mailto:...` or `https://...`).
pub fn is_valid_vapid_subject(subject: &str) -> bool {
    if subject.is_empty()
        || subject.len() > MAX_VAPID_SUBJECT_BYTES
        || !subject.is_ascii()
        || subject
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return false;
    }
    if let Some(addr) = subject.strip_prefix("mailto:") {
        let Some((local, domain)) = addr.split_once('@') else {
            return false;
        };
        return !local.is_empty()
            && !domain.is_empty()
            && !domain.contains('@')
            && domain.contains('.');
    }
    if let Some(rest) = subject.strip_prefix("https://") {
        return !rest.is_empty() && !rest.starts_with('/');
    }
    false
}

/// Token-free public Push Agent descriptor (type-level guarantee: carries NO bearer token).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicPushAgentRecord {
    endpoint: EndpointId,
    addrs: Vec<String>,
    vapid_public_key: [u8; 65],
    label: Option<String>,
}

impl PublicPushAgentRecord {
    pub fn new(
        endpoint: EndpointId,
        addrs: Vec<String>,
        vapid_public_key: [u8; 65],
        label: Option<String>,
    ) -> Result<Self, DecodeError> {
        if endpoint.as_bytes() == &[0u8; 32] {
            return Err(DecodeError::InvalidValue);
        }
        if !is_valid_p256_uncompressed_point(&vapid_public_key) {
            return Err(DecodeError::InvalidValue);
        }
        if addrs.len() > MAX_PUSH_AGENT_ADDRS {
            return Err(DecodeError::LimitExceeded);
        }
        let mut seen = BTreeSet::new();
        let mut normalized_addrs = Vec::with_capacity(addrs.len());
        for addr in addrs {
            if !is_valid_agent_addr(&addr) || !seen.insert(addr.clone()) {
                return Err(DecodeError::InvalidValue);
            }
            normalized_addrs.push(addr);
        }
        let normalized_label = match label {
            Some(lbl) => {
                if !is_valid_agent_label(&lbl) || lbl.trim() != lbl {
                    return Err(DecodeError::InvalidValue);
                }
                Some(lbl)
            }
            None => None,
        };
        Ok(Self {
            endpoint,
            addrs: normalized_addrs,
            vapid_public_key,
            label: normalized_label,
        })
    }

    pub const fn endpoint(&self) -> EndpointId {
        self.endpoint
    }

    pub fn addrs(&self) -> &[String] {
        &self.addrs
    }

    pub const fn vapid_public_key(&self) -> &[u8; 65] {
        &self.vapid_public_key
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }

    /// Encodes this token-free record as a canonical `push-agent://v1/<base64url>` URI.
    pub fn to_public_uri(&self) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(self.to_canonical_bytes());
        format!("{PUSH_AGENT_URI_PREFIX}{encoded}")
    }

    /// Parses a strictly token-free `push-agent://v1/...` URI, rejecting `push-invite://` URIs.
    pub fn from_public_uri(uri: &str) -> Result<Self, DecodeError> {
        let trimmed = uri.trim();
        if trimmed.len() > MAX_PUSH_INVITE_URI_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        let payload = trimmed
            .strip_prefix(PUSH_AGENT_URI_PREFIX)
            .ok_or(DecodeError::InvalidValue)?;
        if payload.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&raw)
    }
}

impl WireValue for PublicPushAgentRecord {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.endpoint.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
        encoder.bytes(&self.vapid_public_key);
        match &self.label {
            None => encoder.null(),
            Some(label) => encoder.text(label),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let endpoint = EndpointId::decode(decoder)?;
        let n_addrs = decoder.bounded_array_len_max(MAX_PUSH_AGENT_ADDRS)?;
        let mut addrs = Vec::with_capacity(n_addrs);
        for _ in 0..n_addrs {
            addrs.push(decoder.text(MAX_PUSH_AGENT_ADDR_BYTES)?);
        }
        let vapid_public_key: [u8; 65] = decoder.fixed_bytes()?;
        let label = decoder.optional_text(MAX_PUSH_AGENT_LABEL_BYTES)?;
        Self::new(endpoint, addrs, vapid_public_key, label)
    }
}

/// Private Push Agent invitation carrying a [`PublicPushAgentRecord`] and an optional
/// `PushAgent`-scoped [`BlindAccessTokenPair`].
#[derive(Clone, Eq, PartialEq)]
pub struct PrivatePushAgentInvite {
    pub agent: PublicPushAgentRecord,
    pub token: Option<BlindAccessTokenPair>,
}

impl fmt::Debug for PrivatePushAgentInvite {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivatePushAgentInvite")
            .field("agent", &self.agent)
            .field("has_token", &self.token.is_some())
            .finish()
    }
}

impl PrivatePushAgentInvite {
    pub fn to_invite_uri(&self) -> String {
        let encoded = URL_SAFE_NO_PAD.encode(self.to_canonical_bytes());
        format!("{PUSH_INVITE_URI_PREFIX}{encoded}")
    }

    pub fn from_invite_uri(uri: &str) -> Result<Self, DecodeError> {
        let trimmed = uri.trim();
        if trimmed.len() > MAX_PUSH_INVITE_URI_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        let payload = trimmed
            .strip_prefix(PUSH_INVITE_URI_PREFIX)
            .ok_or(DecodeError::InvalidValue)?;
        if payload.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        let raw = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&raw)
    }
}

impl WireValue for PrivatePushAgentInvite {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.agent.encode(encoder);
        encoder.option(self.token.as_ref());
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let agent = PublicPushAgentRecord::decode(decoder)?;
        let token = decoder.option::<BlindAccessTokenPair>()?;
        Ok(Self { agent, token })
    }
}

/// Operating mode of a Blind Push Agent component.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u8)]
pub enum PushAgentMode {
    #[default]
    Off = 0,
    Private = 1,
    Public = 2,
}

impl WireValue for PushAgentMode {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Off),
            1 => Ok(Self::Private),
            2 => Ok(Self::Public),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Runtime policy controlling a Blind Push Agent's admission, target rules, and preview behavior.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushAgentPolicy {
    pub mode: PushAgentMode,
    pub allowed_rules: Vec<PushTargetRule>,
    pub max_mailboxes_per_client: u16,
    pub allow_preview_forwarding: bool,
    pub allow_private_lan_targets: bool,
    pub vapid_subject: String,
    pub public_base_pow_bits: u8,
    pub private_pow_bits: u8,
}

impl Default for PushAgentPolicy {
    fn default() -> Self {
        Self::off()
    }
}

impl PushAgentPolicy {
    pub fn off() -> Self {
        Self {
            mode: PushAgentMode::Off,
            allowed_rules: default_public_push_rules(),
            max_mailboxes_per_client: DEFAULT_MAX_MAILBOXES_PER_CLIENT,
            allow_preview_forwarding: true,
            allow_private_lan_targets: false,
            vapid_subject: "mailto:push-operator@example.invalid".to_owned(),
            public_base_pow_bits: DEFAULT_PUBLIC_PUSH_POW_BITS,
            private_pow_bits: 0,
        }
    }

    pub fn private_default(vapid_subject: impl Into<String>) -> Self {
        Self {
            mode: PushAgentMode::Private,
            allowed_rules: default_public_push_rules(),
            max_mailboxes_per_client: DEFAULT_MAX_MAILBOXES_PER_CLIENT,
            allow_preview_forwarding: true,
            allow_private_lan_targets: false,
            vapid_subject: vapid_subject.into(),
            public_base_pow_bits: DEFAULT_PUBLIC_PUSH_POW_BITS,
            private_pow_bits: 0,
        }
    }

    pub fn public_default(vapid_subject: impl Into<String>) -> Self {
        Self {
            mode: PushAgentMode::Public,
            allowed_rules: default_public_push_rules(),
            max_mailboxes_per_client: DEFAULT_MAX_MAILBOXES_PER_CLIENT,
            allow_preview_forwarding: true,
            allow_private_lan_targets: false,
            vapid_subject: vapid_subject.into(),
            public_base_pow_bits: DEFAULT_PUBLIC_PUSH_POW_BITS,
            private_pow_bits: 0,
        }
    }

    /// Returns whether private/LAN push targets are permitted.
    /// Always forced `false` in `PushAgentMode::Public` and `PushAgentMode::Off`.
    pub const fn effective_allow_private_lan_targets(&self) -> bool {
        matches!(self.mode, PushAgentMode::Private) && self.allow_private_lan_targets
    }

    /// Maps the agent's mode to `peer-fabric`'s independent admission policy.
    pub const fn access_policy(&self) -> BlindCustodianAccessPolicy {
        match self.mode {
            PushAgentMode::Public => BlindCustodianAccessPolicy::Public,
            PushAgentMode::Private | PushAgentMode::Off => {
                BlindCustodianAccessPolicy::WhitelistOnly
            }
        }
    }

    pub fn effective_max_mailboxes_per_client(&self) -> u16 {
        let cap = u16::try_from(MAX_PUSH_WATCHES_PER_REG).unwrap_or(512);
        self.max_mailboxes_per_client.clamp(1, cap)
    }

    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.allowed_rules.len() > MAX_PUSH_ALLOWED_RULES {
            return Err(DecodeError::LimitExceeded);
        }
        if self.public_base_pow_bits > MAX_BLIND_POW_DIFFICULTY_BITS
            || self.private_pow_bits > MAX_BLIND_POW_DIFFICULTY_BITS
        {
            return Err(DecodeError::InvalidValue);
        }
        if self.mode != PushAgentMode::Off && !is_valid_vapid_subject(&self.vapid_subject) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

/// 1-RTT server challenge sent first on every `blind-push/v1` RPC stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlindPushChallengeV1 {
    pub nonce: [u8; 32],
    pub required_pow_bits: u8,
}

impl WireValue for BlindPushChallengeV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        encoder.bytes(&self.nonce);
        encoder.unsigned(u64::from(self.required_pow_bits));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let nonce: [u8; 32] = decoder.fixed_bytes()?;
        let bits = u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if bits > MAX_BLIND_POW_DIFFICULTY_BITS {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            nonce,
            required_pow_bits: bits,
        })
    }
}

/// Client Web Push / UnifiedPush subscription target registered with a Push Agent.
#[derive(Clone, Eq, PartialEq)]
pub struct PushDeliveryTargetV1 {
    pub endpoint: String,
    pub p256dh: [u8; 65],
    pub auth: [u8; 16],
    pub use_vapid: bool,
}

impl fmt::Debug for PushDeliveryTargetV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushDeliveryTargetV1")
            .field("endpoint_len", &self.endpoint.len())
            .field("use_vapid", &self.use_vapid)
            .field("auth", &"[REDACTED]")
            .finish()
    }
}

impl PushDeliveryTargetV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if self.endpoint.len() > MAX_PUSH_ENDPOINT_URL_BYTES {
            return Err(DecodeError::LimitExceeded);
        }
        let _ = validate_push_url_syntax(&self.endpoint).map_err(|_| DecodeError::InvalidValue)?;
        if !is_valid_p256_uncompressed_point(&self.p256dh) {
            return Err(DecodeError::InvalidValue);
        }
        if self.auth == [0u8; 16] {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for PushDeliveryTargetV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        encoder.text(&self.endpoint);
        encoder.bytes(&self.p256dh);
        encoder.bytes(&self.auth);
        encoder.boolean(self.use_vapid);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let endpoint = decoder.text(MAX_PUSH_ENDPOINT_URL_BYTES)?;
        let p256dh: [u8; 65] = decoder.fixed_bytes()?;
        let auth: [u8; 16] = decoder.fixed_bytes()?;
        let use_vapid = decoder.boolean()?;
        let target = Self {
            endpoint,
            p256dh,
            auth,
            use_vapid,
        };
        target.validate()?;
        Ok(target)
    }
}

/// Validates whether a [`DropSubDeliveryMode`] is permitted for Push Agent subscriptions
/// (`NotifyOnly` or `InlineUpTo(1..=1536)`; NEVER `Full`).
pub const fn is_valid_push_delivery_mode(mode: DropSubDeliveryMode) -> bool {
    match mode {
        DropSubDeliveryMode::NotifyOnly => true,
        DropSubDeliveryMode::InlineUpTo(n) => n > 0 && n <= MAX_PUSH_INLINE_ENVELOPE_BYTES,
        DropSubDeliveryMode::Full => false,
    }
}

/// One delegated blind mailbox watch with its requested push delivery mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PushMailboxWatchV1 {
    pub watch: DelegatedMailboxWatchWire,
    pub delivery_mode: DropSubDeliveryMode,
}

impl PushMailboxWatchV1 {
    pub fn validate(&self) -> Result<(), DecodeError> {
        if !self.watch.verify_self_certifying() {
            return Err(DecodeError::InvalidValue);
        }
        if !is_valid_push_delivery_mode(self.delivery_mode) {
            return Err(DecodeError::InvalidValue);
        }
        Ok(())
    }
}

impl WireValue for PushMailboxWatchV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.watch.encode(encoder);
        self.delivery_mode.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let watch = DelegatedMailboxWatchWire::decode(decoder)?;
        let delivery_mode = DropSubDeliveryMode::decode(decoder)?;
        let item = Self {
            watch,
            delivery_mode,
        };
        item.validate()?;
        Ok(item)
    }
}

/// Client -> Push Agent RPC request on `blind-push/v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindPushRpcReq {
    QueryCaps,
    Register {
        client_reg_id: [u8; 16],
        revision: u64,
        target: PushDeliveryTargetV1,
        preview_enabled: bool,
        watches: Vec<PushMailboxWatchV1>,
        custodian_hints: Vec<EndpointId>,
        credential: BlindAdmissionCredentialV1,
        pow_nonce: u64,
    },
    Unregister {
        client_reg_id: [u8; 16],
        revision: u64,
        credential: BlindAdmissionCredentialV1,
    },
}

impl WireValue for BlindPushRpcReq {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::QueryCaps => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
            }
            Self::Register {
                client_reg_id,
                revision,
                target,
                preview_enabled,
                watches,
                custodian_hints,
                credential,
                pow_nonce,
            } => {
                encoder.array(10);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.bytes(client_reg_id);
                encoder.unsigned(*revision);
                target.encode(encoder);
                encoder.boolean(*preview_enabled);
                encoder.array(watches.len() as u64);
                for w in watches {
                    w.encode(encoder);
                }
                encoder.array(custodian_hints.len() as u64);
                for ep in custodian_hints {
                    ep.encode(encoder);
                }
                credential.encode(encoder);
                encoder.unsigned(*pow_nonce);
            }
            Self::Unregister {
                client_reg_id,
                revision,
                credential,
            } => {
                encoder.array(5);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
                encoder.bytes(client_reg_id);
                encoder.unsigned(*revision);
                credential.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(10)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 2) => Ok(Self::QueryCaps),
            (1, 10) => {
                let client_reg_id: [u8; 16] = decoder.fixed_bytes()?;
                let revision = decoder.unsigned()?;
                if revision == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let target = PushDeliveryTargetV1::decode(decoder)?;
                let preview_enabled = decoder.boolean()?;
                let n_watches = decoder.bounded_array_len_max(MAX_PUSH_WATCHES_PER_REG)?;
                let mut watches = Vec::with_capacity(n_watches);
                let mut seen_buckets = BTreeSet::new();
                for _ in 0..n_watches {
                    let w = PushMailboxWatchV1::decode(decoder)?;
                    if !seen_buckets.insert(w.watch.mailbox_id()) {
                        return Err(DecodeError::InvalidValue);
                    }
                    watches.push(w);
                }
                let n_hints = decoder.bounded_array_len_max(MAX_PUSH_CUSTODIAN_HINTS)?;
                let mut custodian_hints = Vec::with_capacity(n_hints);
                let mut seen_hints = BTreeSet::new();
                for _ in 0..n_hints {
                    let ep = EndpointId::decode(decoder)?;
                    if ep.as_bytes() == &[0u8; 32] || !seen_hints.insert(ep) {
                        return Err(DecodeError::InvalidValue);
                    }
                    custodian_hints.push(ep);
                }
                let credential = BlindAdmissionCredentialV1::decode(decoder)?;
                let pow_nonce = decoder.unsigned()?;
                Ok(Self::Register {
                    client_reg_id,
                    revision,
                    target,
                    preview_enabled,
                    watches,
                    custodian_hints,
                    credential,
                    pow_nonce,
                })
            }
            (2, 5) => {
                let client_reg_id: [u8; 16] = decoder.fixed_bytes()?;
                let revision = decoder.unsigned()?;
                if revision == 0 {
                    return Err(DecodeError::InvalidValue);
                }
                let credential = BlindAdmissionCredentialV1::decode(decoder)?;
                Ok(Self::Unregister {
                    client_reg_id,
                    revision,
                    credential,
                })
            }
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Structured rejection codes returned by `BlindPushRpcResp::Rejected`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PushRejectReason {
    Unauthorized = 0,
    InvalidPow = 1,
    TargetDisallowed = 2,
    QuotaExceeded = 3,
    StaleRevision = 4,
    InvalidRequest = 5,
    Disabled = 6,
}

impl WireValue for PushRejectReason {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.unsigned(u64::from(*self as u8));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Unauthorized),
            1 => Ok(Self::InvalidPow),
            2 => Ok(Self::TargetDisallowed),
            3 => Ok(Self::QuotaExceeded),
            4 => Ok(Self::StaleRevision),
            5 => Ok(Self::InvalidRequest),
            6 => Ok(Self::Disabled),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Push Agent -> Client RPC response on `blind-push/v1`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BlindPushRpcResp {
    Caps {
        mode: PushAgentMode,
        vapid_public_key: [u8; 65],
        max_mailboxes_per_client: u16,
        allows_preview: bool,
    },
    Registered {
        vapid_public_key: [u8; 65],
        lease_expires_at_wall_ms: u64,
        accepted_mailbox_ids: Vec<DropBucketId>,
        truncated_count: u32,
    },
    Unregistered,
    Rejected {
        reason: PushRejectReason,
    },
}

impl WireValue for BlindPushRpcResp {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Caps {
                mode,
                vapid_public_key,
                max_mailboxes_per_client,
                allows_preview,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(0);
                mode.encode(encoder);
                encoder.bytes(vapid_public_key);
                encoder.unsigned(u64::from(*max_mailboxes_per_client));
                encoder.boolean(*allows_preview);
            }
            Self::Registered {
                vapid_public_key,
                lease_expires_at_wall_ms,
                accepted_mailbox_ids,
                truncated_count,
            } => {
                encoder.array(6);
                SchemaVersion.encode(encoder);
                encoder.unsigned(1);
                encoder.bytes(vapid_public_key);
                encoder.unsigned(*lease_expires_at_wall_ms);
                encoder.array(accepted_mailbox_ids.len() as u64);
                for id in accepted_mailbox_ids {
                    id.encode(encoder);
                }
                encoder.unsigned(u64::from(*truncated_count));
            }
            Self::Unregistered => {
                encoder.array(2);
                SchemaVersion.encode(encoder);
                encoder.unsigned(2);
            }
            Self::Rejected { reason } => {
                encoder.array(3);
                SchemaVersion.encode(encoder);
                encoder.unsigned(3);
                reason.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let len = decoder.bounded_array_len_max(6)?;
        SchemaVersion::decode(decoder)?;
        let tag = decoder.unsigned()?;
        match (tag, len) {
            (0, 6) => {
                let mode = PushAgentMode::decode(decoder)?;
                let vapid_public_key: [u8; 65] = decoder.fixed_bytes()?;
                if !is_valid_p256_uncompressed_point(&vapid_public_key) {
                    return Err(DecodeError::InvalidValue);
                }
                let max_mailboxes_per_client =
                    u16::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                let allows_preview = decoder.boolean()?;
                Ok(Self::Caps {
                    mode,
                    vapid_public_key,
                    max_mailboxes_per_client,
                    allows_preview,
                })
            }
            (1, 6) => {
                let vapid_public_key: [u8; 65] = decoder.fixed_bytes()?;
                if !is_valid_p256_uncompressed_point(&vapid_public_key) {
                    return Err(DecodeError::InvalidValue);
                }
                let lease_expires_at_wall_ms = decoder.unsigned()?;
                let n_ids = decoder.bounded_array_len_max(MAX_PUSH_WATCHES_PER_REG)?;
                let mut accepted_mailbox_ids = Vec::with_capacity(n_ids);
                for _ in 0..n_ids {
                    accepted_mailbox_ids.push(DropBucketId::decode(decoder)?);
                }
                let truncated_count =
                    u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
                Ok(Self::Registered {
                    vapid_public_key,
                    lease_expires_at_wall_ms,
                    accepted_mailbox_ids,
                    truncated_count,
                })
            }
            (2, 2) => Ok(Self::Unregistered),
            (3, 3) => Ok(Self::Rejected {
                reason: PushRejectReason::decode(decoder)?,
            }),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

/// Deterministic domain-separated BLAKE3 digest over a `Register` request's semantic fields.
pub fn push_register_op_digest(
    client_reg_id: [u8; 16],
    revision: u64,
    target: &PushDeliveryTargetV1,
    preview_enabled: bool,
    watches: &[PushMailboxWatchV1],
    custodian_hints: &[EndpointId],
) -> [u8; 32] {
    let mut enc = Encoder::with_capacity(256);
    enc.array(7);
    SchemaVersion.encode(&mut enc);
    enc.bytes(&client_reg_id);
    enc.unsigned(revision);
    target.encode(&mut enc);
    enc.boolean(preview_enabled);
    enc.array(watches.len() as u64);
    for w in watches {
        w.encode(&mut enc);
    }
    enc.array(custodian_hints.len() as u64);
    for ep in custodian_hints {
        ep.encode(&mut enc);
    }
    let raw = enc.into_bytes();
    domain_separated_hash(PURPOSE_BLIND_PUSH_OP_REGISTER, &[&raw])
}

/// Deterministic domain-separated BLAKE3 digest over an `Unregister` request's semantic fields.
pub fn push_unregister_op_digest(client_reg_id: [u8; 16], revision: u64) -> [u8; 32] {
    let mut enc = Encoder::with_capacity(32);
    enc.array(3);
    SchemaVersion.encode(&mut enc);
    enc.bytes(&client_reg_id);
    enc.unsigned(revision);
    let raw = enc.into_bytes();
    domain_separated_hash(PURPOSE_BLIND_PUSH_OP_UNREGISTER, &[&raw])
}

/// Computes the challenge-, endpoint-, caller-, revision-, and digest-bound BLAKE3 PoW hash.
pub fn compute_push_pow_hash(
    agent_endpoint: EndpointId,
    caller_endpoint: EndpointId,
    challenge_nonce: [u8; 32],
    revision: u64,
    op_digest: [u8; 32],
    pow_nonce: u64,
) -> [u8; 32] {
    let rev_be = revision.to_be_bytes();
    let pow_be = pow_nonce.to_be_bytes();
    domain_separated_hash(
        PURPOSE_BLIND_PUSH_POW,
        &[
            agent_endpoint.as_bytes(),
            caller_endpoint.as_bytes(),
            &challenge_nonce,
            &rev_be,
            &op_digest,
            &pow_be,
        ],
    )
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for &byte in hash {
        if byte == 0 {
            total += 8;
        } else {
            total += byte.leading_zeros();
            break;
        }
    }
    total
}

/// Verifies that `pow_nonce` satisfies at least `min_bits` leading zero bits for the bound push op.
pub fn verify_push_pow(
    agent_endpoint: EndpointId,
    caller_endpoint: EndpointId,
    challenge_nonce: [u8; 32],
    revision: u64,
    op_digest: [u8; 32],
    pow_nonce: u64,
    min_bits: u8,
) -> bool {
    if min_bits == 0 {
        return true;
    }
    let hash = compute_push_pow_hash(
        agent_endpoint,
        caller_endpoint,
        challenge_nonce,
        revision,
        op_digest,
        pow_nonce,
    );
    leading_zero_bits(&hash) >= u32::from(min_bits)
}

/// Solves a deterministic BLAKE3 PoW nonce satisfying at least `min_bits` leading zero bits.
pub fn solve_push_pow(
    agent_endpoint: EndpointId,
    caller_endpoint: EndpointId,
    challenge_nonce: [u8; 32],
    revision: u64,
    op_digest: [u8; 32],
    min_bits: u8,
) -> u64 {
    if min_bits == 0 {
        return 0;
    }
    let clamped = min_bits.min(MAX_BLIND_POW_DIFFICULTY_BITS);
    let mut nonce = 0u64;
    loop {
        if verify_push_pow(
            agent_endpoint,
            caller_endpoint,
            challenge_nonce,
            revision,
            op_digest,
            nonce,
            clamped,
        ) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}
