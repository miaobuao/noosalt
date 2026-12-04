//! RFC 8292 (VAPID ES256 JWT) and RFC 8291 (`aes128gcm` / RFC 8188) Web Push cryptography
//! (desktop/CLI only).

use std::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Key, Nonce};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use node_substrate::EnvPort;
use p256::ecdsa::signature::{Signer, Verifier};
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::wire::is_valid_vapid_subject;

/// RFC 8291 / RFC 8188 record size (`4096 B`).
pub const RFC8291_RECORD_SIZE: u32 = 4096;
/// RFC 8291 `aes128gcm` content-coding header bytes: `salt(16) + rs(4) + idlen(1) + keyid(65)`.
pub const RFC8291_HEADER_BYTES: usize = 86;
/// Maximum plaintext bytes fitting in a single `rs = 4096` RFC 8291 record (`4096 - 86 - 1 - 16`).
pub const MAX_RFC8291_PLAINTEXT_BYTES: usize = 3993;
/// Default VAPID JWT lifetime (`12h`).
pub const DEFAULT_VAPID_JWT_TTL_SECS: u64 = 12 * 60 * 60;
/// Maximum permitted VAPID JWT lifetime per RFC 8292 (`24h`).
pub const MAX_VAPID_JWT_TTL_SECS: u64 = 24 * 60 * 60;

const VAPID_KDF_INFO: &[u8] = b"spacekernel/blind-push-vapid-p256/v1";
const EPHEMERAL_KDF_INFO: &[u8] = b"spacekernel/blind-push-ephemeral-p256/v1";

/// Errors raised during VAPID JWT signing/verification or RFC 8291 encryption/decryption.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WebPushCryptoError {
    InvalidSeed,
    InvalidPublicKey,
    InvalidAuthSecret,
    InvalidClaims,
    PayloadTooLarge,
    KeyDerivationFailed,
    EncryptFailed,
    DecryptFailed,
    InvalidCiphertextFormat,
    InvalidSignature,
}

impl fmt::Display for WebPushCryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSeed => f.write_str("failed to derive P-256 scalar from seed"),
            Self::InvalidPublicKey => f.write_str("invalid uncompressed NIST P-256 public key"),
            Self::InvalidAuthSecret => f.write_str("invalid Web Push auth secret"),
            Self::InvalidClaims => f.write_str("invalid VAPID audience or subject claim"),
            Self::PayloadTooLarge => f.write_str("Web Push plaintext exceeds RFC 8291 limit"),
            Self::KeyDerivationFailed => f.write_str("HKDF key derivation failed"),
            Self::EncryptFailed => f.write_str("RFC 8291 AES-128-GCM encryption failed"),
            Self::DecryptFailed => f.write_str("RFC 8291 AES-128-GCM decryption failed"),
            Self::InvalidCiphertextFormat => f.write_str("malformed RFC 8291 aes128gcm frame"),
            Self::InvalidSignature => f.write_str("invalid RFC 8292 ES256 VAPID signature"),
        }
    }
}

impl std::error::Error for WebPushCryptoError {}

/// Derives a valid non-zero NIST P-256 [`SecretKey`] deterministically from a 32-byte seed using
/// HKDF-SHA256 rejection sampling.
pub fn derive_p256_secret_from_seed(
    seed: &[u8; 32],
    info_prefix: &[u8],
) -> Result<SecretKey, WebPushCryptoError> {
    let hk = Hkdf::<Sha256>::new(None, seed);
    let mut candidate = Zeroizing::new([0u8; 32]);
    let mut info = Vec::with_capacity(info_prefix.len().saturating_add(1));
    info.extend_from_slice(info_prefix);
    info.push(0);
    for counter in 0u8..=u8::MAX {
        if let Some(last) = info.last_mut() {
            *last = counter;
        }
        hk.expand(&info, &mut *candidate)
            .map_err(|_| WebPushCryptoError::KeyDerivationFailed)?;
        if let Ok(sk) = SecretKey::from_slice(&*candidate) {
            return Ok(sk);
        }
    }
    Err(WebPushCryptoError::InvalidSeed)
}

/// Extracts the canonical 65-byte uncompressed SEC1 point (`0x04 || X || Y`) from a P-256 key.
pub fn p256_public_key_uncompressed(pk: &PublicKey) -> Result<[u8; 65], WebPushCryptoError> {
    let encoded = pk.to_encoded_point(false);
    let raw = encoded.as_bytes();
    if raw.len() != 65 || raw[0] != 0x04 {
        return Err(WebPushCryptoError::InvalidPublicKey);
    }
    raw.try_into()
        .map_err(|_| WebPushCryptoError::InvalidPublicKey)
}

/// NIST P-256 VAPID signing keypair derived deterministically from a sealed 32-byte seed.
///
/// The underlying `p256::ecdsa::SigningKey` zeroizes its secret scalar on drop.
pub struct VapidKeyPair {
    signing_key: SigningKey,
    public_key_bytes: [u8; 65],
}

impl fmt::Debug for VapidKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VapidKeyPair")
            .field("public_key_b64url", &self.public_key_b64url())
            .finish()
    }
}

impl VapidKeyPair {
    /// Derives a deterministic VAPID P-256 keypair from a sealed 32-byte service seed.
    pub fn from_sealed_seed(seed: &[u8; 32]) -> Result<Self, WebPushCryptoError> {
        let secret = derive_p256_secret_from_seed(seed, VAPID_KDF_INFO)?;
        let public_key_bytes = p256_public_key_uncompressed(&secret.public_key())?;
        let signing_key = SigningKey::from(&secret);
        Ok(Self {
            signing_key,
            public_key_bytes,
        })
    }

    pub const fn public_key_bytes(&self) -> &[u8; 65] {
        &self.public_key_bytes
    }

    /// Returns the base64url (no-padding) encoding of the 65-byte uncompressed VAPID public key.
    pub fn public_key_b64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.public_key_bytes)
    }

    /// Signs a compact ES256 (raw 64-byte `r || s`) RFC 8292 VAPID `Authorization` header:
    /// `vapid t=<header>.<claims>.<sig>, k=<base64url_pub>`.
    pub fn build_authorization_header(
        &self,
        audience: &str,
        subject: &str,
        now_wall_secs: u64,
        ttl_secs: u64,
    ) -> Result<String, WebPushCryptoError> {
        if !is_valid_vapid_audience(audience) || !is_valid_vapid_subject(subject) {
            return Err(WebPushCryptoError::InvalidClaims);
        }
        let clamped_ttl = ttl_secs.clamp(1, MAX_VAPID_JWT_TTL_SECS);
        let exp = now_wall_secs.saturating_add(clamped_ttl);

        let header_json = r#"{"typ":"JWT","alg":"ES256"}"#;
        let claims_json = format!(r#"{{"aud":"{audience}","exp":{exp},"sub":"{subject}"}}"#);
        let header_b64 = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
        let claims_b64 = URL_SAFE_NO_PAD.encode(claims_json.as_bytes());
        let signing_input = format!("{header_b64}.{claims_b64}");

        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        let raw_rs = signature.to_bytes();
        let sig_b64 = URL_SAFE_NO_PAD.encode(raw_rs.as_slice());

        Ok(format!(
            "vapid t={signing_input}.{sig_b64}, k={}",
            self.public_key_b64url()
        ))
    }
}

fn is_valid_vapid_audience(aud: &str) -> bool {
    if aud.is_empty()
        || aud.len() > 300
        || !aud.is_ascii()
        || !aud.starts_with("https://")
        || aud
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\\')
        || aud["https://".len()..].contains('/')
    {
        return false;
    }
    let Ok(parsed) = url::Url::parse(aud) else {
        return false;
    };
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || parsed.path() != "/"
    {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    if host.is_empty() {
        return false;
    }
    let expected_origin = match parsed.port() {
        Some(p) if p != 443 => format!("https://{host}:{p}"),
        _ => format!("https://{host}"),
    };
    aud == expected_origin
}

/// Verifies an RFC 8292 `Authorization: vapid t=..., k=...` header against an expected 65-byte
/// uncompressed P-256 public key, returning `(claims_json, raw_sig_64)` on success.
pub fn verify_vapid_authorization_header(
    header_value: &str,
    expected_public_key: &[u8; 65],
) -> Result<(String, [u8; 64]), WebPushCryptoError> {
    let rest = header_value
        .strip_prefix("vapid ")
        .ok_or(WebPushCryptoError::InvalidSignature)?;
    let (t_part, k_part) = rest
        .split_once(", ")
        .ok_or(WebPushCryptoError::InvalidSignature)?;
    let jwt = t_part
        .strip_prefix("t=")
        .ok_or(WebPushCryptoError::InvalidSignature)?;
    let k_b64 = k_part
        .strip_prefix("k=")
        .ok_or(WebPushCryptoError::InvalidSignature)?;

    let decoded_k = URL_SAFE_NO_PAD
        .decode(k_b64)
        .map_err(|_| WebPushCryptoError::InvalidPublicKey)?;
    if decoded_k.as_slice() != expected_public_key.as_slice() {
        return Err(WebPushCryptoError::InvalidPublicKey);
    }

    let mut parts = jwt.split('.');
    let header_b64 = parts.next().ok_or(WebPushCryptoError::InvalidSignature)?;
    let claims_b64 = parts.next().ok_or(WebPushCryptoError::InvalidSignature)?;
    let sig_b64 = parts.next().ok_or(WebPushCryptoError::InvalidSignature)?;
    if parts.next().is_some() {
        return Err(WebPushCryptoError::InvalidSignature);
    }

    let header_raw = URL_SAFE_NO_PAD
        .decode(header_b64)
        .map_err(|_| WebPushCryptoError::InvalidSignature)?;
    if header_raw.as_slice() != br#"{"typ":"JWT","alg":"ES256"}"# {
        return Err(WebPushCryptoError::InvalidSignature);
    }

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(sig_b64)
        .map_err(|_| WebPushCryptoError::InvalidSignature)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| WebPushCryptoError::InvalidSignature)?;
    let sig = Signature::from_slice(&sig_arr).map_err(|_| WebPushCryptoError::InvalidSignature)?;
    let vk = VerifyingKey::from_sec1_bytes(expected_public_key)
        .map_err(|_| WebPushCryptoError::InvalidPublicKey)?;

    let signing_input = format!("{header_b64}.{claims_b64}");
    vk.verify(signing_input.as_bytes(), &sig)
        .map_err(|_| WebPushCryptoError::InvalidSignature)?;

    let claims_raw = URL_SAFE_NO_PAD
        .decode(claims_b64)
        .map_err(|_| WebPushCryptoError::InvalidClaims)?;
    let claims = String::from_utf8(claims_raw).map_err(|_| WebPushCryptoError::InvalidClaims)?;
    Ok((claims, sig_arr))
}

type CekAndNonce = (Zeroizing<[u8; 16]>, Zeroizing<[u8; 12]>);

fn derive_rfc8291_cek_and_nonce(
    ecdh_shared_32: &[u8],
    auth_secret_16: &[u8; 16],
    ua_public_65: &[u8; 65],
    as_public_65: &[u8; 65],
    salt_16: &[u8; 16],
) -> Result<CekAndNonce, WebPushCryptoError> {
    // PRK_key = HKDF-Extract(salt = auth_secret, IKM = ecdh_secret)
    let prk_key = Hkdf::<Sha256>::new(Some(auth_secret_16), ecdh_shared_32);
    // key_info = "WebPush: info\0" || ua_public(65) || as_public(65)
    let mut key_info = [0u8; 14 + 65 + 65];
    key_info[..14].copy_from_slice(b"WebPush: info\0");
    key_info[14..79].copy_from_slice(ua_public_65);
    key_info[79..144].copy_from_slice(as_public_65);

    let mut ikm = Zeroizing::new([0u8; 32]);
    prk_key
        .expand(&key_info, &mut *ikm)
        .map_err(|_| WebPushCryptoError::KeyDerivationFailed)?;

    // PRK = HKDF-Extract(salt = salt, IKM = IKM)
    let prk = Hkdf::<Sha256>::new(Some(salt_16), &*ikm);
    let mut cek = Zeroizing::new([0u8; 16]);
    prk.expand(b"Content-Encoding: aes128gcm\0", &mut *cek)
        .map_err(|_| WebPushCryptoError::KeyDerivationFailed)?;
    let mut nonce = Zeroizing::new([0u8; 12]);
    prk.expand(b"Content-Encoding: nonce\0", &mut *nonce)
        .map_err(|_| WebPushCryptoError::KeyDerivationFailed)?;
    Ok((cek, nonce))
}

/// Encrypts `plaintext` using RFC 8291 (`aes128gcm`, single record `rs = 4096`) with an explicit
/// ephemeral application-server P-256 secret key and 16-byte salt (enabling deterministic KATs).
pub fn encrypt_webpush_aes128gcm_with_ephemeral(
    ua_public_65: &[u8; 65],
    auth_secret_16: &[u8; 16],
    plaintext: &[u8],
    as_secret: &SecretKey,
    salt_16: [u8; 16],
) -> Result<Vec<u8>, WebPushCryptoError> {
    if plaintext.len() > MAX_RFC8291_PLAINTEXT_BYTES {
        return Err(WebPushCryptoError::PayloadTooLarge);
    }
    if ua_public_65[0] != 0x04 {
        return Err(WebPushCryptoError::InvalidPublicKey);
    }
    if auth_secret_16 == &[0u8; 16] {
        return Err(WebPushCryptoError::InvalidAuthSecret);
    }
    let ua_pub = PublicKey::from_sec1_bytes(ua_public_65)
        .map_err(|_| WebPushCryptoError::InvalidPublicKey)?;
    let as_public_65 = p256_public_key_uncompressed(&as_secret.public_key())?;

    let shared = p256::ecdh::diffie_hellman(as_secret.to_nonzero_scalar(), ua_pub.as_affine());
    let (cek, nonce) = derive_rfc8291_cek_and_nonce(
        shared.raw_secret_bytes().as_slice(),
        auth_secret_16,
        ua_public_65,
        &as_public_65,
        &salt_16,
    )?;

    let mut record = Zeroizing::new(Vec::with_capacity(plaintext.len().saturating_add(1)));
    record.extend_from_slice(plaintext);
    record.push(0x02);

    let cipher = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&*cek));
    let ciphertext_with_tag = cipher
        .encrypt(
            Nonce::from_slice(&*nonce),
            Payload {
                msg: &record,
                aad: &[],
            },
        )
        .map_err(|_| WebPushCryptoError::EncryptFailed)?;

    let mut out =
        Vec::with_capacity(RFC8291_HEADER_BYTES.saturating_add(ciphertext_with_tag.len()));
    out.extend_from_slice(&salt_16);
    out.extend_from_slice(&RFC8291_RECORD_SIZE.to_be_bytes());
    out.push(65u8);
    out.extend_from_slice(&as_public_65);
    out.extend_from_slice(&ciphertext_with_tag);
    Ok(out)
}

/// Encrypts `plaintext` using RFC 8291 (`aes128gcm`), drawing ephemeral P-256 key material and
/// salt from `env` (real CSPRNG in production, seeded PRNG in deterministic simulations).
pub fn encrypt_webpush_aes128gcm(
    ua_public_65: &[u8; 65],
    auth_secret_16: &[u8; 16],
    plaintext: &[u8],
    env: &dyn EnvPort,
) -> Result<Vec<u8>, WebPushCryptoError> {
    let mut ephemeral_seed = Zeroizing::new([0u8; 32]);
    let mut salt = [0u8; 16];
    env.fill_random(&mut *ephemeral_seed);
    env.fill_random(&mut salt);
    let as_secret = derive_p256_secret_from_seed(&ephemeral_seed, EPHEMERAL_KDF_INFO)?;
    encrypt_webpush_aes128gcm_with_ephemeral(
        ua_public_65,
        auth_secret_16,
        plaintext,
        &as_secret,
        salt,
    )
}

/// Decrypts a single-record RFC 8291 `aes128gcm` message using the user-agent's P-256 secret key
/// and 16-byte `auth_secret`, verifying the RFC 8188 final-record `0x02` delimiter and zero padding.
pub fn decrypt_webpush_aes128gcm(
    ua_secret: &SecretKey,
    auth_secret_16: &[u8; 16],
    body: &[u8],
) -> Result<Vec<u8>, WebPushCryptoError> {
    if auth_secret_16 == &[0u8; 16] {
        return Err(WebPushCryptoError::InvalidAuthSecret);
    }
    if body.len() < RFC8291_HEADER_BYTES + 17 {
        return Err(WebPushCryptoError::InvalidCiphertextFormat);
    }
    let salt_16: [u8; 16] = body[0..16]
        .try_into()
        .map_err(|_| WebPushCryptoError::InvalidCiphertextFormat)?;
    let rs = u32::from_be_bytes([body[16], body[17], body[18], body[19]]);
    let idlen = body[20];
    let ciphertext_len = body.len() - RFC8291_HEADER_BYTES;
    if rs < 18 || idlen != 65 || usize::try_from(rs).is_ok_and(|max_rec| ciphertext_len > max_rec) {
        return Err(WebPushCryptoError::InvalidCiphertextFormat);
    }
    let as_public_65: [u8; 65] = body[21..86]
        .try_into()
        .map_err(|_| WebPushCryptoError::InvalidCiphertextFormat)?;
    if as_public_65[0] != 0x04 {
        return Err(WebPushCryptoError::InvalidPublicKey);
    }
    let as_pub = PublicKey::from_sec1_bytes(&as_public_65)
        .map_err(|_| WebPushCryptoError::InvalidPublicKey)?;
    let ua_public_65 = p256_public_key_uncompressed(&ua_secret.public_key())?;

    let shared = p256::ecdh::diffie_hellman(ua_secret.to_nonzero_scalar(), as_pub.as_affine());
    let (cek, nonce) = derive_rfc8291_cek_and_nonce(
        shared.raw_secret_bytes().as_slice(),
        auth_secret_16,
        &ua_public_65,
        &as_public_65,
        &salt_16,
    )?;

    let cipher = Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&*cek));
    let padded = Zeroizing::new(
        cipher
            .decrypt(
                Nonce::from_slice(&*nonce),
                Payload {
                    msg: &body[RFC8291_HEADER_BYTES..],
                    aad: &[],
                },
            )
            .map_err(|_| WebPushCryptoError::DecryptFailed)?,
    );

    // RFC 8188 final record format: plaintext || 0x02 || 0x00*
    let mut end = padded.len();
    while end > 0 && padded[end - 1] == 0x00 {
        end -= 1;
    }
    if end == 0 || padded[end - 1] != 0x02 {
        return Err(WebPushCryptoError::InvalidCiphertextFormat);
    }
    Ok(padded[..end - 1].to_vec())
}
