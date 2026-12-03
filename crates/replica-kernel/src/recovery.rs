//! Pure synchronous portable BIP39 recovery cards & Argon2id + XChaCha20-Poly1305
//! encrypted recovery cards (L1 identity root primitive).
//! Zero async, zero OS RNG, zero IO, zero clocks.

use std::fmt;

use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bip39::{Language, Mnemonic};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use protocol_core::{
    AEAD_TAG_BYTES, DecodeError, Decoder, Encoder, HpkeKeyPair, IdentityProfileId, ObjectNonce,
    OperationId, ProtocolProfileId, RecoveryCardId, RecoveryPublicKey, SchemaVersion, UserId,
    WireValue,
};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::identity::UserIdentity;

const IDENTITY_SALT: &[u8] = b"resource-identity-v1";
const USER_ROOT_INFO: &[u8] = b"user-root-ed25519";
const RECOVERY_HPKE_INFO: &[u8] = b"recovery-hpke-ikm";
const CARD_PURPOSE: &[u8] = b"resource-recovery-card-v1";
const ENCRYPTED_CARD_PURPOSE: &[u8] = b"spacekernel/encrypted-recovery-card/v1";
const MAX_ENCRYPTED_CARD_BYTES: usize = 4096;

pub const PASSWORD_CARD_TYPE: &str = "password-argon2id-xchacha20poly1305";
pub const PLAINTEXT_CARD_TYPE: &str = "plaintext-unencrypted";
pub const ENCRYPTED_CARD_ARMOR_PREFIX: &str = "space-recovery-v1:";
pub const MIN_RECOVERY_PASSWORD_CHARS: usize = 1;
pub const MAX_RECOVERY_HINT_BYTES: usize = 256;
pub const MAX_RECOVERY_DISPLAY_NAME_BYTES: usize = 128;
pub const MAX_RECOVERY_DISPLAY_NAME_CHARS: usize = 64;

/// Canonical client identity profile identifier (Schema v1).
pub const CLIENT_IDENTITY_PROFILE: IdentityProfileId =
    IdentityProfileId::from_bytes(*b"spacekernel-identity-profile-v1\x01");

/// Canonical client protocol profile identifier (Schema v1).
pub const CLIENT_PROTOCOL_PROFILE: ProtocolProfileId =
    ProtocolProfileId::from_bytes(*b"spacekernel-protocol-profile-v1\x01");

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryError {
    UnsupportedPassphrase,
    InvalidWordCount,
    InvalidMnemonic,
    UserMismatch,
    InvalidRecoveryCard,
    UnsupportedRecoveryCardType,
    WeakRecoveryPassword,
    HintTooLong,
    DisplayNameTooLong,
    WrongRecoveryPassword,
    InsufficientMemory,
}

impl fmt::Display for RecoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedPassphrase => "BIP39 passphrase must be empty",
            Self::InvalidWordCount => "exactly 24 English words required",
            Self::InvalidMnemonic => "invalid English mnemonic or checksum",
            Self::UserMismatch => "identity does not match the expected user",
            Self::InvalidRecoveryCard => "invalid or mismatched recovery card",
            Self::UnsupportedRecoveryCardType => "unsupported recovery card type",
            Self::WeakRecoveryPassword => "recovery password is too short",
            Self::HintTooLong => "recovery hint exceeds maximum length",
            Self::DisplayNameTooLong => "display name exceeds maximum length",
            Self::WrongRecoveryPassword => "incorrect recovery password",
            Self::InsufficientMemory => "insufficient memory for key derivation",
        })
    }
}

impl std::error::Error for RecoveryError {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecoveryMaterialBinding {
    pub user: UserId,
    pub profile: IdentityProfileId,
    pub public_key: RecoveryPublicKey,
}

/// Deliberately exposed plaintext words, wiped on drop and not implicitly printable.
pub struct RecoveryWords(Zeroizing<String>);

impl RecoveryWords {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Sensitive 24-word BIP39 root recovery phrase; intentionally neither Debug nor Clone.
pub struct RecoveryPhrase {
    mnemonic: Mnemonic,
}

impl RecoveryPhrase {
    pub fn from_entropy(entropy_32: [u8; 32]) -> Result<Self, RecoveryError> {
        let mut entropy = Zeroizing::new(entropy_32);
        let mnemonic = Mnemonic::from_entropy_in(Language::English, entropy.as_ref())
            .map_err(|_| RecoveryError::InvalidMnemonic)?;
        entropy.zeroize();
        Ok(Self { mnemonic })
    }

    pub fn import(phrase: &str, passphrase: &str) -> Result<Self, RecoveryError> {
        if !passphrase.is_empty() {
            return Err(RecoveryError::UnsupportedPassphrase);
        }
        let normalized = Zeroizing::new(phrase.nfkd().collect::<String>());
        if normalized.split_whitespace().count() != 24 {
            return Err(RecoveryError::InvalidWordCount);
        }
        let mnemonic = Mnemonic::parse_in_normalized(Language::English, &normalized)
            .map_err(|_| RecoveryError::InvalidMnemonic)?;
        Ok(Self { mnemonic })
    }

    pub fn expose_words(&self) -> RecoveryWords {
        RecoveryWords(Zeroizing::new(self.mnemonic.to_string()))
    }

    pub fn to_entropy(&self) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
        let raw = Zeroizing::new(self.mnemonic.to_entropy());
        if raw.len() != 32 {
            return Err(RecoveryError::InvalidMnemonic);
        }
        let mut out = Zeroizing::new([0_u8; 32]);
        out.copy_from_slice(&raw);
        Ok(out)
    }

    fn derive_key(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let seed = Zeroizing::new(self.mnemonic.to_seed_normalized(""));
        let mut key = Zeroizing::new([0_u8; 32]);
        let hk = Hkdf::<Sha256>::new(Some(IDENTITY_SALT), seed.as_ref());
        // 32 bytes is strictly within HKDF-SHA256 output limits (255 * 32).
        if hk.expand(info, key.as_mut()).is_err() {
            key.zeroize();
        }
        key
    }

    pub fn user_identity(&self) -> UserIdentity {
        let root_seed = self.derive_key(USER_ROOT_INFO);
        UserIdentity::from_seed(*root_seed)
    }

    pub fn user_id(&self) -> UserId {
        self.user_identity().user_id()
    }

    pub fn recovery_public_key(&self) -> RecoveryPublicKey {
        let ikm = self.derive_key(RECOVERY_HPKE_INFO);
        let hpke = HpkeKeyPair::from_seed(*ikm);
        RecoveryPublicKey::from_bytes(*hpke.public_key().as_bytes())
    }

    pub fn verify_user(&self, expected: UserId) -> Result<(), RecoveryError> {
        if self.user_id() == expected {
            Ok(())
        } else {
            Err(RecoveryError::UserMismatch)
        }
    }
}

/// Deliberate plaintext disclosure of canonical recovery card bytes; zeroized on drop.
pub struct RecoveryCardBytes(Zeroizing<Vec<u8>>);

impl RecoveryCardBytes {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Portable plaintext recovery card (intentionally no Debug/Clone/WireValue).
pub struct RecoveryCard {
    operation: OperationId,
    binding: RecoveryMaterialBinding,
    phrase: RecoveryPhrase,
    display_name: Option<String>,
}

impl RecoveryCard {
    pub fn generate(
        operation: OperationId,
        profile: IdentityProfileId,
        entropy_32: [u8; 32],
    ) -> Result<Self, RecoveryError> {
        Self::generate_with_display_name(operation, profile, entropy_32, None)
    }

    pub fn generate_with_display_name(
        operation: OperationId,
        profile: IdentityProfileId,
        entropy_32: [u8; 32],
        display_name: Option<&str>,
    ) -> Result<Self, RecoveryError> {
        let normalized_name = normalize_display_name(display_name)?;
        let phrase = RecoveryPhrase::from_entropy(entropy_32)?;
        Ok(Self {
            operation,
            binding: RecoveryMaterialBinding {
                user: phrase.user_id(),
                profile,
                public_key: phrase.recovery_public_key(),
            },
            phrase,
            display_name: normalized_name,
        })
    }

    pub fn import(bytes: &[u8]) -> Result<Self, RecoveryError> {
        let invalid = || RecoveryError::InvalidRecoveryCard;
        if bytes.len() > Self::maximum_encoded_length() {
            return Err(invalid());
        }
        let parsed = || -> Result<_, DecodeError> {
            let mut decoder = Decoder::new(bytes);
            decoder.array(8)?;
            SchemaVersion::decode(&mut decoder)?;
            if decoder.bytes()? != CARD_PURPOSE {
                return Err(DecodeError::UnsupportedProfile);
            }
            let operation = OperationId::decode(&mut decoder)?;
            let profile = IdentityProfileId::decode(&mut decoder)?;
            let user = UserId::decode(&mut decoder)?;
            let public_key = RecoveryPublicKey::decode(&mut decoder)?;
            let words = Zeroizing::new(decoder.text(512)?);
            let raw_display_name = decoder.optional_text(MAX_RECOVERY_DISPLAY_NAME_BYTES)?;
            decoder.finish()?;
            Ok((
                operation,
                RecoveryMaterialBinding {
                    user,
                    profile,
                    public_key,
                },
                words,
                raw_display_name,
            ))
        };
        let (operation, binding, words, raw_display_name) = parsed().map_err(|_| invalid())?;
        let display_name = match raw_display_name {
            Some(ref text) => Some(parse_strict_display_name(text)?),
            None => None,
        };
        let phrase = RecoveryPhrase::import(words.as_str(), "").map_err(|_| invalid())?;
        if phrase.expose_words().as_str() != words.as_str()
            || phrase.user_id() != binding.user
            || phrase.recovery_public_key() != binding.public_key
        {
            return Err(invalid());
        }
        Ok(Self {
            operation,
            binding,
            phrase,
            display_name,
        })
    }

    pub const fn operation(&self) -> OperationId {
        self.operation
    }

    pub const fn binding(&self) -> RecoveryMaterialBinding {
        self.binding
    }

    pub const fn phrase(&self) -> &RecoveryPhrase {
        &self.phrase
    }

    pub fn display_name(&self) -> Option<&str> {
        self.display_name.as_deref()
    }

    pub fn user_identity(&self) -> UserIdentity {
        self.phrase.user_identity()
    }

    pub fn root_entropy(&self) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
        self.phrase.to_entropy()
    }

    pub fn id(&self) -> RecoveryCardId {
        RecoveryCardId::for_card(self.expose_bytes().as_bytes())
    }

    pub fn expose_bytes(&self) -> RecoveryCardBytes {
        let words = self.phrase.expose_words();
        RecoveryCardBytes(Zeroizing::new(encode_card(
            self.operation,
            self.binding,
            words.as_str(),
            self.display_name.as_deref(),
        )))
    }

    pub fn maximum_encoded_length() -> usize {
        let longest = Language::English
            .word_list()
            .iter()
            .map(|word| word.len())
            .max()
            .unwrap_or(0);
        let words = "a".repeat(24 * longest + 23);
        let max_name = "a".repeat(MAX_RECOVERY_DISPLAY_NAME_BYTES);
        encode_card(
            OperationId::from_bytes([0; 32]),
            RecoveryMaterialBinding {
                user: UserId::from_bytes([0; 32]),
                profile: IdentityProfileId::from_bytes([0; 32]),
                public_key: RecoveryPublicKey::from_bytes([0; 32]),
            },
            &words,
            Some(&max_name),
        )
        .len()
    }
}

fn is_forbidden_display_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

fn normalize_display_name(raw: Option<&str>) -> Result<Option<String>, RecoveryError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_RECOVERY_DISPLAY_NAME_BYTES
        || trimmed.chars().count() > MAX_RECOVERY_DISPLAY_NAME_CHARS
    {
        return Err(RecoveryError::DisplayNameTooLong);
    }
    if trimmed.chars().any(is_forbidden_display_char) {
        return Err(RecoveryError::InvalidRecoveryCard);
    }
    Ok(Some(trimmed.to_owned()))
}

fn parse_strict_display_name(raw: &str) -> Result<String, RecoveryError> {
    if raw.is_empty()
        || raw != raw.trim()
        || raw.len() > MAX_RECOVERY_DISPLAY_NAME_BYTES
        || raw.chars().count() > MAX_RECOVERY_DISPLAY_NAME_CHARS
        || raw.chars().any(is_forbidden_display_char)
    {
        return Err(RecoveryError::InvalidRecoveryCard);
    }
    Ok(raw.to_owned())
}

fn encode_card(
    operation: OperationId,
    binding: RecoveryMaterialBinding,
    words: &str,
    display_name: Option<&str>,
) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(8);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(CARD_PURPOSE);
    operation.encode(&mut encoder);
    binding.profile.encode(&mut encoder);
    binding.user.encode(&mut encoder);
    binding.public_key.encode(&mut encoder);
    encoder.text(words);
    match display_name {
        Some(name) => encoder.text(name),
        None => encoder.null(),
    }
    encoder.into_bytes()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Argon2idParams {
    m_kib: u32,
    t_cost: u32,
    p_cost: u32,
}

impl Argon2idParams {
    pub const MIN_M_KIB: u32 = 19_456;
    pub const MAX_M_KIB: u32 = 262_144;
    pub const MIN_T_COST: u32 = 2;
    pub const MAX_T_COST: u32 = 16;
    pub const MIN_P_COST: u32 = 1;
    pub const MAX_P_COST: u32 = 4;

    pub const DEFAULT: Self = Self {
        m_kib: 32_768,
        t_cost: 3,
        p_cost: 1,
    };

    pub fn new(m_kib: u32, t_cost: u32, p_cost: u32) -> Result<Self, RecoveryError> {
        if !(Self::MIN_M_KIB..=Self::MAX_M_KIB).contains(&m_kib)
            || !(Self::MIN_T_COST..=Self::MAX_T_COST).contains(&t_cost)
            || !(Self::MIN_P_COST..=Self::MAX_P_COST).contains(&p_cost)
            || m_kib < p_cost.saturating_mul(8)
        {
            return Err(RecoveryError::InvalidRecoveryCard);
        }
        Params::new(m_kib, t_cost, p_cost, Some(32))
            .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
        Ok(Self {
            m_kib,
            t_cost,
            p_cost,
        })
    }

    pub const fn m_kib(self) -> u32 {
        self.m_kib
    }

    pub const fn t_cost(self) -> u32 {
        self.t_cost
    }

    pub const fn p_cost(self) -> u32 {
        self.p_cost
    }

    fn to_argon_params(self) -> Result<Params, RecoveryError> {
        Params::new(self.m_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| RecoveryError::InvalidRecoveryCard)
    }
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Supported portable recovery bundle scheme (Schema v1).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecoveryCardScheme {
    PasswordArgon2idXChaCha20Poly1305,
    UnencryptedPlaintext,
}

impl RecoveryCardScheme {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordArgon2idXChaCha20Poly1305 => PASSWORD_CARD_TYPE,
            Self::UnencryptedPlaintext => PLAINTEXT_CARD_TYPE,
        }
    }

    pub const fn is_encrypted(self) -> bool {
        matches!(self, Self::PasswordArgon2idXChaCha20Poly1305)
    }

    pub fn from_wire(raw: &str) -> Result<Self, RecoveryError> {
        if raw.is_empty() {
            return Err(RecoveryError::InvalidRecoveryCard);
        }
        if raw == PASSWORD_CARD_TYPE {
            Ok(Self::PasswordArgon2idXChaCha20Poly1305)
        } else if raw == PLAINTEXT_CARD_TYPE {
            Ok(Self::UnencryptedPlaintext)
        } else {
            Err(RecoveryError::UnsupportedRecoveryCardType)
        }
    }
}

/// Trimmed, non-empty, bounded recovery card hint (`1..=MAX_RECOVERY_HINT_BYTES`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryHint(String);

impl RecoveryHint {
    pub fn parse_strict(raw: &str) -> Result<Self, RecoveryError> {
        if raw.is_empty() || raw != raw.trim() || raw.len() > MAX_RECOVERY_HINT_BYTES {
            return Err(RecoveryError::InvalidRecoveryCard);
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedRecoveryCardPreview {
    pub card_type: String,
    pub is_encrypted: bool,
    pub user: UserId,
    pub profile: IdentityProfileId,
    pub hint: Option<String>,
}

#[derive(Clone, Eq, PartialEq)]
enum EncryptedCardPayload {
    PasswordArgon2id {
        salt: [u8; 16],
        params: Argon2idParams,
        nonce: ObjectNonce,
        ciphertext: Vec<u8>,
        tag: [u8; AEAD_TAG_BYTES],
    },
    UnencryptedPlaintext {
        card_bytes: Vec<u8>,
    },
}

/// Portable recovery bundle (password-encrypted or explicitly unencrypted plaintext, Schema v1 canonical CBOR).
#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedRecoveryCard {
    user: UserId,
    profile: IdentityProfileId,
    hint: Option<RecoveryHint>,
    payload: EncryptedCardPayload,
}

impl EncryptedRecoveryCard {
    pub fn seal(
        card: &RecoveryCard,
        password: &str,
        hint: Option<&str>,
        salt: [u8; 16],
        nonce: [u8; 24],
    ) -> Result<Self, RecoveryError> {
        Self::seal_with_params(card, password, hint, Argon2idParams::DEFAULT, salt, nonce)
    }

    /// Explicitly serializes an unencrypted plaintext recovery bundle (`plaintext-unencrypted`).
    /// Callers must surface a prominent plaintext security warning to the user.
    pub fn seal_unencrypted(
        card: &RecoveryCard,
        hint: Option<&str>,
    ) -> Result<Self, RecoveryError> {
        let normalized_hint = normalize_hint(hint)?;
        let raw_card = card.expose_bytes();
        let card_bytes = raw_card.as_bytes().to_vec();
        drop(raw_card);
        Ok(Self {
            user: card.binding().user,
            profile: card.binding().profile,
            hint: normalized_hint,
            payload: EncryptedCardPayload::UnencryptedPlaintext { card_bytes },
        })
    }

    pub fn seal_with_params(
        card: &RecoveryCard,
        password: &str,
        hint: Option<&str>,
        params: Argon2idParams,
        salt: [u8; 16],
        nonce: [u8; 24],
    ) -> Result<Self, RecoveryError> {
        let scheme = RecoveryCardScheme::PasswordArgon2idXChaCha20Poly1305;
        let normalized_hint = normalize_hint(hint)?;
        let normalized_pwd = Zeroizing::new(password.nfkc().collect::<String>());
        if normalized_pwd.trim().is_empty()
            || normalized_pwd.chars().count() < MIN_RECOVERY_PASSWORD_CHARS
        {
            return Err(RecoveryError::WeakRecoveryPassword);
        }

        let key = derive_argon2_key(normalized_pwd.as_str(), &salt, params)?;
        let user = card.binding().user;
        let profile = card.binding().profile;
        let nonce_obj = ObjectNonce::from_bytes(nonce);
        let aad = encode_aad(
            scheme.as_str(),
            user,
            profile,
            normalized_hint.as_ref().map(RecoveryHint::as_str),
            &salt,
            params,
            nonce_obj.as_bytes(),
        );

        let raw_card = card.expose_bytes();
        let mut buf = Zeroizing::new(raw_card.as_bytes().to_vec());
        drop(raw_card);
        let tag = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt_in_place_detached(XNonce::from_slice(nonce_obj.as_bytes()), &aad, &mut buf)
            .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
        let mut tag_bytes = [0u8; AEAD_TAG_BYTES];
        tag_bytes.copy_from_slice(tag.as_slice());

        Ok(Self {
            user,
            profile,
            hint: normalized_hint,
            payload: EncryptedCardPayload::PasswordArgon2id {
                salt,
                params,
                nonce: nonce_obj,
                ciphertext: std::mem::take(&mut *buf),
                tag: tag_bytes,
            },
        })
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, RecoveryError> {
        if bytes.len() > MAX_ENCRYPTED_CARD_BYTES {
            return Err(RecoveryError::InvalidRecoveryCard);
        }
        let mut decoder = Decoder::new(bytes);
        let len = decoder
            .bounded_array_len_max(16)
            .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
        if len < 3 {
            return Err(RecoveryError::InvalidRecoveryCard);
        }
        SchemaVersion::decode(&mut decoder).map_err(|_| RecoveryError::InvalidRecoveryCard)?;
        if decoder
            .bytes()
            .map_err(|_| RecoveryError::InvalidRecoveryCard)?
            != ENCRYPTED_CARD_PURPOSE
        {
            return Err(RecoveryError::InvalidRecoveryCard);
        }
        let card_type = decoder
            .text(128)
            .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
        let scheme = RecoveryCardScheme::from_wire(&card_type)?;

        match scheme {
            RecoveryCardScheme::PasswordArgon2idXChaCha20Poly1305 => {
                if len != 9 {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }
                let user =
                    UserId::decode(&mut decoder).map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let profile = IdentityProfileId::decode(&mut decoder)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let raw_hint = decoder
                    .optional_text(MAX_RECOVERY_HINT_BYTES)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let hint = match raw_hint {
                    Some(ref text) => Some(RecoveryHint::parse_strict(text)?),
                    None => None,
                };

                decoder
                    .array(4)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let salt: [u8; 16] = decoder
                    .fixed_bytes()
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let m_kib = u32::try_from(
                    decoder
                        .unsigned()
                        .map_err(|_| RecoveryError::InvalidRecoveryCard)?,
                )
                .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let t_cost = u32::try_from(
                    decoder
                        .unsigned()
                        .map_err(|_| RecoveryError::InvalidRecoveryCard)?,
                )
                .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let p_cost = u32::try_from(
                    decoder
                        .unsigned()
                        .map_err(|_| RecoveryError::InvalidRecoveryCard)?,
                )
                .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let params = Argon2idParams::new(m_kib, t_cost, p_cost)?;

                let nonce = ObjectNonce::decode(&mut decoder)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let raw_ct = decoder
                    .bounded_bytes(MAX_ENCRYPTED_CARD_BYTES)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                decoder
                    .finish()
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;

                if raw_ct.len() < AEAD_TAG_BYTES {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }
                let split_at = raw_ct.len() - AEAD_TAG_BYTES;
                let mut tag = [0u8; AEAD_TAG_BYTES];
                tag.copy_from_slice(&raw_ct[split_at..]);
                let ciphertext = raw_ct[..split_at].to_vec();

                Ok(Self {
                    user,
                    profile,
                    hint,
                    payload: EncryptedCardPayload::PasswordArgon2id {
                        salt,
                        params,
                        nonce,
                        ciphertext,
                        tag,
                    },
                })
            }
            RecoveryCardScheme::UnencryptedPlaintext => {
                if len != 7 {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }
                let user =
                    UserId::decode(&mut decoder).map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let profile = IdentityProfileId::decode(&mut decoder)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let raw_hint = decoder
                    .optional_text(MAX_RECOVERY_HINT_BYTES)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                let hint = match raw_hint {
                    Some(ref text) => Some(RecoveryHint::parse_strict(text)?),
                    None => None,
                };
                let card_bytes = decoder
                    .bounded_bytes(MAX_ENCRYPTED_CARD_BYTES)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                decoder
                    .finish()
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;

                // Fail-closed: verify embedded card structure and binding at decode boundary.
                let card = RecoveryCard::import(&card_bytes)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                if card.binding().user != user || card.binding().profile != profile {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }

                Ok(Self {
                    user,
                    profile,
                    hint,
                    payload: EncryptedCardPayload::UnencryptedPlaintext { card_bytes },
                })
            }
        }
    }

    pub fn from_bytes_or_armor(input: &[u8]) -> Result<Self, RecoveryError> {
        if let Ok(text) = std::str::from_utf8(input) {
            let trimmed = text.trim();
            if let Some(rest) = trimmed.strip_prefix(ENCRYPTED_CARD_ARMOR_PREFIX) {
                let cleaned: String = rest.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                if cleaned.len() > MAX_ENCRYPTED_CARD_BYTES * 2 {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }
                let decoded = URL_SAFE_NO_PAD
                    .decode(cleaned.as_bytes())
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                return Self::from_bytes(&decoded);
            }
        }
        Self::from_bytes(input)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        match &self.payload {
            EncryptedCardPayload::PasswordArgon2id {
                salt,
                params,
                nonce,
                ciphertext,
                tag,
            } => {
                encoder.array(9);
                encode_header(
                    &mut encoder,
                    PASSWORD_CARD_TYPE,
                    self.user,
                    self.profile,
                    self.hint.as_ref().map(RecoveryHint::as_str),
                    salt,
                    *params,
                    nonce.as_bytes(),
                );
                let mut combined = Vec::with_capacity(ciphertext.len() + AEAD_TAG_BYTES);
                combined.extend_from_slice(ciphertext);
                combined.extend_from_slice(tag);
                encoder.bytes(&combined);
            }
            EncryptedCardPayload::UnencryptedPlaintext { card_bytes } => {
                encoder.array(7);
                SchemaVersion.encode(&mut encoder);
                encoder.bytes(ENCRYPTED_CARD_PURPOSE);
                encoder.text(PLAINTEXT_CARD_TYPE);
                self.user.encode(&mut encoder);
                self.profile.encode(&mut encoder);
                match self.hint.as_ref().map(RecoveryHint::as_str) {
                    Some(text) => encoder.text(text),
                    None => encoder.null(),
                }
                encoder.bytes(card_bytes);
            }
        }
        encoder.into_bytes()
    }

    pub fn to_armor(&self) -> String {
        format!(
            "{ENCRYPTED_CARD_ARMOR_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(self.to_bytes())
        )
    }

    pub fn preview(&self) -> EncryptedRecoveryCardPreview {
        let scheme = self.scheme();
        EncryptedRecoveryCardPreview {
            card_type: scheme.as_str().to_owned(),
            is_encrypted: scheme.is_encrypted(),
            user: self.user,
            profile: self.profile,
            hint: self.hint.as_ref().map(|h| h.as_str().to_owned()),
        }
    }

    pub const fn scheme(&self) -> RecoveryCardScheme {
        match &self.payload {
            EncryptedCardPayload::PasswordArgon2id { .. } => {
                RecoveryCardScheme::PasswordArgon2idXChaCha20Poly1305
            }
            EncryptedCardPayload::UnencryptedPlaintext { .. } => {
                RecoveryCardScheme::UnencryptedPlaintext
            }
        }
    }

    pub const fn is_encrypted(&self) -> bool {
        self.scheme().is_encrypted()
    }

    pub const fn card_type(&self) -> &'static str {
        self.scheme().as_str()
    }

    pub const fn user(&self) -> UserId {
        self.user
    }

    pub const fn profile(&self) -> IdentityProfileId {
        self.profile
    }

    pub fn hint(&self) -> Option<&str> {
        self.hint.as_ref().map(RecoveryHint::as_str)
    }

    pub fn open(&self, password: &str) -> Result<RecoveryCard, RecoveryError> {
        match &self.payload {
            EncryptedCardPayload::PasswordArgon2id {
                salt,
                params,
                nonce,
                ciphertext,
                tag,
            } => {
                let normalized_pwd = Zeroizing::new(password.nfkc().collect::<String>());
                if normalized_pwd.trim().is_empty() {
                    return Err(RecoveryError::WrongRecoveryPassword);
                }
                let key = derive_argon2_key(normalized_pwd.as_str(), salt, *params)?;
                let aad = encode_aad(
                    PASSWORD_CARD_TYPE,
                    self.user,
                    self.profile,
                    self.hint.as_ref().map(RecoveryHint::as_str),
                    salt,
                    *params,
                    nonce.as_bytes(),
                );
                let mut plaintext = Zeroizing::new(ciphertext.clone());
                XChaCha20Poly1305::new(key.as_ref().into())
                    .decrypt_in_place_detached(
                        XNonce::from_slice(nonce.as_bytes()),
                        &aad,
                        &mut plaintext,
                        Tag::from_slice(tag),
                    )
                    .map_err(|_| RecoveryError::WrongRecoveryPassword)?;
                let card = RecoveryCard::import(&plaintext)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                if card.binding().user != self.user || card.binding().profile != self.profile {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }
                Ok(card)
            }
            EncryptedCardPayload::UnencryptedPlaintext { card_bytes } => {
                let card = RecoveryCard::import(card_bytes)
                    .map_err(|_| RecoveryError::InvalidRecoveryCard)?;
                if card.binding().user != self.user || card.binding().profile != self.profile {
                    return Err(RecoveryError::InvalidRecoveryCard);
                }
                Ok(card)
            }
        }
    }
}

fn normalize_hint(hint: Option<&str>) -> Result<Option<RecoveryHint>, RecoveryError> {
    let Some(raw) = hint else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_RECOVERY_HINT_BYTES {
        return Err(RecoveryError::HintTooLong);
    }
    Ok(Some(RecoveryHint(trimmed.to_owned())))
}

fn derive_argon2_key(
    normalized_password: &str,
    salt: &[u8; 16],
    params: Argon2idParams,
) -> Result<Zeroizing<[u8; 32]>, RecoveryError> {
    let argon_params = params.to_argon_params()?;
    let block_count = argon_params.block_count();
    let mut blocks = Vec::new();
    blocks
        .try_reserve_exact(block_count)
        .map_err(|_| RecoveryError::InsufficientMemory)?;
    blocks.resize_with(block_count, Block::new);
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key = Zeroizing::new([0_u8; 32]);
    let res = argon2.hash_password_into_with_memory(
        normalized_password.as_bytes(),
        salt,
        key.as_mut(),
        &mut blocks,
    );
    for block in &mut blocks {
        block.zeroize();
    }
    res.map_err(|_| RecoveryError::InvalidRecoveryCard)?;
    Ok(key)
}

#[allow(
    clippy::too_many_arguments,
    reason = "AAD binds all public encrypted recovery card header fields"
)]
fn encode_aad(
    card_type: &str,
    user: UserId,
    profile: IdentityProfileId,
    hint: Option<&str>,
    salt: &[u8; 16],
    params: Argon2idParams,
    nonce: &[u8; 24],
) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(8);
    encode_header(
        &mut encoder,
        card_type,
        user,
        profile,
        hint,
        salt,
        params,
        nonce,
    );
    encoder.into_bytes()
}

#[allow(
    clippy::too_many_arguments,
    reason = "header encoding mirrors canonical CBOR schema"
)]
fn encode_header(
    encoder: &mut Encoder,
    card_type: &str,
    user: UserId,
    profile: IdentityProfileId,
    hint: Option<&str>,
    salt: &[u8; 16],
    params: Argon2idParams,
    nonce: &[u8; 24],
) {
    SchemaVersion.encode(encoder);
    encoder.bytes(ENCRYPTED_CARD_PURPOSE);
    encoder.text(card_type);
    user.encode(encoder);
    profile.encode(encoder);
    match hint {
        Some(text) => encoder.text(text),
        None => encoder.null(),
    }
    encoder.array(4);
    encoder.bytes(salt);
    encoder.unsigned(u64::from(params.m_kib));
    encoder.unsigned(u64::from(params.t_cost));
    encoder.unsigned(u64::from(params.p_cost));
    encoder.bytes(nonce);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_recovery_card_roundtrip_armor_and_wrong_password() {
        let op = OperationId::from_bytes([0x11; 32]);
        let card = RecoveryCard::generate(op, CLIENT_IDENTITY_PROFILE, [0x22; 32]).unwrap();
        let params =
            Argon2idParams::new(Argon2idParams::MIN_M_KIB, Argon2idParams::MIN_T_COST, 1).unwrap();
        assert!(Argon2idParams::new(0, 0, 0).is_err());
        let sealed = EncryptedRecoveryCard::seal_with_params(
            &card,
            "correct-horse-battery",
            Some("desk drawer"),
            params,
            [0x33; 16],
            [0x44; 24],
        )
        .unwrap();

        let armor = sealed.to_armor();
        assert!(armor.starts_with(ENCRYPTED_CARD_ARMOR_PREFIX));
        let parsed = EncryptedRecoveryCard::from_bytes_or_armor(armor.as_bytes()).unwrap();
        assert_eq!(parsed.user(), card.binding().user);
        assert_eq!(parsed.hint(), Some("desk drawer"));

        let opened = parsed.open("correct-horse-battery").unwrap();
        assert_eq!(opened.binding(), card.binding());
        assert_eq!(
            opened.user_identity().user_id(),
            card.user_identity().user_id()
        );

        assert_eq!(
            parsed.open("wrong-password-123").err(),
            Some(RecoveryError::WrongRecoveryPassword)
        );
    }

    #[test]
    fn encrypted_recovery_card_keeps_display_name_confidential_and_roundtrips() {
        let op = OperationId::from_bytes([0x55; 32]);
        let secret_name = "Alice-Confidential-Name";
        let card = RecoveryCard::generate_with_display_name(
            op,
            CLIENT_IDENTITY_PROFILE,
            [0x66; 32],
            Some(&format!("  {secret_name}  ")),
        )
        .unwrap();
        assert_eq!(card.display_name(), Some(secret_name));
        let params =
            Argon2idParams::new(Argon2idParams::MIN_M_KIB, Argon2idParams::MIN_T_COST, 1).unwrap();
        let sealed = EncryptedRecoveryCard::seal_with_params(
            &card,
            "correct-horse-battery",
            Some("public hint"),
            params,
            [0x77; 16],
            [0x88; 24],
        )
        .unwrap();
        let raw = sealed.to_bytes();
        assert!(
            !raw.windows(secret_name.len())
                .any(|w| w == secret_name.as_bytes()),
            "display name must be encrypted inside ciphertext, never in plaintext header"
        );
        let opened = EncryptedRecoveryCard::from_bytes(&raw)
            .unwrap()
            .open("correct-horse-battery")
            .unwrap();
        assert_eq!(opened.display_name(), Some(secret_name));

        // Bidi override and >64 char display names must be rejected at L1
        assert_eq!(
            RecoveryCard::generate_with_display_name(
                op,
                CLIENT_IDENTITY_PROFILE,
                [0x66; 32],
                Some("Admin\u{202E}spoof"),
            )
            .err(),
            Some(RecoveryError::InvalidRecoveryCard)
        );
        assert_eq!(
            RecoveryCard::generate_with_display_name(
                op,
                CLIENT_IDENTITY_PROFILE,
                [0x66; 32],
                Some(&"a".repeat(65)),
            )
            .err(),
            Some(RecoveryError::DisplayNameTooLong)
        );
    }

    #[test]
    fn canonical_profile_constants_are_distinct_and_brand_neutral() {
        assert_ne!(
            CLIENT_IDENTITY_PROFILE.as_bytes(),
            CLIENT_PROTOCOL_PROFILE.as_bytes()
        );
        assert!(
            CLIENT_IDENTITY_PROFILE
                .as_bytes()
                .starts_with(b"spacekernel-identity-profile-v1")
        );
        assert!(
            CLIENT_PROTOCOL_PROFILE
                .as_bytes()
                .starts_with(b"spacekernel-protocol-profile-v1")
        );
    }

    #[test]
    fn short_password_and_explicit_unencrypted_plaintext_backup_roundtrip() {
        let op = OperationId::from_bytes([0x99; 32]);
        let entropy = [0xAB; 32];
        let card = RecoveryCard::generate_with_display_name(
            op,
            CLIENT_IDENTITY_PROFILE,
            entropy,
            Some("Alice"),
        )
        .unwrap();
        assert_eq!(*card.root_entropy().unwrap(), entropy);

        // Short non-empty password works without arbitrary 8-char floor.
        let params =
            Argon2idParams::new(Argon2idParams::MIN_M_KIB, Argon2idParams::MIN_T_COST, 1).unwrap();
        let short_sealed = EncryptedRecoveryCard::seal_with_params(
            &card, "123", None, params, [0x12; 16], [0x34; 24],
        )
        .unwrap();
        assert!(short_sealed.is_encrypted());
        assert!(short_sealed.preview().is_encrypted);
        assert_eq!(short_sealed.open("123").unwrap().binding(), card.binding());
        assert_eq!(
            short_sealed.open("").err(),
            Some(RecoveryError::WrongRecoveryPassword)
        );

        // Explicit plaintext bundle roundtrips, marks is_encrypted=false, and opens with empty pwd.
        let plain = EncryptedRecoveryCard::seal_unencrypted(&card, Some("paper copy")).unwrap();
        assert!(!plain.is_encrypted());
        assert!(!plain.preview().is_encrypted);
        assert_eq!(plain.card_type(), PLAINTEXT_CARD_TYPE);
        let parsed =
            EncryptedRecoveryCard::from_bytes_or_armor(plain.to_armor().as_bytes()).unwrap();
        assert!(!parsed.is_encrypted());
        let opened = parsed.open("").unwrap();
        assert_eq!(opened.binding(), card.binding());
        assert_eq!(*opened.root_entropy().unwrap(), entropy);

        // Plaintext header user spoofing MUST fail closed at decode boundary.
        let mut forged = Encoder::default();
        forged.array(7);
        SchemaVersion.encode(&mut forged);
        forged.bytes(ENCRYPTED_CARD_PURPOSE);
        forged.text(PLAINTEXT_CARD_TYPE);
        UserId::from_bytes([0xFF; 32]).encode(&mut forged);
        CLIENT_IDENTITY_PROFILE.encode(&mut forged);
        forged.null();
        forged.bytes(card.expose_bytes().as_bytes());
        assert_eq!(
            EncryptedRecoveryCard::from_bytes(&forged.into_bytes()).err(),
            Some(RecoveryError::InvalidRecoveryCard)
        );
    }
}
