use argon2::{Algorithm, Argon2, Block, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use protocol_crypto::EntropySource;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::{IdentityProfileId, UserId};
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

use crate::{IdentityError, RecoveryCard};

const ENCRYPTED_CARD_PURPOSE: &[u8] = b"noosalt-encrypted-recovery-card-v1";
const MAX_ENCRYPTED_CARD_BYTES: usize = 4096;

pub const PASSWORD_CARD_TYPE: &str = "password-argon2id-xchacha20poly1305";
pub const ENCRYPTED_CARD_ARMOR_PREFIX: &str = "noosalt-recovery-v1:";
pub const MIN_RECOVERY_PASSWORD_CHARS: usize = 8;
pub const MAX_RECOVERY_HINT_BYTES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Argon2idParams {
    pub m_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Argon2idParams {
    pub const MIN_M_KIB: u32 = 19_456;
    pub const MAX_M_KIB: u32 = 262_144;
    pub const MIN_T_COST: u32 = 2;
    pub const MAX_T_COST: u32 = 16;
    pub const MIN_P_COST: u32 = 1;
    pub const MAX_P_COST: u32 = 4;

    /// Single-lane default so native and single-threaded WebAssembly execute
    /// identical memory-hard work without requiring SharedArrayBuffer.
    pub const DEFAULT: Self = Self {
        m_kib: 32_768,
        t_cost: 3,
        p_cost: 1,
    };

    fn validate(self) -> Result<Params, IdentityError> {
        if !(Self::MIN_M_KIB..=Self::MAX_M_KIB).contains(&self.m_kib)
            || !(Self::MIN_T_COST..=Self::MAX_T_COST).contains(&self.t_cost)
            || !(Self::MIN_P_COST..=Self::MAX_P_COST).contains(&self.p_cost)
            || self.m_kib < self.p_cost.saturating_mul(8)
        {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        Params::new(self.m_kib, self.t_cost, self.p_cost, Some(32))
            .map_err(|_| IdentityError::InvalidRecoveryCard)
    }
}

impl Default for Argon2idParams {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EncryptedRecoveryCardPreview {
    pub card_type: String,
    pub user: UserId,
    pub profile: IdentityProfileId,
    pub hint: Option<String>,
}

/// Password-encrypted portable recovery card using Schema `1` deterministic CBOR.
///
/// The protection mechanism is identified by an extensible `card_type` string
/// (currently [`PASSWORD_CARD_TYPE`]) and binds all public header fields,
/// including `hint` and Argon2id parameters, into the AEAD AAD.
#[derive(Clone, Eq, PartialEq)]
pub struct EncryptedRecoveryCard {
    card_type: String,
    user: UserId,
    profile: IdentityProfileId,
    hint: Option<String>,
    salt: [u8; 16],
    params: Argon2idParams,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

struct HintText(String);

impl WireValue for HintText {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.text(&self.0);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        Ok(Self(decoder.text()?.to_owned()))
    }
}

impl EncryptedRecoveryCard {
    /// Encrypt an existing [`RecoveryCard`] using the default Argon2id parameters.
    pub fn seal(
        card: &RecoveryCard,
        password: &str,
        hint: Option<&str>,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IdentityError> {
        Self::seal_with_params(card, password, hint, Argon2idParams::DEFAULT, entropy)
    }

    /// Encrypt an existing [`RecoveryCard`] with explicit, bounds-checked Argon2id parameters.
    pub fn seal_with_params(
        card: &RecoveryCard,
        password: &str,
        hint: Option<&str>,
        params: Argon2idParams,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IdentityError> {
        params.validate()?;
        let normalized_hint = normalize_hint(hint)?;
        let normalized_pwd = Zeroizing::new(password.nfkc().collect::<String>());
        if normalized_pwd.trim().is_empty()
            || normalized_pwd.chars().count() < MIN_RECOVERY_PASSWORD_CHARS
        {
            return Err(IdentityError::WeakRecoveryPassword);
        }

        let mut salt_buf = Zeroizing::new([0_u8; 32]);
        entropy
            .fill_256_bits(&mut salt_buf)
            .map_err(|_| IdentityError::EntropyUnavailable)?;
        let mut salt = [0_u8; 16];
        salt.copy_from_slice(&salt_buf[..16]);

        let mut nonce_buf = Zeroizing::new([0_u8; 32]);
        entropy
            .fill_256_bits(&mut nonce_buf)
            .map_err(|_| IdentityError::EntropyUnavailable)?;
        let mut nonce = [0_u8; 24];
        nonce.copy_from_slice(&nonce_buf[..24]);

        let key = derive_key(normalized_pwd.as_str(), &salt, params)?;
        let user = card.binding().user;
        let profile = card.binding().profile;
        let aad = encode_aad(
            PASSWORD_CARD_TYPE,
            user,
            profile,
            normalized_hint.as_deref(),
            &salt,
            params,
            &nonce,
        );

        let raw_card = card.expose_bytes();
        let mut ciphertext = Zeroizing::new(raw_card.as_bytes().to_vec());
        drop(raw_card);
        XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt_in_place(XNonce::from_slice(&nonce), &aad, &mut *ciphertext)
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;

        Ok(Self {
            card_type: PASSWORD_CARD_TYPE.to_owned(),
            user,
            profile,
            hint: normalized_hint,
            salt,
            params,
            nonce,
            ciphertext: std::mem::take(&mut *ciphertext),
        })
    }

    /// Decode an encrypted recovery card from strict canonical CBOR bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, IdentityError> {
        if bytes.len() > MAX_ENCRYPTED_CARD_BYTES {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        let mut decoder = Decoder::new(bytes);
        let len = decoder
            .array_len()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        if len < 3 {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        SchemaVersion::decode(&mut decoder).map_err(|_| IdentityError::InvalidRecoveryCard)?;
        if decoder
            .bytes()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?
            != ENCRYPTED_CARD_PURPOSE
        {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        let card_type = decoder
            .text()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?
            .to_owned();
        if card_type.is_empty() {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        if card_type != PASSWORD_CARD_TYPE {
            return Err(IdentityError::UnsupportedRecoveryCardType);
        }
        if len != 9 {
            return Err(IdentityError::InvalidRecoveryCard);
        }

        let user = UserId::decode(&mut decoder).map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let profile = IdentityProfileId::decode(&mut decoder)
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let hint = decoder
            .optional::<HintText>()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?
            .map(|h| h.0);
        if let Some(ref text) = hint
            && (text.trim().is_empty() || text.len() > MAX_RECOVERY_HINT_BYTES)
        {
            return Err(IdentityError::InvalidRecoveryCard);
        }

        decoder
            .array(4)
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let salt: [u8; 16] = decoder
            .fixed_bytes()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let m_kib = u32::try_from(
            decoder
                .unsigned()
                .map_err(|_| IdentityError::InvalidRecoveryCard)?,
        )
        .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let t_cost = u32::try_from(
            decoder
                .unsigned()
                .map_err(|_| IdentityError::InvalidRecoveryCard)?,
        )
        .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let p_cost = u32::try_from(
            decoder
                .unsigned()
                .map_err(|_| IdentityError::InvalidRecoveryCard)?,
        )
        .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let params = Argon2idParams {
            m_kib,
            t_cost,
            p_cost,
        };
        params.validate()?;

        let nonce: [u8; 24] = decoder
            .fixed_bytes()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;
        let ciphertext = decoder
            .bytes()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?
            .to_vec();
        decoder
            .finish()
            .map_err(|_| IdentityError::InvalidRecoveryCard)?;

        if ciphertext.len() < 16 {
            return Err(IdentityError::InvalidRecoveryCard);
        }

        Ok(Self {
            card_type,
            user,
            profile,
            hint,
            salt,
            params,
            nonce,
            ciphertext,
        })
    }

    /// Decode from either raw canonical CBOR bytes or `noosalt-recovery-v1:...` ASCII armor.
    pub fn from_bytes_or_armor(input: &[u8]) -> Result<Self, IdentityError> {
        if let Ok(text) = std::str::from_utf8(input) {
            let trimmed = text.trim();
            if let Some(rest) = trimmed.strip_prefix(ENCRYPTED_CARD_ARMOR_PREFIX) {
                let cleaned: String = rest.chars().filter(|c| !c.is_ascii_whitespace()).collect();
                if cleaned.len() > MAX_ENCRYPTED_CARD_BYTES * 2 {
                    return Err(IdentityError::InvalidRecoveryCard);
                }
                let decoded = URL_SAFE_NO_PAD
                    .decode(cleaned.as_bytes())
                    .map_err(|_| IdentityError::InvalidRecoveryCard)?;
                return Self::from_bytes(&decoded);
            }
        }
        Self::from_bytes(input)
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::default();
        encoder.array(9);
        encode_header(
            &mut encoder,
            &self.card_type,
            self.user,
            self.profile,
            self.hint.as_deref(),
            &self.salt,
            self.params,
            &self.nonce,
        );
        encoder.bytes(&self.ciphertext);
        encoder.into_bytes()
    }

    pub fn to_armor(&self) -> String {
        format!(
            "{ENCRYPTED_CARD_ARMOR_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(self.to_bytes())
        )
    }

    pub fn preview(&self) -> EncryptedRecoveryCardPreview {
        EncryptedRecoveryCardPreview {
            card_type: self.card_type.clone(),
            user: self.user,
            profile: self.profile,
            hint: self.hint.clone(),
        }
    }

    pub fn card_type(&self) -> &str {
        &self.card_type
    }

    pub fn user(&self) -> UserId {
        self.user
    }

    pub fn profile(&self) -> IdentityProfileId {
        self.profile
    }

    pub fn hint(&self) -> Option<&str> {
        self.hint.as_deref()
    }

    /// Decrypt and authenticate the recovery card with the user's password.
    pub fn open(&self, password: &str) -> Result<RecoveryCard, IdentityError> {
        if self.card_type != PASSWORD_CARD_TYPE {
            return Err(IdentityError::UnsupportedRecoveryCardType);
        }
        self.params.validate()?;
        let normalized_pwd = Zeroizing::new(password.nfkc().collect::<String>());
        if normalized_pwd.trim().is_empty() {
            return Err(IdentityError::WrongRecoveryPassword);
        }
        let key = derive_key(normalized_pwd.as_str(), &self.salt, self.params)?;
        let aad = encode_aad(
            &self.card_type,
            self.user,
            self.profile,
            self.hint.as_deref(),
            &self.salt,
            self.params,
            &self.nonce,
        );
        if self.ciphertext.len() < 16 {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        let (ct, tag) = self.ciphertext.split_at(self.ciphertext.len() - 16);
        let mut plaintext = Zeroizing::new(ct.to_vec());
        XChaCha20Poly1305::new(key.as_ref().into())
            .decrypt_in_place_detached(
                XNonce::from_slice(&self.nonce),
                &aad,
                &mut plaintext,
                Tag::from_slice(tag),
            )
            .map_err(|_| IdentityError::WrongRecoveryPassword)?;
        let card =
            RecoveryCard::import(&plaintext).map_err(|_| IdentityError::InvalidRecoveryCard)?;
        if card.binding().user != self.user || card.binding().profile != self.profile {
            return Err(IdentityError::InvalidRecoveryCard);
        }
        Ok(card)
    }
}

fn normalize_hint(hint: Option<&str>) -> Result<Option<String>, IdentityError> {
    let Some(raw) = hint else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_RECOVERY_HINT_BYTES {
        return Err(IdentityError::HintTooLong);
    }
    Ok(Some(trimmed.to_owned()))
}

fn derive_key(
    normalized_password: &str,
    salt: &[u8; 16],
    params: Argon2idParams,
) -> Result<Zeroizing<[u8; 32]>, IdentityError> {
    let argon_params = params.validate()?;
    let mut blocks = vec![Block::new(); argon_params.block_count()];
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
    res.map_err(|_| IdentityError::InvalidRecoveryCard)?;
    Ok(key)
}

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

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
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
mod tests;
