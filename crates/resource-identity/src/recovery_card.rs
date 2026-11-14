use bip39::Language;
use resource_crypto::{EntropySource, RecoveryMaterialBinding};
use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::recovery::RecoveryPublicKey;
use resource_types::{IdentityProfileId, OperationId, RecoveryCardId, UserId};
use zeroize::Zeroizing;

use crate::{IdentityError, RecoveryPhrase};

const PURPOSE: &[u8] = b"resource-recovery-card-v1";

/// Explicitly exported recovery material, not an encrypted backup or permission
/// certificate. Never place it in ordinary installation records or attachments.
/// It deliberately has no Debug, Clone or general-purpose WireValue codec.
///
/// ```compile_fail
/// use resource_identity::RecoveryCard;
/// use resource_types::codec::WireValue;
/// fn ordinary_record(card: &RecoveryCard) { card.to_canonical_bytes(); }
/// ```
pub struct RecoveryCard {
    operation: OperationId,
    binding: RecoveryMaterialBinding,
    phrase: RecoveryPhrase,
}

/// Deliberate plaintext disclosure to an approved recovery destination only.
/// The allocation is wiped on drop; persistence/copies belong to the recipient.
///
/// ```compile_fail
/// use resource_identity::RecoveryCardBytes;
/// fn log(card: &RecoveryCardBytes) { println!("{card:?}"); }
/// ```
pub struct RecoveryCardBytes(Zeroizing<Vec<u8>>);

impl RecoveryCardBytes {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl RecoveryCard {
    pub fn generate(
        operation: OperationId,
        profile: IdentityProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<Self, IdentityError> {
        let phrase = RecoveryPhrase::generate(entropy)?;
        Ok(Self {
            operation,
            binding: RecoveryMaterialBinding {
                user: phrase.user_id(),
                profile,
                public_key: phrase.recovery_public_key(),
            },
            phrase,
        })
    }

    /// Strict portable artifact input, not a permissive mnemonic text editor.
    /// Metadata is checked against the words, never used as authority by itself.
    pub fn import(bytes: &[u8]) -> Result<Self, IdentityError> {
        let invalid = || IdentityError::InvalidRecoveryCard;
        if bytes.len() > Self::maximum_encoded_length() {
            return Err(invalid());
        }
        let parsed = || -> Result<_, DecodeError> {
            let mut decoder = Decoder::new(bytes);
            decoder.array(7)?;
            SchemaVersion::decode(&mut decoder)?;
            if decoder.bytes()? != PURPOSE {
                return Err(DecodeError::UnsupportedProfile);
            }
            let operation = OperationId::decode(&mut decoder)?;
            let profile = IdentityProfileId::decode(&mut decoder)?;
            let user = UserId::decode(&mut decoder)?;
            let public_key = RecoveryPublicKey::decode(&mut decoder)?;
            let words = decoder.text()?;
            decoder.finish()?;
            Ok((
                operation,
                RecoveryMaterialBinding {
                    user,
                    profile,
                    public_key,
                },
                words,
            ))
        };
        let (operation, binding, words) = parsed().map_err(|_| invalid())?;
        let phrase = RecoveryPhrase::import(words, "").map_err(|_| invalid())?;
        if phrase.expose_words().as_str() != words
            || phrase.user_id() != binding.user
            || phrase.recovery_public_key() != binding.public_key
        {
            return Err(invalid());
        }
        Ok(Self {
            operation,
            binding,
            phrase,
        })
    }

    pub fn operation(&self) -> OperationId {
        self.operation
    }

    pub fn binding(&self) -> RecoveryMaterialBinding {
        self.binding
    }

    /// Borrow only inside the trusted initialization/recovery ceremony.
    pub fn phrase(&self) -> &RecoveryPhrase {
        &self.phrase
    }

    pub fn id(&self) -> RecoveryCardId {
        RecoveryCardId::for_card(self.expose_bytes().as_bytes())
    }

    pub fn expose_bytes(&self) -> RecoveryCardBytes {
        let words = self.phrase.expose_words();
        RecoveryCardBytes(Zeroizing::new(encode(
            self.operation,
            self.binding,
            words.as_str(),
        )))
    }

    /// Protocol-derived bound: fixed fields and exactly 24 words from the
    /// fixed English BIP39 vocabulary. Not a user/file-count budget.
    pub fn maximum_encoded_length() -> usize {
        let longest = Language::English
            .word_list()
            .iter()
            .map(|word| word.len())
            .max()
            .unwrap();
        let words = "a".repeat(24 * longest + 23);
        encode(
            OperationId::from_bytes([0; 32]),
            RecoveryMaterialBinding {
                user: UserId::from_bytes([0; 32]),
                profile: IdentityProfileId::from_bytes([0; 32]),
                public_key: RecoveryPublicKey::from_bytes([0; 32]),
            },
            &words,
        )
        .len()
    }
}

fn encode(operation: OperationId, binding: RecoveryMaterialBinding, words: &str) -> Vec<u8> {
    let mut encoder = Encoder::default();
    encoder.array(7);
    SchemaVersion.encode(&mut encoder);
    encoder.bytes(PURPOSE);
    operation.encode(&mut encoder);
    binding.profile.encode(&mut encoder);
    binding.user.encode(&mut encoder);
    binding.public_key.encode(&mut encoder);
    encoder.text(words);
    encoder.into_bytes()
}

#[cfg(test)]
mod tests;
