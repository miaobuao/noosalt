//! Recovery material and purpose-limited root signatures, without daily control state.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

mod encrypted_card;
mod recovery;
mod recovery_card;
mod recovery_target;

pub use encrypted_card::{
    Argon2idParams, ENCRYPTED_CARD_ARMOR_PREFIX, EncryptedRecoveryCard,
    EncryptedRecoveryCardPreview, MAX_RECOVERY_HINT_BYTES, MIN_RECOVERY_PASSWORD_CHARS,
    PASSWORD_CARD_TYPE,
};
pub use protocol_crypto::{EntropySource, EntropyUnavailable};
pub use recovery::{IdentityError, RecoveryPhrase, RecoveryWords};
pub use recovery_card::{RecoveryCard, RecoveryCardBytes};
pub use recovery_target::{
    RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost, RecoveryMaterialReceipt,
    RecoverySetupRequest,
};
