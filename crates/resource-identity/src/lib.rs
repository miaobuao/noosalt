//! Recovery material and purpose-limited root signatures, without daily control state.

mod recovery;

pub use recovery::{IdentityError, RecoveryPhrase, RecoveryWords};
pub use resource_crypto::{EntropySource, EntropyUnavailable};
