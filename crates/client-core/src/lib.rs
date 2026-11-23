#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Unified L3.5 peer client facade shared across graphical and terminal shells.

pub mod accounts;
pub mod bundle;
pub mod error;
pub mod host;
pub mod keyhost;
pub mod model;
pub mod path;
mod sys_backend;

use protocol_types::{IdentityProfileId, ProtocolProfileId};

pub const CLIENT_IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xa1; 32]);
pub const CLIENT_PROTOCOL_PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xb1; 32]);

pub use bundle::{
    InvitationBundleV1, InvitationEntrypoint, PairingBundleV1, RecoveryAssistBundleV1,
    inspect_invitation_bundle, inspect_pairing_bundle, inspect_recovery_assist_bundle,
};
pub use error::{ClientError, ClientErrorCode};
pub use host::{clear_space_icon, set_space_icon};
pub use model::*;
pub use path::{ParsedSpacePath, parse_space_path};
