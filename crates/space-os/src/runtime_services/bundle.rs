use std::num::NonZeroU64;

use peer_fabric::{GrantableRole, InvitationBundleV1, PairingBundleV1, RecoveryAssistBundleV1};

use super::error::ClientError;
use super::model::{BundleKind, BundlePreview, GrantableRoleKind, InvitationBundlePreview};

pub fn inspect_pairing_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = PairingBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid pairing bundle: {err:?}")))?;
    Ok(BundlePreview {
        kind: BundleKind::Pairing,
        id_hex: hex::encode(bundle.offer.ceremony.as_bytes()),
        user_hex: Some(hex::encode(bundle.offer.user().as_bytes())),
        addrs: bundle.addrs,
    })
}

pub fn inspect_invitation_bundle(bundle_hex: &str) -> Result<InvitationBundlePreview, ClientError> {
    let bundle = InvitationBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid invitation bundle: {err:?}")))?;
    let role = match bundle.invitation.grant.role {
        GrantableRole::Manager => GrantableRoleKind::Manager,
        GrantableRole::Editor => GrantableRoleKind::Editor,
        GrantableRole::Viewer => GrantableRoleKind::Viewer,
    };
    Ok(InvitationBundlePreview {
        invitation_hex: hex::encode(bundle.invitation.grant.grant_id.as_bytes()),
        domain_hex: hex::encode(bundle.invitation.domain.as_bytes()),
        space_hex: bundle.invitation.space.map(|s| hex::encode(s.as_bytes())),
        role,
        inviter_hex: hex::encode(bundle.invitation.grant.issuer.user.as_bytes()),
        expires_at_unix_secs: bundle
            .invitation
            .grant
            .expires_at_unix_secs
            .and_then(NonZeroU64::new),
        hint_space_name: bundle.hint_space_name,
    })
}

pub fn inspect_recovery_assist_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = RecoveryAssistBundleV1::from_hex(bundle_hex).map_err(|err| {
        ClientError::invalid_input(format!("invalid recovery assist bundle: {err:?}"))
    })?;
    Ok(BundlePreview {
        kind: BundleKind::RecoveryAssist,
        id_hex: hex::encode(bundle.endpoint.as_bytes()),
        user_hex: None,
        addrs: bundle.addrs,
    })
}
