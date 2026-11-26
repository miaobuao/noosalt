use peer_fabric::{InvitationBundleV1, PairingBundleV1, RecoveryAssistBundleV1};

use super::error::ClientError;
use super::model::{BundleKind, BundlePreview};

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

pub fn inspect_invitation_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = InvitationBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid invitation bundle: {err:?}")))?;
    Ok(BundlePreview {
        kind: BundleKind::Invitation,
        id_hex: hex::encode(bundle.invitation.grant.grant_id.as_bytes()),
        user_hex: None,
        addrs: bundle
            .entrypoints
            .into_iter()
            .flat_map(|ep| ep.addrs)
            .collect(),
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
