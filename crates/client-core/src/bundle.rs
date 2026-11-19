use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use replica_kernel::replication::{DomainInvitationV1, PairingOfferV1};

use crate::error::ClientError;
use crate::model::{BundleKind, BundlePreview};

#[derive(Debug)]
pub struct PairingBundleV1 {
    pub offer: PairingOfferV1,
    pub addrs: Vec<String>,
}

impl PairingBundleV1 {
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_canonical_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = hex::decode(s.trim()).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&bytes)
    }
}

impl WireValue for PairingBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.offer.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let offer = PairingOfferV1::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text()?.to_owned());
        }
        Ok(Self { offer, addrs })
    }
}

#[derive(Debug)]
pub struct InvitationBundleV1 {
    pub invitation: DomainInvitationV1,
    pub addrs: Vec<String>,
}

impl InvitationBundleV1 {
    pub fn to_hex(&self) -> String {
        hex::encode(self.to_canonical_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = hex::decode(s.trim()).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&bytes)
    }
}

impl WireValue for InvitationBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text()?.to_owned());
        }
        Ok(Self { invitation, addrs })
    }
}

pub fn inspect_pairing_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = PairingBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid pairing bundle: {err:?}")))?;
    Ok(BundlePreview {
        kind: BundleKind::Pairing,
        id_hex: hex::encode(bundle.offer.ceremony.as_bytes()),
        addrs: bundle.addrs,
    })
}

pub fn inspect_invitation_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = InvitationBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid invitation bundle: {err:?}")))?;
    Ok(BundlePreview {
        kind: BundleKind::Invitation,
        id_hex: hex::encode(bundle.invitation.invitation.as_bytes()),
        addrs: bundle.addrs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_crypto::{CeremonySecret, DeviceSigner, DeviceSigningKey, EntropySource};
    use protocol_types::{
        DeviceRef, DomainControlId, EndpointId, IdentityProfileId, ObjectId, ProtocolProfileId,
        SpaceId, UserControlId, UserId,
    };
    use replica_kernel::Subject;
    use replica_kernel::authority::Role;

    struct FixedEntropy([u8; 32]);

    impl EntropySource for FixedEntropy {
        fn fill_256_bits(
            &mut self,
            dest: &mut [u8; 32],
        ) -> Result<(), protocol_crypto::EntropyUnavailable> {
            *dest = self.0;
            self.0[0] = self.0[0].wrapping_add(1);
            Ok(())
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn pairing_and_invitation_bundles_roundtrip_on_native_and_wasm() {
        let mut entropy = FixedEntropy([7; 32]);
        let key = DeviceSigningKey::generate(&mut entropy).unwrap();
        let user = UserId::from_bytes([1; 32]);
        let approver = DeviceRef {
            subject: Subject {
                user,
                device: key.device_id(),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([2; 32])),
        };
        let offer = PairingOfferV1::sign(
            CeremonySecret::generate(&mut entropy).unwrap(),
            ProtocolProfileId::from_bytes([3; 32]),
            IdentityProfileId::from_bytes([4; 32]),
            user,
            approver,
            EndpointId::from_bytes([5; 32]),
            &key,
        )
        .unwrap();
        let pairing_bundle = PairingBundleV1 {
            offer,
            addrs: vec!["127.0.0.1:4433".to_owned()],
        };
        let preview = inspect_pairing_bundle(&pairing_bundle.to_hex()).unwrap();
        assert_eq!(preview.kind, BundleKind::Pairing);
        assert_eq!(preview.addrs, vec!["127.0.0.1:4433"]);

        let space = SpaceId::from_bytes([6; 32]);
        let inv = DomainInvitationV1::sign(
            CeremonySecret::generate(&mut entropy).unwrap(),
            ProtocolProfileId::from_bytes([3; 32]),
            approver,
            EndpointId::from_bytes([5; 32]),
            Vec::new(),
            space.default_domain(),
            DomainControlId::from_object_id(ObjectId::from_bytes([8; 32])),
            Some(space),
            Role::Editor,
            true,
            None,
            &key,
        )
        .unwrap();
        let inv_bundle = InvitationBundleV1 {
            invitation: inv,
            addrs: vec!["127.0.0.1:5544".to_owned()],
        };
        let inv_preview = inspect_invitation_bundle(&inv_bundle.to_hex()).unwrap();
        assert_eq!(inv_preview.kind, BundleKind::Invitation);
        assert_eq!(inv_preview.addrs, vec!["127.0.0.1:5544"]);

        assert!(inspect_pairing_bundle("zz").is_err());
        assert!(inspect_invitation_bundle("").is_err());
    }
}
