use protocol_types::EndpointId;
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

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InvitationEntrypoint {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
}

impl WireValue for InvitationEntrypoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.endpoint.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let endpoint = EndpointId::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text()?.to_owned());
        }
        Ok(Self { endpoint, addrs })
    }
}

#[derive(Debug)]
pub struct InvitationBundleV1 {
    pub invitation: DomainInvitationV1,
    pub entrypoints: Vec<InvitationEntrypoint>,
    pub hint_space_name: Option<String>,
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
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.invitation.encode(encoder);
        encoder.array(self.entrypoints.len() as u64);
        for ep in &self.entrypoints {
            ep.encode(encoder);
        }
        match &self.hint_space_name {
            Some(name) => encoder.text(name),
            None => encoder.null(),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let invitation = DomainInvitationV1::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut entrypoints = Vec::new();
        for _ in 0..len {
            entrypoints.push(InvitationEntrypoint::decode(decoder)?);
        }
        let hint_space_name = decoder.optional_text()?.map(str::to_owned);
        Ok(Self {
            invitation,
            entrypoints,
            hint_space_name,
        })
    }
}

#[derive(Debug)]
pub struct RecoveryAssistBundleV1 {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
}

impl RecoveryAssistBundleV1 {
    const PURPOSE: &'static [u8] = b"noosalt-recovery-assist-v1";

    pub fn to_hex(&self) -> String {
        hex::encode(self.to_canonical_bytes())
    }

    pub fn from_hex(s: &str) -> Result<Self, DecodeError> {
        let bytes = hex::decode(s.trim()).map_err(|_| DecodeError::InvalidValue)?;
        Self::from_canonical_bytes(&bytes)
    }
}

impl WireValue for RecoveryAssistBundleV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.bytes(Self::PURPOSE);
        self.endpoint.encode(encoder);
        encoder.array(self.addrs.len() as u64);
        for addr in &self.addrs {
            encoder.text(addr);
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        if decoder.bytes()? != Self::PURPOSE {
            return Err(DecodeError::InvalidValue);
        }
        let endpoint = EndpointId::decode(decoder)?;
        let len = decoder.array_len()?;
        let mut addrs = Vec::new();
        for _ in 0..len {
            addrs.push(decoder.text()?.to_owned());
        }
        Ok(Self { endpoint, addrs })
    }
}

pub fn inspect_pairing_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = PairingBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid pairing bundle: {err:?}")))?;
    Ok(BundlePreview {
        kind: BundleKind::Pairing,
        id_hex: hex::encode(bundle.offer.ceremony.as_bytes()),
        user_hex: Some(hex::encode(bundle.offer.user.as_bytes())),
        addrs: bundle.addrs,
    })
}

pub fn inspect_invitation_bundle(bundle_hex: &str) -> Result<BundlePreview, ClientError> {
    let bundle = InvitationBundleV1::from_hex(bundle_hex)
        .map_err(|err| ClientError::invalid_input(format!("invalid invitation bundle: {err:?}")))?;
    Ok(BundlePreview {
        kind: BundleKind::Invitation,
        id_hex: hex::encode(bundle.invitation.invitation_id().as_bytes()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use protocol_crypto::{CeremonySecret, DeviceSigner, DeviceSigningKey, EntropySource};
    use protocol_types::{
        DeviceRef, DomainControlId, EndpointId, IdentityProfileId, ObjectId, ProtocolProfileId,
        SpaceId, UserControlId, UserId,
    };
    use replica_kernel::authority::Role;
    use replica_kernel::{GrantAction, GrantAudience, Subject};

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
        assert_eq!(
            preview.user_hex.as_deref(),
            Some(hex::encode(user.as_bytes()).as_str())
        );
        assert_eq!(preview.addrs, vec!["127.0.0.1:4433"]);

        let space = SpaceId::from_bytes([6; 32]);
        let issuer_ep = EndpointId::from_bytes([5; 32]);
        let inv = DomainInvitationV1::sign(
            CeremonySecret::generate(&mut entropy).unwrap(),
            ProtocolProfileId::from_bytes([3; 32]),
            approver,
            issuer_ep,
            Vec::new(),
            Some(999_999),
            GrantAction::AdmitMember {
                domain: space.default_domain(),
                domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([8; 32])),
                space: Some(space),
                role: Role::Editor,
                include_history: true,
                audience: GrantAudience::Open { max_uses: Some(3) },
            },
            &key,
        )
        .unwrap();
        let inv_bundle = InvitationBundleV1 {
            invitation: inv,
            entrypoints: vec![InvitationEntrypoint {
                endpoint: issuer_ep,
                addrs: vec!["127.0.0.1:5544".to_owned()],
            }],
            hint_space_name: Some("Studio".to_owned()),
        };
        let inv_preview = inspect_invitation_bundle(&inv_bundle.to_hex()).unwrap();
        assert_eq!(inv_preview.kind, BundleKind::Invitation);
        assert_eq!(inv_preview.user_hex, None);
        assert_eq!(inv_preview.addrs, vec!["127.0.0.1:5544"]);

        assert!(inspect_pairing_bundle("zz").is_err());
        assert!(inspect_invitation_bundle("").is_err());

        let assist_bundle = RecoveryAssistBundleV1 {
            endpoint: EndpointId::from_bytes([9; 32]),
            addrs: vec!["127.0.0.1:6655".to_owned()],
        };
        let assist_preview = inspect_recovery_assist_bundle(&assist_bundle.to_hex()).unwrap();
        assert_eq!(assist_preview.kind, BundleKind::RecoveryAssist);
        assert_eq!(assist_preview.user_hex, None);
        assert_eq!(assist_preview.id_hex, hex::encode([9; 32]));
        assert_eq!(assist_preview.addrs, vec!["127.0.0.1:6655"]);
        assert!(inspect_recovery_assist_bundle("").is_err());
        assert!(inspect_recovery_assist_bundle(&pairing_bundle.to_hex()).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn huge_cbor_array_headers_reject_cleanly_without_oom() {
        // Malicious InvitationEntrypoint claiming u64::MAX addrs with no payload bytes.
        let mut ep_enc = Encoder::default();
        ep_enc.array(2);
        EndpointId::from_bytes([0xaa; 32]).encode(&mut ep_enc);
        ep_enc.array(u64::MAX);
        assert!(InvitationEntrypoint::from_canonical_bytes(&ep_enc.into_bytes()).is_err());

        // Malicious InvitationBundleV1 claiming huge entrypoints array.
        let mut entropy = FixedEntropy([9; 32]);
        let key = DeviceSigningKey::generate(&mut entropy).unwrap();
        let user = UserId::from_bytes([1; 32]);
        let approver = DeviceRef {
            subject: Subject {
                user,
                device: key.device_id(),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([2; 32])),
        };
        let space = SpaceId::from_bytes([6; 32]);
        let issuer_ep = EndpointId::from_bytes([5; 32]);
        let inv = DomainInvitationV1::sign(
            CeremonySecret::generate(&mut entropy).unwrap(),
            ProtocolProfileId::from_bytes([3; 32]),
            approver,
            issuer_ep,
            Vec::new(),
            Some(999_999),
            GrantAction::AdmitMember {
                domain: space.default_domain(),
                domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([8; 32])),
                space: Some(space),
                role: Role::Editor,
                include_history: true,
                audience: GrantAudience::Open { max_uses: Some(3) },
            },
            &key,
        )
        .unwrap();

        let mut bundle_enc = Encoder::default();
        bundle_enc.array(4);
        SchemaVersion.encode(&mut bundle_enc);
        inv.encode(&mut bundle_enc);
        bundle_enc.array(1_u64 << 40);
        assert!(InvitationBundleV1::from_canonical_bytes(&bundle_enc.into_bytes()).is_err());
    }
}
