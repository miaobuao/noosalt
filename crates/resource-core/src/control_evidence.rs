use resource_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use resource_types::control::ControlScope;
use resource_types::{AccessDomainId, DomainControlId, IdentityProfileId, UserControlId, UserId};

use crate::authority::{DomainChange, DomainGenesis, DomainProposal, DomainRecovery};
use crate::identity::{DeviceChanges, Identity, UserGenesis, UserRecovery};
use crate::{ControlRecord, ControlTransition, RuleError};

/// A scoped address for an original, not permission to disclose it to a peer.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ControlEvidenceKey {
    User(UserId, UserControlId),
    Domain(AccessDomainId, DomainControlId),
}

impl WireValue for ControlEvidenceKey {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        match self {
            Self::User(user, control) => {
                encoder.unsigned(0);
                user.encode(encoder);
                control.encode(encoder);
            }
            Self::Domain(domain, control) => {
                encoder.unsigned(1);
                domain.encode(encoder);
                control.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::User(
                UserId::decode(decoder)?,
                UserControlId::decode(decoder)?,
            )),
            1 => Ok(Self::Domain(
                AccessDomainId::decode(decoder)?,
                DomainControlId::decode(decoder)?,
            )),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

/// Signed originals from the local journal. Bootstrap approval and local seal
/// completion are deliberately absent. Recipients must verify the originals
/// through the kernel under independently approved trust anchors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlEvidence {
    UserGenesis(Box<UserGenesis>),
    UserControl(Box<ControlRecord<DeviceChanges>>),
    UserRecovery(Box<UserRecovery>),
    DomainGenesis(Box<DomainGenesis>),
    DomainControl(Box<ControlRecord<DomainProposal>>),
    DomainRecovery(Box<DomainRecovery>),
}

impl WireValue for ControlEvidence {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(3);
        SchemaVersion.encode(encoder);
        match self {
            Self::UserGenesis(value) => {
                encoder.unsigned(0);
                value.encode(encoder);
            }
            Self::UserControl(value) => {
                encoder.unsigned(1);
                value.encode(encoder);
            }
            Self::UserRecovery(value) => {
                encoder.unsigned(2);
                value.encode(encoder);
            }
            Self::DomainGenesis(value) => {
                encoder.unsigned(3);
                value.encode(encoder);
            }
            Self::DomainControl(value) => {
                encoder.unsigned(4);
                value.encode(encoder);
            }
            Self::DomainRecovery(value) => {
                encoder.unsigned(5);
                value.encode(encoder);
            }
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(3)?;
        SchemaVersion::decode(decoder)?;
        match decoder.unsigned()? {
            0 => Ok(Self::UserGenesis(Box::new(UserGenesis::decode(decoder)?))),
            1 => {
                let record = ControlRecord::<DeviceChanges>::decode(decoder)?;
                if !matches!(record.request.body.scope, ControlScope::User(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::UserControl(Box::new(record)))
            }
            2 => Ok(Self::UserRecovery(Box::new(UserRecovery::decode(decoder)?))),
            3 => Ok(Self::DomainGenesis(Box::new(DomainGenesis::decode(
                decoder,
            )?))),
            4 => {
                let record = ControlRecord::<DomainProposal>::decode(decoder)?;
                if !matches!(record.request.body.scope, ControlScope::Domain(_)) {
                    return Err(DecodeError::InvalidValue);
                }
                Ok(Self::DomainControl(Box::new(record)))
            }
            5 => Ok(Self::DomainRecovery(Box::new(DomainRecovery::decode(
                decoder,
            )?))),
            _ => Err(DecodeError::UnsupportedProfile),
        }
    }
}

impl ControlEvidence {
    pub fn key(&self) -> Option<ControlEvidenceKey> {
        match self {
            Self::UserGenesis(value) => Some(ControlEvidenceKey::User(value.user, value.id())),
            Self::UserControl(value) => {
                let ControlScope::User(user) = value.request.body.scope else {
                    return None;
                };
                Some(ControlEvidenceKey::User(
                    user,
                    UserControlId::from_object_id(value.object_id()),
                ))
            }
            Self::UserRecovery(value) => Some(ControlEvidenceKey::User(value.user, value.id())),
            Self::DomainGenesis(value) => {
                Some(ControlEvidenceKey::Domain(value.domain, value.id()))
            }
            Self::DomainControl(value) => {
                let ControlScope::Domain(domain) = value.request.body.scope else {
                    return None;
                };
                Some(ControlEvidenceKey::Domain(
                    domain,
                    DomainControlId::from_object_id(value.object_id()),
                ))
            }
            Self::DomainRecovery(value) => {
                Some(ControlEvidenceKey::Domain(value.domain, value.id()))
            }
        }
    }

    /// Direct parent and identity-frontier originals referenced by this claim.
    /// Callers deduplicate scoped keys; `None` rejects a malformed control scope.
    pub fn dependencies(&self) -> Option<Vec<ControlEvidenceKey>> {
        match self {
            Self::UserGenesis(_) => Some(Vec::new()),
            Self::UserControl(record) => {
                let ControlScope::User(user) = record.request.body.scope else {
                    return None;
                };
                let request = &record.request.body;
                Some(vec![
                    ControlEvidenceKey::User(user, request.predecessor),
                    ControlEvidenceKey::User(
                        request.requester.subject.user,
                        request.requester.control,
                    ),
                    ControlEvidenceKey::User(record.host.subject.user, record.host.control),
                ])
            }
            Self::UserRecovery(recovery) => {
                let mut required: Vec<_> = recovery
                    .parents
                    .as_slice()
                    .iter()
                    .map(|&parent| ControlEvidenceKey::User(recovery.user, parent))
                    .collect();
                if !recovery.parents.as_slice().contains(&recovery.selected) {
                    required.push(ControlEvidenceKey::User(recovery.user, recovery.selected));
                }
                Some(required)
            }
            Self::DomainGenesis(genesis) => Some(
                genesis
                    .user_control_dependencies()
                    .into_iter()
                    .map(|(user, control)| ControlEvidenceKey::User(user, control))
                    .collect(),
            ),
            Self::DomainControl(record) => {
                let ControlScope::Domain(domain) = record.request.body.scope else {
                    return None;
                };
                let request = &record.request.body;
                let mut required = vec![ControlEvidenceKey::Domain(domain, request.predecessor)];
                if let DomainChange::GrantHistory { grant } = &request.action.change {
                    required.push(ControlEvidenceKey::Domain(domain, grant.plan.policy));
                }
                required.extend(
                    record
                        .user_control_dependencies()
                        .into_iter()
                        .map(|(user, control)| ControlEvidenceKey::User(user, control)),
                );
                Some(required)
            }
            Self::DomainRecovery(recovery) => {
                let mut required: Vec<_> = recovery
                    .parents
                    .as_slice()
                    .iter()
                    .map(|&parent| ControlEvidenceKey::Domain(recovery.domain, parent))
                    .collect();
                if !recovery.parents.as_slice().contains(&recovery.selected) {
                    required.push(ControlEvidenceKey::Domain(
                        recovery.domain,
                        recovery.selected,
                    ));
                }
                required.extend(
                    recovery
                        .user_control_dependencies()
                        .into_iter()
                        .map(|(user, control)| ControlEvidenceKey::User(user, control)),
                );
                Some(required)
            }
        }
    }

    pub fn from_transition(transition: ControlTransition) -> Option<Self> {
        match transition {
            ControlTransition::InitializeUser { genesis, .. } => Some(Self::UserGenesis(genesis)),
            ControlTransition::ObserveUser(value) => Some(Self::UserControl(value)),
            ControlTransition::RecoverUser(value) => Some(Self::UserRecovery(value)),
            ControlTransition::CreateDomain(value) => Some(Self::DomainGenesis(value)),
            ControlTransition::ObserveDomain(value) => Some(Self::DomainControl(value)),
            ControlTransition::RecoverDomain(value) => Some(Self::DomainRecovery(value)),
            ControlTransition::FinishDomain { .. } => None,
        }
    }
}

/// Replay a user-identity control closure anchored strictly to its root
/// `UserGenesis`. Rejects empty closures, non-user controls, and mismatches.
pub fn replay_user_identity(
    controls: &[ControlEvidence],
    expected_user: UserId,
    expected_profile: IdentityProfileId,
) -> Result<Identity, RuleError> {
    let Some((ControlEvidence::UserGenesis(genesis), rest)) = controls.split_first() else {
        return Err(RuleError::WrongScope);
    };
    let mut identity = Identity::initialize(genesis, expected_user, expected_profile)?;
    for item in rest {
        match item {
            ControlEvidence::UserControl(record) => {
                identity.observe(record)?;
            }
            ControlEvidence::UserRecovery(recovery) => {
                identity.recover(recovery)?;
            }
            _ => return Err(RuleError::WrongScope),
        }
    }
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::Role;
    use crate::identity::DeviceRegistration;
    use crate::{Appointment, DeviceRef, Request, SignedRequest, Subject};
    use resource_crypto::{
        DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropyUnavailable, ManagementSigningKey,
    };
    use resource_identity::RecoveryPhrase;
    use resource_types::seal::HistorySeal;
    use resource_types::{
        CanonicalSet, Ed25519Signature, EndpointId, IdentityProfileId, IntentNonce, ObjectId,
    };

    struct FixedEntropy(u8);

    impl resource_crypto::EntropySource for FixedEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn canonical_wire_round_trip_and_scope_validation_for_control_evidence() {
        let mut entropy = FixedEntropy(0x21);
        let root = RecoveryPhrase::generate(&mut entropy).unwrap();
        let user = root.user_id();
        let device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let subject = Subject {
            user,
            device: device.device_id(),
        };
        let user_mgr =
            ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
        let registration = DeviceRegistration::sign(
            user,
            EndpointId::from_bytes([0x31; 32]),
            [0x32; 32],
            &device,
        )
        .unwrap();
        let user_genesis = UserGenesis::sign(
            IdentityProfileId::from_bytes([0xa1; 32]),
            registration,
            Appointment::new(0, subject, &user_mgr).unwrap(),
            root.recovery_public_key(),
            &root,
        )
        .unwrap();
        let dev_ref = DeviceRef {
            subject,
            control: user_genesis.id(),
        };
        let extra_device = DeviceSigningKey::generate(&mut entropy).unwrap();
        let extra_reg = DeviceRegistration::sign(
            user,
            EndpointId::from_bytes([0x33; 32]),
            [0x34; 32],
            &extra_device,
        )
        .unwrap();
        let user_control = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::User(user),
                    predecessor: user_genesis.id(),
                    term: 0,
                    requester: dev_ref,
                    nonce: IntentNonce::from_bytes([1; 32]),
                    action: DeviceChanges {
                        enroll: vec![extra_reg],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                &device,
            )
            .unwrap(),
            dev_ref,
            &user_mgr,
        )
        .unwrap();
        let next_user_mgr =
            ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
        let user_recovery = UserRecovery::sign(
            CanonicalSet::new(vec![user_genesis.id()]),
            user_genesis.id(),
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, subject, &next_user_mgr).unwrap()),
            },
            IntentNonce::from_bytes([2; 32]),
            &root,
        )
        .unwrap();

        let domain = AccessDomainId::from_bytes([0xd0; 32]);
        let dom_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut entropy).unwrap();
        let dom_genesis = DomainGenesis::sign(
            domain,
            dev_ref,
            Appointment::new(0, subject, &dom_mgr).unwrap(),
            dev_ref,
            DomainIndexKey::from_bytes(domain, [0xd1; 32]).commitment(),
            IntentNonce::from_bytes([3; 32]),
            &device,
        )
        .unwrap();
        let dom_control = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(domain),
                    predecessor: dom_genesis.id(),
                    term: 0,
                    requester: dev_ref,
                    nonce: IntentNonce::from_bytes([4; 32]),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: UserId::from_bytes([0xee; 32]),
                            role: Some(Role::Viewer),
                        },
                        seal: HistorySeal::empty(domain),
                    },
                },
                &device,
            )
            .unwrap(),
            dev_ref,
            &dom_mgr,
        )
        .unwrap();
        let next_dom_mgr =
            ManagementSigningKey::generate(ControlScope::Domain(domain), &mut entropy).unwrap();
        let dom_recovery = DomainRecovery::sign(
            DomainRecovery {
                domain,
                owner: user,
                parents: CanonicalSet::new(vec![dom_genesis.id()]),
                selected: dom_genesis.id(),
                manager: Appointment::new(1, subject, &next_dom_mgr).unwrap(),
                host: dev_ref,
                nonce: IntentNonce::from_bytes([5; 32]),
                signature: Ed25519Signature::from_bytes([0; 64]),
            },
            &root,
        )
        .unwrap();

        for key in [
            ControlEvidenceKey::User(user, user_genesis.id()),
            ControlEvidenceKey::Domain(domain, dom_genesis.id()),
        ] {
            let encoded = key.to_canonical_bytes();
            assert_eq!(
                ControlEvidenceKey::from_canonical_bytes(&encoded).unwrap(),
                key
            );
        }

        let cases = [
            ControlEvidence::UserGenesis(Box::new(user_genesis)),
            ControlEvidence::UserControl(Box::new(user_control.clone())),
            ControlEvidence::UserRecovery(Box::new(user_recovery)),
            ControlEvidence::DomainGenesis(Box::new(dom_genesis.clone())),
            ControlEvidence::DomainControl(Box::new(dom_control.clone())),
            ControlEvidence::DomainRecovery(Box::new(dom_recovery)),
        ];
        for item in &cases {
            let bytes = item.to_canonical_bytes();
            assert_eq!(
                ControlEvidence::from_canonical_bytes(&bytes).unwrap(),
                *item
            );
            assert!(item.key().is_some());
            assert!(item.dependencies().is_some());
        }

        // Reject UserControl carrying a Domain scope on wire decode.
        let mut wrong_user_control = user_control;
        wrong_user_control.request.body.scope = ControlScope::Domain(domain);
        let mut bad_user_enc = Encoder::default();
        bad_user_enc.array(3);
        SchemaVersion.encode(&mut bad_user_enc);
        bad_user_enc.unsigned(1);
        wrong_user_control.encode(&mut bad_user_enc);
        assert_eq!(
            ControlEvidence::from_canonical_bytes(&bad_user_enc.into_bytes()),
            Err(DecodeError::InvalidValue)
        );

        // Reject DomainControl carrying a User scope on wire decode.
        let mut wrong_dom_control = dom_control;
        wrong_dom_control.request.body.scope = ControlScope::User(user);
        let mut bad_dom_enc = Encoder::default();
        bad_dom_enc.array(3);
        SchemaVersion.encode(&mut bad_dom_enc);
        bad_dom_enc.unsigned(4);
        wrong_dom_control.encode(&mut bad_dom_enc);
        assert_eq!(
            ControlEvidence::from_canonical_bytes(&bad_dom_enc.into_bytes()),
            Err(DecodeError::InvalidValue)
        );

        // Reject unsupported tags and versions.
        let mut bad_tag = Encoder::default();
        bad_tag.array(4);
        SchemaVersion.encode(&mut bad_tag);
        bad_tag.unsigned(9);
        user.encode(&mut bad_tag);
        UserControlId::from_object_id(ObjectId::from_bytes([9; 32])).encode(&mut bad_tag);
        assert_eq!(
            ControlEvidenceKey::from_canonical_bytes(&bad_tag.into_bytes()),
            Err(DecodeError::UnsupportedProfile)
        );
    }
}
