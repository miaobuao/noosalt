use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::replication::{
    DeviceSessionHello, DeviceSessionProof, DeviceSessionTranscript, SessionParty, SessionRole,
};
use protocol_types::{DeviceId, Ed25519Signature, EndpointId, ProtocolProfileId, Subject, UserId};

#[path = "replication/body.rs"]
mod body;
#[path = "replication/domain_control.rs"]
mod domain_control;
#[path = "replication/domain_seal.rs"]
mod domain_seal;
#[path = "replication/metadata.rs"]
mod metadata;
#[path = "replication/recovery.rs"]
mod recovery;
#[path = "replication/resource_seal.rs"]
mod resource_seal;
#[path = "replication/user_control.rs"]
mod user_control;

fn party(byte: u8) -> SessionParty {
    SessionParty {
        subject: Subject {
            user: UserId::from_bytes([byte; 32]),
            device: DeviceId::from_bytes([byte + 1; 32]),
        },
        endpoint: EndpointId::from_bytes([byte + 2; 32]),
        challenge: [byte + 3; 32],
    }
}

fn party_bytes(byte: u8) -> Vec<u8> {
    // Independent hand CBOR: [ [ user, device ], endpoint, challenge ].
    let mut bytes = vec![0x83, 0x82];
    for value in byte..byte + 4 {
        bytes.extend([0x58, 0x20]);
        bytes.extend([value; 32]);
    }
    bytes
}

fn profile_bytes() -> Vec<u8> {
    let mut bytes = vec![0x84, 0x01, 0x58, 0x20];
    bytes.extend([0xc0; 32]);
    bytes
}

fn strict<T: WireValue + std::fmt::Debug + PartialEq>(value: &T, bytes: &[u8]) {
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(T::from_canonical_bytes(bytes).unwrap(), *value);
    for end in 0..bytes.len() {
        assert!(T::from_canonical_bytes(&bytes[..end]).is_err());
    }
    let mut trailing = bytes.to_vec();
    trailing.push(0);
    assert_eq!(
        T::from_canonical_bytes(&trailing),
        Err(DecodeError::TrailingData)
    );
    for count in [0x81, 0x85] {
        let mut changed = bytes.to_vec();
        changed[0] = count;
        assert!(T::from_canonical_bytes(&changed).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn session_claims_have_one_strict_schema_one_encoding_and_explicit_roles() {
    let profile = ProtocolProfileId::from_bytes([0xc0; 32]);
    for (role, tag) in [(SessionRole::Initiator, 0), (SessionRole::Responder, 1)] {
        let hello = DeviceSessionHello {
            profile,
            role,
            party: party(1),
        };
        let mut bytes = profile_bytes();
        bytes.push(tag);
        bytes.extend(party_bytes(1));
        strict(&hello, &bytes);
        for bad in [2, 0x20, 0xf4] {
            let mut changed = bytes.clone();
            changed[36] = bad;
            assert!(DeviceSessionHello::from_canonical_bytes(&changed).is_err());
        }
        for version in [0, 2] {
            let mut changed = bytes.clone();
            changed[1] = version;
            assert_eq!(
                DeviceSessionHello::from_canonical_bytes(&changed),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut noncanonical = bytes;
        noncanonical.splice(1..2, [0x18, 0x01]);
        assert_eq!(
            DeviceSessionHello::from_canonical_bytes(&noncanonical),
            Err(DecodeError::NonCanonical)
        );
        assert_eq!(role.peer().peer(), role);
        assert_ne!(role.peer(), role);
    }
    let transcript = DeviceSessionTranscript {
        profile,
        initiator: party(1),
        responder: party(5),
    };
    let mut transcript_bytes = profile_bytes();
    transcript_bytes.extend(party_bytes(1));
    transcript_bytes.extend(party_bytes(5));
    strict(&transcript, &transcript_bytes);
    assert_eq!(transcript.party(SessionRole::Initiator), &party(1));
    assert_eq!(transcript.party(SessionRole::Responder), &party(5));
    let proof = DeviceSessionProof {
        transcript,
        role: SessionRole::Responder,
        signature: Ed25519Signature::from_bytes([0x77; 64]),
    };
    let mut body = vec![0x83, 1];
    body.extend(transcript_bytes);
    body.push(1);
    assert_eq!(proof.body_bytes(), body);
    let body_len = u16::try_from(body.len()).unwrap().to_be_bytes();
    let mut bytes = vec![0x82, 0x59, body_len[0], body_len[1]];
    bytes.extend(body);
    bytes.extend([0x58, 0x40]);
    bytes.extend([0x77; 64]);
    strict(&proof, &bytes);
    // A claim's decoder checks syntax, not whether a signature is genuine.
    assert_eq!(DeviceSessionProof::from_canonical_bytes(&bytes), Ok(proof));
    for index in [5, 7] {
        let mut changed = bytes.clone();
        changed[index] = 2;
        assert_eq!(
            DeviceSessionProof::from_canonical_bytes(&changed),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    let mut unknown_role = bytes;
    let role_index = unknown_role.len() - 67;
    unknown_role[role_index] = 2;
    assert_eq!(
        DeviceSessionProof::from_canonical_bytes(&unknown_role),
        Err(DecodeError::UnsupportedProfile)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn management_request_scope_and_ceremony_operations_are_strict_and_disjoint() {
    use protocol_types::control::ControlScope;
    use protocol_types::replication::{
        ReplicaBodyScope, ReplicaCustodyScope, ReplicaMetadataScope, ReplicaResourceSealScope,
        ReplicaStreamScope,
    };
    use protocol_types::{
        AccessDomainId, InvitationId, OperationId, PairingCeremonyId, ResourceId, ResourceRef,
    };

    let user = UserId::from_bytes([0x12; 32]);
    let domain = AccessDomainId::from_bytes([0x34; 32]);
    let resource = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0x56; 32]),
    };
    for scope in [
        ReplicaStreamScope::ManagementRequest(ControlScope::User(user)),
        ReplicaStreamScope::ManagementRequest(ControlScope::Domain(domain)),
        ReplicaStreamScope::UserCatalog(user),
        ReplicaStreamScope::DomainCatalog(domain),
        ReplicaStreamScope::BlindDepot,
        ReplicaStreamScope::MemberChannel,
        ReplicaStreamScope::RealtimeCrdt(resource),
        ReplicaStreamScope::PeerCaps,
    ] {
        let bytes = scope.to_canonical_bytes();
        assert!(bytes.len() <= ReplicaStreamScope::MAX_ENCODED_LEN);
        strict(&scope, &bytes);
        assert!(ReplicaMetadataScope::from_canonical_bytes(&bytes).is_err());
        assert!(ReplicaBodyScope::from_canonical_bytes(&bytes).is_err());
        assert!(ReplicaResourceSealScope::from_canonical_bytes(&bytes).is_err());
        assert!(ReplicaCustodyScope::from_canonical_bytes(&bytes).is_err());
    }
    // Malformed non-null tail on new unit/single-arg multiplexed scopes must fail closed.
    for mut bad in [
        ReplicaStreamScope::BlindDepot.to_canonical_bytes(),
        ReplicaStreamScope::MemberChannel.to_canonical_bytes(),
        ReplicaStreamScope::RealtimeCrdt(resource).to_canonical_bytes(),
        ReplicaStreamScope::PeerCaps.to_canonical_bytes(),
    ] {
        let last = bad.len() - 1;
        bad[last] = 0;
        assert!(ReplicaStreamScope::from_canonical_bytes(&bad).is_err());
    }

    let raw = [0x91; 32];
    let pair_op = OperationId::for_pairing_enrollment(PairingCeremonyId::from_bytes(raw));
    let grant_id = InvitationId::from_bytes(raw);
    let user_a = UserId::from_bytes([0x11; 32]);
    let user_b = UserId::from_bytes([0x22; 32]);
    let invite_op = OperationId::for_grant_admission(grant_id, user_a);
    let revoke_op = OperationId::for_grant_revocation(domain, grant_id);
    assert_ne!(pair_op, invite_op);
    assert_ne!(invite_op, revoke_op);
    assert_ne!(
        pair_op,
        OperationId::for_pairing_enrollment(PairingCeremonyId::from_bytes([0x92; 32]))
    );
    assert_ne!(
        invite_op,
        OperationId::for_grant_admission(InvitationId::from_bytes([0x92; 32]), user_a)
    );
    assert_ne!(
        invite_op,
        OperationId::for_grant_admission(grant_id, user_b)
    );
    assert_ne!(
        revoke_op,
        OperationId::for_grant_revocation(domain, InvitationId::from_bytes([0x92; 32]))
    );
}
