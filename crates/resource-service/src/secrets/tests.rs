use resource_types::envelope::{EnvelopeContextV1, SecretPurpose};
use resource_types::{AccessDomainId, DeviceId, KeyContextId, ObjectId, ProtocolProfileId, UserId};
use zeroize::Zeroizing;

use super::*;

fn material() -> StoredPhaseSecret {
    let context = EnvelopeContextV1 {
        profile: ProtocolProfileId::from_bytes([1; 32]),
        domain: AccessDomainId::from_bytes([2; 32]),
        phase: u64::MAX,
        plan: KeyContextId::from_bytes([3; 32]),
        purpose: SecretPurpose::DomainPhase,
    };
    let secret = PhaseSecret::from_bytes([4; 32]);
    StoredPhaseSecret {
        binding: PhaseSecretBinding {
            commitment: secret.commitment(&context),
            context,
            // Binding data only, not evidence of an observed distribution.
            distribution: ObjectId::from_bytes([5; 32]),
        },
        secret,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn secret_records_are_strict_material_not_deserializable_current_qualification() {
    let state = material();
    let encoded = Zeroizing::new(state.to_canonical_bytes());
    assert_eq!(&encoded[..2], &[0x83, 1]);
    let decoded = StoredPhaseSecret::from_canonical_bytes(&encoded).unwrap();
    assert_eq!(decoded.binding, state.binding);
    assert!(decoded.secret.same_secret(&state.secret));
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(StoredPhaseSecret::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, byte) in [(0, 0x82), (1, 2)] {
        let mut bad = Zeroizing::new(encoded.to_vec());
        bad[offset] = byte;
        assert!(StoredPhaseSecret::from_canonical_bytes(&bad).is_err());
    }
    let mut trailing = Zeroizing::new(encoded.to_vec());
    trailing.push(0);
    assert!(StoredPhaseSecret::from_canonical_bytes(&trailing).is_err());
    for mode in 0..3 {
        let mut changed = material();
        match mode {
            0 => changed.secret = PhaseSecret::from_bytes([6; 32]),
            1 => changed.binding.context.phase -= 1,
            _ => changed.binding.context.purpose = SecretPurpose::DomainIndex,
        }
        assert!(
            StoredPhaseSecret::from_canonical_bytes(&Zeroizing::new(changed.to_canonical_bytes()))
                .is_err()
        );
    }
    let observation = PhaseSecretObservation {
        subject: Subject {
            user: UserId::from_bytes([7; 32]),
            device: DeviceId::from_bytes([8; 32]),
        },
        binding: state.binding,
    };
    let encoded = observation.to_canonical_bytes();
    assert_eq!(
        PhaseSecretObservation::from_canonical_bytes(&encoded),
        Ok(observation)
    );
    let mut trailing = encoded;
    trailing.push(0);
    assert!(PhaseSecretObservation::from_canonical_bytes(&trailing).is_err());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_phase_source_observations_have_a_strict_distinct_event_profile() {
    use crate::journal::SessionEvent;

    let observation = PhaseMaterialObservation {
        subject: Subject {
            user: UserId::from_bytes([7; 32]),
            device: DeviceId::from_bytes([8; 32]),
        },
        policy: DomainControlId::from_object_id(ObjectId::from_bytes([9; 32])),
        binding: material().binding,
    };
    let event = SessionEvent::CachePhaseMaterial(observation.clone());
    let encoded = event.to_canonical_bytes();
    assert_eq!(&encoded[..4], &[0x82, 16, 0x84, 1]);
    assert_eq!(SessionEvent::from_canonical_bytes(&encoded), Ok(event));
    for (offset, value) in [(1, 8), (2, 0x83), (3, 2)] {
        let mut bad = encoded.clone();
        bad[offset] = value;
        assert!(SessionEvent::from_canonical_bytes(&bad).is_err());
    }
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(SessionEvent::from_canonical_bytes(&encoded[..end]).is_err());
    }
    let mut trailing = encoded;
    trailing.push(0);
    assert!(SessionEvent::from_canonical_bytes(&trailing).is_err());
    assert!(
        PhaseSecretObservation::from_canonical_bytes(&observation.to_canonical_bytes()).is_err()
    );
}
