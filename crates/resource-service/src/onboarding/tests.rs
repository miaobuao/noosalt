use super::*;
use resource_crypto::{EntropyUnavailable, RecoveryMaterialBinding};
use resource_types::recovery::RecoveryPublicKey;
use resource_types::{IdentityProfileId, OperationId, RecoveryCardId, RecoveryTargetId, UserId};

struct Entropy;
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(0x90);
        Ok(())
    }
}

fn request() -> RecoverySetupRequest {
    RecoverySetupRequest {
        target: RecoveryTargetId::from_bytes([1; 32]),
        operation: OperationId::from_bytes([2; 32]),
        profile: IdentityProfileId::from_bytes([3; 32]),
    }
}

fn receipt() -> RecoveryMaterialReceipt {
    RecoveryMaterialReceipt {
        request: request(),
        material: RecoveryMaterialBinding {
            user: UserId::from_bytes([4; 32]),
            profile: request().profile,
            public_key: RecoveryPublicKey::from_bytes([5; 32]),
        },
        card: RecoveryCardId::from_bytes([6; 32]),
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn setup_observations_have_strict_independent_encodings_without_recreating_material_or_authority() {
    for (event, vector) in [
        (
            UserSetupEvent::Requested(request()),
            include_str!("../../tests/vectors/user_setup_requested.v1.hex"),
        ),
        (
            UserSetupEvent::MaterialRecorded(receipt()),
            include_str!("../../tests/vectors/user_setup_material.v1.hex"),
        ),
    ] {
        let bytes = hex::decode(vector.trim()).unwrap();
        assert_eq!(event.to_canonical_bytes(), bytes);
        assert_eq!(UserSetupEvent::from_canonical_bytes(&bytes), Ok(event));
        for end in 0..bytes.len() {
            assert!(UserSetupEvent::from_canonical_bytes(&bytes[..end]).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(UserSetupEvent::from_canonical_bytes(&extra).is_err());
        let mut nonminimal = vec![bytes[0], 0x18, 1];
        nonminimal.extend_from_slice(&bytes[2..]);
        assert!(UserSetupEvent::from_canonical_bytes(&nonminimal).is_err());
        for (index, value) in [(0, 0x85), (1, 2), (4, 0), (35, 2)] {
            let mut malformed = bytes.clone();
            malformed[index] = value;
            assert!(UserSetupEvent::from_canonical_bytes(&malformed).is_err());
        }
    }
    let mut inconsistent = receipt();
    inconsistent.material.profile = IdentityProfileId::from_bytes([9; 32]);
    assert!(
        RecoveryMaterialReceipt::from_canonical_bytes(&inconsistent.to_canonical_bytes()).is_err()
    );
    let kernel = Kernel::new(&mut Entropy).unwrap();
    let mut state = UserSetupState::default();
    assert_eq!(
        state.apply(UserSetupEvent::MaterialRecorded(receipt()), &kernel),
        Err(IntentError::InvalidUserSetup)
    );
    state
        .apply(UserSetupEvent::Requested(request()), &kernel)
        .unwrap();
    assert_eq!(
        state.apply(UserSetupEvent::Requested(request()), &kernel),
        Err(IntentError::InvalidUserSetup)
    );
    let mut changed = receipt();
    changed.request.operation = OperationId::from_bytes([9; 32]);
    assert_eq!(
        state.apply(UserSetupEvent::MaterialRecorded(changed), &kernel),
        Err(IntentError::InvalidUserSetup)
    );
    state
        .apply(UserSetupEvent::MaterialRecorded(receipt()), &kernel)
        .unwrap();
    assert_eq!(
        state.apply(UserSetupEvent::MaterialRecorded(receipt()), &kernel),
        Err(IntentError::InvalidUserSetup)
    );
}
