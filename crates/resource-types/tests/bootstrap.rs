use resource_types::codec::WireValue;
use resource_types::local::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1};
use resource_types::{LocalBootstrapPlanId, LocalStoreId};

fn check<T: WireValue + PartialEq + std::fmt::Debug>(value: T, bytes: Vec<u8>) {
    assert_eq!(value.to_canonical_bytes(), bytes);
    assert_eq!(T::from_canonical_bytes(&bytes).unwrap(), value);
    for end in 0..bytes.len() {
        assert!(T::from_canonical_bytes(&bytes[..end]).is_err());
    }
    for mutation in 0..6 {
        let mut wrong = bytes.clone();
        match mutation {
            0 => wrong[0] ^= 1,
            1 => wrong[1] = 2,
            2 => wrong[4] ^= 1,
            3 => wrong.push(0),
            4 => wrong.insert(1, 0x18),
            _ => {
                wrong.pop();
                wrong[0] = 0x80;
            }
        }
        assert!(T::from_canonical_bytes(&wrong).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn bootstrap_intent_and_completion_have_distinct_exact_schema_one_encodings() {
    let store = LocalStoreId::from_bytes([0x41; 32]);
    let plan = LocalBootstrapPlanId::from_bytes([0x62; 32]);
    let mut intent = vec![0x83, 1, 0x58, 34];
    intent.extend_from_slice(b"resource-local-bootstrap-intent-v1");
    intent.extend_from_slice(&[0x58, 32]);
    intent.extend_from_slice(&[0x41; 32]);
    let mut completion = vec![0x84, 1, 0x58, 38];
    completion.extend_from_slice(b"resource-local-bootstrap-completion-v1");
    completion.extend_from_slice(&[0x58, 32]);
    completion.extend_from_slice(&[0x41; 32]);
    completion.extend_from_slice(&[0x58, 32]);
    completion.extend_from_slice(&[0x62; 32]);
    check(LocalBootstrapIntentV1 { store }, intent.clone());
    check(
        LocalBootstrapCompletionV1 { store, plan },
        completion.clone(),
    );
    assert!(LocalBootstrapIntentV1::from_canonical_bytes(&completion).is_err());
    assert!(LocalBootstrapCompletionV1::from_canonical_bytes(&intent).is_err());
    let expected =
        blake3::hash(&[b"resource-local-bootstrap-plan-v1".as_slice(), &intent].concat());
    assert_eq!(
        LocalBootstrapPlanId::for_plan(&intent).as_bytes(),
        expected.as_bytes()
    );
    assert_ne!(
        LocalBootstrapPlanId::for_plan(&intent),
        LocalBootstrapPlanId::for_plan(&completion)
    );
}
