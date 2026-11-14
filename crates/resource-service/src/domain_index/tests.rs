use resource_types::{AccessDomainId, DomainControlId, ObjectId};
use zeroize::Zeroizing;

use super::*;

fn material() -> StoredDomainIndexKey {
    let domain = AccessDomainId::from_bytes([1; 32]);
    let key = DomainIndexKey::from_bytes(domain, [2; 32]);
    StoredDomainIndexKey {
        binding: DomainIndexBinding {
            domain,
            genesis: DomainControlId::from_object_id(ObjectId::from_bytes([3; 32])),
            commitment: key.commitment(),
        },
        key,
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn stored_index_material_is_strict_domain_bound_and_never_a_capability() {
    let state = material();
    let encoded = Zeroizing::new(state.to_canonical_bytes());
    assert_eq!(&encoded[..2], &[0x83, 1]);
    let decoded = StoredDomainIndexKey::from_canonical_bytes(&encoded).unwrap();
    assert_eq!(decoded.binding, state.binding);
    assert_eq!(decoded.key.expose_secret(), state.key.expose_secret());
    for end in [0, 1, encoded.len() / 2, encoded.len() - 1] {
        assert!(StoredDomainIndexKey::from_canonical_bytes(&encoded[..end]).is_err());
    }
    for (offset, value) in [(0, 0x82), (1, 2)] {
        let mut bad = Zeroizing::new(encoded.to_vec());
        bad[offset] = value;
        assert!(StoredDomainIndexKey::from_canonical_bytes(&bad).is_err());
    }
    let mut bad = Zeroizing::new(encoded.to_vec());
    bad.push(0);
    assert!(StoredDomainIndexKey::from_canonical_bytes(&bad).is_err());
    for mode in 0..3 {
        let mut changed = material();
        match mode {
            0 => changed.binding.domain = AccessDomainId::from_bytes([4; 32]),
            1 => {
                changed.binding.commitment =
                    resource_types::envelope::DomainIndexCommitment::from_bytes([5; 32])
            }
            _ => changed.key = DomainIndexKey::from_bytes(state.binding.domain, [6; 32]),
        }
        assert!(
            StoredDomainIndexKey::from_canonical_bytes(&Zeroizing::new(
                changed.to_canonical_bytes()
            ))
            .is_err()
        );
    }
}
