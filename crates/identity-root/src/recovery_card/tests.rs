use super::*;
use crate::EntropyUnavailable;

struct Entropy;
impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(0);
        Ok(())
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn portable_cards_keep_one_independent_schema_one_encoding_and_explicit_secret_disclosure() {
    let card = RecoveryCard::generate(
        OperationId::from_bytes([1; 32]),
        IdentityProfileId::from_bytes([2; 32]),
        &mut Entropy,
    )
    .unwrap();
    let bytes =
        hex::decode(include_str!("../../tests/vectors/recovery_card.v1.hex").trim()).unwrap();
    assert_eq!(card.expose_bytes().as_bytes(), bytes);
    assert_eq!(
        hex::encode(card.id().as_bytes()),
        "30b7ef30eb01fa06b4c2b5a456357b4f19f62464a19ba4624977d15ef1593cb8"
    );
    let imported = RecoveryCard::import(&bytes).unwrap();
    assert_eq!(imported.operation(), card.operation());
    assert_eq!(imported.binding(), card.binding());
    assert_eq!(imported.expose_bytes().as_bytes(), bytes);
    assert_eq!(imported.phrase().user_id(), card.binding().user);
    assert!(bytes.len() <= RecoveryCard::maximum_encoded_length());
    for end in 0..bytes.len() {
        assert!(RecoveryCard::import(&bytes[..end]).is_err());
    }
    let mut extra = bytes.clone();
    extra.push(0);
    assert!(RecoveryCard::import(&extra).is_err());
    for (offset, value) in [(0, 0x86), (1, 2), (5, 0)] {
        let mut wrong = bytes.clone();
        wrong[offset] = value;
        assert!(RecoveryCard::import(&wrong).is_err());
    }
    let mut nonminimal = vec![bytes[0], 0x18, 1];
    nonminimal.extend_from_slice(&bytes[2..]);
    assert!(RecoveryCard::import(&nonminimal).is_err());
    let words = card.phrase().expose_words();
    for field in 0..4 {
        let mut binding = card.binding();
        let mut changed = words.as_str().to_owned();
        match field {
            0 => binding.user = UserId::from_bytes([0; 32]),
            1 => binding.public_key = RecoveryPublicKey::from_bytes([0; 32]),
            2 => changed = changed.replace(' ', "  "),
            _ => changed = changed.replace("art", "abandon"),
        }
        assert!(RecoveryCard::import(&encode(card.operation(), binding, &changed)).is_err());
    }
}
