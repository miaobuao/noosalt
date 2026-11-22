use protocol_crypto::{CryptoError, PhaseSecret, seal_fact_metadata, sign_fact_envelope};
use protocol_types::codec::WireValue;
use protocol_types::{CanonicalSet, ObjectId, ResourceId, ResourceWritePolicy};
use replica_kernel::RuleError;
use replica_kernel::files::{
    DirectoryChange, OpenedResourceFact, ResourceMetadata, SignedResourceFact,
};

use super::support::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn only_the_original_signed_ciphertext_names_a_fact_and_decoding_restores_no_private_view() {
    let alice = Actor::new(10);
    let (kernel, _) = setup_ready(&[&alice]);
    let fact = file(&kernel, &alice, vec![], 1);
    let source = kernel
        .historical_phase_secret_source(DOMAIN, fact.body().policy)
        .unwrap();
    let secret = phase_secret(&kernel, &alice);
    let bytes = fact.original().to_canonical_bytes();
    assert_eq!(fact.id().object_id(), ObjectId::for_stored_object(&bytes));
    let decoded = SignedResourceFact::from_canonical_bytes(&bytes).unwrap();
    assert_eq!(decoded, *fact.original());
    assert_eq!(
        OpenedResourceFact::open(decoded, source, &secret).unwrap(),
        fact
    );

    let private = fact.body().metadata.to_canonical_bytes();
    assert!(!bytes.windows(private.len()).any(|window| window == private));
    assert!(!bytes.windows(32).any(|window| window == [0x55; 32]));
    let resealed = OpenedResourceFact::seal(
        fact.body().clone(),
        source,
        &secret,
        &alice.device,
        &mut Entropy(0x93),
    )
    .unwrap();
    assert_eq!(resealed.body(), fact.body());
    assert_ne!(resealed.id(), fact.id());
    assert_ne!(resealed.original(), fact.original());
    assert!(format!("{fact:?}").contains("OpenedResourceFact"));
    assert!(!format!("{fact:?}").contains("FileVersion"));
    assert!(matches!(
        OpenedResourceFact::open(
            fact.original().clone(),
            source,
            &PhaseSecret::from_bytes([0xff; 32])
        ),
        Err(RuleError::Crypto(CryptoError::SecretCommitmentMismatch))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn raw_decoding_valid_signatures_and_aead_each_stop_at_their_own_validation_boundary() {
    let alice = Actor::new(10);
    let (kernel, _) = setup_ready(&[&alice]);
    let fact = file(&kernel, &alice, vec![], 1);
    let source = kernel
        .historical_phase_secret_source(DOMAIN, fact.body().policy)
        .unwrap();
    let secret = phase_secret(&kernel, &alice);
    for field in 0..5 {
        let mut original = fact.original().clone();
        match field {
            0 => original.encrypted.header.context.resource = ResourceId::from_bytes([0x94; 32]),
            1 => original.encrypted.header.context.parents = CanonicalSet::new(vec![fact.id()]),
            2 => {
                original.encrypted.header.context.author.control =
                    protocol_types::UserControlId::from_object_id(ObjectId::from_bytes([0x95; 32]));
            }
            3 => original.encrypted.ciphertext[0] ^= 1,
            _ => original.signature = protocol_types::Ed25519Signature::from_bytes([0; 64]),
        }
        let decoded =
            SignedResourceFact::from_canonical_bytes(&original.to_canonical_bytes()).unwrap();
        assert!(matches!(
            OpenedResourceFact::open(decoded, source, &secret),
            Err(RuleError::Crypto(CryptoError::InvalidSignature))
        ));
        let resigned = sign_fact_envelope(original.encrypted, &alice.device).unwrap();
        if field != 4 {
            assert!(matches!(
                OpenedResourceFact::open(resigned, source, &secret),
                Err(RuleError::Crypto(CryptoError::AuthenticationFailed))
            ));
        } else {
            assert_eq!(
                OpenedResourceFact::open(resigned, source, &secret),
                Ok(fact.clone())
            );
        }
    }
    for (plaintext, expected) in [
        (vec![], RuleError::InvalidResourceMetadata),
        (
            ResourceMetadata::Directory(DirectoryChange::Initialize {
                write_policy: ResourceWritePolicy::DomainEditors,
            })
            .to_canonical_bytes(),
            RuleError::WrongResourceKind,
        ),
    ] {
        let encrypted = seal_fact_metadata(
            &secret,
            fact.body().context(),
            &plaintext,
            &mut Entropy(0x96),
        )
        .unwrap();
        let signed = sign_fact_envelope(encrypted, &alice.device).unwrap();
        assert_eq!(
            OpenedResourceFact::open(signed, source, &secret),
            Err(expected)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn an_opened_payload_never_substitutes_for_the_exact_original_policy_source_or_current_authority() {
    let alice = Actor::new(10);
    let (mut kernel, manager) = setup_ready(&[&alice]);
    let fact = file(&kernel, &alice, vec![], 1);
    let mut claimed = kernel
        .historical_phase_secret_source(DOMAIN, fact.body().policy)
        .unwrap()
        .clone();
    claimed.distribution = ObjectId::from_bytes([0x97; 32]);
    let unqualified = OpenedResourceFact::open(
        fact.original().clone(),
        &claimed,
        &phase_secret(&kernel, &alice),
    )
    .unwrap();
    assert_eq!(unqualified.body(), fact.body());
    assert_eq!(unqualified.id(), fact.id());
    assert_eq!(
        kernel.retain_history_candidate(&unqualified),
        Err(RuleError::WrongScope)
    );
    assert!(matches!(
        kernel.prepare_admission(&alice.caller(&kernel), &unqualified),
        Err(RuleError::WrongScope)
    ));
    assert_eq!(kernel.retained_fact_count(), 0);
    kernel.retain_history_candidate(&fact).unwrap();
    make_ready(&mut kernel, &alice, &manager, vec![fact.id()]);
    assert_eq!(kernel.retain_history_candidate(&fact), Ok(fact.id()));
    assert!(matches!(
        kernel.prepare_admission(&alice.caller(&kernel), &fact),
        Err(RuleError::ClosedPhase)
    ));
}
