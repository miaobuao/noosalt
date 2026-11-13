use resource_types::codec::{DecodeError, WireValue};
use resource_types::intent::{FileContentRef, FileWriteIntent};
use resource_types::*;

fn intents() -> [FileWriteIntent; 3] {
    let target = ResourceRef {
        domain: AccessDomainId::from_bytes([1; 32]),
        resource: ResourceId::from_bytes([2; 32]),
    };
    let content = FileContentRef {
        root: ObjectId::from_bytes([4; 32]),
        length: u64::MAX,
    };
    let version =
        FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([3; 32])));
    [
        FileWriteIntent::Create {
            target,
            profile: ProtocolProfileId::from_bytes([3; 32]),
            content,
        },
        FileWriteIntent::Save {
            target,
            base: version,
            content,
        },
        FileWriteIntent::Restore {
            target,
            source: version,
        },
    ]
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn file_intents_have_frozen_bytes_and_distinct_request_digests() {
    let requests = intents();
    for (request, (vector, digest)) in requests.iter().zip([
        (
            include_str!("vectors/create_file_intent.v1.hex"),
            "7992d657fc731ae86c228e6df5bffc4b094dc0a9bb7fa4d0987c5523ec2aced7",
        ),
        (
            include_str!("vectors/save_file_intent.v1.hex"),
            "b702d3a770eaa466cf6aee97d9633f9ed829e91539b2e628c7cc8f35231a203c",
        ),
        (
            include_str!("vectors/restore_file_intent.v1.hex"),
            "17fc5c4a3ebe6cb7278761066c628202e504d0581ccaad09e7f13ee3e6cb58dd",
        ),
    ]) {
        let bytes = hex::decode(vector.trim()).unwrap();
        assert_eq!(request.to_canonical_bytes(), bytes);
        assert_eq!(hex::encode(request.digest().as_bytes()), digest);
        assert_eq!(
            FileWriteIntent::from_canonical_bytes(&bytes).as_ref(),
            Ok(request)
        );
        let mut changed_target = request.clone();
        match &mut changed_target {
            FileWriteIntent::Create { target, .. }
            | FileWriteIntent::Save { target, .. }
            | FileWriteIntent::Restore { target, .. } => {
                target.domain = AccessDomainId::from_bytes([5; 32]);
            }
        }
        assert_ne!(request.digest(), changed_target.digest());
    }
    assert_ne!(requests[0].digest(), requests[1].digest());
    assert_ne!(requests[1].digest(), requests[2].digest());
    let mut changed_base = requests[1].clone();
    if let FileWriteIntent::Save { base, .. } = &mut changed_base {
        *base = FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([6; 32])));
    }
    assert_ne!(requests[1].digest(), changed_base.digest());
    let mut changed_content = requests[1].clone();
    if let FileWriteIntent::Save { content, .. } = &mut changed_content {
        content.length = 0;
    }
    assert_ne!(requests[1].digest(), changed_content.digest());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn intent_decoding_rejects_truncation_unknown_versions_shapes_and_noncanonical_input() {
    for intent in intents() {
        let bytes = intent.to_canonical_bytes();
        for end in 0..bytes.len() {
            assert!(FileWriteIntent::from_canonical_bytes(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            FileWriteIntent::from_canonical_bytes(&trailing),
            Err(DecodeError::TrailingData)
        );
        for (offset, value) in [(0, 0x86), (1, 2), (2, 3)] {
            let mut invalid = bytes.clone();
            invalid[offset] = value;
            assert_eq!(
                FileWriteIntent::from_canonical_bytes(&invalid),
                Err(DecodeError::UnsupportedProfile)
            );
        }
        let mut noncanonical = bytes;
        noncanonical.splice(1..2, [0x18, 1]);
        assert_eq!(
            FileWriteIntent::from_canonical_bytes(&noncanonical),
            Err(DecodeError::NonCanonical)
        );
    }
    assert!(matches!(
        FileContentRef::from_canonical_bytes(&[
            0x82, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        ]),
        Err(DecodeError::Truncated | DecodeError::IntegerOverflow)
    ));
}
