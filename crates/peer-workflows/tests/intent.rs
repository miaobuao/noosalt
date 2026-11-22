use peer_workflows::{FileContentRef, FileWriteIntent};
use protocol_crypto::{ObjectBinding, ObjectKey};
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::*;
use replica_kernel::objects::ManifestDescriptor;
use zeroize::Zeroizing;

fn content(length: u64) -> FileContentRef {
    FileContentRef::new(
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([4; 32]),
                domain_id: AccessDomainId::from_bytes([1; 32]),
                kind: protocol_types::cipher::CipherKind::ManifestBranch,
                plaintext_length: 3,
            },
            ObjectKey::from_bytes([5; 32]),
            0,
            length,
        )
        .unwrap(),
    )
    .unwrap()
}

fn intents() -> [FileWriteIntent; 3] {
    let target = ResourceRef {
        domain: AccessDomainId::from_bytes([1; 32]),
        resource: ResourceId::from_bytes([2; 32]),
    };
    let content = content(u64::MAX);
    let version =
        FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([3; 32])));
    [
        FileWriteIntent::Create {
            target,
            profile: ProtocolProfileId::from_bytes([3; 32]),
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
            content: content.clone(),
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
            "09dc8bfcb46404b81b7d60ec5d91b801332450c0bd2b49b3415e339d7eaf09a2",
        ),
        (
            include_str!("vectors/save_file_intent.v1.hex"),
            "274063ca57203b4245376880af061f2be0f333fbe8ae18abb47fe3cdc98fa097",
        ),
        (
            include_str!("vectors/restore_file_intent.v1.hex"),
            "17fc5c4a3ebe6cb7278761066c628202e504d0581ccaad09e7f13ee3e6cb58dd",
        ),
    ]) {
        let bytes = Zeroizing::new(hex::decode(vector.trim()).unwrap());
        assert_eq!(&*Zeroizing::new(request.to_canonical_bytes()), &*bytes);
        assert_eq!(hex::encode(request.digest().as_bytes()), digest);
        assert_eq!(
            FileWriteIntent::from_canonical_bytes(&bytes).as_ref(),
            Ok(request)
        );
        let mut changed_target = request.clone();
        match &mut changed_target {
            FileWriteIntent::Create { target, .. }
            | FileWriteIntent::Save { target, .. }
            | FileWriteIntent::Restore { target, .. }
            | FileWriteIntent::Merge { target, .. } => {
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
        *content = self::content(0);
    }
    assert_ne!(requests[1].digest(), changed_content.digest());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn intent_decoding_rejects_truncation_unknown_versions_shapes_and_noncanonical_input() {
    for intent in intents() {
        let bytes = Zeroizing::new(intent.to_canonical_bytes());
        for end in 0..bytes.len() {
            assert!(FileWriteIntent::from_canonical_bytes(&bytes[..end]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert_eq!(
            FileWriteIntent::from_canonical_bytes(&trailing),
            Err(DecodeError::TrailingData)
        );
        for (offset, value) in [(0, 0x87), (1, 2), (2, 4)] {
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
            0x87, 1, 0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff
        ]),
        Err(DecodeError::Truncated | DecodeError::IntegerOverflow)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn merge_file_intent_round_trips_and_rejects_empty_parents() {
    use protocol_types::CanonicalSet;

    let target = ResourceRef {
        domain: AccessDomainId::from_bytes([1; 32]),
        resource: ResourceId::from_bytes([2; 32]),
    };
    let v1 = FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([3; 32])));
    let v2 = FileVersionId::from_fact_id(FactId::from_object_id(ObjectId::from_bytes([4; 32])));
    let merge = FileWriteIntent::Merge {
        target,
        parents: CanonicalSet::new(vec![v2, v1]),
        content: content(16),
    };
    let bytes = Zeroizing::new(merge.to_canonical_bytes());
    assert_eq!(
        FileWriteIntent::from_canonical_bytes(&bytes).as_ref(),
        Ok(&merge)
    );
    let empty = FileWriteIntent::Merge {
        target,
        parents: CanonicalSet::new(Vec::new()),
        content: content(16),
    };
    let empty_bytes = Zeroizing::new(empty.to_canonical_bytes());
    assert_eq!(
        FileWriteIntent::from_canonical_bytes(&empty_bytes),
        Err(DecodeError::InvalidValue)
    );
}
