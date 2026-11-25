use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, ObjectBinding, ObjectKey,
    PhaseSecret, seal_fact_metadata, sign_fact_envelope,
};
use protocol_types::codec::{DecodeError, WireValue};
use protocol_types::replication::ReplicaDomainSealRequest;
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::files::{
    DirectoryChange, FileContentRef, FileVersion, LogBodyRef, LogFact, LogSegment, ResourceFact,
    ResourceMetadata, SignedResourceFact,
};
use replica_kernel::objects::ManifestDescriptor;
use replica_kernel::replication::ReplicaDomainSealResponse;
use replica_kernel::{DeviceRef, Subject};
use zeroize::Zeroizing;

fn content(length: u64) -> FileContentRef {
    FileContentRef::new(
        ManifestDescriptor::new(
            ObjectBinding {
                object_id: ObjectId::from_bytes([10; 32]),
                domain_id: AccessDomainId::from_bytes([1; 32]),
                kind: protocol_types::cipher::CipherKind::ManifestBranch,
                plaintext_length: 3,
            },
            ObjectKey::from_bytes([0x55; 32]),
            0,
            length,
        )
        .unwrap(),
    )
    .unwrap()
}

fn fact_id(byte: u8) -> FactId {
    FactId::from_object_id(ObjectId::from_bytes([byte; 32]))
}

fn fact(metadata: ResourceMetadata) -> SignedResourceFact {
    struct Entropy(u8);
    impl EntropySource for Entropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            Ok(())
        }
    }
    let signer = DeviceSigningKey::generate(&mut Entropy(5)).unwrap();
    let body = ResourceFact {
        domain: AccessDomainId::from_bytes([1; 32]),
        resource: ResourceId::from_bytes([2; 32]),
        profile: ProtocolProfileId::from_bytes([3; 32]),
        author: DeviceRef {
            subject: Subject {
                user: UserId::from_bytes([4; 32]),
                device: signer.device_id(),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([6; 32])),
        },
        policy: DomainControlId::from_object_id(ObjectId::from_bytes([7; 32])),
        parents: CanonicalSet::new(vec![fact_id(9), fact_id(8)]),
        metadata,
        write_grant: None,
    };
    let encrypted = seal_fact_metadata(
        &PhaseSecret::from_bytes([0x70; 32]),
        body.context(),
        &body.metadata.to_canonical_bytes(),
        &mut Entropy(0x71),
    )
    .unwrap();
    sign_fact_envelope(encrypted, &signer).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_seal_responses_are_canonical_and_match_exact_requests() {
    let original = fact(metadata()[0].clone());
    let domain = original.encrypted.header.context.domain;
    let control = DomainControlId::from_object_id(ObjectId::from_bytes([0x31; 32]));
    let index_request = ReplicaDomainSealRequest::Index(control);
    let fact_request = ReplicaDomainSealRequest::Fact {
        control,
        fact: original.id(),
    };
    let index = HistorySealIndex::empty(domain);
    let values = [
        (ReplicaDomainSealResponse::Index(Box::new(index.clone())), 0),
        (
            ReplicaDomainSealResponse::Fact(Box::new(original.clone())),
            1,
        ),
        (ReplicaDomainSealResponse::Unavailable, 2),
    ];
    for (value, tag) in values {
        let mut expected = vec![0x83, 1, tag];
        match &value {
            ReplicaDomainSealResponse::Index(index) => expected.extend(index.to_canonical_bytes()),
            ReplicaDomainSealResponse::Fact(fact) => expected.extend(fact.to_canonical_bytes()),
            ReplicaDomainSealResponse::Unavailable => expected.push(0xf6),
        }
        assert_eq!(value.to_canonical_bytes(), expected);
        assert_eq!(
            ReplicaDomainSealResponse::from_canonical_bytes(&expected),
            Ok(value.clone())
        );
        for (offset, byte) in [(1, 0), (1, 2), (2, 3)] {
            let mut invalid = expected.clone();
            invalid[offset] = byte;
            assert!(ReplicaDomainSealResponse::from_canonical_bytes(&invalid).is_err());
        }
        let mut noncanonical = expected.clone();
        noncanonical.splice(2..3, [0x18, tag]);
        assert_eq!(
            ReplicaDomainSealResponse::from_canonical_bytes(&noncanonical),
            Err(DecodeError::NonCanonical)
        );
        expected.push(0);
        assert_eq!(
            ReplicaDomainSealResponse::from_canonical_bytes(&expected),
            Err(DecodeError::TrailingData)
        );
        assert_eq!(value.matches_request(index_request, domain), tag != 1);
        assert_eq!(value.matches_request(fact_request, domain), tag != 0);
        if tag != 2 {
            assert!(!value.matches_request(
                if tag == 0 {
                    index_request
                } else {
                    fact_request
                },
                AccessDomainId::from_bytes([0xff; 32]),
            ));
        }
    }
    assert!(
        !ReplicaDomainSealResponse::Fact(Box::new(original)).matches_request(
            ReplicaDomainSealRequest::Fact {
                control,
                fact: fact_id(0xff),
            },
            domain,
        )
    );
}

fn metadata() -> [ResourceMetadata; 8] {
    let entry = EntryId::from_bytes([10; 32]);
    let name = EntryName::new("caf\u{e9}").unwrap();
    let space_name = EntryName::new("Vault").unwrap();
    let space = SpaceId::from_bytes([13; 32]);
    let observed = CanonicalSet::new(vec![fact_id(8), fact_id(9)]);
    [
        ResourceMetadata::File(FileVersion {
            content: content(0),
            adopted_from: None,
            write_policy: Some(ResourceWritePolicy::ManagersOnly),
        }),
        ResourceMetadata::File(FileVersion {
            content: content(u64::MAX),
            adopted_from: Some(fact_id(11)),
            write_policy: None,
        }),
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::AuthorOnly,
        }),
        ResourceMetadata::Directory(DirectoryChange::Create {
            entry,
            name: name.clone(),
            target: ResourceRef {
                domain: AccessDomainId::from_bytes([11; 32]),
                resource: ResourceId::from_bytes([12; 32]),
            },
        }),
        ResourceMetadata::Directory(DirectoryChange::Rename {
            entry,
            observed: observed.clone(),
            name,
        }),
        ResourceMetadata::Directory(DirectoryChange::Remove {
            entry,
            observed: observed.clone(),
        }),
        ResourceMetadata::Directory(DirectoryChange::InitializeSpace {
            space,
            name: space_name.clone(),
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
        ResourceMetadata::Directory(DirectoryChange::RenameSpace {
            observed,
            name: space_name,
        }),
    ]
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_file_and_directory_facts_keep_their_exact_canonical_envelopes() {
    let metadata = metadata();
    for (value, vector) in [
        (&metadata[1], include_str!("vectors/file_fact.v1.hex")),
        (&metadata[3], include_str!("vectors/directory_fact.v1.hex")),
    ] {
        let fact = fact(value.clone());
        let bytes = Zeroizing::new(hex::decode(vector.trim()).unwrap());
        assert!(Zeroizing::new(fact.to_canonical_bytes()) == bytes);
        assert_eq!(
            SignedResourceFact::from_canonical_bytes(&bytes),
            Ok(fact.clone())
        );
        assert_eq!(
            fact.id(),
            FactId::from_object_id(ObjectId::for_stored_object(&bytes))
        );
        let mut modified = fact.clone();
        modified.signature = Ed25519Signature::from_bytes([0; 64]);
        assert_ne!(fact.id(), modified.id());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn all_resource_variants_roundtrip_without_accepting_truncation_or_trailing_data() {
    for metadata in metadata() {
        let fact = fact(metadata);
        let bytes = Zeroizing::new(fact.to_canonical_bytes());
        let decoded = SignedResourceFact::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded, fact);
        assert!(Zeroizing::new(decoded.to_canonical_bytes()) == bytes);
        for end in 0..bytes.len() {
            assert!(
                SignedResourceFact::from_canonical_bytes(&bytes[..end]).is_err(),
                "prefix {end}"
            );
        }
        let mut trailing = bytes;
        trailing.push(0);
        assert_eq!(
            SignedResourceFact::from_canonical_bytes(&trailing),
            Err(DecodeError::TrailingData)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn nested_records_reject_unknown_shapes_noncanonical_sets_and_names() {
    let mut signed = Zeroizing::new(fact(metadata()[0].clone()).to_canonical_bytes());
    signed[4] = 2;
    assert_eq!(
        SignedResourceFact::from_canonical_bytes(&signed),
        Err(DecodeError::UnsupportedProfile)
    );
    signed[4] = 1;
    signed.splice(4..5, [0x18, 1]);
    assert_eq!(
        SignedResourceFact::from_canonical_bytes(&signed),
        Err(DecodeError::NonCanonical)
    );

    for (bytes, error) in [
        (&[0x82, 3, 0][..], DecodeError::InvalidValue),
        (&[0x82, 2, 0][..], DecodeError::UnexpectedType),
        (&[0x83, 1, 0, 0][..], DecodeError::UnsupportedProfile),
    ] {
        assert_eq!(ResourceMetadata::from_canonical_bytes(bytes), Err(error));
    }
    for bytes in [
        &[0x81, 6][..],
        &[0x81, 0][..],
        &[0x82, 0, 3][..],
        &[0x82, 4, 0][..],
    ] {
        assert_eq!(
            DirectoryChange::from_canonical_bytes(bytes),
            Err(DecodeError::UnsupportedProfile)
        );
    }
    for mut bad in [
        DirectoryChange::Rename {
            entry: EntryId::from_bytes([1; 32]),
            observed: CanonicalSet::new(vec![fact_id(8), fact_id(9)]),
            name: EntryName::new("x").unwrap(),
        }
        .to_canonical_bytes(),
        DirectoryChange::RenameSpace {
            observed: CanonicalSet::new(vec![fact_id(8), fact_id(9)]),
            name: EntryName::new("x").unwrap(),
        }
        .to_canonical_bytes(),
    ] {
        let second = bad.windows(32).position(|bytes| bytes == [9; 32]).unwrap();
        bad[second..second + 32].fill(8);
        assert_eq!(
            DirectoryChange::from_canonical_bytes(&bad),
            Err(DecodeError::NonCanonical)
        );
    }

    let mut create = metadata()[3].to_canonical_bytes();
    let start = create
        .windows(6)
        .position(|bytes| bytes == b"\x65caf\xc3\xa9")
        .unwrap();
    create.splice(start..start + 6, *b"\x66cafe\xcc\x81");
    assert_eq!(
        ResourceMetadata::from_canonical_bytes(&create),
        Err(DecodeError::NonCanonical)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_metadata_and_segment_wire_roundtrip_and_reject_invalid_bounds() {
    use protocol_types::codec::{Encoder, SchemaVersion};

    let variants = [
        ResourceMetadata::AppendLog(LogFact::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
        ResourceMetadata::AppendLog(LogFact::AppendSegment(LogSegment {
            storage_epoch: StorageEpoch::new(20_000),
            event_count: 1,
            event_root: LogEventRoot::from_bytes([0xaa; 32]),
            compression: PayloadCompressionV1::None,
            body: LogBodyRef::Inline(vec![1, 2, 3, 4]),
        })),
        ResourceMetadata::AppendLog(LogFact::AppendSegment(LogSegment {
            storage_epoch: StorageEpoch::new(20_001),
            event_count: 42,
            event_root: LogEventRoot::from_bytes([0xbb; 32]),
            compression: PayloadCompressionV1::Zstd,
            body: LogBodyRef::External(content(1024)),
        })),
    ];
    for metadata in variants {
        let signed = fact(metadata);
        let bytes = Zeroizing::new(signed.to_canonical_bytes());
        let decoded = SignedResourceFact::from_canonical_bytes(&bytes).unwrap();
        assert_eq!(decoded, signed);
        assert!(Zeroizing::new(decoded.to_canonical_bytes()) == bytes);
        for end in 0..bytes.len() {
            assert!(SignedResourceFact::from_canonical_bytes(&bytes[..end]).is_err());
        }
    }

    let empty_inline = LogBodyRef::Inline(Vec::new()).to_canonical_bytes();
    assert_eq!(
        LogBodyRef::from_canonical_bytes(&empty_inline),
        Err(DecodeError::InvalidValue)
    );
    let oversized_inline =
        LogBodyRef::Inline(vec![0; MAX_INLINE_LOG_SEGMENT_BYTES + 1]).to_canonical_bytes();
    assert_eq!(
        LogBodyRef::from_canonical_bytes(&oversized_inline),
        Err(DecodeError::InvalidValue)
    );
    let zero_events = LogSegment {
        storage_epoch: StorageEpoch::new(1),
        event_count: 0,
        event_root: LogEventRoot::from_bytes([0xcc; 32]),
        compression: PayloadCompressionV1::None,
        body: LogBodyRef::Inline(vec![1]),
    }
    .to_canonical_bytes();
    assert_eq!(
        LogSegment::from_canonical_bytes(&zero_events),
        Err(DecodeError::InvalidValue)
    );

    let mut bad_codec = Encoder::default();
    bad_codec.array(5);
    StorageEpoch::new(1).encode(&mut bad_codec);
    bad_codec.unsigned(1);
    LogEventRoot::from_bytes([0xdd; 32]).encode(&mut bad_codec);
    bad_codec.unsigned(99);
    LogBodyRef::Inline(vec![1]).encode(&mut bad_codec);
    assert_eq!(
        LogSegment::from_canonical_bytes(&bad_codec.into_bytes()),
        Err(DecodeError::UnsupportedProfile)
    );
    let _ = SchemaVersion;
}
