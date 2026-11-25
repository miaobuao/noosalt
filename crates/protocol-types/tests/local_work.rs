use protocol_types::codec::WireValue;
use protocol_types::local::{LocalInstallationV1, LocalPrivateKeyId, LocalRecordPurpose};
use protocol_types::{
    DeviceId, FileImportId, LocalStoreId, ObjectWorkId, OperationId, ResourceRef, RetentionRootId,
    SpaceId, UserId,
};

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn installation_locator_has_one_purpose_bound_schema_one_encoding() {
    let value = LocalInstallationV1 {
        store: LocalStoreId::from_bytes([0x41; 32]),
    };
    let expected = hex::decode(concat!(
        "8301581e7265736f757263652d6c6f63616c2d696e7374616c6c6174696f6e2d7631",
        "58204141414141414141414141414141414141414141414141414141414141414141"
    ))
    .unwrap();
    assert_eq!(value.to_canonical_bytes(), expected);
    assert_eq!(
        LocalInstallationV1::from_canonical_bytes(&expected),
        Ok(value)
    );
    for end in 0..expected.len() {
        assert!(LocalInstallationV1::from_canonical_bytes(&expected[..end]).is_err());
    }
    for fault in 0..6 {
        let mut bytes = expected.clone();
        match fault {
            0 => bytes[0] = 0x84,
            1 => bytes[1] = 2,
            2 => bytes[4] ^= 1,
            3 => bytes.push(0),
            4 => bytes.insert(1, 0x18),
            _ => bytes[35] = 31,
        }
        assert!(LocalInstallationV1::from_canonical_bytes(&bytes).is_err());
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn import_piece_vectors_keep_the_full_ordinal_and_local_record_purposes_are_closed() {
    let import = FileImportId::from_bytes([0x91; 32]);
    for (ordinal, expected) in [
        (
            0,
            "10e840439ccd207e6a5925f7808cf985c37b8963ada67f2ae4a3f05f13f6085b",
        ),
        (
            1,
            "2a2ba5df771eb2e849af31d38337db048562c2e26440b7a7f63e18002beff29f",
        ),
        (
            u64::MAX,
            "1b6ffe3dcdd3058618261b5d10b74d4f575d6ef888cf75c3aa1939037c0bf02e",
        ),
    ] {
        let piece = ObjectWorkId::for_file_import(import, ordinal);
        assert_eq!(hex::encode(piece.as_bytes()), expected);
        assert_ne!(
            piece,
            ObjectWorkId::for_file_import(FileImportId::from_bytes([0x92; 32]), ordinal)
        );
        let edit = ObjectWorkId::for_file_edit(import, ordinal);
        assert_ne!(piece, edit);
        assert_ne!(edit, ObjectWorkId::for_file_edit(import, ordinal ^ 1));
        assert_ne!(
            edit,
            ObjectWorkId::for_file_edit(FileImportId::from_bytes([0x92; 32]), ordinal)
        );
        assert_eq!(
            ObjectWorkId::from_canonical_bytes(&piece.to_canonical_bytes()),
            Ok(piece)
        );
    }
    for (tag, purpose) in [
        LocalRecordPurpose::StoreCheck,
        LocalRecordPurpose::FileOperation,
        LocalRecordPurpose::SessionFrontier,
        LocalRecordPurpose::SessionEntry,
        LocalRecordPurpose::ObjectWork,
        LocalRecordPurpose::FileImport,
        LocalRecordPurpose::FileReadCheckpoint,
        LocalRecordPurpose::FileEdit,
        LocalRecordPurpose::FileCommitCheckpoint,
        LocalRecordPurpose::ManagementResult,
        LocalRecordPurpose::DomainPhaseSecret,
        LocalRecordPurpose::DomainIndexKey,
        LocalRecordPurpose::SoftwarePrivateKey,
        LocalRecordPurpose::RecoveryBundle,
        LocalRecordPurpose::CustodyBundle,
        LocalRecordPurpose::DirectoryOperation,
        LocalRecordPurpose::ProductOperation,
        LocalRecordPurpose::PairingCeremony,
        LocalRecordPurpose::Invitation,
        LocalRecordPurpose::ManagementOutbox,
        LocalRecordPurpose::AppGrant,
        LocalRecordPurpose::AppPin,
        LocalRecordPurpose::AppVarEntry,
        LocalRecordPurpose::LocalFsEntry,
        LocalRecordPurpose::SessionSnapshot,
        LocalRecordPurpose::KeyDistributionShard,
        LocalRecordPurpose::WriteResourceGrant,
        LocalRecordPurpose::ConversationLink,
        LocalRecordPurpose::ConversationReceiptState,
        LocalRecordPurpose::BlindOutbox,
        LocalRecordPurpose::BlindDepotCursor,
    ]
    .into_iter()
    .enumerate()
    {
        let tag = u8::try_from(tag).unwrap();
        let expected = if tag < 24 { vec![tag] } else { vec![0x18, tag] };
        assert_eq!(purpose.to_canonical_bytes(), expected);
        assert_eq!(
            LocalRecordPurpose::from_canonical_bytes(&expected),
            Ok(purpose)
        );
    }
    for unknown in [vec![24], vec![25], vec![0x18, 31], vec![0x20], vec![0xf6]] {
        assert!(LocalRecordPurpose::from_canonical_bytes(&unknown).is_err());
    }
    let raw = [0x91; 32];
    let space = SpaceId::from_bytes(raw);
    assert_eq!(
        space.root_ref(),
        ResourceRef {
            domain: space.default_domain(),
            resource: space.root_directory(),
        }
    );
    assert_ne!(
        space.default_domain().as_bytes(),
        space.root_directory().as_bytes()
    );
    assert_ne!(
        space.default_domain(),
        SpaceId::from_bytes([0x92; 32]).default_domain()
    );
    assert_ne!(
        space.root_directory(),
        SpaceId::from_bytes([0x92; 32]).root_directory()
    );

    let import_op = OperationId::for_file_import(FileImportId::from_bytes(raw));
    let edit_op = OperationId::for_file_edit(FileImportId::from_bytes(raw));
    let step_0 = OperationId::for_workflow_step(OperationId::from_bytes(raw), 0);
    let step_1 = OperationId::for_workflow_step(OperationId::from_bytes(raw), 1);
    let step_max = OperationId::for_workflow_step(OperationId::from_bytes(raw), u64::MAX);
    let wf_import = FileImportId::for_workflow(OperationId::from_bytes(raw));
    assert_ne!(import_op, edit_op);
    assert_ne!(import_op, step_0);
    assert_ne!(step_0, step_1);
    assert_ne!(step_0, step_max);
    assert_ne!(wf_import.as_bytes(), step_0.as_bytes());
    assert_ne!(wf_import.as_bytes(), import_op.as_bytes());
    assert_ne!(
        wf_import,
        FileImportId::for_workflow(OperationId::from_bytes([0x92; 32]))
    );
    let user = UserId::from_bytes([1; 32]);
    let device = DeviceId::from_bytes([2; 32]);
    let root = RetentionRootId::for_file_edit(user, device, import);
    assert_ne!(
        root,
        RetentionRootId::for_object_work(
            user,
            device,
            ObjectWorkId::from_bytes(*import.as_bytes())
        )
    );
    assert_ne!(
        root,
        RetentionRootId::for_file_edit(UserId::from_bytes([3; 32]), device, import)
    );
    assert_ne!(
        root,
        RetentionRootId::for_file_edit(user, DeviceId::from_bytes([3; 32]), import)
    );
    assert_ne!(
        root,
        RetentionRootId::for_file_edit(user, device, FileImportId::from_bytes([3; 32]))
    );
    let operation = OperationId::for_file_edit(import);
    let progress = RetentionRootId::for_file_commit(user, device, operation);
    assert_ne!(progress, root);
    assert_ne!(
        progress,
        RetentionRootId::for_file_commit(UserId::from_bytes([3; 32]), device, operation)
    );
    assert_ne!(
        progress,
        RetentionRootId::for_file_commit(user, DeviceId::from_bytes([3; 32]), operation)
    );
    assert_ne!(
        progress,
        RetentionRootId::for_file_commit(user, device, OperationId::from_bytes([3; 32]))
    );
    let backup = protocol_types::BackupId::from_bytes([0x91; 32]);
    let bundle_root = RetentionRootId::for_recovery_bundle(user, backup);
    assert_ne!(bundle_root, root);
    assert_ne!(bundle_root, progress);
    assert_ne!(
        bundle_root,
        RetentionRootId::for_recovery_bundle(UserId::from_bytes([3; 32]), backup)
    );
    assert_ne!(
        bundle_root,
        RetentionRootId::for_recovery_bundle(user, protocol_types::BackupId::from_bytes([3; 32]))
    );
    assert_ne!(
        operation.as_bytes(),
        ObjectWorkId::for_file_edit(import, 0).as_bytes()
    );
    assert_ne!(operation.as_bytes(), root.as_bytes());
    assert_ne!(
        operation,
        OperationId::for_file_edit(FileImportId::from_bytes([3; 32]))
    );
    assert_eq!(
        OperationId::from_canonical_bytes(&operation.to_canonical_bytes()),
        Ok(operation)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn private_material_identifiers_are_typed_closed_and_never_normalize_wrong_shapes() {
    use protocol_types::ManagementKeyId;
    use protocol_types::control::ControlScope;

    let user = UserId::from_bytes([1; 32]);
    for id in [
        LocalPrivateKeyId::DeviceSigning(DeviceId::from_bytes([2; 32])),
        LocalPrivateKeyId::Receiving([3; 32]),
        LocalPrivateKeyId::Management {
            scope: ControlScope::User(user),
            key: ManagementKeyId::from_bytes([4; 32]),
        },
    ] {
        let encoded = id.to_canonical_bytes();
        assert_eq!(LocalPrivateKeyId::from_canonical_bytes(&encoded), Ok(id));
        for end in [0, 1, 2, encoded.len() - 1] {
            assert!(LocalPrivateKeyId::from_canonical_bytes(&encoded[..end]).is_err());
        }
        for fault in 0..3 {
            let mut encoded = encoded.clone();
            match fault {
                0 => encoded[0] = 0x84,
                1 => encoded[1] = 3,
                _ => encoded.push(0),
            }
            assert!(LocalPrivateKeyId::from_canonical_bytes(&encoded).is_err());
        }
    }
}
