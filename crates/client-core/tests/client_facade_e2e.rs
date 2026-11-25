#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use client_core::host;
use client_core::{
    AppMountSpec, BindingMatchKindInfo, BindingScopeKind, ClientErrorCode, DirectoryEntryInfo,
    EntryKind, FileContent, LockState, MemberRole, OpenDecisionKind, PackageAvailabilityKind,
    PackageInstallStatusKind, ShellPtyStatusKind, SpaceInfo, TargetKindInfo, VfsWritePolicy,
};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "client-core-e2e-{}-{tag}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

async fn poll_until<T, F, Fut>(
    timeout: Duration,
    mut probe: F,
    mut nudge: impl FnMut() -> std::pin::Pin<Box<dyn Future<Output = ()>>>,
) -> T
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if let Some(val) = probe().await {
            return val;
        }
        nudge().await;
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    panic!("condition timed out after {timeout:?}");
}

#[test]
fn three_node_client_facade_e2e() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("suite");
        let a1_dir = root.0.join("alice1");
        let a2_dir = root.0.join("alice2");
        let b3_dir = root.0.join("bob3");

        let a1_key = a1_dir.join("store.key").to_string_lossy().into_owned();
        let a2_key = a2_dir.join("store.key").to_string_lossy().into_owned();
        let b3_key = b3_dir.join("store.key").to_string_lossy().into_owned();

        let rejected_dir = root.0.join("rejected-inside");
        let inside_err = host::init_node(
            rejected_dir.to_string_lossy().into_owned(),
            None,
            Some(
                rejected_dir
                    .join("recovery.card")
                    .to_string_lossy()
                    .into_owned(),
            ),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(inside_err.code, ClientErrorCode::InvalidInput);
        assert!(!rejected_dir.join("store.sqlite").exists());
        assert!(!rejected_dir.exists());

        let alice_recovery = root.0.join("alice1-recovery.card");
        let a1_init = host::init_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key.clone()),
            Some(alice_recovery.to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice1");
        assert!(alice_recovery.is_file());

        let alice1 = host::open_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key),
            None,
            true,
        )
        .await
        .expect("open alice1");

        let studio = host::create_space(alice1, "Studio".to_owned())
            .await
            .expect("create Studio space");

        let sub = host::create_directory(
            alice1,
            studio.space_hex.clone(),
            Vec::new(),
            "drafts".to_owned(),
        )
        .await
        .expect("create drafts dir");

        host::rename_entry(
            alice1,
            studio.space_hex.clone(),
            Vec::new(),
            sub.entry_hex.clone(),
            "notes".to_owned(),
        )
        .await
        .expect("rename dir");

        let scratch = host::create_directory(
            alice1,
            studio.space_hex.clone(),
            Vec::new(),
            "scratch".to_owned(),
        )
        .await
        .expect("create scratch");
        host::remove_entry(
            alice1,
            studio.space_hex.clone(),
            Vec::new(),
            scratch.entry_hex,
        )
        .await
        .expect("remove scratch");

        let root_listing = host::list_directory_by_ref(
            alice1,
            studio.domain_hex.clone(),
            studio.root_resource_hex.clone(),
        )
        .await
        .expect("list root");
        assert_eq!(root_listing.len(), 1);
        assert_eq!(root_listing[0].name, "notes");
        assert_eq!(root_listing[0].kind, EntryKind::Directory);

        host::put_file_bytes(
            alice1,
            studio.space_hex.clone(),
            vec!["notes".to_owned()],
            "plan.md".to_owned(),
            b"initial plan".to_vec(),
        )
        .await
        .expect("write initial note");

        let offer = host::create_pairing_offer(alice1)
            .await
            .expect("create pairing offer");

        let alice2 = host::open_node(
            a2_dir.to_string_lossy().into_owned(),
            Some(a2_key),
            None,
            true,
        )
        .await
        .expect("open blank alice2");

        let a2_before = host::node_status(alice2).await.expect("status");
        assert!(a2_before.user_hex.is_none());

        host::join_pairing(alice2, offer.bundle_hex)
            .await
            .expect("join pairing");

        let pending = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_pairings(alice1)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|p| p.ceremony_hex == offer.ceremony_hex && p.verified)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        host::approve_pairing(alice1, pending.ceremony_hex)
            .await
            .expect("approve pairing");

        let a2_studio: SpaceInfo = poll_until(
            Duration::from_secs(15),
            || async {
                let st = host::node_status(alice2).await.ok()?;
                if st.user_hex.as_deref() != Some(a1_init.user_hex.as_str()) {
                    return None;
                }
                host::list_spaces(alice2)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|s| s.name == "Studio" && s.crypto_ready)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        let a2_content: FileContent = poll_until(
            Duration::from_secs(15),
            || async {
                let entries = host::list_directory(
                    alice2,
                    a2_studio.space_hex.clone(),
                    vec!["notes".to_owned()],
                )
                .await
                .ok()?;
                let plan = entries.into_iter().find(|e| e.name == "plan.md")?;
                host::read_file_bytes(alice2, plan.domain_hex, plan.resource_hex)
                    .await
                    .ok()
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;
        assert_eq!(a2_content.bytes, b"initial plan");

        let bob_card = host::prepare_encrypted_recovery_card(
            "bob-strong-pass-123".to_owned(),
            Some("bob favorite tea".to_owned()),
        )
        .await
        .expect("prepare bob encrypted recovery card");
        let bob_inside_export = host::export_recovery_card_file(
            b3_dir.join("recovery.card").to_string_lossy().into_owned(),
            b3_dir.to_string_lossy().into_owned(),
            bob_card.card_bytes.clone(),
        )
        .unwrap_err();
        assert_eq!(bob_inside_export.code, ClientErrorCode::InvalidInput);
        assert!(!b3_dir.join("recovery.card").exists());

        let bob_recovery = root.0.join("bob3-recovery.noosalt-card");
        host::export_recovery_card_file(
            bob_recovery.to_string_lossy().into_owned(),
            b3_dir.to_string_lossy().into_owned(),
            bob_card.card_bytes.clone(),
        )
        .expect("export bob encrypted recovery card");
        assert_eq!(std::fs::read(&bob_recovery).unwrap(), bob_card.card_bytes);
        let bob_preview =
            host::inspect_recovery_card(bob_card.card_armor.into_bytes()).expect("inspect armor");
        assert_eq!(bob_preview.user_hex, bob_card.user_hex);
        assert_eq!(bob_preview.hint.as_deref(), Some("bob favorite tea"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bob_recovery)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }

        let bob3 = host::open_node(
            b3_dir.to_string_lossy().into_owned(),
            Some(b3_key),
            None,
            true,
        )
        .await
        .expect("open bob3");
        let bob_init = host::initialize_node_identity_from_prepared(bob3, bob_card.preparation_id)
            .await
            .expect("init bob3");
        assert_eq!(bob_init.user_hex, bob_card.user_hex);

        let invite = host::create_space_invitation(
            alice1,
            studio.space_hex.clone(),
            MemberRole::Editor,
            Some(bob_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("create invite");

        host::claim_invitation(bob3, invite.bundle_hex)
            .await
            .expect("claim invite");

        let bob_studio: SpaceInfo = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_spaces(bob3)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|s| s.space_hex == studio.space_hex && s.crypto_ready)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(bob3).await;
                })
            },
        )
        .await;

        let bob_plan: DirectoryEntryInfo = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_directory(bob3, bob_studio.space_hex.clone(), vec!["notes".to_owned()])
                    .await
                    .ok()?
                    .into_iter()
                    .find(|e| e.name == "plan.md")
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(bob3).await;
                })
            },
        )
        .await;

        host::put_file_bytes(
            bob3,
            bob_studio.space_hex.clone(),
            vec!["notes".to_owned()],
            "plan.md".to_owned(),
            "你好协同".as_bytes().to_vec(),
        )
        .await
        .expect("bob updates note");

        let a1_updated: FileContent = poll_until(
            Duration::from_secs(15),
            || async {
                let c = host::read_file_bytes(
                    alice1,
                    bob_plan.domain_hex.clone(),
                    bob_plan.resource_hex.clone(),
                )
                .await
                .ok()?;
                (c.bytes == "你好协同".as_bytes()).then_some(c)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(bob3).await;
                    let _ = host::trigger_sync(alice1).await;
                })
            },
        )
        .await;
        assert_eq!(String::from_utf8(a1_updated.bytes).unwrap(), "你好协同");

        let notes_listing = host::list_directory_by_ref(
            alice1,
            root_listing[0].domain_hex.clone(),
            root_listing[0].resource_hex.clone(),
        )
        .await
        .expect("list notes by ref");
        assert_eq!(notes_listing.len(), 1);
        assert_eq!(notes_listing[0].kind, EntryKind::File);
        assert!(
            host::latest_cursor(alice1).await.expect("latest cursor") > 0,
            "event cursor should advance after workspace operations"
        );

        host::close_node(bob3).await.expect("close bob3");
        host::close_node(alice2).await.expect("close alice2");
        host::close_node(alice1).await.expect("close alice1");
    });
}

#[test]
fn stage4_directory_addressing_orphans_and_standalone_invite_guard() {
    use protocol_crypto::{CeremonySecret, DeviceSigner, DeviceSigningKey, EntropySource};
    use protocol_types::{
        AccessDomainId, DeviceRef, DomainControlId, EndpointId, ObjectId, ProtocolProfileId,
        UserControlId, UserId,
    };
    use replica_kernel::authority::Role;
    use replica_kernel::replication::DomainInvitationV1;
    use replica_kernel::{GrantAction, GrantAudience, Subject};

    struct TestEntropy([u8; 32]);

    impl EntropySource for TestEntropy {
        fn fill_256_bits(
            &mut self,
            dest: &mut [u8; 32],
        ) -> Result<(), protocol_crypto::EntropyUnavailable> {
            *dest = self.0;
            self.0[0] = self.0[0].wrapping_add(1);
            Ok(())
        }
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("stage4");
        let a1_dir = root.0.join("alice1");
        let a2_dir = root.0.join("alice2");
        let a1_key = a1_dir.join("store.key").to_string_lossy().into_owned();
        let a2_key = a2_dir.join("store.key").to_string_lossy().into_owned();

        let alice_recovery = root.0.join("alice1-recovery.card");
        let a1_init = host::init_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key.clone()),
            Some(alice_recovery.to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice1");

        let alice1 = host::open_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key.clone()),
            None,
            true,
        )
        .await
        .expect("open alice1");

        let a1_bind = host::node_status(alice1)
            .await
            .expect("alice1 status")
            .addrs
            .into_iter()
            .next()
            .expect("alice1 bind addr");

        let docs = host::create_space(alice1, "Docs".to_owned())
            .await
            .expect("create Docs space");

        let alpha = host::write_file_in(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
            "a.txt".to_owned(),
            b"alpha".to_vec(),
        )
        .await
        .expect("write a.txt");

        // Creating a child folder or file under a file ref must fail before leaving any orphan.
        let orphan_dir_err = host::create_directory_in(
            alice1,
            alpha.domain_hex.clone(),
            alpha.resource_hex.clone(),
            "bad-sub".to_owned(),
        )
        .await
        .unwrap_err();
        assert_eq!(orphan_dir_err.code, ClientErrorCode::InvalidInput);

        let orphan_file_err = host::write_file_in(
            alice1,
            alpha.domain_hex.clone(),
            alpha.resource_hex.clone(),
            "bad.txt".to_owned(),
            b"x".to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(orphan_file_err.code, ClientErrorCode::InvalidInput);

        let root_after_invalid = host::list_directory_by_ref(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
        )
        .await
        .expect("list root");
        assert_eq!(root_after_invalid.len(), 1);
        assert_eq!(root_after_invalid[0].name, "a.txt");

        // Duplicate folder name locally must be rejected cleanly with AlreadyExists.
        host::create_directory_in(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
            "sub".to_owned(),
        )
        .await
        .expect("create sub");
        let dup_dir_err = host::create_directory_in(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
            "sub".to_owned(),
        )
        .await
        .unwrap_err();
        assert_eq!(dup_dir_err.code, ClientErrorCode::AlreadyExists);

        // Writing a file onto an existing folder name must be rejected cleanly.
        let folder_conflict_err = host::write_file_in(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
            "sub".to_owned(),
            b"not-a-folder".to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(folder_conflict_err.code, ClientErrorCode::AlreadyExists);

        // Pair alice2 and converge initial Docs state.
        let offer = host::create_pairing_offer(alice1)
            .await
            .expect("create pairing offer");
        let alice2 = host::open_node(
            a2_dir.to_string_lossy().into_owned(),
            Some(a2_key),
            None,
            true,
        )
        .await
        .expect("open blank alice2");
        host::join_pairing(alice2, offer.bundle_hex)
            .await
            .expect("join pairing");
        let pending = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_pairings(alice1)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|p| p.ceremony_hex == offer.ceremony_hex && p.verified)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;
        host::approve_pairing(alice1, pending.ceremony_hex)
            .await
            .expect("approve pairing");

        let a2_docs: SpaceInfo = poll_until(
            Duration::from_secs(15),
            || async {
                let st = host::node_status(alice2).await.ok()?;
                if st.user_hex.as_deref() != Some(a1_init.user_hex.as_str()) {
                    return None;
                }
                host::list_spaces(alice2)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|s| s.name == "Docs" && s.crypto_ready)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        // Isolate alice1 offline, create "conflict.md" on alice2, reopen alice1 & create "conflict.md" before pull.
        host::close_node(alice1).await.expect("close alice1");
        host::write_file_in(
            alice2,
            a2_docs.domain_hex.clone(),
            a2_docs.root_resource_hex.clone(),
            "conflict.md".to_owned(),
            b"from-alice2".to_vec(),
        )
        .await
        .expect("alice2 creates conflict.md offline");

        let alice1 = host::open_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key),
            Some(a1_bind),
            true,
        )
        .await
        .expect("reopen alice1");
        host::write_file_in(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
            "conflict.md".to_owned(),
            b"from-alice1".to_vec(),
        )
        .await
        .expect("alice1 creates conflict.md before pull");

        let conflicts: Vec<DirectoryEntryInfo> = poll_until(
            Duration::from_secs(15),
            || async {
                let list = host::list_directory_by_ref(
                    alice1,
                    docs.domain_hex.clone(),
                    docs.root_resource_hex.clone(),
                )
                .await
                .ok()?;
                let matches: Vec<_> = list
                    .into_iter()
                    .filter(|e| e.name == "conflict.md")
                    .collect();
                (matches.len() == 2 && matches.iter().all(|e| e.kind == EntryKind::File))
                    .then_some(matches)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice2).await;
                    let _ = host::trigger_sync(alice1).await;
                })
            },
        )
        .await;
        assert_ne!(conflicts[0].entry_hex, conflicts[1].entry_hex);
        assert_ne!(conflicts[0].resource_hex, conflicts[1].resource_hex);

        // Name-based write must refuse ambiguity with Conflict once duplicate same-name entries exist.
        let ambiguous_write_err = host::write_file_in(
            alice1,
            docs.domain_hex.clone(),
            docs.root_resource_hex.clone(),
            "conflict.md".to_owned(),
            b"ambiguous".to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(ambiguous_write_err.code, ClientErrorCode::Conflict);

        // Resource-addressed save_file_bytes must update only the targeted resource cleanly
        // once both conflict entries finish encrypted body download.
        let first_before = poll_until(
            Duration::from_secs(15),
            || async {
                let first = host::read_file_bytes(
                    alice1,
                    conflicts[0].domain_hex.clone(),
                    conflicts[0].resource_hex.clone(),
                )
                .await
                .ok()?;
                let _second = host::read_file_bytes(
                    alice1,
                    conflicts[1].domain_hex.clone(),
                    conflicts[1].resource_hex.clone(),
                )
                .await
                .ok()?;
                Some(first)
            },
            || Box::pin(async {}),
        )
        .await;
        host::save_file_bytes(
            alice1,
            conflicts[1].domain_hex.clone(),
            conflicts[1].resource_hex.clone(),
            b"updated-second".to_vec(),
        )
        .await
        .expect("save second conflict entry by resource ref");
        let second_after = host::read_file_bytes(
            alice1,
            conflicts[1].domain_hex.clone(),
            conflicts[1].resource_hex.clone(),
        )
        .await
        .expect("read updated second entry");
        let first_after = host::read_file_bytes(
            alice1,
            conflicts[0].domain_hex.clone(),
            conflicts[0].resource_hex.clone(),
        )
        .await
        .expect("read first entry again");
        assert_eq!(second_after.bytes, b"updated-second");
        assert_eq!(first_after.bytes, first_before.bytes);

        // Reject standalone (non-Space) domain invitations cleanly.
        let mut entropy = TestEntropy([9; 32]);
        let key = DeviceSigningKey::generate(&mut entropy).unwrap();
        let user = UserId::from_bytes([1; 32]);
        let inviter = DeviceRef {
            subject: Subject {
                user,
                device: key.device_id(),
            },
            control: UserControlId::from_object_id(ObjectId::from_bytes([2; 32])),
        };
        let ep_id = EndpointId::from_bytes([5; 32]);
        let standalone_inv = DomainInvitationV1::sign(
            CeremonySecret::generate(&mut entropy).unwrap(),
            ProtocolProfileId::from_bytes([3; 32]),
            inviter,
            ep_id,
            Vec::new(),
            None,
            GrantAction::AdmitMember {
                domain: AccessDomainId::from_bytes([6; 32]),
                domain_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([8; 32])),
                space: None,
                role: Role::Viewer,
                include_history: true,
                audience: GrantAudience::Targeted(UserId::from_bytes([1; 32])),
            },
            &key,
        )
        .unwrap();
        let standalone_bundle = client_core::InvitationBundleV1 {
            invitation: standalone_inv,
            entrypoints: vec![client_core::InvitationEntrypoint {
                endpoint: ep_id,
                addrs: vec!["127.0.0.1:4433".to_owned()],
            }],
            hint_space_name: None,
        };
        let standalone_err = host::claim_invitation(alice1, standalone_bundle.to_hex())
            .await
            .unwrap_err();
        assert_eq!(standalone_err.code, ClientErrorCode::InvalidInput);

        host::close_node(alice2).await.expect("close alice2");
        host::close_node(alice1).await.expect("close alice1");
    });
}

#[test]
fn vfs_os_process_tree_package_store_open_with_and_crdt_lifecycle() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("vfs-os");
        let dir = root.0.join("node");
        let key = dir.join("store.key").to_string_lossy().into_owned();
        let rec = root.0.join("recovery.card").to_string_lossy().into_owned();
        host::init_node(
            dir.to_string_lossy().into_owned(),
            Some(key.clone()),
            Some(rec),
            None,
        )
        .await
        .expect("init node");
        let node = host::open_node(
            dir.to_string_lossy().into_owned(),
            Some(key),
            None,
            true,
        )
        .await
        .expect("open node");
        let space = host::create_space(node, "OS Space".to_owned())
            .await
            .expect("create space");

        let desk = host::proc_spawn_desktop(
            node,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desktop");
        assert_eq!(desk.ppid, None);
        assert_eq!(desk.app_id, "com.noosalt.desktop");

        let installed_init = host::pkg_list_installed(node, desk.pid)
            .await
            .expect("list installed");
        assert_eq!(installed_init.len(), 9);

        let files = host::proc_spawn_app(node, desk.pid, "com.noosalt.files".to_owned(), None)
            .await
            .expect("spawn files");
        assert_eq!(files.ppid, Some(desk.pid));
        let store =
            host::proc_spawn_app(node, desk.pid, "com.noosalt.app-store".to_owned(), None)
                .await
                .expect("spawn app-store");
        let denied_pkg = host::pkg_list_installed(node, files.pid)
            .await
            .unwrap_err();
        assert_eq!(denied_pkg.code, ClientErrorCode::PermissionDenied);

        host::vfs_mkdir(node, files.pid, "/space/docs".to_owned(), None)
            .await
            .expect("mkdir docs");
        host::vfs_write(
            node,
            files.pid,
            "/space/docs/readme.md".to_owned(),
            b"# Hello OS".to_vec(),
        )
        .await
        .expect("write readme");
        host::vfs_write(
            node,
            files.pid,
            "/space/docs/secret.txt".to_owned(),
            b"top-secret".to_vec(),
        )
        .await
        .expect("write secret");
        host::vfs_mkdir(
            node,
            files.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir apps");
        host::vfs_mkdir(
            node,
            files.pid,
            "/space/apps/u.test.custom-editor".to_owned(),
            None,
        )
        .await
        .expect("mkdir custom-editor");
        host::vfs_write(
            node,
            files.pid,
            "/space/apps/u.test.custom-editor/manifest.json".to_owned(),
            br#"{"schema_version":1,"id":"u.test.custom-editor","name":"Custom MD","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":[],"requested_mounts":[],"file_handlers":[{"id":"md","actions":["edit"],"mime_types":["text/markdown"],"extensions":[".md"]}]}"#.to_vec(),
        )
        .await
        .expect("write custom manifest");
        host::vfs_write(
            node,
            files.pid,
            "/space/apps/u.test.custom-editor/index.html".to_owned(),
            b"<h1>Custom V1</h1>".to_vec(),
        )
        .await
        .expect("write custom html");

        // Uninstalled Space package is NotInstalled in catalog and cannot hijack sys.open.
        let cat_before =
            host::pkg_inspect_catalog(node, store.pid, None, "u.test.custom-editor".to_owned())
                .await
                .expect("inspect catalog");
        assert_eq!(
            cat_before.install_status,
            PackageInstallStatusKind::NotInstalled
        );

        let before_open = host::sys_resolve_open(
            node,
            files.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            false,
        )
        .await
        .expect("resolve open before install");
        assert_eq!(before_open.decision, OpenDecisionKind::AutoLaunch);
        assert_eq!(
            before_open.auto_app_id.as_deref(),
            Some("com.noosalt.markdown")
        );

        // Reserved com.noosalt.* impersonation install is rejected.
        let impersonation_err = host::pkg_install_or_update(
            node,
            store.pid,
            None,
            "com.noosalt.members".to_owned(),
            vec![],
            vec![],
            PackageAvailabilityKind::SpaceScoped,
            41_000,
        )
        .await
        .unwrap_err();
        assert_eq!(impersonation_err.code, ClientErrorCode::PermissionDenied);

        // Install into /local -> immutable snapshot!
        let inst = host::pkg_install_or_update(
            node,
            store.pid,
            None,
            "u.test.custom-editor".to_owned(),
            vec![],
            vec![],
            PackageAvailabilityKind::SpaceScoped,
            42_000,
        )
        .await
        .expect("install custom-editor");
        assert_eq!(inst.summary.install_status, PackageInstallStatusKind::Installed);

        // Live tamper in Space does NOT affect installed snapshot, only triggers UpdateAvailable.
        host::vfs_write(
            node,
            files.pid,
            "/space/apps/u.test.custom-editor/index.html".to_owned(),
            b"<h1>TAMPERED</h1>".to_vec(),
        )
        .await
        .expect("tamper source");
        let after_tamper =
            host::pkg_inspect_catalog(node, store.pid, None, "u.test.custom-editor".to_owned())
                .await
                .expect("inspect after tamper");
        assert_eq!(
            after_tamper.install_status,
            PackageInstallStatusKind::UpdateAvailable
        );

        // Two installed handlers -> Choose -> commit & persist Space binding.
        let resolve_choose = host::sys_resolve_open(
            node,
            files.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            false,
        )
        .await
        .expect("resolve choose");
        assert_eq!(resolve_choose.decision, OpenDecisionKind::Choose);
        assert_eq!(resolve_choose.candidates.len(), 3);

        let committed = host::sys_commit_open(
            node,
            files.pid,
            desk.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            "u.test.custom-editor".to_owned(),
            None,
            Some(BindingScopeKind::Space),
            Some(BindingMatchKindInfo::Extension),
        )
        .await
        .expect("commit open");
        let launched = committed.launched.expect("new process launched");
        assert_eq!(launched.entry_html, "<h1>Custom V1</h1>");

        let shell_denied = host::shell_exec(node, launched.pid, None, "ls /".to_owned(), false)
            .await
            .unwrap_err();
        assert_eq!(shell_denied.code, ClientErrorCode::PermissionDenied);

        let hist = host::vfs_file_history(node, launched.pid, committed.target.path.clone())
            .await
            .expect("history over single-file handle");
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].total_length, b"# Hello OS".len() as u64);

        let unmounted = host::vfs_read(node, launched.pid, "/space/docs/secret.txt".to_owned())
            .await
            .unwrap_err();
        assert_eq!(unmounted.code, ClientErrorCode::NotFound);

        let bindings = host::bindings_list(node, store.pid)
            .await
            .expect("list bindings");
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].target_package_id, "u.test.custom-editor");

        // Subsequent resolve_open uses persisted binding automatically.
        let auto_custom = host::sys_resolve_open(
            node,
            files.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            false,
        )
        .await
        .expect("resolve preferred");
        assert_eq!(auto_custom.decision, OpenDecisionKind::AutoLaunch);
        assert_eq!(auto_custom.auto_app_id.as_deref(), Some("u.test.custom-editor"));

        // Streaming range read + CAS conflict check via VFS handle.
        let st_readme = host::vfs_stat(node, files.pid, "/space/docs/readme.md".to_owned())
            .await
            .expect("stat readme");
        let ver0 = st_readme.version_hex.expect("readme version_hex");
        let open_h = host::vfs_open(node, files.pid, "/space/docs/readme.md".to_owned(), false)
            .await
            .expect("open readme handle");
        let chunk0 = host::vfs_read_range(node, files.pid, open_h, 0, 5)
            .await
            .expect("read range 0..5");
        assert_eq!(chunk0.data, b"# Hel");
        assert!(!chunk0.eof);
        let chunk1 = host::vfs_read_range(node, files.pid, open_h, 5, 16)
            .await
            .expect("read range 5..");
        assert_eq!(chunk1.data, b"lo OS");
        assert!(chunk1.eof);
        host::vfs_close(node, files.pid, open_h)
            .await
            .expect("close handle");

        let ver1 = host::vfs_write_cas(
            node,
            files.pid,
            "/space/docs/readme.md".to_owned(),
            b"# Hello CAS".to_vec(),
            Some(ver0.clone()),
        )
        .await
        .expect("cas write with matching version");
        assert!(ver1.is_some());
        let cas_conflict = host::vfs_write_cas(
            node,
            files.pid,
            "/space/docs/readme.md".to_owned(),
            b"# Stale".to_vec(),
            Some(ver0),
        )
        .await
        .unwrap_err();
        assert_eq!(cas_conflict.code, ClientErrorCode::Conflict);

        // Save As from blank text-editor writes file and grants single-file handle.
        let blank_ed =
            host::proc_spawn_app(node, desk.pid, "com.noosalt.text-editor".to_owned(), None)
                .await
                .expect("spawn blank editor");
        let saved_target = host::sys_commit_save_as(
            node,
            blank_ed.pid,
            "/docs".to_owned(),
            "scratch.txt".to_owned(),
            b"scratch-ok".to_vec(),
        )
        .await
        .expect("commit save_as");
        assert_eq!(
            host::vfs_read(node, blank_ed.pid, saved_target.path.clone())
                .await
                .expect("read saved file"),
            b"scratch-ok"
        );

        // Causal shallow vs anonymized clean CRDT snapshot export.
        let doc_live = host::crdt_apply_edit(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            r#"{"kind":"text_insert","pos":0,"text":"public SECRET_TOKEN end"}"#.to_owned(),
        )
        .await
        .expect("insert text into crdt doc");
        let _ = host::crdt_apply_edit(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            r#"{"kind":"text_delete","pos":7,"len":13}"#.to_owned(),
        )
        .await
        .expect("delete secret range");
        let _ = doc_live;
        let cur_doc = host::crdt_open(node, files.pid, "/space/notes.noocrdt".to_owned())
            .await
            .expect("open crdt doc");
        assert_eq!(cur_doc.text, "public end");

        let shallow_exported = host::crdt_export_shallow_snapshot(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            "/space/shallow.noocrdt".to_owned(),
        )
        .await
        .expect("export causal shallow snapshot");
        assert_eq!(shallow_exported.state.text, "public end");
        assert_eq!(shallow_exported.state.frontiers, cur_doc.frontiers);

        let clean_exported = host::crdt_export_clean_snapshot(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            "/space/clean.noocrdt".to_owned(),
        )
        .await
        .expect("export clean snapshot");
        assert_eq!(clean_exported.state.text, "public end");
        assert_ne!(clean_exported.state.frontiers, cur_doc.frontiers);
        let raw_clean = host::vfs_read(node, files.pid, "/space/clean.noocrdt".to_owned())
            .await
            .expect("read clean file");
        assert!(
            !raw_clean
                .windows(b"SECRET_TOKEN".len())
                .any(|w| w == b"SECRET_TOKEN")
        );

        // Real bashkit shell + interactive PTY via com.noosalt.terminal.
        let term = host::proc_spawn_app(node, desk.pid, "com.noosalt.terminal".to_owned(), None)
            .await
            .expect("spawn terminal");
        let sh_out = host::shell_exec(
            node,
            term.pid,
            Some("/space/docs".to_owned()),
            "cat readme.md | tr 'a-z' 'A-Z'".to_owned(),
            false,
        )
        .await
        .expect("shell_exec bashkit pipe");
        assert_eq!(sh_out.exit_code, 0);
        assert_eq!(sh_out.stdout.trim(), "# HELLO CAS");
        assert_eq!(sh_out.cwd, "/space/docs");

        let ro_grep = host::shell_exec(
            node,
            term.pid,
            Some("/space/docs".to_owned()),
            "grep -n Hello readme.md".to_owned(),
            true,
        )
        .await
        .expect("read-only shell_exec grep");
        assert_eq!(ro_grep.exit_code, 0);
        assert!(ro_grep.stdout.contains("Hello"));

        let ro_write_denied = host::shell_exec(
            node,
            term.pid,
            Some("/space/docs".to_owned()),
            "echo blocked > /space/docs/ro_blocked.txt".to_owned(),
            true,
        )
        .await
        .expect("read-only shell_exec denied write returns non-zero");
        assert_ne!(ro_write_denied.exit_code, 0);
        assert!(
            host::vfs_read(node, files.pid, "/space/docs/ro_blocked.txt".to_owned())
                .await
                .is_err()
        );

        let pty = host::shell_pty_open(node, term.pid, Some("/space".to_owned()), 24, 80)
            .await
            .expect("open pty");
        assert_eq!(pty.status, ShellPtyStatusKind::Idle);
        let poll = host::shell_pty_write(
            node,
            term.pid,
            pty.pty_id,
            b"echo PTY_OK > /space/pty_note.txt\n".to_vec(),
        )
        .await
        .expect("write pty command");
        assert_eq!(poll.status, ShellPtyStatusKind::Idle);
        assert_eq!(
            host::vfs_read(node, files.pid, "/space/pty_note.txt".to_owned())
                .await
                .expect("read file created via pty"),
            b"PTY_OK\n"
        );
        host::shell_pty_resize(node, term.pid, pty.pty_id, 30, 100)
            .await
            .expect("resize pty");
        let transcript = host::shell_pty_transcript(node, term.pid, pty.pty_id)
            .await
            .expect("pty transcript");
        assert!(!transcript.is_empty());
        host::shell_pty_close(node, term.pid, pty.pty_id)
            .await
            .expect("close pty");

        // Process-bound Members syscalls enforce capabilities & SpaceRescue blocks third-party apps.
        let denied_list = host::members_list(node, files.pid).await.unwrap_err();
        assert_eq!(denied_list.code, ClientErrorCode::PermissionDenied);
        let denied_inv = host::members_create_invitation(
            node,
            files.pid,
            MemberRole::Editor,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(denied_inv.code, ClientErrorCode::PermissionDenied);

        let members_app =
            host::proc_spawn_app(node, desk.pid, "com.noosalt.members".to_owned(), None)
                .await
                .expect("spawn members app");
        let members_listed = host::members_list(node, members_app.pid)
            .await
            .expect("members list via process");
        assert_eq!(members_listed.len(), 1);
        assert!(members_listed[0].is_owner);
        let inv = host::members_create_invitation(
            node,
            members_app.pid,
            MemberRole::Editor,
            None,
            Some(2),
            None,
        )
        .await
        .expect("members create invitation");
        assert!(!inv.invitation_hex.is_empty());
        assert!(!inv.bundle_hex.is_empty());
        let listed_grants = host::members_list_grants(node, members_app.pid)
            .await
            .expect("members list grants");
        assert!(listed_grants.iter().any(|g| {
            g.grant_id_hex == inv.invitation_hex && g.max_uses == Some(2) && !g.revoked
        }));
        let rev_res =
            host::members_revoke_grant(node, members_app.pid, inv.invitation_hex.clone())
                .await
                .expect("members revoke grant");
        assert!(rev_res.executed);
        let rev_grants = host::members_list_grants(node, members_app.pid)
            .await
            .expect("members list grants after revoke");
        assert!(
            rev_grants
                .iter()
                .any(|g| g.grant_id_hex == inv.invitation_hex && g.revoked)
        );

        let rescue_desk = host::proc_spawn_desktop(
            node,
            space.space_hex.clone(),
            TargetKindInfo::SpaceRescue,
        )
        .await
        .expect("spawn rescue desktop");
        assert!(rescue_desk.built_in);
        let rescue_blocked = host::proc_spawn_app(
            node,
            rescue_desk.pid,
            "u.test.custom-editor".to_owned(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(rescue_blocked.code, ClientErrorCode::PermissionDenied);

        // Uninstall kills custom-editor process and clears Space bindings; lock invalidates all.
        let uninst = host::pkg_uninstall(node, store.pid, None, "u.test.custom-editor".to_owned())
            .await
            .expect("uninstall");
        assert!(uninst.removed);
        assert!(uninst.killed_pids.contains(&launched.pid));
        assert!(
            host::bindings_list(node, store.pid)
                .await
                .expect("bindings cleared")
                .is_empty()
        );

        assert_eq!(host::lock_node(node).await.expect("lock node"), LockState::Locked);
        let invalidated = host::vfs_stat(node, files.pid, "/space/docs/readme.md".to_owned())
            .await
            .unwrap_err();
        assert_eq!(invalidated.code, ClientErrorCode::SessionInvalidated);
        host::close_node(node).await.expect("close node");
    });
}

#[test]
fn cold_recovery_handover_and_retire_e2e() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("recovery");
        let a1_dir = root.0.join("alice1");
        let a2_dir = root.0.join("alice2");
        let a1_key = a1_dir.join("store.key").to_string_lossy().into_owned();
        let a2_key = a2_dir.join("store.key").to_string_lossy().into_owned();

        let card = host::prepare_encrypted_recovery_card(
            "correct-horse-battery".to_owned(),
            Some("mint cafe".to_owned()),
        )
        .await
        .expect("prepare encrypted card");
        let preview_bin =
            host::inspect_recovery_card(card.card_bytes.clone()).expect("inspect binary");
        let preview_armor = host::inspect_recovery_card(card.card_armor.clone().into_bytes())
            .expect("inspect armor");
        assert_eq!(preview_bin.user_hex, card.user_hex);
        assert_eq!(preview_armor.user_hex, card.user_hex);
        assert_eq!(preview_bin.hint.as_deref(), Some("mint cafe"));
        assert_eq!(preview_armor.hint.as_deref(), Some("mint cafe"));

        let alice1 = host::open_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key),
            None,
            true,
        )
        .await
        .expect("open blank alice1");
        let a1_init =
            host::initialize_node_identity_from_prepared(alice1, card.preparation_id.clone())
                .await
                .expect("init alice1 from prepared");
        assert_eq!(a1_init.user_hex, card.user_hex);
        assert_eq!(
            host::initialize_node_identity_from_prepared(alice1, card.preparation_id)
                .await
                .unwrap_err()
                .code,
            ClientErrorCode::NotFound
        );

        let vault = host::create_space(alice1, "Vault".to_owned())
            .await
            .expect("create Vault space");
        let saved_note = host::write_file_in(
            alice1,
            vault.domain_hex.clone(),
            vault.root_resource_hex.clone(),
            "secret-note.txt".to_owned(),
            b"recovered-over-quic".to_vec(),
        )
        .await
        .expect("write secret-note.txt");

        let assist_bundle = host::create_recovery_assist_bundle(alice1)
            .await
            .expect("create assist bundle");
        let assist_preview =
            client_core::inspect_recovery_assist_bundle(&assist_bundle).expect("inspect assist");
        assert_eq!(assist_preview.id_hex, a1_init.endpoint_hex);

        let alice2 = host::open_node(
            a2_dir.to_string_lossy().into_owned(),
            Some(a2_key),
            None,
            true,
        )
        .await
        .expect("open blank alice2");

        let wrong_pw = host::recover_node_identity(
            alice2,
            card.card_bytes,
            "wrong-pass-123".to_owned(),
            assist_bundle.clone(),
        )
        .await
        .unwrap_err();
        assert_eq!(wrong_pw.code, ClientErrorCode::WrongPassword);

        let a2_init = host::recover_node_identity(
            alice2,
            card.card_armor.into_bytes(),
            "correct-horse-battery".to_owned(),
            assist_bundle,
        )
        .await
        .expect("recover alice2");
        assert_eq!(a2_init.user_hex, a1_init.user_hex);

        let a2_vault: SpaceInfo = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_spaces(alice2)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|s| s.space_hex == vault.space_hex && s.crypto_ready)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        let a2_note_entry: DirectoryEntryInfo = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_directory_by_ref(
                    alice2,
                    a2_vault.domain_hex.clone(),
                    a2_vault.root_resource_hex.clone(),
                )
                .await
                .ok()?
                .into_iter()
                .find(|e| e.name == "secret-note.txt" && e.kind == EntryKind::File)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        let a2_content: FileContent = poll_until(
            Duration::from_secs(15),
            || async {
                host::read_file_bytes(
                    alice2,
                    a2_note_entry.domain_hex.clone(),
                    a2_note_entry.resource_hex.clone(),
                )
                .await
                .ok()
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;
        assert_eq!(a2_content.bytes, b"recovered-over-quic");
        assert_eq!(a2_content.version_hex, saved_note.version_hex);

        let a1_devices = poll_until(
            Duration::from_secs(15),
            || async {
                let devs = host::list_devices(alice1).await.ok()?;
                let a2_mgr = devs.iter().any(|d| {
                    d.device_hex == a2_init.device_hex && d.is_management_host && !d.is_retired
                });
                (devs.len() == 2 && a2_mgr).then_some(devs)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;
        assert!(
            a1_devices
                .iter()
                .any(|d| d.is_local && !d.is_management_host)
        );

        host::request_management_handover(alice1)
            .await
            .expect("request handover");
        poll_until(
            Duration::from_secs(15),
            || async {
                let devs = host::list_devices(alice1).await.ok()?;
                devs.iter()
                    .any(|d| d.is_local && d.is_management_host)
                    .then_some(())
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        let retire_res = host::retire_device(alice1, a2_init.device_hex.clone())
            .await
            .expect("retire alice2");
        assert!(retire_res.executed);
        poll_until(
            Duration::from_secs(15),
            || async {
                let devs = host::list_devices(alice1).await.ok()?;
                devs.iter()
                    .any(|d| d.device_hex == a2_init.device_hex && d.is_retired)
                    .then_some(())
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;

        host::write_file_in(
            alice1,
            vault.domain_hex.clone(),
            vault.root_resource_hex.clone(),
            "post-retire-secret.txt".to_owned(),
            b"excluded-from-alice2".to_vec(),
        )
        .await
        .expect("alice1 post-retire write");

        match host::write_file_in(
            alice2,
            a2_vault.domain_hex.clone(),
            a2_vault.root_resource_hex.clone(),
            "rogue-after-retire.txt".to_owned(),
            b"must-not-sync".to_vec(),
        )
        .await
        {
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.code,
                    ClientErrorCode::DeviceRetired
                        | ClientErrorCode::Conflict
                        | ClientErrorCode::PermissionDenied
                ) => {}
            Err(e) => panic!("unexpected error on retired device write: {e:?}"),
        }

        for _ in 0..6 {
            let _ = host::trigger_sync(alice1).await;
            let _ = host::trigger_sync(alice2).await;
            tokio::time::sleep(Duration::from_millis(120)).await;
        }

        let a1_entries = host::list_directory_by_ref(
            alice1,
            vault.domain_hex.clone(),
            vault.root_resource_hex.clone(),
        )
        .await
        .expect("list alice1 Vault after retirement");
        assert!(
            !a1_entries
                .iter()
                .any(|e| e.name == "rogue-after-retire.txt"),
            "alice1 must reject post-retire edits from retired alice2"
        );
        let a2_entries = host::list_directory_by_ref(
            alice2,
            a2_vault.domain_hex.clone(),
            a2_vault.root_resource_hex.clone(),
        )
        .await
        .expect("list alice2 Vault after retirement");
        assert!(
            !a2_entries
                .iter()
                .any(|e| e.name == "post-retire-secret.txt"),
            "retired alice2 must not receive post-retire writes from alice1"
        );

        host::close_node(alice1).await.expect("close alice1");
        host::close_node(alice2).await.expect("close alice2");
    });
}

#[test]
fn vfs_write_policy_e2e_enforcement() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("vfs-write-policy");
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();

        let a_init = host::init_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            Some(root.0.join("alice.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init alice");
        let b_init = host::init_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            Some(root.0.join("bob.card").to_string_lossy().into_owned()),
            None,
        )
        .await
        .expect("init bob");

        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            None,
            true,
        )
        .await
        .expect("open alice");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");

        let space = host::create_space(alice, "Policy E2E".to_owned())
            .await
            .expect("create space");
        let a_desk = host::proc_spawn_desktop(
            alice,
            space.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn alice desktop");
        let a_files = host::proc_spawn_app(alice, a_desk.pid, "com.noosalt.files".to_owned(), None)
            .await
            .expect("spawn alice files");

        host::vfs_mkdir(
            alice,
            a_files.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir /space/apps ManagersOnly");
        host::vfs_mkdir(alice, a_files.pid, "/space/apps/u.test.ed".to_owned(), None)
            .await
            .expect("mkdir app inheriting ManagersOnly");
        host::vfs_write(
            alice,
            a_files.pid,
            "/space/apps/u.test.ed/index.html".to_owned(),
            b"<h1>V1</h1>".to_vec(),
        )
        .await
        .expect("write app index");
        host::vfs_write_with_policy(
            alice,
            a_files.pid,
            "/space/apps/u.test.ed/extra.txt".to_owned(),
            b"ok".to_vec(),
            VfsWritePolicy::ManagersOnly,
        )
        .await
        .expect("write_with_policy ManagersOnly");

        host::vfs_mkdir(
            alice,
            a_files.pid,
            "/space/author_dir".to_owned(),
            Some(VfsWritePolicy::AuthorOnly),
        )
        .await
        .expect("mkdir /space/author_dir AuthorOnly");
        host::vfs_write(
            alice,
            a_files.pid,
            "/space/author_dir/alice.txt".to_owned(),
            b"alice only".to_vec(),
        )
        .await
        .expect("write alice author_only note");

        let app_idx_stat = host::vfs_stat(
            alice,
            a_files.pid,
            "/space/apps/u.test.ed/index.html".to_owned(),
        )
        .await
        .expect("stat app index");
        assert_eq!(
            app_idx_stat.write_policy,
            Some(VfsWritePolicy::ManagersOnly)
        );
        assert_eq!(
            app_idx_stat.creator_user_hex.as_deref(),
            Some(a_init.user_hex.as_str())
        );

        let alice_note_stat =
            host::vfs_stat(alice, a_files.pid, "/space/author_dir/alice.txt".to_owned())
                .await
                .expect("stat alice note");
        assert_eq!(
            alice_note_stat.write_policy,
            Some(VfsWritePolicy::AuthorOnly)
        );
        assert_eq!(
            alice_note_stat.creator_user_hex.as_deref(),
            Some(a_init.user_hex.as_str())
        );

        let mismatch_err = host::vfs_write_with_policy(
            alice,
            a_files.pid,
            "/space/author_dir/alice.txt".to_owned(),
            b"mutated".to_vec(),
            VfsWritePolicy::DomainEditors,
        )
        .await
        .unwrap_err();
        assert_eq!(mismatch_err.code, ClientErrorCode::PermissionDenied);

        let invite = host::create_space_invitation(
            alice,
            space.space_hex.clone(),
            MemberRole::Editor,
            Some(b_init.user_hex.clone()),
            None,
            None,
        )
        .await
        .expect("invite bob as Editor");
        host::claim_invitation(bob, invite.bundle_hex)
            .await
            .expect("bob claim");

        let _ = poll_until(
            Duration::from_secs(15),
            || async {
                let ready = host::list_spaces(bob)
                    .await
                    .ok()?
                    .into_iter()
                    .any(|s| s.space_hex == space.space_hex && s.crypto_ready);
                if !ready {
                    return None;
                }
                let root_entries = host::list_directory(bob, space.space_hex.clone(), Vec::new())
                    .await
                    .ok()?;
                let apps_ok = root_entries.iter().any(|e| e.name == "apps");
                let author_ok = root_entries.iter().any(|e| e.name == "author_dir");
                if !(apps_ok && author_ok) {
                    return None;
                }
                let app_files = host::list_directory(
                    bob,
                    space.space_hex.clone(),
                    vec!["apps".to_owned(), "u.test.ed".to_owned()],
                )
                .await
                .ok()?;
                let auth_files = host::list_directory(
                    bob,
                    space.space_hex.clone(),
                    vec!["author_dir".to_owned()],
                )
                .await
                .ok()?;
                if app_files.iter().any(|e| e.name == "index.html")
                    && auth_files.iter().any(|e| e.name == "alice.txt")
                {
                    Some(())
                } else {
                    None
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        let b_desk =
            host::proc_spawn_desktop(bob, space.space_hex.clone(), TargetKindInfo::SpaceGraphical)
                .await
                .expect("spawn bob desktop");
        let b_files = host::proc_spawn_app(bob, b_desk.pid, "com.noosalt.files".to_owned(), None)
            .await
            .expect("spawn bob files");

        // Editor cannot create subdirs under ManagersOnly /space/apps or tamper with app files.
        let bob_mkdir_apps = host::vfs_mkdir(
            bob,
            b_files.pid,
            "/space/apps/u.bob.hijack".to_owned(),
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(bob_mkdir_apps.code, ClientErrorCode::PermissionDenied);

        let bob_tamper_app = host::vfs_write(
            bob,
            b_files.pid,
            "/space/apps/u.test.ed/index.html".to_owned(),
            b"<h1>Hacked</h1>".to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(bob_tamper_app.code, ClientErrorCode::PermissionDenied);

        // Editor cannot overwrite Alice's AuthorOnly file.
        let bob_tamper_note = host::vfs_write(
            bob,
            b_files.pid,
            "/space/author_dir/alice.txt".to_owned(),
            b"hijacked".to_vec(),
        )
        .await
        .unwrap_err();
        assert_eq!(bob_tamper_note.code, ClientErrorCode::PermissionDenied);

        // Editor CAN create and update his own file inside AuthorOnly dir; Owner cannot overwrite it.
        host::vfs_write(
            bob,
            b_files.pid,
            "/space/author_dir/bob.txt".to_owned(),
            b"bob note".to_vec(),
        )
        .await
        .expect("bob create own author_only note");
        let bob_stat = host::vfs_stat(bob, b_files.pid, "/space/author_dir/bob.txt".to_owned())
            .await
            .expect("stat bob note");
        assert_eq!(bob_stat.write_policy, Some(VfsWritePolicy::AuthorOnly));
        assert_eq!(
            bob_stat.creator_user_hex.as_deref(),
            Some(b_init.user_hex.as_str())
        );

        let bob_rm_alice =
            host::vfs_remove(bob, b_files.pid, "/space/author_dir/alice.txt".to_owned())
                .await
                .unwrap_err();
        assert_eq!(bob_rm_alice.code, ClientErrorCode::PermissionDenied);

        let _ = poll_until(
            Duration::from_secs(15),
            || async {
                let auth_files = host::list_directory(
                    alice,
                    space.space_hex.clone(),
                    vec!["author_dir".to_owned()],
                )
                .await
                .ok()?;
                auth_files.iter().any(|e| e.name == "bob.txt").then_some(())
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        // Owner/Manager retain moderation authority over AuthorOnly entries while non-creator Editors cannot.
        host::vfs_write(
            alice,
            a_files.pid,
            "/space/author_dir/bob.txt".to_owned(),
            b"owner moderated".to_vec(),
        )
        .await
        .expect("owner may moderate author_only file");

        host::close_node(alice).await.expect("close alice");
        host::close_node(bob).await.expect("close bob");
    });
}

#[test]
fn cross_space_viewer_install_open_and_isolation_e2e() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("cross-space-e2e");
        let a_dir = root.0.join("alice");
        let b_dir = root.0.join("bob");
        let a_key = a_dir.join("store.key").to_string_lossy().into_owned();
        let b_key = b_dir.join("store.key").to_string_lossy().into_owned();
        let a_rec = root.0.join("alice-rec.card").to_string_lossy().into_owned();
        let b_rec = root.0.join("bob-rec.card").to_string_lossy().into_owned();

        host::init_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key.clone()),
            Some(a_rec),
            None,
        )
        .await
        .expect("init alice");
        let alice = host::open_node(
            a_dir.to_string_lossy().into_owned(),
            Some(a_key),
            None,
            true,
        )
        .await
        .expect("open alice");

        let a_spaces = host::list_spaces(alice).await.expect("list alice spaces");
        assert_eq!(a_spaces.len(), 1);
        assert!(a_spaces[0].is_personal);
        assert_eq!(a_spaces[0].name, "Personal");

        // Personal Space rejects external invitations.
        let invite_personal_err = host::create_space_invitation(
            alice,
            a_spaces[0].space_hex.clone(),
            MemberRole::Editor,
            None,
            None,
            None,
        )
        .await
        .unwrap_err();
        assert_eq!(invite_personal_err.code, ClientErrorCode::PermissionDenied);

        let space_a = host::create_space(alice, "Tool Source".to_owned())
            .await
            .expect("create space A");

        let a_desk = host::proc_spawn_desktop(
            alice,
            space_a.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desktop A");
        let a_files = host::proc_spawn_app(alice, a_desk.pid, "com.noosalt.files".to_owned(), None)
            .await
            .expect("spawn files A");

        host::vfs_mkdir(alice, a_files.pid, "/space/secret_a".to_owned(), None)
            .await
            .expect("mkdir secret_a");
        host::vfs_write(
            alice,
            a_files.pid,
            "/space/secret_a/token.txt".to_owned(),
            b"secret-a-token".to_vec(),
        )
        .await
        .expect("write secret A");

        host::vfs_mkdir(
            alice,
            a_files.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir /space/apps");
        host::vfs_mkdir(
            alice,
            a_files.pid,
            "/space/apps/u.test.cross-viewer".to_owned(),
            None,
        )
        .await
        .expect("mkdir cross-viewer");
        host::vfs_write(
            alice,
            a_files.pid,
            "/space/apps/u.test.cross-viewer/manifest.json".to_owned(),
            br#"{"schema_version":1,"id":"u.test.cross-viewer","name":"Cross Viewer","version":"1","entry":"index.html","requested_mounts":[{"mount_point":"/space-data","space_subpath":"/","writable":false}],"file_handlers":[{"id":"edit-md","extensions":[".md"],"actions":["edit","view"]}]}"#.to_vec(),
        )
        .await
        .expect("write manifest");
        host::vfs_write(
            alice,
            a_files.pid,
            "/space/apps/u.test.cross-viewer/index.html".to_owned(),
            b"<h1>Cross Viewer</h1>".to_vec(),
        )
        .await
        .expect("write index.html");

        // Initialize Bob and invite him to Space A as a read-only Viewer.
        let b_init = host::init_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key.clone()),
            Some(b_rec),
            None,
        )
        .await
        .expect("init bob");
        let bob = host::open_node(
            b_dir.to_string_lossy().into_owned(),
            Some(b_key),
            None,
            true,
        )
        .await
        .expect("open bob");

        let invite = host::create_space_invitation(
            alice,
            space_a.space_hex.clone(),
            MemberRole::Viewer,
            Some(b_init.user_hex),
            None,
            None,
        )
        .await
        .expect("invite bob as Viewer to Space A");
        host::claim_invitation(bob, invite.bundle_hex)
            .await
            .expect("bob claim invite");

        let b_space_a: SpaceInfo = poll_until(
            Duration::from_secs(15),
            || {
                let s_hex = space_a.space_hex.clone();
                async move {
                    host::list_spaces(bob)
                        .await
                        .ok()?
                        .into_iter()
                        .find(|s| s.space_hex == s_hex && s.crypto_ready)
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;
        assert_eq!(b_space_a.role, MemberRole::Viewer);

        let b_desk_a = host::proc_spawn_desktop(
            bob,
            space_a.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn bob desktop on A");
        let b_store_a =
            host::proc_spawn_app(bob, b_desk_a.pid, "com.noosalt.app-store".to_owned(), None)
                .await
                .expect("spawn bob store on A");

        // Wait for app files in Space A to sync to Bob before installing from read-only Space A.
        let _ = poll_until(
            Duration::from_secs(15),
            || {
                let s_hex = space_a.space_hex.clone();
                async move {
                    let pkg = host::pkg_inspect_catalog(
                        bob,
                        b_store_a.pid,
                        Some(s_hex),
                        "u.test.cross-viewer".to_owned(),
                    )
                    .await
                    .ok()?;
                    (pkg.install_status == PackageInstallStatusKind::NotInstalled).then_some(())
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice).await;
                    let _ = host::trigger_sync(bob).await;
                })
            },
        )
        .await;

        let installed = host::pkg_install_or_update(
            bob,
            b_store_a.pid,
            Some(space_a.space_hex.clone()),
            "u.test.cross-viewer".to_owned(),
            vec![AppMountSpec {
                mount_point: "/space-data".to_owned(),
                space_subpath: "/".to_owned(),
                writable: false,
            }],
            vec![],
            PackageAvailabilityKind::Global,
            50_000,
        )
        .await
        .expect("Viewer Bob installs Global cross-viewer from read-only Space A");
        assert_eq!(installed.summary.availability, PackageAvailabilityKind::Global);
        assert_eq!(
            installed.summary.source_space_hex.as_deref(),
            Some(space_a.space_hex.as_str())
        );

        // Bob creates his own writable Space B: sees Global tool with zero Space A / B directory mounts.
        let space_b = host::create_space(bob, "Docs Target".to_owned())
            .await
            .expect("bob create space B");
        let b_desk_b = host::proc_spawn_desktop(
            bob,
            space_b.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn bob desktop on B");
        let b_files_b = host::proc_spawn_app(bob, b_desk_b.pid, "com.noosalt.files".to_owned(), None)
            .await
            .expect("spawn bob files on B");
        let b_store_b =
            host::proc_spawn_app(bob, b_desk_b.pid, "com.noosalt.app-store".to_owned(), None)
                .await
                .expect("spawn bob store on B");

        let b_installed = host::pkg_list_installed(bob, b_store_b.pid)
            .await
            .expect("list installed in B");
        let b_viewer = b_installed
            .iter()
            .find(|p| p.app_id == "u.test.cross-viewer")
            .expect("cross-viewer visible in B");
        assert!(b_viewer.approved_mounts.is_empty());

        host::vfs_mkdir(bob, b_files_b.pid, "/space/docs".to_owned(), None)
            .await
            .expect("mkdir docs in B");
        host::vfs_write(
            bob,
            b_files_b.pid,
            "/space/docs/readme.md".to_owned(),
            b"hello cross".to_vec(),
        )
        .await
        .expect("write readme in B");
        host::vfs_write(
            bob,
            b_files_b.pid,
            "/space/docs/sibling.txt".to_owned(),
            b"b-sibling".to_vec(),
        )
        .await
        .expect("write sibling in B");

        let resolution = host::sys_resolve_open(
            bob,
            b_files_b.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            false,
        )
        .await
        .expect("resolve open in B");
        let cand = resolution
            .candidates
            .iter()
            .find(|c| c.app_id == "u.test.cross-viewer")
            .expect("cross-viewer candidate in B");
        assert_eq!(
            cand.source_space_hex.as_deref(),
            Some(space_a.space_hex.as_str())
        );

        let committed = host::sys_commit_open(
            bob,
            b_files_b.pid,
            b_desk_b.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            "u.test.cross-viewer".to_owned(),
            Some(space_a.space_hex.clone()),
            None,
            None,
        )
        .await
        .expect("commit cross-space open");
        assert_eq!(
            host::vfs_read(bob, committed.pid, committed.target.path.clone())
                .await
                .expect("viewer read open handle"),
            b"hello cross"
        );
        host::vfs_write(
            bob,
            committed.pid,
            committed.target.path.clone(),
            b"updated cross".to_vec(),
        )
        .await
        .expect("viewer write open handle");
        assert_eq!(
            host::vfs_read(bob, b_files_b.pid, "/space/docs/readme.md".to_owned())
                .await
                .expect("files B observes write"),
            b"updated cross"
        );

        for forbidden in [
            "/space/docs/sibling.txt".to_owned(),
            "/space-data/secret_a/token.txt".to_owned(),
            "/space/secret_a/token.txt".to_owned(),
            "/spaces".to_owned(),
            format!("/spaces/{}/secret_a/token.txt", space_a.space_hex),
        ] {
            let err = host::vfs_read(bob, committed.pid, forbidden.clone())
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                ClientErrorCode::NotFound,
                "forbidden path '{forbidden}' leaked into cross-space sandbox"
            );
        }

        // Uninstalling from Space A immediately kills the running cross-space process in Space B.
        let uninst = host::pkg_uninstall(
            bob,
            b_store_b.pid,
            Some(space_a.space_hex.clone()),
            "u.test.cross-viewer".to_owned(),
        )
        .await
        .expect("uninstall cross-viewer");
        assert!(uninst.removed);
        assert!(uninst.killed_pids.contains(&committed.pid));
        let killed_err = host::vfs_read(bob, committed.pid, committed.target.path.clone())
            .await
            .unwrap_err();
        assert_eq!(killed_err.code, ClientErrorCode::SessionInvalidated);

        host::close_node(bob).await.expect("close bob");
        host::close_node(alice).await.expect("close alice");
    });
}

#[test]
fn personal_space_multi_device_pairing_and_cold_recovery_e2e() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("build test tokio runtime");

    rt.block_on(async {
        let root = TempDirGuard::new("personal-sync-e2e");
        let a1_dir = root.0.join("alice1");
        let a2_dir = root.0.join("alice2");
        let a3_dir = root.0.join("alice3");
        let a1_key = a1_dir.join("store.key").to_string_lossy().into_owned();
        let a2_key = a2_dir.join("store.key").to_string_lossy().into_owned();
        let a3_key = a3_dir.join("store.key").to_string_lossy().into_owned();

        let card = host::prepare_encrypted_recovery_card(
            "personal-sync-pass-123".to_owned(),
            None,
        )
        .await
        .expect("prepare card");

        let alice1 = host::open_node(
            a1_dir.to_string_lossy().into_owned(),
            Some(a1_key),
            None,
            true,
        )
        .await
        .expect("open alice1");
        let a1_init = host::initialize_node_identity_from_prepared(alice1, card.preparation_id)
            .await
            .expect("init alice1");

        let a1_spaces = host::list_spaces(alice1).await.expect("list spaces 1");
        assert_eq!(a1_spaces.len(), 1);
        let personal = &a1_spaces[0];
        assert!(personal.is_personal);

        // Publish & Global-install a ManagersOnly app on alice1 in Source Apps + set Global binding.
        let space_a = host::create_space(alice1, "Source Apps".to_owned())
            .await
            .expect("create space A");
        let desk1 = host::proc_spawn_desktop(
            alice1,
            space_a.space_hex.clone(),
            TargetKindInfo::SpaceGraphical,
        )
        .await
        .expect("spawn desktop 1");
        let files1 = host::proc_spawn_app(alice1, desk1.pid, "com.noosalt.files".to_owned(), None)
            .await
            .expect("spawn files 1");
        let store1 =
            host::proc_spawn_app(alice1, desk1.pid, "com.noosalt.app-store".to_owned(), None)
                .await
                .expect("spawn store 1");

        host::vfs_mkdir(
            alice1,
            files1.pid,
            "/space/apps".to_owned(),
            Some(VfsWritePolicy::ManagersOnly),
        )
        .await
        .expect("mkdir /space/apps");
        host::vfs_mkdir(
            alice1,
            files1.pid,
            "/space/apps/u.test.global-synced".to_owned(),
            None,
        )
        .await
        .expect("mkdir global-synced");
        host::vfs_write(
            alice1,
            files1.pid,
            "/space/apps/u.test.global-synced/manifest.json".to_owned(),
            br#"{"schema_version":1,"id":"u.test.global-synced","name":"Global Synced","version":"1","entry":"index.html","file_handlers":[{"id":"edit-md","extensions":[".md"],"actions":["edit"]}]}"#.to_vec(),
        )
        .await
        .expect("write manifest");
        host::vfs_write(
            alice1,
            files1.pid,
            "/space/apps/u.test.global-synced/index.html".to_owned(),
            b"<h1>Synced V1</h1>".to_vec(),
        )
        .await
        .expect("write index.html");

        host::pkg_install_or_update(
            alice1,
            store1.pid,
            Some(space_a.space_hex.clone()),
            "u.test.global-synced".to_owned(),
            vec![],
            vec![],
            PackageAvailabilityKind::Global,
            60_000,
        )
        .await
        .expect("install global-synced on alice1");
        host::bindings_set(
            alice1,
            store1.pid,
            BindingScopeKind::Global,
            BindingMatchKindInfo::Extension,
            ".md".to_owned(),
            "u.test.global-synced".to_owned(),
            Some(space_a.space_hex.clone()),
            None,
        )
        .await
        .expect("set global .md binding on alice1");

        // Device 2: join via pairing -> converges to the same Personal Space + synced app & binding.
        let offer = host::create_pairing_offer(alice1)
            .await
            .expect("create pairing offer");
        let alice2 = host::open_node(
            a2_dir.to_string_lossy().into_owned(),
            Some(a2_key),
            None,
            true,
        )
        .await
        .expect("open blank alice2");
        host::join_pairing(alice2, offer.bundle_hex)
            .await
            .expect("join pairing");
        let pending = poll_until(
            Duration::from_secs(15),
            || async {
                host::list_pairings(alice1)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|p| p.ceremony_hex == offer.ceremony_hex && p.verified)
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;
        host::approve_pairing(alice1, pending.ceremony_hex)
            .await
            .expect("approve pairing");

        let a2_personal_hex = personal.space_hex.clone();
        let a2_source_hex = space_a.space_hex.clone();
        let a2_user_hex = a1_init.user_hex.clone();
        let (a2_desk_pid, a2_store_pid) = poll_until(
            Duration::from_secs(15),
            || {
                let p_hex = a2_personal_hex.clone();
                let s_hex = a2_source_hex.clone();
                let u_hex = a2_user_hex.clone();
                async move {
                    let st = host::node_status(alice2).await.ok()?;
                    if st.user_hex.as_deref() != Some(u_hex.as_str()) {
                        return None;
                    }
                    let spaces = host::list_spaces(alice2).await.ok()?;
                    let personal_ok = spaces
                        .iter()
                        .filter(|s| s.is_personal)
                        .collect::<Vec<_>>();
                    if personal_ok.len() != 1 || personal_ok[0].space_hex != p_hex || !personal_ok[0].crypto_ready {
                        return None;
                    }
                    if !spaces.iter().any(|s| s.space_hex == s_hex && s.crypto_ready) {
                        return None;
                    }
                    host::sync_personal_state(alice2).await.ok()?;
                    let desk2 = host::proc_spawn_desktop(
                        alice2,
                        s_hex.clone(),
                        TargetKindInfo::SpaceGraphical,
                    )
                    .await
                    .ok()?;
                    let store2 =
                        host::proc_spawn_app(alice2, desk2.pid, "com.noosalt.app-store".to_owned(), None)
                            .await
                            .ok()?;
                    let pkgs = host::pkg_list_installed(alice2, store2.pid).await.ok()?;
                    let bindings = host::bindings_list(alice2, store2.pid).await.ok()?;
                    let has_pkg = pkgs.iter().any(|p| p.app_id == "u.test.global-synced");
                    let has_bind = bindings.iter().any(|b| {
                        b.scope == BindingScopeKind::Global
                            && b.target_package_id == "u.test.global-synced"
                            && b.target_source_space_hex.as_deref() == Some(s_hex.as_str())
                    });
                    if has_pkg && has_bind {
                        Some((desk2.pid, store2.pid))
                    } else {
                        let _ = host::proc_kill(alice2, desk2.pid).await;
                        None
                    }
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice2).await;
                })
            },
        )
        .await;
        let launched_on_2 = host::proc_spawn_app(
            alice2,
            a2_desk_pid,
            "u.test.global-synced".to_owned(),
            Some(space_a.space_hex.clone()),
        )
        .await
        .expect("spawn reconciled app on alice2");
        assert_eq!(launched_on_2.entry_html, "<h1>Synced V1</h1>");
        let _ = a2_store_pid;

        // Device 3: cold recovery -> converges to same deterministic Personal Space & synced app.
        let assist_bundle = host::create_recovery_assist_bundle(alice1)
            .await
            .expect("create assist bundle");
        let alice3 = host::open_node(
            a3_dir.to_string_lossy().into_owned(),
            Some(a3_key),
            None,
            true,
        )
        .await
        .expect("open blank alice3");
        let a3_init = host::recover_node_identity(
            alice3,
            card.card_armor.into_bytes(),
            "personal-sync-pass-123".to_owned(),
            assist_bundle,
        )
        .await
        .expect("recover alice3");
        assert_eq!(a3_init.user_hex, a1_init.user_hex);

        let a3_desk_pid = poll_until(
            Duration::from_secs(15),
            || {
                let p_hex = personal.space_hex.clone();
                let s_hex = space_a.space_hex.clone();
                async move {
                    let spaces = host::list_spaces(alice3).await.ok()?;
                    let personal_ok = spaces
                        .iter()
                        .filter(|s| s.is_personal)
                        .collect::<Vec<_>>();
                    if personal_ok.len() != 1 || personal_ok[0].space_hex != p_hex || !personal_ok[0].crypto_ready {
                        return None;
                    }
                    if !spaces.iter().any(|s| s.space_hex == s_hex && s.crypto_ready) {
                        return None;
                    }
                    host::sync_personal_state(alice3).await.ok()?;
                    let desk3 = host::proc_spawn_desktop(
                        alice3,
                        s_hex.clone(),
                        TargetKindInfo::SpaceGraphical,
                    )
                    .await
                    .ok()?;
                    let store3 =
                        host::proc_spawn_app(alice3, desk3.pid, "com.noosalt.app-store".to_owned(), None)
                            .await
                            .ok()?;
                    let pkgs = host::pkg_list_installed(alice3, store3.pid).await.ok()?;
                    let bindings = host::bindings_list(alice3, store3.pid).await.ok()?;
                    let has_pkg = pkgs.iter().any(|p| p.app_id == "u.test.global-synced");
                    let has_bind = bindings.iter().any(|b| {
                        b.scope == BindingScopeKind::Global
                            && b.target_package_id == "u.test.global-synced"
                            && b.target_source_space_hex.as_deref() == Some(s_hex.as_str())
                    });
                    if has_pkg && has_bind {
                        Some(desk3.pid)
                    } else {
                        let _ = host::proc_kill(alice3, desk3.pid).await;
                        None
                    }
                }
            },
            || {
                Box::pin(async move {
                    let _ = host::trigger_sync(alice1).await;
                    let _ = host::trigger_sync(alice3).await;
                })
            },
        )
        .await;
        let launched_on_3 = host::proc_spawn_app(
            alice3,
            a3_desk_pid,
            "u.test.global-synced".to_owned(),
            Some(space_a.space_hex.clone()),
        )
        .await
        .expect("spawn reconciled app on alice3");
        assert_eq!(launched_on_3.entry_html, "<h1>Synced V1</h1>");

        host::close_node(alice3).await.expect("close alice3");
        host::close_node(alice2).await.expect("close alice2");
        host::close_node(alice1).await.expect("close alice1");
    });
}
