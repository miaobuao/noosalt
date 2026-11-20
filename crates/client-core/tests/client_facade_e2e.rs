#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use client_core::host;
use client_core::{
    ClientErrorCode, DirectoryEntryInfo, EntryKind, FileContent, LockState, MemberRole,
    OpenDecisionKind, OpenPrefMatchKindInfo, OpenPrefScopeKind, PackageInstallStatusKind,
    SpaceInfo,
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

        let bob_card = host::prepare_recovery_card().expect("prepare bob recovery card");
        let bob_inside_export = host::export_recovery_card_file(
            b3_dir.join("recovery.card").to_string_lossy().into_owned(),
            b3_dir.to_string_lossy().into_owned(),
            bob_card.card_bytes.clone(),
        )
        .unwrap_err();
        assert_eq!(bob_inside_export.code, ClientErrorCode::InvalidInput);
        assert!(!b3_dir.join("recovery.card").exists());

        let bob_recovery = root.0.join("bob3-recovery.card");
        host::export_recovery_card_file(
            bob_recovery.to_string_lossy().into_owned(),
            b3_dir.to_string_lossy().into_owned(),
            bob_card.card_bytes.clone(),
        )
        .expect("export bob recovery card");
        assert_eq!(std::fs::read(&bob_recovery).unwrap(), bob_card.card_bytes);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&bob_recovery)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o077, 0);
        }

        let bob_init = host::init_node(
            b3_dir.to_string_lossy().into_owned(),
            Some(b3_key.clone()),
            None,
            Some(bob_card.card_bytes),
        )
        .await
        .expect("init bob3");
        assert_eq!(bob_init.user_hex, bob_card.user_hex);
        let bob3 = host::open_node(
            b3_dir.to_string_lossy().into_owned(),
            Some(b3_key),
            None,
            true,
        )
        .await
        .expect("open bob3");

        let invite = host::create_space_invitation(
            alice1,
            studio.space_hex.clone(),
            MemberRole::Editor,
            Some(bob_init.user_hex.clone()),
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
    use replica_kernel::Subject;
    use replica_kernel::authority::Role;
    use replica_kernel::replication::DomainInvitationV1;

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

        // Resource-addressed save_file_bytes must update only the targeted resource cleanly.
        let first_before = host::read_file_bytes(
            alice1,
            conflicts[0].domain_hex.clone(),
            conflicts[0].resource_hex.clone(),
        )
        .await
        .expect("read first conflict entry");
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
        let standalone_inv = DomainInvitationV1::sign(
            CeremonySecret::generate(&mut entropy).unwrap(),
            ProtocolProfileId::from_bytes([3; 32]),
            inviter,
            EndpointId::from_bytes([5; 32]),
            Vec::new(),
            AccessDomainId::from_bytes([6; 32]),
            DomainControlId::from_object_id(ObjectId::from_bytes([8; 32])),
            None,
            Role::Viewer,
            true,
            None,
            &key,
        )
        .unwrap();
        let standalone_bundle = client_core::InvitationBundleV1 {
            invitation: standalone_inv,
            addrs: vec!["127.0.0.1:4433".to_owned()],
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

        let installed_init = host::pkg_list_installed(node, space.space_hex.clone())
            .await
            .expect("list installed");
        assert_eq!(installed_init.len(), 4);

        let desk = host::proc_spawn_desktop(node, space.space_hex.clone(), false)
            .await
            .expect("spawn desktop");
        assert_eq!(desk.ppid, None);
        let files = host::proc_spawn_app(node, desk.pid, "files".to_owned())
            .await
            .expect("spawn files");
        assert_eq!(files.ppid, Some(desk.pid));

        host::vfs_mkdir(node, files.pid, "/space/docs".to_owned())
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
        host::vfs_mkdir(node, files.pid, "/space/apps".to_owned())
            .await
            .expect("mkdir apps");
        host::vfs_mkdir(node, files.pid, "/space/apps/custom-editor".to_owned())
            .await
            .expect("mkdir custom-editor");
        host::vfs_write(
            node,
            files.pid,
            "/space/apps/custom-editor/manifest.json".to_owned(),
            br#"{"schema_version":1,"id":"custom-editor","name":"Custom MD","version":"1","entry":"index.html","ui_kit":true,"launch_mode":"multi_instance","capabilities":[],"requested_mounts":[],"file_handlers":[{"id":"md","actions":["edit"],"mime_types":["text/markdown"],"extensions":[".md"]}]}"#.to_vec(),
        )
        .await
        .expect("write custom manifest");
        host::vfs_write(
            node,
            files.pid,
            "/space/apps/custom-editor/index.html".to_owned(),
            b"<h1>Custom V1</h1>".to_vec(),
        )
        .await
        .expect("write custom html");

        // Uninstalled Space package is NotInstalled in catalog and cannot hijack sys.open.
        let cat_before = host::pkg_inspect_catalog(
            node,
            space.space_hex.clone(),
            "custom-editor".to_owned(),
        )
        .await
        .expect("inspect catalog");
        assert_eq!(cat_before.install_status, PackageInstallStatusKind::NotInstalled);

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
        assert_eq!(before_open.auto_app_id.as_deref(), Some("text-editor"));

        // Install into /local -> immutable snapshot!
        let inst = host::pkg_install_or_update(
            node,
            space.space_hex.clone(),
            "custom-editor".to_owned(),
            vec![],
            vec![],
            42_000,
        )
        .await
        .expect("install custom-editor");
        assert_eq!(inst.summary.install_status, PackageInstallStatusKind::Installed);

        // Live tamper in Space does NOT affect installed snapshot, only triggers UpdateAvailable.
        host::vfs_write(
            node,
            files.pid,
            "/space/apps/custom-editor/index.html".to_owned(),
            b"<h1>TAMPERED</h1>".to_vec(),
        )
        .await
        .expect("tamper source");
        let after_tamper = host::pkg_inspect_catalog(
            node,
            space.space_hex.clone(),
            "custom-editor".to_owned(),
        )
        .await
        .expect("inspect after tamper");
        assert_eq!(after_tamper.install_status, PackageInstallStatusKind::UpdateAvailable);

        // Two installed handlers -> Choose -> commit & persist Space preference.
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
        assert_eq!(resolve_choose.candidates.len(), 2);

        let committed = host::sys_commit_open(
            node,
            files.pid,
            desk.pid,
            "/space/docs/readme.md".to_owned(),
            "edit".to_owned(),
            "custom-editor".to_owned(),
            Some(OpenPrefScopeKind::Space),
            Some(OpenPrefMatchKindInfo::Extension),
        )
        .await
        .expect("commit open");
        let launched = committed.launched.expect("new process launched");
        assert_eq!(launched.entry_html, "<h1>Custom V1</h1>");

        let shell_denied = host::shell_exec(node, launched.pid, None, "ls /".to_owned())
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

        let prefs = host::prefs_list_open_with(node, space.space_hex.clone())
            .await
            .expect("list prefs");
        assert_eq!(prefs.len(), 1);
        assert_eq!(prefs[0].app_id, "custom-editor");

        // Subsequent resolve_open uses persisted preference automatically.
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
        assert_eq!(auto_custom.auto_app_id.as_deref(), Some("custom-editor"));

        // Save As from blank text-editor writes file and grants single-file handle.
        let blank_ed = host::proc_spawn_app(node, desk.pid, "text-editor".to_owned())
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

        // CRDT cold/shallow snapshot continues working over process namespace.
        host::crdt_apply_edit(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            r#"{"kind":"text_insert","pos":0,"text":"public SECRET_TOKEN end"}"#.to_owned(),
        )
        .await
        .expect("insert text into crdt doc");
        let deleted = host::crdt_apply_edit(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            r#"{"kind":"text_delete","pos":7,"len":13}"#.to_owned(),
        )
        .await
        .expect("delete secret range");
        assert_eq!(deleted.text, "public end");
        let exported = host::crdt_export_shallow_snapshot(
            node,
            files.pid,
            "/space/notes.noocrdt".to_owned(),
            "/space/clean.noocrdt".to_owned(),
        )
        .await
        .expect("export shallow snapshot");
        assert_eq!(exported.state.text, "public end");
        let raw_shallow = host::vfs_read(node, files.pid, "/space/clean.noocrdt".to_owned())
            .await
            .expect("read shallow file");
        assert!(!raw_shallow.windows(b"SECRET_TOKEN".len()).any(|w| w == b"SECRET_TOKEN"));

        // Uninstall kills custom-editor process and clears prefs; lock invalidates all.
        let uninst = host::pkg_uninstall(node, space.space_hex.clone(), "custom-editor".to_owned())
            .await
            .expect("uninstall");
        assert!(uninst.removed);
        assert!(uninst.killed_pids.contains(&launched.pid));
        assert!(
            host::prefs_list_open_with(node, space.space_hex.clone())
                .await
                .expect("prefs cleared")
                .is_empty()
        );

        assert_eq!(host::lock_node(node).await.expect("lock node"), LockState::Locked);
        let invalidated = host::vfs_stat(node, files.pid, "/space/docs/readme.md".to_owned())
            .await
            .unwrap_err();
        assert_eq!(invalidated.code, ClientErrorCode::PermissionDenied);
        host::close_node(node).await.expect("close node");
    });
}
