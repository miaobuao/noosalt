#![cfg(not(target_arch = "wasm32"))]

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use client_core::ClientErrorCode;
use client_core::accounts::{
    close_accounts_workspace, create_account_slot, open_accounts_workspace, remove_account,
    rename_account, set_active_account, update_client_preferences,
};
use client_core::host;
use client_core::{ClientLocale, ClientPreferences, ClientThemeMode};

static SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_root(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "noosalt-multi-acct-{name}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    if let Err(_err) = std::fs::remove_dir_all(&dir) {}
    std::fs::create_dir_all(&dir).expect("create temp root");
    dir
}

async fn poll_until<T, F, Fut>(
    timeout: Duration,
    mut check: F,
    mut step: impl FnMut() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(value) = check().await {
            return value;
        }
        assert!(Instant::now() < deadline, "timed out waiting for condition");
        step().await;
        tokio::time::sleep(Duration::from_millis(60)).await;
    }
}

#[test]
fn multi_account_isolation_background_sync_duplicate_guard_and_purge() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let root = temp_root("e2e");
        let root_str = root.to_string_lossy().into_owned();
        let base_key_file = root.join("client.key").to_string_lossy().into_owned();
        let bind = Some("127.0.0.1:0".to_owned());

        // 1. Open workspace -> creates an initial blank slot (Account A).
        let ws = open_accounts_workspace(
            root_str.clone(),
            Some(base_key_file.clone()),
            bind.clone(),
            true,
        )
        .await
        .expect("open workspace");
        assert_eq!(ws.accounts.len(), 1);
        let acct_a = ws.active_account_id.clone();
        assert_eq!(ws.accounts[0].account_id, acct_a);
        let node_a = ws.accounts[0].node_id.expect("node_a open");
        assert_eq!(ws.accounts[0].user_hex, None);

        // Initialize Identity A and create isolated space & file.
        let prep_a = host::prepare_encrypted_recovery_card(
            "alpha-strong-pass-123".to_owned(),
            Some("alpha hint".to_owned()),
        )
        .await
        .expect("prepare card A");
        let card_a_bytes = prep_a.card_bytes.clone();
        let init_a = host::initialize_node_identity_from_prepared(node_a, prep_a.preparation_id)
            .await
            .expect("init A");
        assert_eq!(init_a.user_hex, prep_a.user_hex);

        let alpha_space = host::create_space(node_a, "Alpha Workspace".to_owned())
            .await
            .expect("create Alpha space");
        host::write_file_in(
            node_a,
            alpha_space.domain_hex.clone(),
            alpha_space.root_resource_hex.clone(),
            "alpha.txt".to_owned(),
            b"secret-alpha".to_vec(),
        )
        .await
        .expect("write alpha.txt");

        // 2. Add Account B with NFC normalization on label and distinct identity & space.
        let slot_b = create_account_slot(
            root_str.clone(),
            Some(base_key_file.clone()),
            bind.clone(),
            true,
            Some("  Cafe\u{0301}  ".to_owned()),
        )
        .await
        .expect("create slot B");
        let acct_b = slot_b.account_id.clone();
        assert_ne!(acct_b, acct_a);
        assert_eq!(slot_b.label.as_deref(), Some("Caf\u{00e9}"));
        let node_b = slot_b.node_id.expect("node_b open");

        let prep_b = host::prepare_encrypted_recovery_card("beta-strong-pass-456".to_owned(), None)
            .await
            .expect("prepare card B");
        let init_b = host::initialize_node_identity_from_prepared(node_b, prep_b.preparation_id)
            .await
            .expect("init B");
        assert_ne!(init_b.user_hex, init_a.user_hex);

        let b_init_spaces = host::list_spaces(node_b).await.expect("B spaces");
        assert_eq!(b_init_spaces.len(), 1);
        assert!(b_init_spaces[0].is_personal);
        assert_eq!(b_init_spaces[0].name, "Personal");
        let beta_space = host::create_space(node_b, "Beta Workspace".to_owned())
            .await
            .expect("create Beta space");
        host::write_file_in(
            node_b,
            beta_space.domain_hex.clone(),
            beta_space.root_resource_hex.clone(),
            "beta.txt".to_owned(),
            b"secret-beta".to_vec(),
        )
        .await
        .expect("write beta.txt");

        // Rename A, clear B's label, and switch active account to B.
        let norm_a = rename_account(
            root_str.clone(),
            acct_a.clone(),
            Some("  Work\u{0065}\u{0301} ".to_owned()),
        )
        .await
        .expect("rename A");
        assert_eq!(norm_a.as_deref(), Some("Work\u{00e9}"));
        let cleared_b = rename_account(root_str.clone(), acct_b.clone(), Some("   ".to_owned()))
            .await
            .expect("clear label B");
        assert_eq!(cleared_b, None);
        set_active_account(root_str.clone(), acct_b.clone())
            .await
            .expect("set active B");

        close_accounts_workspace(root_str.clone())
            .await
            .expect("close workspace");

        // 3. Reopen workspace and verify persisted active account, labels, and isolation.
        let ws2 = open_accounts_workspace(
            root_str.clone(),
            Some(base_key_file.clone()),
            bind.clone(),
            true,
        )
        .await
        .expect("reopen workspace");
        assert_eq!(ws2.active_account_id, acct_b);
        assert_eq!(ws2.accounts.len(), 2);
        let s_a = ws2
            .accounts
            .iter()
            .find(|a| a.account_id == acct_a)
            .expect("acct A present");
        let s_b = ws2
            .accounts
            .iter()
            .find(|a| a.account_id == acct_b)
            .expect("acct B present");
        assert_eq!(s_a.label.as_deref(), Some("Work\u{00e9}"));
        assert_eq!(s_a.user_hex.as_deref(), Some(init_a.user_hex.as_str()));
        assert_eq!(s_b.label, None);
        assert_eq!(s_b.user_hex.as_deref(), Some(init_b.user_hex.as_str()));

        let node_a2 = s_a.node_id.expect("reopened node A");
        let node_b2 = s_b.node_id.expect("reopened node B");
        let a_spaces = host::list_spaces(node_a2).await.expect("list A spaces");
        let b_spaces = host::list_spaces(node_b2).await.expect("list B spaces");
        assert_eq!(a_spaces.len(), 2);
        assert!(a_spaces[0].is_personal);
        let a_alpha = a_spaces
            .iter()
            .find(|s| s.name == "Alpha Workspace")
            .expect("Alpha Workspace in A");
        assert!(!a_alpha.is_personal);
        assert_eq!(b_spaces.len(), 2);
        assert!(b_spaces[0].is_personal);
        assert!(
            b_spaces
                .iter()
                .any(|s| s.name == "Beta Workspace" && !s.is_personal)
        );

        let a_entries = host::list_directory(node_a2, a_alpha.space_hex.clone(), Vec::new())
            .await
            .expect("A root dir");
        assert_eq!(a_entries.len(), 1);
        assert_eq!(a_entries[0].name, "alpha.txt");

        // 4. Duplicate UserId protection on blank Account C (both pairing offer & recovery card).
        let slot_c = create_account_slot(
            root_str.clone(),
            Some(base_key_file.clone()),
            bind.clone(),
            true,
            None,
        )
        .await
        .expect("create slot C");
        let node_c = slot_c.node_id.expect("node C");

        let offer_from_a = host::create_pairing_offer(node_a2)
            .await
            .expect("create offer A");
        let dup_pair_err = host::join_pairing(node_c, offer_from_a.bundle_hex)
            .await
            .unwrap_err();
        assert_eq!(dup_pair_err.code, ClientErrorCode::DuplicateAccount);

        let assist_from_a = host::create_recovery_assist_bundle(node_a2)
            .await
            .expect("assist bundle A");
        let dup_recover_err = host::recover_node_identity(
            node_c,
            card_a_bytes,
            "alpha-strong-pass-123".to_owned(),
            assist_from_a,
        )
        .await
        .unwrap_err();
        assert_eq!(dup_recover_err.code, ClientErrorCode::DuplicateAccount);
        assert_eq!(
            host::node_status(node_c).await.expect("status C").user_hex,
            None
        );

        // Remove blank unused slot C.
        let ws_no_c = remove_account(
            root_str.clone(),
            slot_c.account_id.clone(),
            Some(base_key_file.clone()),
            bind.clone(),
            true,
        )
        .await
        .expect("remove C");
        assert_eq!(ws_no_c.accounts.len(), 2);

        // 5. Concurrent background keep-alive: Account A stays open & syncs while Account B is active.
        let remote_dir = root.join("remote-device-a");
        let remote_node = host::open_node(
            remote_dir.to_string_lossy().into_owned(),
            Some(root.join("remote.key").to_string_lossy().into_owned()),
            bind.clone(),
            true,
        )
        .await
        .expect("open remote device for A");

        let pair_offer = host::create_pairing_offer(node_a2)
            .await
            .expect("pair offer for remote A");
        let joined_status = host::join_pairing(remote_node, pair_offer.bundle_hex)
            .await
            .expect("join pairing remote A");
        let pending_on_a = poll_until(
            Duration::from_secs(10),
            || async {
                host::list_pairings(node_a2)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|p| p.ceremony_hex == joined_status.ceremony_hex && p.verified)
            },
            || {
                Box::pin(async move {
                    if let Err(_err) = host::trigger_sync(node_a2).await {}
                    if let Err(_err) = host::trigger_sync(remote_node).await {}
                })
            },
        )
        .await;
        host::approve_pairing(node_a2, pending_on_a.ceremony_hex)
            .await
            .expect("approve remote A");

        poll_until(
            Duration::from_secs(10),
            || async {
                let st = host::node_status(remote_node).await.ok()?;
                (st.user_hex.as_deref() == Some(init_a.user_hex.as_str())).then_some(())
            },
            || {
                Box::pin(async move {
                    if let Err(_err) = host::trigger_sync(node_a2).await {}
                    if let Err(_err) = host::trigger_sync(remote_node).await {}
                })
            },
        )
        .await;

        // While B remains active, remote device A creates a new Space & syncs into background A!
        host::create_space(remote_node, "Background Synced".to_owned())
            .await
            .expect("create space on remote A");
        let bg_space = poll_until(
            Duration::from_secs(10),
            || async {
                host::list_spaces(node_a2)
                    .await
                    .ok()?
                    .into_iter()
                    .find(|s| s.name == "Background Synced")
            },
            || {
                Box::pin(async move {
                    if let Err(_err) = host::trigger_sync(remote_node).await {}
                    if let Err(_err) = host::trigger_sync(node_a2).await {}
                })
            },
        )
        .await;
        assert_eq!(bg_space.name, "Background Synced");
        // Verify B did not see A's background-synced space.
        assert!(
            host::list_spaces(node_b2)
                .await
                .expect("B spaces")
                .iter()
                .all(|s| s.name != "Background Synced")
        );
        host::close_node(remote_node).await.expect("close remote");

        // 6. Full purge on remove_account + automatic blank slot creation when removing last account.
        let b_dir = root.join("accounts").join(&acct_b);
        let b_key = PathBuf::from(format!("{base_key_file}.{acct_b}"));
        assert!(b_dir.exists());
        assert!(b_key.exists());

        let ws_after_b = remove_account(
            root_str.clone(),
            acct_b.clone(),
            Some(base_key_file.clone()),
            bind.clone(),
            true,
        )
        .await
        .expect("remove B");
        assert!(!b_dir.exists(), "account B dir must be purged");
        assert!(!b_key.exists(), "account B key file must be purged");
        assert_eq!(ws_after_b.accounts.len(), 1);
        assert_eq!(ws_after_b.active_account_id, acct_a);

        // Ensure A's dir & key are untouched.
        let a_dir = root.join("accounts").join(&acct_a);
        let a_key = PathBuf::from(format!("{base_key_file}.{acct_a}"));
        assert!(a_dir.exists());
        assert!(a_key.exists());

        // Removing the last remaining account automatically creates & opens a fresh blank slot.
        let ws_after_last = remove_account(
            root_str.clone(),
            acct_a.clone(),
            Some(base_key_file.clone()),
            bind,
            true,
        )
        .await
        .expect("remove last account A");
        assert!(!a_dir.exists(), "account A dir must be purged");
        assert!(!a_key.exists(), "account A key file must be purged");
        assert_eq!(ws_after_last.accounts.len(), 1);
        assert_ne!(ws_after_last.accounts[0].account_id, acct_a);
        assert_eq!(ws_after_last.accounts[0].user_hex, None);
        assert!(ws_after_last.accounts[0].node_id.is_some());

        close_accounts_workspace(root_str)
            .await
            .expect("close final workspace");
        if let Err(_err) = std::fs::remove_dir_all(&root) {}
    });
}

#[test]
fn space_custom_logo_manifest_cache_and_role_guard() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let root = temp_root("space-logo");
        let data_dir = root.join("node").to_string_lossy().into_owned();
        let key_file = root.join("node.key").to_string_lossy().into_owned();
        let node = host::open_node(data_dir, Some(key_file), Some("127.0.0.1:0".to_owned()), true)
            .await
            .expect("open node");
        let prep = host::prepare_encrypted_recovery_card("logo-pass-strong-123".to_owned(), None)
            .await
            .expect("prepare card");
        let _ = host::initialize_node_identity_from_prepared(node, prep.preparation_id)
            .await
            .expect("init node");

        let space = host::create_space(node, "Debian Lab".to_owned())
            .await
            .expect("create space");
        assert_eq!(space.icon_data_url, None);

        let svg_a = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><circle cx="8" cy="8" r="6" fill="#A80030"/></svg>"##;
        let with_svg = host::set_space_icon(
            node,
            space.space_hex.clone(),
            "debian.svg".to_owned(),
            svg_a.to_vec(),
        )
        .await
        .expect("set SVG space icon");
        let svg_url = with_svg.icon_data_url.clone().expect("svg icon_data_url");
        assert!(svg_url.starts_with("data:image/svg+xml;base64,"));

        let listed = host::list_spaces(node).await.expect("list spaces");
        let listed_space = listed
            .iter()
            .find(|s| s.space_hex == space.space_hex)
            .expect("custom space listed");
        assert_eq!(listed_space.icon_data_url.as_deref(), Some(svg_url.as_str()));

        // Verify exact FHS VFS layout: /space/etc/space.json + /space/share/icons/logo.svg.
        let etc_entries = host::list_directory(node, space.space_hex.clone(), vec!["etc".to_owned()])
            .await
            .expect("list /space/etc");
        assert!(etc_entries.iter().any(|e| e.name == "space.json"));
        let share_entries = host::list_directory(
            node,
            space.space_hex.clone(),
            vec!["share".to_owned(), "icons".to_owned()],
        )
        .await
        .expect("list /space/share/icons");
        assert_eq!(share_entries.len(), 1);
        assert_eq!(share_entries[0].name, "logo.svg");

        // Switching to PNG writes logo.png and removes stale logo.svg.
        let png_bytes = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01".to_vec();
        let with_png = host::set_space_icon(
            node,
            space.space_hex.clone(),
            "badge.png".to_owned(),
            png_bytes,
        )
        .await
        .expect("set PNG space icon");
        let png_url = with_png.icon_data_url.expect("png icon_data_url");
        assert!(png_url.starts_with("data:image/png;base64,"));
        let share_after_png = host::list_directory(
            node,
            space.space_hex.clone(),
            vec!["share".to_owned(), "icons".to_owned()],
        )
        .await
        .expect("list /space/share/icons after png");
        assert_eq!(share_after_png.len(), 1);
        assert_eq!(share_after_png[0].name, "logo.png");

        // Direct VFS edit to another custom icon invalidates cache automatically.
        let custom_svg = br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8" fill="#1793D1"/></svg>"##;
        let share_dir = host::list_directory(node, space.space_hex.clone(), vec!["share".to_owned()])
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.name == "icons")
            .unwrap();
        let saved_custom = host::write_file_in(
            node,
            space.domain_hex.clone(),
            share_dir.resource_hex,
            "arch.svg".to_owned(),
            custom_svg.to_vec(),
        )
        .await
        .expect("write arch.svg");
        assert!(saved_custom.total_length > 0);
        let root_etc = host::list_directory(node, space.space_hex.clone(), Vec::new())
            .await
            .unwrap()
            .into_iter()
            .find(|e| e.name == "etc")
            .unwrap();
        host::write_file_in(
            node,
            space.domain_hex.clone(),
            root_etc.resource_hex,
            "space.json".to_owned(),
            br#"{"schema_version":1,"icon":"/space/share/icons/arch.svg"}"#.to_vec(),
        )
        .await
        .expect("update space.json directly");
        let listed_custom = host::list_spaces(node).await.expect("list after direct vfs edit");
        let custom_space = listed_custom
            .iter()
            .find(|s| s.space_hex == space.space_hex)
            .expect("custom space listed");
        assert!(
            custom_space
                .icon_data_url
                .as_deref()
                .is_some_and(|u| u.starts_with("data:image/svg+xml;base64,") && u != svg_url)
        );

        // Reset via clear_space_icon removes /etc/space.json and managed logo.
        let custom_via_managed = host::set_space_icon(
            node,
            space.space_hex.clone(),
            "resettable.svg".to_owned(),
            svg_a.to_vec(),
        )
        .await
        .expect("re-set managed svg");
        assert!(custom_via_managed.icon_data_url.is_some());

        let cleared = host::clear_space_icon(node, space.space_hex.clone())
            .await
            .expect("clear space icon");
        assert_eq!(cleared.icon_data_url, None);
        assert_eq!(
            host::list_spaces(node)
                .await
                .expect("list after clear")
                .into_iter()
                .find(|s| s.space_hex == space.space_hex)
                .expect("cleared space listed")
                .icon_data_url,
            None
        );

        host::close_node(node).await.expect("close node");
        if let Err(_err) = std::fs::remove_dir_all(&root) {}
    });
}

#[test]
fn client_preferences_persist_across_reopen_account_switch_and_last_removal() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async {
        let root = temp_root("prefs");
        let root_str = root.to_string_lossy().into_owned();
        let key_file = root.join("client.key").to_string_lossy().into_owned();
        let bind = Some("127.0.0.1:0".to_owned());

        let ws =
            open_accounts_workspace(root_str.clone(), Some(key_file.clone()), bind.clone(), true)
                .await
                .expect("open workspace");
        assert_eq!(ws.preferences, ClientPreferences::default());
        let acct_a = ws.active_account_id.clone();
        let node_a = ws.accounts[0].node_id.expect("node_a");
        let prep_a = host::prepare_encrypted_recovery_card("prefs-pass-alpha-123".to_owned(), None)
            .await
            .expect("prepare card A");
        host::initialize_node_identity_from_prepared(node_a, prep_a.preparation_id)
            .await
            .expect("init A");

        let desired = ClientPreferences {
            theme_mode: ClientThemeMode::Dark,
            locale: ClientLocale::ZhCn,
        };
        let saved = update_client_preferences(root_str.clone(), desired)
            .await
            .expect("update prefs");
        assert_eq!(saved, desired);

        // Create second account, switch to it, close and reopen -> preferences persist.
        let slot_b = create_account_slot(
            root_str.clone(),
            Some(key_file.clone()),
            bind.clone(),
            true,
            Some("Personal".to_owned()),
        )
        .await
        .expect("create slot B");
        set_active_account(root_str.clone(), slot_b.account_id.clone())
            .await
            .expect("switch to B");
        close_accounts_workspace(root_str.clone())
            .await
            .expect("close workspace");

        let ws2 =
            open_accounts_workspace(root_str.clone(), Some(key_file.clone()), bind.clone(), true)
                .await
                .expect("reopen workspace");
        assert_eq!(ws2.preferences, desired);
        assert_eq!(ws2.active_account_id, slot_b.account_id);

        // Removing both accounts (including the last remaining slot) preserves client preferences.
        let ws_after_a = remove_account(
            root_str.clone(),
            acct_a,
            Some(key_file.clone()),
            bind.clone(),
            true,
        )
        .await
        .expect("remove A");
        assert_eq!(ws_after_a.preferences, desired);

        let ws_after_last = remove_account(
            root_str.clone(),
            slot_b.account_id,
            Some(key_file),
            bind,
            true,
        )
        .await
        .expect("remove last account B");
        assert_eq!(ws_after_last.preferences, desired);
        assert_eq!(ws_after_last.accounts.len(), 1);

        close_accounts_workspace(root_str)
            .await
            .expect("close final");
        if let Err(_err) = std::fs::remove_dir_all(&root) {}
    });
}
