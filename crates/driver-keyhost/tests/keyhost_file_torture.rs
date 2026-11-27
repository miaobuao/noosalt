//! Torture & adversarial filesystem suite for `driver-keyhost` (`FileKeyPort`, `MemoryKeyPort`,
//! and `InstallationId`):
//! 1. Corruption/tampering matrix (0-byte, truncated, oversized >128B, non-hex bit-flip, hardlink,
//!    symlink, directory, FIFO/named pipe, broad Unix permissions): MUST fail closed and NEVER
//!    silently regenerate or clobber an existing key file!
//! 2. Concurrent multi-handle `load_or_create_master_key()` race on a fresh path: ALL handles MUST
//!    converge to the exact same 32-byte key with `nlink == 1`, mode `0o600`, and zero leaked
//!    `.pending.*` staging files!
//! 3. Wipe/recreate lifecycle and `InstallationId` validation boundary enforcement.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use driver_keyhost::{FileKeyPort, InstallationId, MemoryKeyPort};
use node_substrate::hal::KeyPort;

fn fresh_temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "spacekernel-keyhost-torture-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[cfg(unix)]
#[tokio::test]
async fn file_key_port_corruption_hardlink_fifo_symlink_and_perm_torture() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // Helper: plant bytes at `master.key` with 0o600 and assert `load_or_create_master_key` fails
    // WITHOUT clobbering or replacing the bytes on disk!
    for (label, bad_bytes) in [
        ("empty-0B", Vec::new()),
        ("truncated-62-hex", vec![b'a'; 62]),
        ("short-31B-hex", vec![b'0'; 62]),
        ("long-33B-hex", vec![b'f'; 66]),
        ("non-hex-bitflip", {
            let mut b = vec![b'a'; 64];
            b[17] = b'z';
            b
        }),
        ("nul-zeros-64B", vec![0u8; 64]),
        ("oversized-256B", vec![b'a'; 256]),
    ] {
        let dir = fresh_temp_dir(label);
        let key_path = dir.join("master.key");
        std::fs::write(&key_path, &bad_bytes).expect("write bad");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");

        let port = FileKeyPort::open(&key_path).expect("open");
        assert!(
            port.load_or_create_master_key().await.is_err(),
            "corrupt key file ({label}) MUST fail closed"
        );
        assert_eq!(
            std::fs::read(&key_path).expect("read back"),
            bad_bytes,
            "corrupt key file ({label}) MUST NEVER be silently regenerated or clobbered!"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Hardlink (`nlink == 2`) MUST be rejected without clobbering!
    {
        let dir = fresh_temp_dir("hardlink");
        let key_path = dir.join("master.key");
        let port = FileKeyPort::open(&key_path).expect("open");
        let orig = port.load_or_create_master_key().await.expect("create");
        let alias = dir.join("hardlink.alias");
        std::fs::hard_link(&key_path, &alias).expect("hard_link");

        assert!(
            port.load_or_create_master_key().await.is_err(),
            "hardlinked key file (nlink=2) MUST be rejected"
        );
        // Remove hardlink -> original key MUST still load cleanly & identically!
        std::fs::remove_file(&alias).expect("rm alias");
        let reloaded = port
            .load_or_create_master_key()
            .await
            .expect("reload after unlinking alias");
        assert_eq!(*orig, *reloaded);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Broad Unix permissions (`0o640`, `0o604`, `0o644`, `0o666`) MUST all fail closed!
    for mode in [0o640u32, 0o604, 0o644, 0o666] {
        let dir = fresh_temp_dir("broad-perm");
        let key_path = dir.join("master.key");
        let port = FileKeyPort::open(&key_path).expect("open");
        let orig = port.load_or_create_master_key().await.expect("create");
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(mode)).expect("chmod");
        assert!(
            port.load_or_create_master_key().await.is_err(),
            "key file with mode {mode:o} MUST fail closed"
        );
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).expect("0600");
        assert_eq!(
            *port.load_or_create_master_key().await.expect("reload"),
            *orig
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Directory at key path MUST fail closed!
    {
        let dir = fresh_temp_dir("dir-at-key");
        let key_path = dir.join("master.key");
        std::fs::create_dir(&key_path).expect("mkdir key");
        let port = FileKeyPort::open(&key_path).expect("open");
        assert!(
            port.load_or_create_master_key().await.is_err(),
            "directory at key path MUST fail closed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // FIFO / named pipe at key path MUST fail closed immediately without blocking!
    {
        let dir = fresh_temp_dir("fifo");
        let key_path = dir.join("master.key");
        let status = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(&key_path)
            .status()
            .expect("mkfifo");
        assert!(status.success(), "mkfifo should succeed");
        let port = FileKeyPort::open(&key_path).expect("open");
        assert!(
            port.load_or_create_master_key().await.is_err(),
            "FIFO at key path MUST fail closed without hanging"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // Symlink at key path MUST fail closed and leave decoy untouched!
    {
        let dir = fresh_temp_dir("symlink");
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "secret-decoy").expect("decoy");
        let key_path = dir.join("master.key");
        symlink(&decoy, &key_path).expect("symlink");
        let port = FileKeyPort::open(&key_path).expect("open");
        assert!(port.load_or_create_master_key().await.is_err());
        assert_eq!(
            std::fs::read_to_string(&decoy).expect("read"),
            "secret-decoy"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(unix)]
#[test]
fn file_key_port_concurrent_multi_handle_creation_converges_without_leaks() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::Barrier;

    for round in 0..16u32 {
        let dir = fresh_temp_dir("concurrent");
        let key_path = dir.join("master.key");
        let barrier = Arc::new(Barrier::new(8));

        // 8 independent OS threads + independent `FileKeyPort` handles racing at the exact same
        // instant on the same brand-new key path!
        let mut handles = Vec::new();
        for _ in 0..8 {
            let p = key_path.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("rt");
                let port = FileKeyPort::open(&p).expect("open");
                b.wait();
                rt.block_on(port.load_or_create_master_key())
            }));
        }

        let mut observed_keys = BTreeSet::new();
        for h in handles {
            let key = h
                .join()
                .expect("thread join")
                .expect("concurrent load_or_create_master_key MUST converge cleanly on EEXIST");
            observed_keys.insert(*key);
        }
        assert_eq!(
            observed_keys.len(),
            1,
            "all 8 concurrent handles MUST observe the exact same 32-byte master key (round={round})"
        );

        let meta = std::fs::symlink_metadata(&key_path).expect("meta");
        assert_eq!(meta.nlink(), 1, "nlink must remain 1");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);

        // Zero leaked staging `.pending.*` files!
        let leftover: Vec<_> = std::fs::read_dir(&dir)
            .expect("readdir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|name| name != "master.key")
            .collect();
        assert!(
            leftover.is_empty(),
            "leaked staging files after concurrent creation: {leftover:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn keyhost_wipe_recreate_and_installation_id_validation_torture() {
    // 1. FileKeyPort wipe / double-wipe / recreate lifecycle
    let dir = fresh_temp_dir("lifecycle");
    let key_path = dir.join("master.key");
    let port = Arc::new(FileKeyPort::open(&key_path).expect("open"));
    let k1 = port.load_or_create_master_key().await.expect("k1");
    let k1_again = port.load_or_create_master_key().await.expect("k1 again");
    assert_eq!(*k1, *k1_again);
    port.wipe_master_key().await.expect("wipe1");
    port.wipe_master_key().await.expect("wipe2 idempotent");
    let k2 = port.load_or_create_master_key().await.expect("k2");
    assert_ne!(*k1, *k2, "recreated master key after wipe must be fresh");
    let _ = std::fs::remove_dir_all(&dir);

    // 2. MemoryKeyPort wipe & recreate
    let mem = MemoryKeyPort::new();
    let mk1 = mem.load_or_create_master_key().await.expect("mk1");
    assert_eq!(*mk1, *mem.load_or_create_master_key().await.expect("mk1b"));
    mem.wipe_master_key().await.expect("mwipe");
    let mk2 = mem.load_or_create_master_key().await.expect("mk2");
    assert_ne!(*mk1, *mk2);

    // 3. InstallationId validation boundaries
    for bad in [
        "",
        " ",
        " leading",
        "trailing ",
        "a/b",
        "a\\b",
        "bad\0nul",
        "bad\nline",
        "bad\ttab",
        &"x".repeat(InstallationId::MAX_LEN + 1),
    ] {
        assert!(
            InstallationId::new(bad).is_err(),
            "InstallationId must reject {bad:?}"
        );
    }
    assert_eq!(InstallationId::new("a").expect("1B").as_str(), "a");
    let max_ok = "z".repeat(InstallationId::MAX_LEN);
    assert_eq!(
        InstallationId::new(max_ok.clone()).expect("128B").as_str(),
        max_ok
    );
}
