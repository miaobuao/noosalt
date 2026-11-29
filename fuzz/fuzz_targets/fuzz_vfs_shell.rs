#![no_main]

use std::sync::{Arc, OnceLock};

use libfuzzer_sys::fuzz_target;
use space_shell::{ShellFsPolicy, ShellSession};
use space_vfs::{MemoryBackend, Namespace, ReadOnlyBackend, VfsBackend, VfsPath};

fn shared_runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("shared fuzz tokio runtime")
    })
}

fuzz_target!(|data: &[u8]| {
    if let Ok(raw) = std::str::from_utf8(data) {
        if let Ok(parsed) = VfsPath::parse(raw) {
            assert!(parsed.as_str().starts_with('/'));
            assert!(!parsed.as_str().contains('\\'));
            assert!(!parsed.as_str().contains('\0'));
            for seg in parsed.segments() {
                assert_ne!(seg, ".");
                assert_ne!(seg, "..");
                assert!(!seg.is_empty());
            }
            assert_eq!(VfsPath::parse(parsed.as_str()).unwrap(), parsed);
        }
        let cwd = VfsPath::parse("/space/dir").unwrap();
        if let Ok(resolved) = VfsPath::resolve(&cwd, raw) {
            assert_eq!(VfsPath::parse(resolved.as_str()).unwrap(), resolved);
            if !raw.starts_with('/') {
                assert!(
                    resolved.strip_prefix(&cwd).is_some(),
                    "relative path '{raw}' escaped cwd '/space/dir' -> '{resolved}'"
                );
            }
        }

        // Execute bounded adversarial shell snippet inside an isolated VFS namespace
        // across ReadWrite, ReadOnly, ReadOnlyWithTmp, and forked/unbound mount boundaries.
        if raw.len() <= 512 {
            let policy_selector = data.first().copied().unwrap_or(0) % 3;
            shared_runtime().block_on(async {
                let parent = Arc::new(Namespace::new());
                let mem = Arc::new(MemoryBackend::new());
                let secret = Arc::new(MemoryBackend::new());
                let sentinel = b"SPACEKERNEL_SECRET_SENTINEL_9911";
                let _ = mem
                    .write(&VfsPath::parse("/keep.txt").unwrap(), b"immutable")
                    .await;
                let _ = secret
                    .write(&VfsPath::parse("/token").unwrap(), sentinel)
                    .await;
                let _ = parent.bind(VfsPath::parse("/space").unwrap(), mem.clone(), true, "space");
                let _ = parent.bind(
                    VfsPath::parse("/ro").unwrap(),
                    Arc::new(ReadOnlyBackend::new(mem.clone())),
                    false,
                    "ro",
                );
                let _ = parent.bind(VfsPath::parse("/secret").unwrap(), secret, false, "secret");

                let forked = parent.fork().expect("fork namespace");
                let _ = forked.unbind(&VfsPath::parse("/secret").unwrap());
                let child = Arc::new(forked);

                let mut sh = ShellSession::new(child);
                let policy = match policy_selector {
                    0 => ShellFsPolicy::ReadOnly,
                    1 => ShellFsPolicy::ReadOnlyWithTmp,
                    _ => ShellFsPolicy::ReadWrite,
                };
                let out = sh.execute_with_policy(None, raw, policy).await;

                // Hidden mount sentinel must never leak into stdout/stderr.
                assert!(!out.stdout.contains("SPACEKERNEL_SECRET_SENTINEL_9911"));
                assert!(!out.stderr.contains("SPACEKERNEL_SECRET_SENTINEL_9911"));

                // Under ReadOnly or ReadOnlyWithTmp, `/space/keep.txt` MUST remain untouched.
                if matches!(policy, ShellFsPolicy::ReadOnly | ShellFsPolicy::ReadOnlyWithTmp) {
                    assert_eq!(
                        mem.read(&VfsPath::parse("/keep.txt").unwrap())
                            .await
                            .unwrap(),
                        b"immutable"
                    );
                    let entries = mem.readdir(&VfsPath::root()).await.unwrap();
                    assert_eq!(entries.len(), 1, "read-only policy leaked mutation into /space");
                }
            });
        }
    }
});
