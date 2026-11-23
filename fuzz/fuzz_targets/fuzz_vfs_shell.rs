#![no_main]

use std::sync::Arc;

use libfuzzer_sys::fuzz_target;
use space_shell::ShellSession;
use space_vfs::{MemoryBackend, Namespace, ReadOnlyBackend, VfsPath};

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
        let _ = VfsPath::resolve(&VfsPath::root(), raw);

        // Execute bounded adversarial shell snippet inside an isolated VFS namespace.
        if raw.len() <= 512 {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("rt");
            rt.block_on(async {
                let ns = Arc::new(Namespace::new());
                let mem = Arc::new(MemoryBackend::new());
                let _ = ns.bind(VfsPath::parse("/space").unwrap(), mem.clone(), true, "space");
                let _ = ns.bind(
                    VfsPath::parse("/ro").unwrap(),
                    Arc::new(ReadOnlyBackend::new(mem)),
                    false,
                    "ro",
                );
                let mut sh = ShellSession::new(ns);
                let _ = sh.execute(None, raw).await;
            });
        }
    }
});
