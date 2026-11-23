//! Zero-host-filesystem sandboxed Bash interpreter and PTY terminal executing
//! strictly against a capability-scoped `space_vfs::Namespace`.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

pub mod builtins;
pub mod session;
pub mod vfs_adapter;

pub use builtins::{AppCopyBuiltin, CrdtBuiltin, is_reserved_system_package, is_valid_package_id};
pub use session::{
    ShellOutput, ShellSession, TerminalCommandRecord, TerminalPollResult, TerminalSession,
    TerminalStatusKind, build_noosalt_bash,
};

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crdt_doc::CrdtDoc;
    use space_vfs::{
        MemoryBackend, Namespace, ReadOnlyBackend, StaticTreeBackend, VfsError, VfsPath,
    };

    use super::*;

    fn test_namespace() -> Arc<Namespace> {
        let ns = Arc::new(Namespace::new());
        let sys = Arc::new(
            StaticTreeBackend::from_assets(&[
                (
                    "/apps/com.noosalt.demo/manifest.json",
                    br#"{"schema_version":1,"id":"com.noosalt.demo","name":"Demo","version":"1","entry":"index.html"}"# as &[u8],
                ),
                ("/apps/com.noosalt.demo/index.html", b"<h1>Demo</h1>" as &[u8]),
            ])
            .unwrap(),
        );
        let space = Arc::new(MemoryBackend::new());
        ns.bind(VfsPath::parse("/sys").unwrap(), sys, false, "sys")
            .unwrap();
        ns.bind(
            VfsPath::parse("/ro").unwrap(),
            Arc::new(ReadOnlyBackend::new(space.clone())),
            false,
            "ro",
        )
        .unwrap();
        ns.bind(VfsPath::parse("/space").unwrap(), space, true, "space")
            .unwrap();
        ns
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn bashkit_pipelines_jq_private_tmp_crdt_and_app_copy() {
        let ns = test_namespace();
        let mut sh = ShellSession::new(Arc::clone(&ns));

        // Loops, conditionals, pipes, jq, and touch inside 9P namespace.
        let res = sh
            .execute(
                None,
                r#"
mkdir -p /space/docs
for i in 1 2 3; do
  echo "item-$i" >> /space/docs/list.txt
done
touch /space/docs/list.txt
echo '{"k":"v","n":42}' | jq -r '.k + "=" + (.n|tostring)' > /space/docs/out.txt
cat /space/docs/list.txt /space/docs/out.txt
"#,
            )
            .await;
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert!(res.stdout.contains("item-1\nitem-2\nitem-3\n"));
        assert!(res.stdout.contains("v=42"));

        // Private /tmp works even when /ro is read-only.
        let tmp_res = sh
            .execute(
                None,
                "mktemp && echo secret > /tmp/work.txt && cat /tmp/work.txt",
            )
            .await;
        assert_eq!(tmp_res.exit_code, 0, "stderr: {}", tmp_res.stderr);
        assert!(tmp_res.stdout.contains("secret"));

        // Read-only /ro enforcement blocks writes cleanly.
        let ro_err = sh.execute(None, "echo evil > /ro/docs/hack.txt").await;
        assert_ne!(ro_err.exit_code, 0);

        // Crdt clean strips deleted history while shallow keeps causal snapshots.
        let crdt_res = sh
            .execute(
                None,
                "crdt init /space/doc.noocrdt && crdt insert /space/doc.noocrdt 0 SECRET && crdt insert /space/doc.noocrdt 6 pub && crdt delete /space/doc.noocrdt 0 6 && crdt clean /space/doc.noocrdt /space/clean.noocrdt && crdt shallow /space/doc.noocrdt /space/shallow.noocrdt",
            )
            .await;
        assert_eq!(crdt_res.exit_code, 0, "stderr: {}", crdt_res.stderr);
        let clean_bytes = ns
            .read(&VfsPath::parse("/space/clean.noocrdt").unwrap())
            .await
            .unwrap();
        assert!(!clean_bytes.windows(6).any(|w| w == b"SECRET"));
        let shallow_bytes = ns
            .read(&VfsPath::parse("/space/shallow.noocrdt").unwrap())
            .await
            .unwrap();
        assert!(!shallow_bytes.windows(6).any(|w| w == b"SECRET"));
        let shallow_doc = CrdtDoc::from_snapshot(&shallow_bytes).unwrap();
        assert!(shallow_doc.is_shallow());

        // `app-copy` allows reverse-DNS, stamps ManagersOnly on /space/apps, and rejects com.noosalt.* or short IDs.
        let cp_ok = sh
            .execute(
                None,
                "app-copy /sys/apps/com.noosalt.demo /space/apps/u.alice.demo && cat /space/apps/u.alice.demo/manifest.json",
            )
            .await;
        assert_eq!(cp_ok.exit_code, 0, "stderr: {}", cp_ok.stderr);
        assert!(cp_ok.stdout.contains("\"u.alice.demo\""));
        for p in [
            "/space/apps",
            "/space/apps/u.alice.demo",
            "/space/apps/u.alice.demo/manifest.json",
            "/space/apps/u.alice.demo/index.html",
        ] {
            assert_eq!(
                ns.stat(&VfsPath::parse(p).unwrap())
                    .await
                    .unwrap()
                    .write_policy,
                Some(space_vfs::VfsWritePolicy::ManagersOnly),
                "expected managers_only at {p}"
            );
        }

        let cp_reserved = sh
            .execute(
                None,
                "app-copy /sys/apps/com.noosalt.demo /space/apps/com.noosalt.evil",
            )
            .await;
        assert_ne!(cp_reserved.exit_code, 0);
        assert!(cp_reserved.stderr.contains("reserved com.noosalt"));

        let cp_short = sh
            .execute(
                None,
                "app-copy /sys/apps/com.noosalt.demo /space/apps/my-app",
            )
            .await;
        assert_ne!(cp_short.exit_code, 0);

        // Namespace invalidation blocks shell immediately.
        ns.invalidate();
        let locked = sh.execute(None, "ls /space").await;
        assert_ne!(locked.exit_code, 0);
        assert_eq!(
            ns.stat(&VfsPath::root()).await,
            Err(VfsError::SessionInvalidated)
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn interactive_terminal_pty_executes_commands_and_captures_transcript() {
        let ns = test_namespace();
        let mut term = TerminalSession::new(ns, None, 24, 80);
        let init = term.run_until_idle().await;
        assert_eq!(init.status, TerminalStatusKind::Idle);

        term.send(b"echo hello-pty > /space/pty.txt && cat /space/pty.txt\r");
        let after = term.run_until_idle().await;
        assert_eq!(after.status, TerminalStatusKind::Idle);
        let records = term.take_transcript();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].exit_code, 0);
        assert!(records[0].output.contains("hello-pty"));

        term.send(b"exit 7\r");
        let exited = term.run_until_idle().await;
        assert_eq!(exited.status, TerminalStatusKind::Exited);
        assert_eq!(exited.exit_code, Some(7));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn app_copy_rejects_self_descendant_and_propagates_manifest_errors() {
        let ns = test_namespace();
        let mut sh = ShellSession::new(Arc::clone(&ns));

        let setup = sh
            .execute(
                None,
                "app-copy /sys/apps/com.noosalt.demo /space/apps/u.alice.demo",
            )
            .await;
        assert_eq!(setup.exit_code, 0, "stderr: {}", setup.stderr);

        // Copying into self or own descendant must be rejected without infinite recursion.
        let self_copy = sh
            .execute(
                None,
                "app-copy /space/apps/u.alice.demo /space/apps/u.alice.demo",
            )
            .await;
        assert_ne!(self_copy.exit_code, 0);
        assert!(self_copy.stderr.contains("descendant"));

        let desc_copy = sh
            .execute(
                None,
                "app-copy /space/apps/u.alice.demo /space/apps/u.alice.demo/u.alice.nested",
            )
            .await;
        assert_ne!(desc_copy.exit_code, 0);
        assert!(desc_copy.stderr.contains("descendant"));

        // Missing or corrupt manifest.json must return non-zero error instead of silent success.
        let no_manifest_setup = sh
            .execute(
                None,
                "mkdir -p /space/apps/u.alice.broken && echo hi > /space/apps/u.alice.broken/index.html",
            )
            .await;
        assert_eq!(no_manifest_setup.exit_code, 0);
        let missing_manifest = sh
            .execute(
                None,
                "app-copy /space/apps/u.alice.broken /space/apps/u.alice.copy1",
            )
            .await;
        assert_ne!(missing_manifest.exit_code, 0);
        assert!(missing_manifest.stderr.contains("manifest.json"));

        let bad_json_setup = sh
            .execute(
                None,
                "echo '{not-json' > /space/apps/u.alice.broken/manifest.json",
            )
            .await;
        assert_eq!(bad_json_setup.exit_code, 0);
        let bad_json = sh
            .execute(
                None,
                "app-copy /space/apps/u.alice.broken /space/apps/u.alice.copy2",
            )
            .await;
        assert_ne!(bad_json.exit_code, 0);
        assert!(bad_json.stderr.contains("invalid manifest.json"));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn app_copy_rejects_non_managers_only_space_apps_and_permission_denied() {
        use space_vfs::{ScopedFuture, VfsBackend, VfsDirEntry, VfsStat, VfsWritePolicy};

        // 1. Pre-existing /space/apps with DomainEditors must fail closed.
        let ns = test_namespace();
        ns.mkdir(&VfsPath::parse("/space/apps").unwrap())
            .await
            .unwrap();
        let mut sh = ShellSession::new(Arc::clone(&ns));
        let rejected = sh
            .execute(
                None,
                "app-copy /sys/apps/com.noosalt.demo /space/apps/u.alice.denied",
            )
            .await;
        assert_ne!(rejected.exit_code, 0);
        assert!(rejected.stderr.contains("managers_only"));

        // 2. Backend returning PermissionDenied (e.g. non-Manager writing /space/apps) propagates non-zero error.
        struct DenyManagersOnlyBackend(Arc<MemoryBackend>);
        impl VfsBackend for DenyManagersOnlyBackend {
            fn stat<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
                self.0.stat(path)
            }
            fn readdir<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
                self.0.readdir(path)
            }
            fn read<'a>(
                &'a self,
                path: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
                self.0.read(path)
            }
            fn write<'a>(
                &'a self,
                _path: &'a VfsPath,
                _data: &'a [u8],
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::PermissionDenied) })
            }
            fn mkdir<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::PermissionDenied) })
            }
            fn mkdir_with_policy<'a>(
                &'a self,
                _path: &'a VfsPath,
                _policy: VfsWritePolicy,
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::PermissionDenied) })
            }
            fn write_with_policy<'a>(
                &'a self,
                _path: &'a VfsPath,
                _data: &'a [u8],
                _policy: VfsWritePolicy,
            ) -> ScopedFuture<'a, Result<Option<String>, VfsError>> {
                Box::pin(async { Err(VfsError::PermissionDenied) })
            }
            fn remove<'a>(&'a self, _path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::PermissionDenied) })
            }
            fn rename<'a>(
                &'a self,
                _from: &'a VfsPath,
                _to: &'a VfsPath,
            ) -> ScopedFuture<'a, Result<(), VfsError>> {
                Box::pin(async { Err(VfsError::PermissionDenied) })
            }
        }

        let sys = Arc::new(
            StaticTreeBackend::from_assets(&[
                (
                    "/apps/com.noosalt.demo/manifest.json",
                    br#"{"schema_version":1,"id":"com.noosalt.demo","name":"Demo","version":"1","entry":"index.html"}"# as &[u8],
                ),
                ("/apps/com.noosalt.demo/index.html", b"<h1>Demo</h1>" as &[u8]),
            ])
            .unwrap(),
        );
        let locked_ns = Arc::new(Namespace::new());
        locked_ns
            .bind(VfsPath::parse("/sys").unwrap(), sys, false, "sys")
            .unwrap();
        locked_ns
            .bind(
                VfsPath::parse("/space").unwrap(),
                Arc::new(DenyManagersOnlyBackend(Arc::new(MemoryBackend::new()))),
                true,
                "space",
            )
            .unwrap();
        let mut sh2 = ShellSession::new(locked_ns);
        let denied = sh2
            .execute(
                None,
                "app-copy /sys/apps/com.noosalt.demo /space/apps/u.editor.denied",
            )
            .await;
        assert_ne!(denied.exit_code, 0);
        assert!(denied.stderr.contains("permission denied"));
    }
}
