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
pub mod permission_fs;
pub mod session;
pub mod vfs_adapter;

pub use builtins::{AppCopyBuiltin, CrdtBuiltin, is_reserved_system_package, is_valid_package_id};
pub use permission_fs::{
    FsOperation, FsPermissionHook, PermissionFsBackend, ShellFsPolicy, ShellFsPolicyHandle,
};
pub use session::{
    ShellOutput, ShellSession, TerminalCommandRecord, TerminalPollResult, TerminalSession,
    TerminalStatusKind, build_noosalt_bash, build_noosalt_bash_with_policy,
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

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn adversarial_bashkit_sandbox_blocks_host_escape_readonly_write_and_exhaustion() {
        let ns = test_namespace();
        let mut sh = ShellSession::new(Arc::clone(&ns));

        // 1. Real host OS files must NEVER be reachable from inside the 9P namespace.
        // Create a real host canary file in temp_dir and prove bashkit cannot see it or
        // any host workspace/proc/shadow file (even though bashkit synthesizes virtual /etc stubs).
        let canary_path = std::env::temp_dir().join(format!(
            "noosalt-shell-sandbox-canary-{}.txt",
            std::process::id()
        ));
        std::fs::write(&canary_path, "HOST_CANARY_DO_NOT_ESCAPE").unwrap();
        let canary_probe = format!("cat {}", canary_path.display());
        for probe in [
            canary_probe.as_str(),
            "cat /etc/shadow",
            "cat /proc/self/environ",
            "cat /data/projects/noosalt/Cargo.toml",
        ] {
            let res = sh.execute(None, probe).await;
            assert_ne!(res.exit_code, 0, "host probe must fail: {probe}");
            assert!(
                !res.stdout.contains("HOST_CANARY_DO_NOT_ESCAPE")
                    && !res.stdout.contains("[workspace]"),
                "host content leaked for probe: {probe}"
            );
        }
        let _ = std::fs::remove_file(&canary_path);
        // Verify any bashkit-synthesized /etc/passwd does not mirror real host /etc/passwd.
        if let Ok(real_passwd) = std::fs::read_to_string("/etc/passwd") {
            let vfs_passwd = sh.execute(None, "cat /etc/passwd").await;
            assert_ne!(
                vfs_passwd.stdout, real_passwd,
                "sandbox /etc/passwd must never mirror the real host /etc/passwd"
            );
        }

        // 2. Traversal and write escapes into /ro and /sys must fail closed.
        for escape in [
            "echo pwn > /space/../ro/pwn.txt",
            "echo pwn > /sys/apps/com.noosalt.demo/index.html",
            "rm -r /sys/apps/com.noosalt.demo",
            "mkdir /ro/evil_dir",
            "cp /sys/apps/com.noosalt.demo/index.html /ro/copied.html",
        ] {
            let res = sh.execute(None, escape).await;
            assert_ne!(res.exit_code, 0, "readonly escape must fail: {escape}");
        }
        // Even `rm -rf` (where POSIX `-f` suppresses non-zero exit codes) must NEVER mutate /sys.
        let _ = sh.execute(None, "rm -rf /sys/apps/com.noosalt.demo").await;
        assert_eq!(
            ns.read(&VfsPath::parse("/sys/apps/com.noosalt.demo/index.html").unwrap())
                .await
                .unwrap(),
            b"<h1>Demo</h1>"
        );

        // 3. Infinite loop & deep recursion must terminate cleanly within execution budget.
        let loop_res = sh.execute(None, "while true; do :; done").await;
        assert_ne!(loop_res.exit_code, 0, "infinite loop must hit loop limit");

        let rec_res = sh.execute(None, "f() { f; }; f").await;
        assert_ne!(
            rec_res.exit_code, 0,
            "unbounded recursion must fail cleanly"
        );

        // 4. Subsequent normal commands continue functioning after resource-cap aborts.
        let ok = sh.execute(None, "echo still-alive").await;
        assert_eq!(ok.exit_code, 0);
        assert!(ok.stdout.contains("still-alive"));
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod proptest_shell_adversarial {
        use proptest::prelude::*;

        use super::*;

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(32))]

            #[test]
            fn proptest_shell_never_panics_on_fuzzed_scripts(
                script in "[a-zA-Z0-9 /._\\-|;>&<$'\"(){}\\[\\]\\\\\n]{0,120}"
            ) {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let ns = test_namespace();
                    let mut sh = ShellSession::new(ns);
                    let _ = sh.execute(None, &script).await;
                });
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn permission_fs_read_only_allows_inspection_and_blocks_all_mutations() {
        let ns = test_namespace();
        let mut sh = ShellSession::new(Arc::clone(&ns));

        // Seed files and a CRDT doc under normal read-write mode.
        let seed = sh
            .execute(
                None,
                "mkdir -p /space/docs && printf 'hello world\nsecond line\n' > /space/docs/note.txt && crdt init /space/docs/doc.noocrdt && crdt insert /space/docs/doc.noocrdt 0 hello",
            )
            .await;
        assert_eq!(seed.exit_code, 0, "seed failed: {}", seed.stderr);

        // Read-only policy permits ls, find, grep, cat, wc, and crdt show.
        let ro_read = sh
            .execute_with_policy(
                Some(&VfsPath::parse("/space").unwrap()),
                "ls /space/docs && find /space -name '*.txt' && grep -n hello /space/docs/note.txt && cat /space/docs/note.txt | wc -l && crdt show /space/docs/doc.noocrdt",
                ShellFsPolicy::read_only(),
            )
            .await;
        assert_eq!(ro_read.exit_code, 0, "ro read failed: {}", ro_read.stderr);
        assert!(ro_read.stdout.contains("note.txt"));
        assert!(ro_read.stdout.contains("/space/docs/note.txt"));
        assert!(ro_read.stdout.contains("1:hello world"));
        assert!(ro_read.stdout.contains("hello"));

        // Every mutating operation is denied under strict read-only policy.
        for cmd in [
            "echo blocked > /space/docs/new.txt",
            "echo blocked >> /space/docs/note.txt",
            "mkdir /space/docs/sub",
            "rm /space/docs/note.txt",
            "mv /space/docs/note.txt /space/docs/moved.txt",
            "cp /space/docs/note.txt /space/docs/copy.txt",
            "touch /space/docs/note.txt",
            "chmod 777 /space/docs/note.txt",
            "echo blocked > /tmp/scratch.txt",
            "crdt insert /space/docs/doc.noocrdt 0 hacked",
            "app-copy /sys/apps/com.noosalt.demo /space/apps/u.alice.blocked",
        ] {
            let res = sh
                .execute_with_policy(None, cmd, ShellFsPolicy::read_only())
                .await;
            assert_ne!(res.exit_code, 0, "expected read-only denial for: {cmd}");
        }

        // Verify original contents remain intact and blocked files were never created.
        assert_eq!(
            ns.read(&VfsPath::parse("/space/docs/note.txt").unwrap())
                .await
                .unwrap(),
            b"hello world\nsecond line\n"
        );
        assert!(
            ns.stat(&VfsPath::parse("/space/docs/new.txt").unwrap())
                .await
                .is_err()
        );
        assert!(
            ns.stat(&VfsPath::parse("/space/apps/u.alice.blocked").unwrap())
                .await
                .is_err()
        );

        // `read_only_with_tmp` permits /tmp writes while still blocking /space writes and moves into /tmp.
        let tmp_ok = sh
            .execute_with_policy(
                None,
                "echo tmp-ok > /tmp/ok.txt && cat /tmp/ok.txt",
                ShellFsPolicy::read_only_with_tmp(),
            )
            .await;
        assert_eq!(tmp_ok.exit_code, 0, "tmp write failed: {}", tmp_ok.stderr);
        assert_eq!(tmp_ok.stdout.trim(), "tmp-ok");

        for blocked in [
            "echo nope > /space/docs/blocked.txt",
            "mv /space/docs/note.txt /tmp/stolen.txt",
        ] {
            let res = sh
                .execute_with_policy(None, blocked, ShellFsPolicy::read_only_with_tmp())
                .await;
            assert_ne!(res.exit_code, 0, "expected denial for: {blocked}");
        }

        // Session default policy is restored after scoped overrides, and cwd is preserved.
        assert_eq!(sh.cwd.as_str(), "/space");
        assert_eq!(sh.policy(), ShellFsPolicy::read_write());
        let rw_after = sh
            .execute(None, "echo restored > docs/after.txt && cat docs/after.txt")
            .await;
        assert_eq!(
            rw_after.exit_code, 0,
            "rw restore failed: {}",
            rw_after.stderr
        );
        assert_eq!(rw_after.stdout.trim(), "restored");
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn permission_fs_custom_hook_and_mode_bit_stripping() {
        use std::path::Path;

        use bashkit::{FsBackend, PosixFs};

        use crate::vfs_adapter::SpaceNamespaceBackend;

        struct DenySecretHook;

        impl FsPermissionHook for DenySecretHook {
            fn check(&self, _op: FsOperation, path: &Path) -> std::result::Result<(), String> {
                if path == Path::new("/space/secret.txt") {
                    return Err("blocked by custom hook".to_owned());
                }
                Ok(())
            }
        }

        let ns = test_namespace();
        ns.write(&VfsPath::parse("/space/public.txt").unwrap(), b"pub")
            .await
            .unwrap();
        ns.write(&VfsPath::parse("/space/secret.txt").unwrap(), b"sec")
            .await
            .unwrap();

        let policy = ShellFsPolicyHandle::new(ShellFsPolicy::read_only());
        let perm = PermissionFsBackend::with_hook(
            SpaceNamespaceBackend::new(Arc::clone(&ns)),
            policy.clone(),
            Arc::new(DenySecretHook),
        );

        let st_ro = perm.stat(Path::new("/space/public.txt")).await.unwrap();
        assert_eq!(
            st_ro.mode & 0o222,
            0,
            "read-only stat must strip write bits"
        );
        let entries_ro = perm.read_dir(Path::new("/space")).await.unwrap();
        let pub_entry = entries_ro.iter().find(|e| e.name == "public.txt").unwrap();
        assert_eq!(pub_entry.metadata.mode & 0o222, 0);

        let secret_err = perm.read(Path::new("/space/secret.txt")).await.unwrap_err();
        assert!(secret_err.to_string().contains("blocked by custom hook"));

        policy.set(ShellFsPolicy::read_write());
        let st_rw = perm.stat(Path::new("/space/public.txt")).await.unwrap();
        assert_ne!(
            st_rw.mode & 0o200,
            0,
            "read-write stat must preserve write bit"
        );

        // Ensure PosixFs wrapper over PermissionFsBackend enforces hook inside Bash.
        let mut bash = bashkit::Bash::builder()
            .fs(Arc::new(PosixFs::new(perm)))
            .build();
        let blocked = bash.exec("cat /space/secret.txt").await.unwrap();
        assert_ne!(blocked.exit_code, 0);
        let allowed = bash.exec("cat /space/public.txt").await.unwrap();
        assert_eq!(allowed.exit_code, 0);
        assert_eq!(allowed.stdout, "pub");
    }
}
