use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use space_vfs::{Namespace, VfsPath};

use crate::builtins::{BuiltinOutcome, run_builtin};
use crate::lexer::tokenize;
use crate::parser::{Connector, Pipeline, SimpleCommand, parse};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: VfsPath,
}

#[derive(Clone, Debug)]
pub struct ShellSession {
    pub cwd: VfsPath,
    pub env: BTreeMap<String, String>,
    pub last_exit: i32,
}

impl Default for ShellSession {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellSession {
    pub fn new() -> Self {
        let mut env = BTreeMap::new();
        env.insert("HOME".to_owned(), "/space".to_owned());
        env.insert("PATH".to_owned(), "/sys/bin".to_owned());
        Self {
            cwd: VfsPath::root(),
            env,
            last_exit: 0,
        }
    }

    pub async fn execute(&mut self, ns: &Namespace, line: &str) -> ShellOutput {
        let tokens = match tokenize(line) {
            Ok(t) => t,
            Err(err) => {
                self.last_exit = 2;
                return ShellOutput {
                    stdout: String::new(),
                    stderr: format!("syntax error: {err}\n"),
                    exit_code: 2,
                    cwd: self.cwd.clone(),
                };
            }
        };
        let program = match parse(&tokens) {
            Ok(Some(p)) => p,
            Ok(None) => {
                return ShellOutput {
                    stdout: String::new(),
                    stderr: String::new(),
                    exit_code: self.last_exit,
                    cwd: self.cwd.clone(),
                };
            }
            Err(err) => {
                self.last_exit = 2;
                return ShellOutput {
                    stdout: String::new(),
                    stderr: format!("parse error: {err}\n"),
                    exit_code: 2,
                    cwd: self.cwd.clone(),
                };
            }
        };

        let mut stdout = String::new();
        let mut stderr = String::new();
        let first_out = self.exec_pipeline(ns, &program.first).await;
        stdout.push_str(&first_out.stdout);
        stderr.push_str(&first_out.stderr);
        let mut code = first_out.exit_code;

        for (conn, pipe) in program.rest {
            let run_next = match conn {
                Connector::Seq => true,
                Connector::And => code == 0,
                Connector::Or => code != 0,
            };
            if run_next {
                let res = self.exec_pipeline(ns, &pipe).await;
                stdout.push_str(&res.stdout);
                stderr.push_str(&res.stderr);
                code = res.exit_code;
            }
        }

        self.last_exit = code;
        ShellOutput {
            stdout,
            stderr,
            exit_code: code,
            cwd: self.cwd.clone(),
        }
    }

    async fn exec_pipeline(&mut self, ns: &Namespace, pipeline: &Pipeline) -> BuiltinOutcome {
        let mut pipe_data = String::new();
        let mut stderr = String::new();
        let mut exit_code = 0;

        for cmd in &pipeline.commands {
            let res = self.exec_command(ns, cmd, &pipe_data).await;
            pipe_data = res.stdout;
            stderr.push_str(&res.stderr);
            exit_code = res.exit_code;
        }
        BuiltinOutcome {
            stdout: pipe_data,
            stderr,
            exit_code,
        }
    }

    async fn exec_command(
        &mut self,
        ns: &Namespace,
        cmd: &SimpleCommand,
        pipe_in: &str,
    ) -> BuiltinOutcome {
        let argv: Vec<String> = cmd.args.iter().map(|w| w.expand(&self.env)).collect();
        let stdin_owned = if let Some(in_word) = &cmd.stdin_file {
            let raw = in_word.expand(&self.env);
            let Ok(path) = VfsPath::resolve(&self.cwd, &raw) else {
                return BuiltinOutcome::err("redirect: invalid input path", 1);
            };
            match ns.read(&path).await {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => return BuiltinOutcome::err(format!("redirect: {raw}: {e}"), 1),
            }
        } else {
            pipe_in.to_owned()
        };

        let mut outcome = run_builtin(self, ns, &argv, &stdin_owned).await;
        if let Some(redir) = &cmd.stdout_redirect {
            let raw = redir.target.expand(&self.env);
            let Ok(path) = VfsPath::resolve(&self.cwd, &raw) else {
                return BuiltinOutcome::err("redirect: invalid output path", 1);
            };
            let mut payload = Vec::new();
            if redir.append
                && let Ok(existing) = ns.read(&path).await
            {
                payload.extend_from_slice(&existing);
            }
            payload.extend_from_slice(outcome.stdout.as_bytes());
            if let Err(e) = ns.write(&path, &payload).await {
                return BuiltinOutcome::err(format!("redirect: {raw}: {e}"), 1);
            }
            outcome.stdout.clear();
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use space_vfs::{MemoryBackend, ReadOnlyBackend, StaticTreeBackend, VfsError};

    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), tokio::test)]
    async fn virtual_shell_pipelines_redirection_crdt_and_app_copy_respect_vfs_boundaries() {
        let ns = Namespace::new();
        let sys = Arc::new(
            StaticTreeBackend::from_assets(&[
                (
                    "/apps/demo/manifest.json",
                    br#"{"id":"demo","name":"Demo","version":"1","entry":"index.html"}"# as &[u8],
                ),
                ("/apps/demo/index.html", b"<h1>Demo</h1>" as &[u8]),
            ])
            .unwrap(),
        );
        let space = Arc::new(MemoryBackend::new());
        let var = Arc::new(MemoryBackend::new());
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
        ns.bind(VfsPath::parse("/var").unwrap(), var, true, "var")
            .unwrap();

        let mut sh = ShellSession::new();
        let res = sh
            .execute(&ns, "mkdir -p /space/docs && echo 'alpha line' > /space/docs/a.txt && echo 'beta target' >> /space/docs/a.txt && cat /space/docs/a.txt | grep target | wc -l")
            .await;
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        assert_eq!(res.stdout.trim(), "1");

        // Read-only boundary enforcement inside shell redirection.
        let ro_err = sh.execute(&ns, "echo evil > /ro/docs/hack.txt").await;
        assert_ne!(ro_err.exit_code, 0);
        assert!(ro_err.stderr.contains("read-only"));

        // Environment expansion and short-circuit `&&` / `||`.
        let logic = sh
            .execute(
                &ns,
                "export TAG=noosalt && grep missing /space/docs/a.txt || echo $TAG",
            )
            .await;
        assert_eq!(logic.exit_code, 0);
        assert_eq!(logic.stdout.trim(), "noosalt");

        // CRDT doc lifecycle + shallow snapshot strips deleted secret.
        let _ = sh
            .execute(
                &ns,
                "crdt init /space/doc.noocrdt && crdt insert /space/doc.noocrdt 0 SECRET && crdt insert /space/doc.noocrdt 6 pub && crdt delete /space/doc.noocrdt 0 6 && crdt shallow /space/doc.noocrdt /space/clean.noocrdt",
            )
            .await;
        let shallow_bytes = ns
            .read(&VfsPath::parse("/space/clean.noocrdt").unwrap())
            .await
            .unwrap();
        assert!(!shallow_bytes.windows(6).any(|w| w == b"SECRET"));
        let show = sh.execute(&ns, "crdt show /space/clean.noocrdt").await;
        assert!(show.stdout.contains("\"pub\""));

        // `app-copy` clones built-in template into `/space/apps/my-app`.
        let cp_res = sh
            .execute(&ns, "mkdir -p /space/apps && app-copy /sys/apps/demo /space/apps/my-app && cat /space/apps/my-app/manifest.json")
            .await;
        assert_eq!(cp_res.exit_code, 0, "stderr: {}", cp_res.stderr);
        assert!(cp_res.stdout.contains("\"my-app\""));

        // Namespace invalidation blocks shell commands immediately.
        ns.invalidate();
        let after_lock = sh.execute(&ns, "ls /space").await;
        assert_ne!(after_lock.exit_code, 0);
        assert_eq!(
            ns.stat(&VfsPath::root()).await,
            Err(VfsError::SessionInvalidated)
        );
    }
}
