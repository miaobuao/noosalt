use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bashkit::terminal::{Terminal, TerminalSize, TerminalStatus};
use bashkit::{Bash, BashBuilder, ExecutionLimits, PosixFs};
use serde::{Deserialize, Serialize};
use space_vfs::{Namespace, VfsPath};

use crate::builtins::{AppCopyBuiltin, CrdtBuiltin};
use crate::permission_fs::{PermissionFsBackend, ShellFsPolicy, ShellFsPolicyHandle};
use crate::vfs_adapter::SpaceNamespaceBackend;

const DEFAULT_MAX_COMMANDS: usize = 50_000;
const DEFAULT_MAX_LOOP_ITERATIONS: usize = 250_000;
const DEFAULT_MAX_FUNCTION_DEPTH: usize = 64;
const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: VfsPath,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TerminalStatusKind {
    Idle,
    Exited,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalPollResult {
    pub status: TerminalStatusKind,
    pub exit_code: Option<i32>,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalCommandRecord {
    pub command: String,
    pub output: String,
    pub output_truncated: bool,
    pub exit_code: i32,
}

pub fn build_noosalt_bash(ns: Arc<Namespace>, initial_cwd: Option<&VfsPath>) -> BashBuilder {
    build_noosalt_bash_with_policy(ns, initial_cwd, ShellFsPolicyHandle::read_write())
}

pub fn build_noosalt_bash_with_policy(
    ns: Arc<Namespace>,
    initial_cwd: Option<&VfsPath>,
    policy: ShellFsPolicyHandle,
) -> BashBuilder {
    let backend = SpaceNamespaceBackend::new(Arc::clone(&ns));
    let permissioned = PermissionFsBackend::new(backend, policy.clone());
    let fs: Arc<dyn bashkit::FileSystem> = Arc::new(PosixFs::new(permissioned));
    let cwd = initial_cwd
        .map(|p| PathBuf::from(p.as_str()))
        .unwrap_or_else(|| PathBuf::from("/"));
    let limits = ExecutionLimits::new()
        .max_commands(DEFAULT_MAX_COMMANDS)
        .max_loop_iterations(DEFAULT_MAX_LOOP_ITERATIONS)
        .max_function_depth(DEFAULT_MAX_FUNCTION_DEPTH)
        .timeout(DEFAULT_EXEC_TIMEOUT)
        .capture_final_env(true);
    Bash::builder()
        .fs(fs)
        .cwd(cwd)
        .env("HOME", "/space")
        .env("PATH", "/sys/bin:/bin")
        .username("space")
        .hostname("noosalt")
        .limits(limits)
        .builtin("crdt", Box::new(CrdtBuiltin))
        .builtin(
            "app-copy",
            Box::new(AppCopyBuiltin::with_policy(ns, policy)),
        )
}

fn single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub struct ShellSession {
    bash: Bash,
    ns: Arc<Namespace>,
    policy: ShellFsPolicyHandle,
    pub cwd: VfsPath,
}

impl ShellSession {
    pub fn new(ns: Arc<Namespace>) -> Self {
        Self::new_with_policy(ns, ShellFsPolicy::read_write())
    }

    pub fn new_with_policy(ns: Arc<Namespace>, default_policy: ShellFsPolicy) -> Self {
        let policy = ShellFsPolicyHandle::new(default_policy);
        let bash = build_noosalt_bash_with_policy(Arc::clone(&ns), None, policy.clone()).build();
        Self {
            bash,
            ns,
            policy,
            cwd: VfsPath::root(),
        }
    }

    pub fn namespace(&self) -> &Arc<Namespace> {
        &self.ns
    }

    pub fn policy(&self) -> ShellFsPolicy {
        self.policy.get()
    }

    pub async fn execute(&mut self, cwd_override: Option<&VfsPath>, script: &str) -> ShellOutput {
        self.execute_with_policy(cwd_override, script, self.policy.get())
            .await
    }

    pub async fn execute_with_policy(
        &mut self,
        cwd_override: Option<&VfsPath>,
        script: &str,
        policy: ShellFsPolicy,
    ) -> ShellOutput {
        if self.ns.is_invalidated() {
            return ShellOutput {
                stdout: String::new(),
                stderr: "vfs session invalidated\n".to_owned(),
                exit_code: 1,
                cwd: self.cwd.clone(),
            };
        }

        let _policy_guard = self.policy.scoped_override(policy);

        if let Some(target_cwd) = cwd_override
            && *target_cwd != self.cwd
        {
            let cd_cmd = format!("cd -- {}", single_quote(target_cwd.as_str()));
            match self.bash.exec(&cd_cmd).await {
                Ok(res) if res.exit_code == 0 => {
                    self.cwd = target_cwd.clone();
                }
                Ok(res) => {
                    return ShellOutput {
                        stdout: String::new(),
                        stderr: res.stderr.to_string(),
                        exit_code: res.exit_code,
                        cwd: self.cwd.clone(),
                    };
                }
                Err(err) => {
                    return ShellOutput {
                        stdout: String::new(),
                        stderr: format!("{err}\n"),
                        exit_code: 1,
                        cwd: self.cwd.clone(),
                    };
                }
            }
        }

        match self.bash.exec(script).await {
            Ok(res) => {
                if let Some(env) = res.final_env
                    && let Some(pwd) = env.get("PWD")
                    && let Ok(parsed) = VfsPath::parse(pwd)
                {
                    self.cwd = parsed;
                }
                ShellOutput {
                    stdout: res.stdout.to_string(),
                    stderr: res.stderr.to_string(),
                    exit_code: res.exit_code,
                    cwd: self.cwd.clone(),
                }
            }
            Err(err) => ShellOutput {
                stdout: String::new(),
                stderr: format!("{err}\n"),
                exit_code: 1,
                cwd: self.cwd.clone(),
            },
        }
    }
}

pub struct TerminalSession {
    term: Terminal,
    ns: Arc<Namespace>,
}

impl TerminalSession {
    pub fn new(ns: Arc<Namespace>, initial_cwd: Option<&VfsPath>, rows: u16, cols: u16) -> Self {
        let builder = build_noosalt_bash(Arc::clone(&ns), initial_cwd);
        let term = Terminal::with_size(builder, TerminalSize::new(rows, cols));
        Self { term, ns }
    }

    pub fn send(&self, input: &[u8]) -> usize {
        if self.ns.is_invalidated() {
            return 0;
        }
        self.term.send(input)
    }

    pub async fn run_until_idle(&mut self) -> TerminalPollResult {
        if self.ns.is_invalidated() {
            return TerminalPollResult {
                status: TerminalStatusKind::Exited,
                exit_code: Some(1),
                output: Vec::new(),
            };
        }
        let status = self.term.run_until_idle().await;
        let output = self.term.take_output();
        match status {
            TerminalStatus::Idle => TerminalPollResult {
                status: TerminalStatusKind::Idle,
                exit_code: None,
                output,
            },
            TerminalStatus::Exited(code) => TerminalPollResult {
                status: TerminalStatusKind::Exited,
                exit_code: Some(code),
                output,
            },
        }
    }

    pub fn take_output(&self) -> Vec<u8> {
        self.term.take_output()
    }

    pub fn screen_text(&self) -> String {
        self.term.screen_text()
    }

    pub fn resize(&self, rows: u16, cols: u16) {
        self.term.resize(TerminalSize::new(rows, cols));
    }

    pub fn take_transcript(&self) -> Vec<TerminalCommandRecord> {
        self.term
            .take_transcript()
            .into_iter()
            .map(|r| TerminalCommandRecord {
                command: r.command,
                output: r.output,
                output_truncated: r.output_truncated,
                exit_code: r.exit_code,
            })
            .collect()
    }
}
