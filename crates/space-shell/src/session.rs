use std::num::NonZeroU16;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bashkit::terminal::{Terminal, TerminalSize, TerminalStatus};
use bashkit::{Bash, BashBuilder, ExecutionLimits, PosixFs};
use serde::{Deserialize, Serialize};
use space_fs::{FsNodeKind, FsPath, Namespace};

use crate::builtins::AppCopyBuiltin;
use crate::fs_adapter::SpaceNamespaceBackend;
use crate::permission_fs::{
    FsPermissionHook, PermissionFsBackend, ShellFsPolicy, ShellFsPolicyHandle,
};

const DEFAULT_MAX_COMMANDS: usize = 50_000;
const DEFAULT_MAX_LOOP_ITERATIONS: usize = 250_000;
const DEFAULT_MAX_FUNCTION_DEPTH: usize = 64;
const DEFAULT_EXEC_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShellOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub cwd: FsPath,
}

/// Non-zero terminal grid dimensions (eliminates degenerate 0-row or 0-column PTYs).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalDimensions {
    rows: NonZeroU16,
    cols: NonZeroU16,
}

impl TerminalDimensions {
    pub const fn new(rows: NonZeroU16, cols: NonZeroU16) -> Self {
        Self { rows, cols }
    }

    pub const fn try_from_u16(rows: u16, cols: u16) -> Option<Self> {
        let Some(rows) = NonZeroU16::new(rows) else {
            return None;
        };
        let Some(cols) = NonZeroU16::new(cols) else {
            return None;
        };
        Some(Self { rows, cols })
    }

    pub const fn rows(&self) -> NonZeroU16 {
        self.rows
    }

    pub const fn cols(&self) -> NonZeroU16 {
        self.cols
    }
}

/// Phase-carrying PTY session status (eliminates `(Idle, Some(exit_code))` and `(Exited, None)`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum TerminalSessionStatus {
    Idle,
    Exited { exit_code: i32 },
}

impl TerminalSessionStatus {
    pub const fn exit_code(self) -> Option<i32> {
        match self {
            Self::Idle => None,
            Self::Exited { exit_code } => Some(exit_code),
        }
    }

    pub const fn is_exited(self) -> bool {
        matches!(self, Self::Exited { .. })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalPollResult {
    pub status: TerminalSessionStatus,
    pub output: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TerminalCommandRecord {
    pub command: String,
    pub output: String,
    pub output_truncated: bool,
    pub exit_code: i32,
}

pub fn build_space_bash(ns: Arc<Namespace>, initial_cwd: Option<&FsPath>) -> BashBuilder {
    build_space_bash_with_policy(ns, initial_cwd, ShellFsPolicyHandle::read_write())
}

pub fn build_space_bash_with_policy(
    ns: Arc<Namespace>,
    initial_cwd: Option<&FsPath>,
    policy: ShellFsPolicyHandle,
) -> BashBuilder {
    build_space_bash_with_policy_and_hook(ns, initial_cwd, policy, None)
}

pub fn build_space_bash_with_policy_and_hook(
    ns: Arc<Namespace>,
    initial_cwd: Option<&FsPath>,
    policy: ShellFsPolicyHandle,
    hook: Option<Arc<dyn FsPermissionHook>>,
) -> BashBuilder {
    let backend = SpaceNamespaceBackend::new(Arc::clone(&ns));
    let permissioned = match &hook {
        Some(h) => PermissionFsBackend::with_hook(backend, policy.clone(), Arc::clone(h)),
        None => PermissionFsBackend::new(backend, policy.clone()),
    };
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
    let builtin = match hook {
        Some(h) => AppCopyBuiltin::with_policy_and_hook(ns, policy, h),
        None => AppCopyBuiltin::with_policy(ns, policy),
    };
    let home_dir = cwd.to_string_lossy().into_owned();
    Bash::builder()
        .fs(fs)
        .cwd(cwd)
        .env("HOME", home_dir)
        .env("PATH", "/sys/bin:/bin")
        .username("space")
        .hostname("space")
        .limits(limits)
        .builtin("app-copy", Box::new(builtin))
}

pub struct ShellSession {
    bash: Bash,
    ns: Arc<Namespace>,
    policy: ShellFsPolicyHandle,
    cwd: FsPath,
}

impl ShellSession {
    pub fn new(ns: Arc<Namespace>) -> Self {
        Self::new_with_policy(ns, ShellFsPolicy::read_write())
    }

    pub fn new_with_policy(ns: Arc<Namespace>, default_policy: ShellFsPolicy) -> Self {
        let policy = ShellFsPolicyHandle::new(default_policy);
        let bash = build_space_bash_with_policy(Arc::clone(&ns), None, policy.clone()).build();
        Self {
            bash,
            ns,
            policy,
            cwd: FsPath::root(),
        }
    }

    pub fn cwd(&self) -> &FsPath {
        &self.cwd
    }

    pub fn namespace(&self) -> &Arc<Namespace> {
        &self.ns
    }

    pub fn policy(&self) -> ShellFsPolicy {
        self.policy.get()
    }

    pub async fn execute(&mut self, cwd_override: Option<&FsPath>, script: &str) -> ShellOutput {
        self.execute_with_policy(cwd_override, script, self.policy.get())
            .await
    }

    pub async fn execute_with_policy(
        &mut self,
        cwd_override: Option<&FsPath>,
        script: &str,
        policy: ShellFsPolicy,
    ) -> ShellOutput {
        if self.ns.is_invalidated() {
            return ShellOutput {
                stdout: String::new(),
                stderr: "fs session invalidated\n".to_owned(),
                exit_code: 1,
                cwd: self.cwd.clone(),
            };
        }

        let _policy_guard = self.policy.scoped_override(policy);

        if let Some(target_cwd) = cwd_override
            && *target_cwd != self.cwd
        {
            if !target_cwd.is_root() {
                match self.ns.stat(target_cwd).await {
                    Ok(st) if st.kind == FsNodeKind::Directory => {}
                    Ok(_) => {
                        return ShellOutput {
                            stdout: String::new(),
                            stderr: format!("cd: {}: not a directory\n", target_cwd.as_str()),
                            exit_code: 1,
                            cwd: self.cwd.clone(),
                        };
                    }
                    Err(err) => {
                        return ShellOutput {
                            stdout: String::new(),
                            stderr: format!("cd: {}: {err}\n", target_cwd.as_str()),
                            exit_code: 1,
                            cwd: self.cwd.clone(),
                        };
                    }
                }
            }
            // Update interpreter working directory directly via ShellState snapshot so `$?`
            // and `OLDPWD` are never clobbered by a synthetic `cd` command.
            let mut state = self.bash.shell_state();
            let target_str = target_cwd.as_str().to_owned();
            state.cwd = PathBuf::from(&target_str);
            state.env.insert("PWD".to_owned(), target_str.clone());
            state.variables.insert("PWD".to_owned(), target_str);
            self.bash.restore_shell_state(&state);
            self.cwd = target_cwd.clone();
        }

        match self.bash.exec(script).await {
            Ok(res) => {
                if let Some(env) = res.final_env
                    && let Some(pwd) = env.get("PWD")
                    && let Ok(parsed) = FsPath::parse(pwd)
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
    pub fn new(ns: Arc<Namespace>, initial_cwd: Option<&FsPath>, dims: TerminalDimensions) -> Self {
        let builder = build_space_bash(Arc::clone(&ns), initial_cwd);
        let term = Terminal::with_size(
            builder,
            TerminalSize::new(dims.rows().get(), dims.cols().get()),
        );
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
                status: TerminalSessionStatus::Exited { exit_code: 1 },
                output: Vec::new(),
            };
        }
        let status = self.term.run_until_idle().await;
        let output = self.term.take_output();
        match status {
            TerminalStatus::Idle => TerminalPollResult {
                status: TerminalSessionStatus::Idle,
                output,
            },
            TerminalStatus::Exited(exit_code) => TerminalPollResult {
                status: TerminalSessionStatus::Exited { exit_code },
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

    pub fn resize(&self, dims: TerminalDimensions) {
        self.term
            .resize(TerminalSize::new(dims.rows().get(), dims.cols().get()));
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
