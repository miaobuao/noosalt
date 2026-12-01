#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeMap;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicU64, Ordering};

#[cfg(not(target_arch = "wasm32"))]
use space_shell::{
    ShellFsPolicy, ShellSession, TerminalDimensions, TerminalSession, TerminalSessionStatus,
};
#[cfg(not(target_arch = "wasm32"))]
use space_vfs::{VfsNodeKind as CoreVfsNodeKind, VfsPath};

use super::error::{ClientError, ClientErrorCode};
#[cfg(not(target_arch = "wasm32"))]
use super::host::get_node_shell_state;
use super::host::{get_node_vfs, run_on_runtime};
use super::manifest::{GrantedCapability, IoGrant};
#[cfg(not(target_arch = "wasm32"))]
use super::model::ShellPtyStatusInfo;
use super::model::{ShellCommandRecordInfo, ShellExecInfo, ShellPtyOpenInfo, ShellPtyPollInfo};

#[cfg(not(target_arch = "wasm32"))]
type ShellTable = tokio::sync::Mutex<BTreeMap<u64, Arc<tokio::sync::Mutex<ShellSession>>>>;
#[cfg(not(target_arch = "wasm32"))]
type PtyEntry = (u64, Arc<tokio::sync::Mutex<TerminalSession>>);
#[cfg(not(target_arch = "wasm32"))]
type PtyTable = tokio::sync::Mutex<BTreeMap<u64, PtyEntry>>;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct ShellRuntimeState {
    pub(crate) shells: ShellTable,
    pub(crate) ptys: PtyTable,
    pub(crate) next_pty_id: AtomicU64,
}

#[cfg(not(target_arch = "wasm32"))]
impl ShellRuntimeState {
    pub(crate) fn new() -> Self {
        Self {
            shells: tokio::sync::Mutex::new(BTreeMap::new()),
            ptys: tokio::sync::Mutex::new(BTreeMap::new()),
            next_pty_id: AtomicU64::new(1),
        }
    }

    pub(crate) async fn remove_pids(&self, pids: &[u64]) {
        if pids.is_empty() {
            return;
        }
        {
            let mut shells = self.shells.lock().await;
            for p in pids {
                shells.remove(p);
            }
        }
        {
            let mut ptys = self.ptys.lock().await;
            ptys.retain(|_, (owner_pid, _)| !pids.contains(owner_pid));
        }
    }

    pub(crate) fn try_clear(&self) {
        if let Ok(mut shells) = self.shells.try_lock() {
            shells.clear();
        }
        if let Ok(mut ptys) = self.ptys.try_lock() {
            ptys.clear();
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn map_pty_status(status: TerminalSessionStatus) -> ShellPtyStatusInfo {
    match status {
        TerminalSessionStatus::Idle => ShellPtyStatusInfo::Idle,
        TerminalSessionStatus::Exited { exit_code } => ShellPtyStatusInfo::Exited { exit_code },
    }
}

pub async fn shell_exec(
    node_id: u64,
    pid: u64,
    cwd: Option<String>,
    command: String,
    read_only: bool,
    allowed_roots: Option<Vec<String>>,
) -> Result<ShellExecInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&cwd, &command, read_only, &allowed_roots);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if proc_ref.namespace.is_invalidated() {
                return Err(ClientError::from_vfs(
                    "shell namespace",
                    &space_vfs::VfsError::SessionInvalidated,
                ));
            }
            let policy = if read_only {
                ShellFsPolicy::ReadOnly
            } else {
                ShellFsPolicy::ReadWrite
            };

            if let Some(raw_roots) = allowed_roots {
                let mut parsed_roots = Vec::with_capacity(raw_roots.len());
                for raw in raw_roots {
                    let parsed = VfsPath::parse(&raw)
                        .map_err(|e| ClientError::from_vfs("shell allowed_root", &e))?;
                    if parsed.is_root() {
                        return Err(ClientError::invalid_input(
                            "shell allowed_roots cannot contain '/'",
                        ));
                    }
                    parsed_roots.push(parsed);
                }
                let scoped_ns = Arc::new(
                    proc_ref
                        .namespace
                        .fork_scoped(&parsed_roots)
                        .map_err(|e| ClientError::from_vfs("shell fork_scoped", &e))?,
                );
                let cwd_path = match cwd {
                    Some(raw_cwd) => {
                        let p = VfsPath::parse(&raw_cwd)
                            .map_err(|e| ClientError::from_vfs("shell cwd", &e))?;
                        let stat = scoped_ns
                            .stat(&p)
                            .await
                            .map_err(|e| ClientError::from_vfs("shell cwd", &e))?;
                        if stat.kind != CoreVfsNodeKind::Directory {
                            return Err(ClientError::new(
                                ClientErrorCode::NotADirectory,
                                "cwd is not a directory",
                            ));
                        }
                        Some(p)
                    }
                    None => None,
                };
                let mut shell = ShellSession::new(scoped_ns);
                let out = shell
                    .execute_with_policy(cwd_path.as_ref(), &command, policy)
                    .await;
                return Ok(ShellExecInfo {
                    stdout: out.stdout,
                    stderr: out.stderr,
                    exit_code: out.exit_code,
                    cwd: out.cwd.as_str().to_owned(),
                });
            }

            let shell_state = get_node_shell_state(node_id)?;
            let existing_shell = { shell_state.shells.lock().await.get(&pid).cloned() };
            let shell_arc = match existing_shell {
                Some(arc) => arc,
                None => {
                    let shell_ns = Arc::clone(&proc_ref.namespace);
                    let mut guard = shell_state.shells.lock().await;
                    Arc::clone(guard.entry(pid).or_insert_with(|| {
                        Arc::new(tokio::sync::Mutex::new(ShellSession::new(shell_ns)))
                    }))
                }
            };
            let cwd_path = match cwd {
                Some(raw_cwd) => {
                    let p = VfsPath::parse(&raw_cwd)
                        .map_err(|e| ClientError::from_vfs("shell cwd", &e))?;
                    let stat = {
                        let shell = shell_arc.lock().await;
                        shell.namespace().stat(&p).await
                    }
                    .map_err(|e| ClientError::from_vfs("shell cwd", &e))?;
                    if stat.kind != CoreVfsNodeKind::Directory {
                        return Err(ClientError::new(
                            ClientErrorCode::NotADirectory,
                            "cwd is not a directory",
                        ));
                    }
                    Some(p)
                }
                None => None,
            };
            let out = {
                let mut shell = shell_arc.lock().await;
                shell
                    .execute_with_policy(cwd_path.as_ref(), &command, policy)
                    .await
            };
            Ok(ShellExecInfo {
                stdout: out.stdout,
                stderr: out.stderr,
                exit_code: out.exit_code,
                cwd: out.cwd.as_str().to_owned(),
            })
        }
    })
    .await
}

pub async fn shell_pty_open(
    node_id: u64,
    pid: u64,
    initial_cwd: Option<String>,
    rows: u16,
    cols: u16,
) -> Result<ShellPtyOpenInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell pty open pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&initial_cwd, rows, cols);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            if proc_ref.namespace.is_invalidated() {
                return Err(ClientError::from_vfs(
                    "shell pty namespace",
                    &space_vfs::VfsError::SessionInvalidated,
                ));
            }
            let shell_ns = Arc::clone(&proc_ref.namespace);
            let cwd_path = match initial_cwd {
                Some(raw_cwd) => {
                    let p = VfsPath::parse(&raw_cwd)
                        .map_err(|e| ClientError::from_vfs("shell pty cwd", &e))?;
                    let stat = shell_ns
                        .stat(&p)
                        .await
                        .map_err(|e| ClientError::from_vfs("shell pty cwd", &e))?;
                    if stat.kind != CoreVfsNodeKind::Directory {
                        return Err(ClientError::new(
                            ClientErrorCode::NotADirectory,
                            "initial_cwd is not a directory",
                        ));
                    }
                    Some(p)
                }
                None => None,
            };
            let dims = TerminalDimensions::try_from_u16(rows.max(1), cols.max(1))
                .ok_or_else(|| ClientError::invalid_input("invalid terminal dimensions"))?;
            let mut term = TerminalSession::new(shell_ns, cwd_path.as_ref(), dims);
            let poll = term.run_until_idle().await;
            let pty_id = shell_state.next_pty_id.fetch_add(1, Ordering::Relaxed);
            shell_state
                .ptys
                .lock()
                .await
                .insert(pty_id, (pid, Arc::new(tokio::sync::Mutex::new(term))));
            Ok(ShellPtyOpenInfo {
                pty_id,
                status: map_pty_status(poll.status),
                output: poll.output,
            })
        }
    })
    .await
}

pub async fn shell_pty_write(
    node_id: u64,
    pid: u64,
    pty_id: u64,
    input: Vec<u8>,
) -> Result<ShellPtyPollInfo, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell pty write pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (pty_id, &input);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let term_arc = {
                let guard = shell_state.ptys.lock().await;
                let (owner_pid, term) = guard
                    .get(&pty_id)
                    .ok_or_else(|| ClientError::not_found(format!("unknown pty_id {pty_id}")))?;
                if *owner_pid != pid {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pty owned by another process",
                    ));
                }
                Arc::clone(term)
            };
            let poll = {
                let mut term = term_arc.lock().await;
                if !input.is_empty() {
                    let _ = term.send(&input);
                }
                term.run_until_idle().await
            };
            Ok(ShellPtyPollInfo {
                status: map_pty_status(poll.status),
                output: poll.output,
            })
        }
    })
    .await
}

pub async fn shell_pty_resize(
    node_id: u64,
    pid: u64,
    pty_id: u64,
    rows: u16,
    cols: u16,
) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell pty resize pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (pty_id, rows, cols);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let term_arc = {
                let guard = shell_state.ptys.lock().await;
                let (owner_pid, term) = guard
                    .get(&pty_id)
                    .ok_or_else(|| ClientError::not_found(format!("unknown pty_id {pty_id}")))?;
                if *owner_pid != pid {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pty owned by another process",
                    ));
                }
                Arc::clone(term)
            };
            let dims = TerminalDimensions::try_from_u16(rows.max(1), cols.max(1))
                .ok_or_else(|| ClientError::invalid_input("invalid terminal dimensions"))?;
            let term = term_arc.lock().await;
            term.resize(dims);
            Ok(())
        }
    })
    .await
}

pub async fn shell_pty_transcript(
    node_id: u64,
    pid: u64,
    pty_id: u64,
) -> Result<Vec<ShellCommandRecordInfo>, ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell pty transcript pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = pty_id;
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let term_arc = {
                let guard = shell_state.ptys.lock().await;
                let (owner_pid, term) = guard
                    .get(&pty_id)
                    .ok_or_else(|| ClientError::not_found(format!("unknown pty_id {pty_id}")))?;
                if *owner_pid != pid {
                    return Err(ClientError::new(
                        ClientErrorCode::PermissionDenied,
                        "pty owned by another process",
                    ));
                }
                Arc::clone(term)
            };
            let term = term_arc.lock().await;
            Ok(term
                .take_transcript()
                .into_iter()
                .map(|r| ShellCommandRecordInfo {
                    command: r.command,
                    output: r.output,
                    output_truncated: r.output_truncated,
                    exit_code: r.exit_code,
                })
                .collect())
        }
    })
    .await
}

pub async fn shell_pty_close(node_id: u64, pid: u64, pty_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell pty close pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = pty_id;
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let mut guard = shell_state.ptys.lock().await;
            let Some((owner_pid, _)) = guard.get(&pty_id) else {
                return Ok(());
            };
            if *owner_pid != pid {
                return Err(ClientError::new(
                    ClientErrorCode::PermissionDenied,
                    "pty owned by another process",
                ));
            }
            guard.remove(&pty_id);
            Ok(())
        }
    })
    .await
}

pub async fn shell_reset(node_id: u64, pid: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (_, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| ClientError::from_vfs("shell reset pid", &e))?;
        if !proc_ref.has_capability(&GrantedCapability::Io(IoGrant::Shell)) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks io:shell capability",
            ));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            if let Ok(shell_state) = get_node_shell_state(node_id) {
                shell_state.remove_pids(&[pid]).await;
            }
        }
        Ok(())
    })
    .await
}
