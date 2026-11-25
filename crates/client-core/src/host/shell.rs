#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::Ordering;

use space_apps::CAP_SHELL_EXEC;
#[cfg(not(target_arch = "wasm32"))]
use space_shell::{ShellFsPolicy, ShellSession, TerminalSession, TerminalStatusKind};
#[cfg(not(target_arch = "wasm32"))]
use space_vfs::{VfsNodeKind as CoreVfsNodeKind, VfsPath};

use super::helpers::map_vfs_error;
#[cfg(not(target_arch = "wasm32"))]
use super::state::{flush_if_web_for_handle, get_node_shell_state};
use super::state::{get_node_vfs, run_on_runtime};
use crate::error::{ClientError, ClientErrorCode};
use crate::model::*;

#[cfg(not(target_arch = "wasm32"))]
fn map_pty_status(kind: TerminalStatusKind) -> ShellPtyStatusKind {
    match kind {
        TerminalStatusKind::Idle => ShellPtyStatusKind::Idle,
        TerminalStatusKind::Exited => ShellPtyStatusKind::Exited,
    }
}

pub async fn shell_exec(
    node_id: u64,
    pid: u64,
    cwd: Option<String>,
    command: String,
    read_only: bool,
) -> Result<ShellExecInfo, ClientError> {
    run_on_runtime(async move {
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm.process(pid).map_err(|e| map_vfs_error("shell pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&dir, &handle, &cwd, &command, read_only);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "shell runs in lazy web wasm module",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let shell_state = get_node_shell_state(node_id)?;
            let existing_shell = { shell_state.shells.lock().await.get(&pid).cloned() };
            let shell_arc = match existing_shell {
                Some(arc) => arc,
                None => {
                    let shell_ns = proc_ref
                        .fork_shell_namespace()
                        .map_err(|e| map_vfs_error("shell fork namespace", e))?;
                    let mut guard = shell_state.shells.lock().await;
                    Arc::clone(guard.entry(pid).or_insert_with(|| {
                        Arc::new(tokio::sync::Mutex::new(ShellSession::new(shell_ns)))
                    }))
                }
            };
            let cwd_path = match cwd {
                Some(raw_cwd) => {
                    let p = VfsPath::parse(&raw_cwd).map_err(|e| map_vfs_error("shell cwd", e))?;
                    let stat = {
                        let shell = shell_arc.lock().await;
                        shell.namespace().stat(&p).await
                    }
                    .map_err(|e| map_vfs_error("shell cwd", e))?;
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
            let policy = if read_only {
                ShellFsPolicy::read_only()
            } else {
                ShellFsPolicy::read_write()
            };
            let out = {
                let mut shell = shell_arc.lock().await;
                shell
                    .execute_with_policy(cwd_path.as_ref(), &command, policy)
                    .await
            };
            flush_if_web_for_handle(&dir, &handle).await?;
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty open pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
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
            let shell_ns = proc_ref
                .fork_shell_namespace()
                .map_err(|e| map_vfs_error("shell pty fork namespace", e))?;
            let cwd_path = match initial_cwd {
                Some(raw_cwd) => {
                    let p =
                        VfsPath::parse(&raw_cwd).map_err(|e| map_vfs_error("shell pty cwd", e))?;
                    let stat = shell_ns
                        .stat(&p)
                        .await
                        .map_err(|e| map_vfs_error("shell pty cwd", e))?;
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
            let mut term =
                TerminalSession::new(shell_ns, cwd_path.as_ref(), rows.max(1), cols.max(1));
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
                exit_code: poll.exit_code,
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
        let (dir, handle, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty write pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
            ));
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (&dir, &handle, pty_id, &input);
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
            flush_if_web_for_handle(&dir, &handle).await?;
            Ok(ShellPtyPollInfo {
                status: map_pty_status(poll.status),
                exit_code: poll.exit_code,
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty resize pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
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
            let term = term_arc.lock().await;
            term.resize(rows.max(1), cols.max(1));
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty transcript pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell pty close pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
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
        let (_, _, pm) = get_node_vfs(node_id)?;
        let proc_ref = pm
            .process(pid)
            .map_err(|e| map_vfs_error("shell reset pid", e))?;
        if !proc_ref.has_capability(CAP_SHELL_EXEC) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                "process lacks com.noosalt.shell@1 capability",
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
