use std::future::Future;
use std::pin::Pin;

use crdt_doc::{CrdtDoc, CrdtValue, DocEdit, ReplicaId};
use space_vfs::{Namespace, VfsError, VfsNodeKind, VfsPath};

use crate::eval::ShellSession;

pub struct BuiltinOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
}

impl BuiltinOutcome {
    pub fn ok(stdout: String) -> Self {
        Self {
            stdout,
            stderr: String::new(),
            exit_code: 0,
        }
    }

    pub fn err(stderr: impl Into<String>, code: i32) -> Self {
        let mut msg = stderr.into();
        if !msg.ends_with('\n') {
            msg.push('\n');
        }
        Self {
            stdout: String::new(),
            stderr: msg,
            exit_code: code,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
type CopyBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type CopyBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + 'a>>;

pub async fn run_builtin(
    session: &mut ShellSession,
    ns: &Namespace,
    argv: &[String],
    stdin: &str,
) -> BuiltinOutcome {
    let cmd = argv[0].as_str();
    let args = &argv[1..];
    match cmd {
        "help" => BuiltinOutcome::ok(
            "Built-ins: pwd cd ls stat tree find cat head tail wc grep mkdir touch cp mv rm echo export env help crdt app-copy\n".to_owned(),
        ),
        "pwd" => BuiltinOutcome::ok(format!("{}\n", session.cwd)),
        "echo" => {
            let mut newline = true;
            let mut idx = 0;
            if args.first().map(String::as_str) == Some("-n") {
                newline = false;
                idx = 1;
            }
            let mut out = args[idx..].join(" ");
            if newline {
                out.push('\n');
            }
            BuiltinOutcome::ok(out)
        }
        "env" => {
            let mut out = String::new();
            for (k, v) in &session.env {
                out.push_str(&format!("{k}={v}\n"));
            }
            BuiltinOutcome::ok(out)
        }
        "export" => {
            for item in args {
                if let Some((k, v)) = item.split_once('=') {
                    session.env.insert(k.to_owned(), v.to_owned());
                } else {
                    return BuiltinOutcome::err("usage: export KEY=VALUE", 2);
                }
            }
            BuiltinOutcome::ok(String::new())
        }
        "cd" => {
            let target = args.first().map(String::as_str).unwrap_or("/");
            let Ok(path) = VfsPath::resolve(&session.cwd, target) else {
                return BuiltinOutcome::err("cd: invalid path", 1);
            };
            match ns.stat(&path).await {
                Ok(st) if st.kind == VfsNodeKind::Directory => {
                    session.cwd = path;
                    BuiltinOutcome::ok(String::new())
                }
                Ok(_) => BuiltinOutcome::err("cd: not a directory", 1),
                Err(e) => BuiltinOutcome::err(format!("cd: {e}"), 1),
            }
        }
        "ls" => cmd_ls(session, ns, args).await,
        "stat" => cmd_stat(session, ns, args).await,
        "tree" => cmd_tree(session, ns, args).await,
        "find" => cmd_find(session, ns, args).await,
        "cat" => cmd_cat(session, ns, args, stdin).await,
        "head" => cmd_head_tail(session, ns, args, stdin, true).await,
        "tail" => cmd_head_tail(session, ns, args, stdin, false).await,
        "wc" => cmd_wc(session, ns, args, stdin).await,
        "grep" => cmd_grep(session, ns, args, stdin).await,
        "mkdir" => cmd_mkdir(session, ns, args).await,
        "touch" => cmd_touch(session, ns, args).await,
        "cp" => cmd_cp(session, ns, args).await,
        "mv" => cmd_mv(session, ns, args).await,
        "rm" => cmd_rm(session, ns, args).await,
        "crdt" => cmd_crdt(session, ns, args).await,
        "app-copy" => cmd_app_copy(session, ns, args).await,
        other => BuiltinOutcome::err(format!("{other}: command not found"), 127),
    }
}

async fn cmd_ls(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let mut long = false;
    let mut all = false;
    let mut targets = Vec::new();
    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for flag in arg[1..].chars() {
                match flag {
                    'l' => long = true,
                    'a' => all = true,
                    other => return BuiltinOutcome::err(format!("ls: unknown flag -{other}"), 2),
                }
            }
        } else {
            targets.push(arg.as_str());
        }
    }
    if targets.is_empty() {
        targets.push(".");
    }
    let mut out = String::new();
    for target in targets {
        let path = if target == "." {
            session.cwd.clone()
        } else {
            match VfsPath::resolve(&session.cwd, target) {
                Ok(p) => p,
                Err(e) => return BuiltinOutcome::err(format!("ls: {e}"), 1),
            }
        };
        let entries = match ns.readdir(&path).await {
            Ok(items) => items,
            Err(VfsError::NotADirectory) => match ns.stat(&path).await {
                Ok(st) => {
                    let line = if long {
                        let kind = kind_tag(st.kind);
                        let rw = if st.readonly { "r-" } else { "rw" };
                        format!(
                            "{kind} {rw} {:>8} {}\n",
                            st.size,
                            path.file_name().unwrap_or("/")
                        )
                    } else {
                        format!("{}\n", path.file_name().unwrap_or("/"))
                    };
                    out.push_str(&line);
                    continue;
                }
                Err(e) => return BuiltinOutcome::err(format!("ls: {e}"), 1),
            },
            Err(e) => return BuiltinOutcome::err(format!("ls: {e}"), 1),
        };
        for entry in entries {
            if !all && entry.name.starts_with('.') {
                continue;
            }
            if long {
                let kind = kind_tag(entry.kind);
                let rw = if entry.readonly { "r-" } else { "rw" };
                out.push_str(&format!("{kind} {rw} {:>8} {}\n", entry.size, entry.name));
            } else {
                out.push_str(&format!("{}\n", entry.name));
            }
        }
    }
    BuiltinOutcome::ok(out)
}

async fn cmd_stat(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    if args.is_empty() {
        return BuiltinOutcome::err("usage: stat <path>", 2);
    }
    let mut out = String::new();
    for raw in args {
        let Ok(path) = VfsPath::resolve(&session.cwd, raw) else {
            return BuiltinOutcome::err("stat: invalid path", 1);
        };
        match ns.stat(&path).await {
            Ok(st) => {
                out.push_str(&format!(
                    "path={} kind={:?} size={} readonly={}\n",
                    st.path, st.kind, st.size, st.readonly
                ));
            }
            Err(e) => return BuiltinOutcome::err(format!("stat: {e}"), 1),
        }
    }
    BuiltinOutcome::ok(out)
}

async fn cmd_tree(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let target = match args.first() {
        None => session.cwd.clone(),
        Some(raw) => match VfsPath::resolve(&session.cwd, raw) {
            Ok(p) => p,
            Err(e) => return BuiltinOutcome::err(format!("tree: {e}"), 1),
        },
    };
    let mut out = format!("{target}\n");
    if let Err(e) = walk_tree(ns, &target, "", &mut out).await {
        return BuiltinOutcome::err(format!("tree: {e}"), 1);
    }
    BuiltinOutcome::ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
type TreeFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type TreeFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + 'a>>;

fn walk_tree<'a>(
    ns: &'a Namespace,
    path: &'a VfsPath,
    prefix: &'a str,
    out: &'a mut String,
) -> TreeFuture<'a> {
    Box::pin(async move {
        let entries = ns.readdir(path).await?;
        let count = entries.len();
        for (idx, entry) in entries.into_iter().enumerate() {
            let last = idx + 1 == count;
            let branch = if last { "`-- " } else { "|-- " };
            out.push_str(&format!("{prefix}{branch}{}\n", entry.name));
            if entry.kind == VfsNodeKind::Directory {
                let child = path.join_segment(&entry.name)?;
                let next_prefix = format!("{prefix}{}", if last { "    " } else { "|   " });
                walk_tree(ns, &child, &next_prefix, out).await?;
            }
        }
        Ok(())
    })
}

async fn cmd_find(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let mut root_arg = None;
    let mut name_filter = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-name" {
            i += 1;
            let Some(pat) = args.get(i) else {
                return BuiltinOutcome::err("find: missing pattern after -name", 2);
            };
            name_filter = Some(pat.clone());
        } else if root_arg.is_none() {
            root_arg = Some(args[i].clone());
        }
        i += 1;
    }
    let root = match root_arg {
        None => session.cwd.clone(),
        Some(raw) => match VfsPath::resolve(&session.cwd, &raw) {
            Ok(p) => p,
            Err(e) => return BuiltinOutcome::err(format!("find: {e}"), 1),
        },
    };
    let mut paths = Vec::new();
    if let Err(e) = collect_find(ns, &root, &mut paths).await {
        return BuiltinOutcome::err(format!("find: {e}"), 1);
    }
    let mut out = String::new();
    for p in paths {
        if let Some(pat) = &name_filter {
            let fname = p.file_name().unwrap_or("/");
            if !fname.contains(pat.as_str()) {
                continue;
            }
        }
        out.push_str(&format!("{p}\n"));
    }
    BuiltinOutcome::ok(out)
}

fn collect_find<'a>(
    ns: &'a Namespace,
    path: &'a VfsPath,
    out: &'a mut Vec<VfsPath>,
) -> TreeFuture<'a> {
    Box::pin(async move {
        let st = ns.stat(path).await?;
        out.push(path.clone());
        if st.kind == VfsNodeKind::Directory {
            for entry in ns.readdir(path).await? {
                let child = path.join_segment(&entry.name)?;
                collect_find(ns, &child, out).await?;
            }
        }
        Ok(())
    })
}

async fn read_inputs(
    session: &ShellSession,
    ns: &Namespace,
    files: &[&str],
    stdin: &str,
    cmd_name: &str,
) -> Result<String, BuiltinOutcome> {
    if files.is_empty() {
        return Ok(stdin.to_owned());
    }
    let mut out = String::new();
    for raw in files {
        if *raw == "-" {
            out.push_str(stdin);
            continue;
        }
        let path = VfsPath::resolve(&session.cwd, raw)
            .map_err(|e| BuiltinOutcome::err(format!("{cmd_name}: {e}"), 1))?;
        let bytes = ns
            .read(&path)
            .await
            .map_err(|e| BuiltinOutcome::err(format!("{cmd_name}: {raw}: {e}"), 1))?;
        out.push_str(&String::from_utf8_lossy(&bytes));
    }
    Ok(out)
}

async fn cmd_cat(
    session: &ShellSession,
    ns: &Namespace,
    args: &[String],
    stdin: &str,
) -> BuiltinOutcome {
    let files: Vec<&str> = args.iter().map(String::as_str).collect();
    match read_inputs(session, ns, &files, stdin, "cat").await {
        Ok(content) => BuiltinOutcome::ok(content),
        Err(err) => err,
    }
}

async fn cmd_head_tail(
    session: &ShellSession,
    ns: &Namespace,
    args: &[String],
    stdin: &str,
    is_head: bool,
) -> BuiltinOutcome {
    let name = if is_head { "head" } else { "tail" };
    let mut count = 10_usize;
    let mut files = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == "-n" {
            i += 1;
            let Some(val) = args.get(i).and_then(|s| s.parse::<usize>().ok()) else {
                return BuiltinOutcome::err(format!("{name}: invalid line count"), 2);
            };
            count = val;
        } else {
            files.push(args[i].as_str());
        }
        i += 1;
    }
    let text = match read_inputs(session, ns, &files, stdin, name).await {
        Ok(t) => t,
        Err(err) => return err,
    };
    let lines: Vec<&str> = text.lines().collect();
    let selected: &[&str] = if is_head {
        &lines[..count.min(lines.len())]
    } else {
        let start = lines.len().saturating_sub(count);
        &lines[start..]
    };
    let mut out = selected.join("\n");
    if !selected.is_empty() && text.ends_with('\n') {
        out.push('\n');
    }
    BuiltinOutcome::ok(out)
}

async fn cmd_wc(
    session: &ShellSession,
    ns: &Namespace,
    args: &[String],
    stdin: &str,
) -> BuiltinOutcome {
    let mut show_l = false;
    let mut show_w = false;
    let mut show_c = false;
    let mut files = Vec::new();
    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'l' => show_l = true,
                    'w' => show_w = true,
                    'c' => show_c = true,
                    other => return BuiltinOutcome::err(format!("wc: unknown flag -{other}"), 2),
                }
            }
        } else {
            files.push(arg.as_str());
        }
    }
    if !show_l && !show_w && !show_c {
        show_l = true;
        show_w = true;
        show_c = true;
    }
    let text = match read_inputs(session, ns, &files, stdin, "wc").await {
        Ok(t) => t,
        Err(err) => return err,
    };
    let l = text.lines().count();
    let w = text.split_whitespace().count();
    let c = text.len();
    let mut cols = Vec::new();
    if show_l {
        cols.push(l.to_string());
    }
    if show_w {
        cols.push(w.to_string());
    }
    if show_c {
        cols.push(c.to_string());
    }
    BuiltinOutcome::ok(format!("{}\n", cols.join(" ")))
}

async fn cmd_grep(
    session: &ShellSession,
    ns: &Namespace,
    args: &[String],
    stdin: &str,
) -> BuiltinOutcome {
    let mut ignore_case = false;
    let mut line_numbers = false;
    let mut invert = false;
    let mut positional = Vec::new();
    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'i' => ignore_case = true,
                    'n' => line_numbers = true,
                    'v' => invert = true,
                    other => return BuiltinOutcome::err(format!("grep: unknown flag -{other}"), 2),
                }
            }
        } else {
            positional.push(arg.as_str());
        }
    }
    let Some(pattern) = positional.first().copied() else {
        return BuiltinOutcome::err("usage: grep [-inv] PATTERN [FILE...]", 2);
    };
    let files = &positional[1..];
    let text = match read_inputs(session, ns, files, stdin, "grep").await {
        Ok(t) => t,
        Err(err) => return err,
    };
    let needle = if ignore_case {
        pattern.to_lowercase()
    } else {
        pattern.to_owned()
    };
    let mut out = String::new();
    let mut matched = false;
    for (idx, line) in text.lines().enumerate() {
        let hay = if ignore_case {
            line.to_lowercase()
        } else {
            line.to_owned()
        };
        let is_match = hay.contains(&needle);
        if is_match ^ invert {
            matched = true;
            if line_numbers {
                out.push_str(&format!("{}:{line}\n", idx + 1));
            } else {
                out.push_str(&format!("{line}\n"));
            }
        }
    }
    BuiltinOutcome {
        stdout: out,
        stderr: String::new(),
        exit_code: if matched { 0 } else { 1 },
    }
}

async fn cmd_mkdir(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let mut parents = false;
    let mut paths = Vec::new();
    for arg in args {
        if arg == "-p" {
            parents = true;
        } else {
            paths.push(arg.as_str());
        }
    }
    if paths.is_empty() {
        return BuiltinOutcome::err("usage: mkdir [-p] <dir>...", 2);
    }
    for raw in paths {
        let Ok(path) = VfsPath::resolve(&session.cwd, raw) else {
            return BuiltinOutcome::err("mkdir: invalid path", 1);
        };
        if !parents {
            if let Err(e) = ns.mkdir(&path).await {
                return BuiltinOutcome::err(format!("mkdir: {raw}: {e}"), 1);
            }
            continue;
        }
        let mut cur = VfsPath::root();
        for seg in path.segments() {
            let Ok(next) = cur.join_segment(seg) else {
                return BuiltinOutcome::err("mkdir: invalid path", 1);
            };
            match ns.stat(&next).await {
                Ok(st) if st.kind == VfsNodeKind::Directory => {}
                Ok(_) => return BuiltinOutcome::err(format!("mkdir: {next}: not a directory"), 1),
                Err(VfsError::NotFound) => {
                    if let Err(e) = ns.mkdir(&next).await {
                        return BuiltinOutcome::err(format!("mkdir: {next}: {e}"), 1);
                    }
                }
                Err(e) => return BuiltinOutcome::err(format!("mkdir: {next}: {e}"), 1),
            }
            cur = next;
        }
    }
    BuiltinOutcome::ok(String::new())
}

async fn cmd_touch(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    if args.is_empty() {
        return BuiltinOutcome::err("usage: touch <file>...", 2);
    }
    for raw in args {
        let Ok(path) = VfsPath::resolve(&session.cwd, raw) else {
            return BuiltinOutcome::err("touch: invalid path", 1);
        };
        if ns.stat(&path).await.is_err()
            && let Err(e) = ns.write(&path, &[]).await
        {
            return BuiltinOutcome::err(format!("touch: {raw}: {e}"), 1);
        }
    }
    BuiltinOutcome::ok(String::new())
}

async fn cmd_cp(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let mut recursive = false;
    let mut positional = Vec::new();
    for arg in args {
        if arg == "-r" || arg == "-R" {
            recursive = true;
        } else {
            positional.push(arg.as_str());
        }
    }
    if positional.len() != 2 {
        return BuiltinOutcome::err("usage: cp [-r] <src> <dst>", 2);
    }
    let Ok(src) = VfsPath::resolve(&session.cwd, positional[0]) else {
        return BuiltinOutcome::err("cp: invalid source path", 1);
    };
    let Ok(dst) = VfsPath::resolve(&session.cwd, positional[1]) else {
        return BuiltinOutcome::err("cp: invalid destination path", 1);
    };
    if let Err(e) = copy_recursive(ns, &src, &dst, recursive).await {
        return BuiltinOutcome::err(format!("cp: {e}"), 1);
    }
    BuiltinOutcome::ok(String::new())
}

fn copy_recursive<'a>(
    ns: &'a Namespace,
    src: &'a VfsPath,
    dst: &'a VfsPath,
    recursive: bool,
) -> CopyBoxFuture<'a> {
    Box::pin(async move {
        let st = ns.stat(src).await?;
        if st.kind == VfsNodeKind::Directory {
            if !recursive {
                return Err(VfsError::IsADirectory);
            }
            if ns.stat(dst).await.is_err() {
                ns.mkdir(dst).await?;
            }
            for entry in ns.readdir(src).await? {
                let s_child = src.join_segment(&entry.name)?;
                let d_child = dst.join_segment(&entry.name)?;
                copy_recursive(ns, &s_child, &d_child, true).await?;
            }
        } else {
            let bytes = ns.read(src).await?;
            ns.write(dst, &bytes).await?;
        }
        Ok(())
    })
}

async fn cmd_mv(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    if args.len() != 2 {
        return BuiltinOutcome::err("usage: mv <src> <dst>", 2);
    }
    let Ok(src) = VfsPath::resolve(&session.cwd, &args[0]) else {
        return BuiltinOutcome::err("mv: invalid source path", 1);
    };
    let Ok(dst) = VfsPath::resolve(&session.cwd, &args[1]) else {
        return BuiltinOutcome::err("mv: invalid destination path", 1);
    };
    if let Err(e) = ns.rename(&src, &dst).await {
        return BuiltinOutcome::err(format!("mv: {e}"), 1);
    }
    BuiltinOutcome::ok(String::new())
}

async fn cmd_rm(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let mut recursive = false;
    let mut force = false;
    let mut targets = Vec::new();
    for arg in args {
        if arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    other => return BuiltinOutcome::err(format!("rm: unknown flag -{other}"), 2),
                }
            }
        } else {
            targets.push(arg.as_str());
        }
    }
    if targets.is_empty() {
        return BuiltinOutcome::err("usage: rm [-rf] <path>...", 2);
    }
    for raw in targets {
        let Ok(path) = VfsPath::resolve(&session.cwd, raw) else {
            return BuiltinOutcome::err("rm: invalid path", 1);
        };
        if let Err(e) = remove_recursive(ns, &path, recursive).await {
            if force && e == VfsError::NotFound {
                continue;
            }
            return BuiltinOutcome::err(format!("rm: {raw}: {e}"), 1);
        }
    }
    BuiltinOutcome::ok(String::new())
}

fn remove_recursive<'a>(
    ns: &'a Namespace,
    path: &'a VfsPath,
    recursive: bool,
) -> CopyBoxFuture<'a> {
    Box::pin(async move {
        let st = ns.stat(path).await?;
        if st.kind == VfsNodeKind::Directory {
            if !recursive {
                return Err(VfsError::IsADirectory);
            }
            for entry in ns.readdir(path).await? {
                let child = path.join_segment(&entry.name)?;
                remove_recursive(ns, &child, true).await?;
            }
        }
        ns.remove(path).await
    })
}

async fn cmd_crdt(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    let Some(sub) = args.first().map(String::as_str) else {
        return BuiltinOutcome::err(
            "usage: crdt <init|show|insert|delete|set|shallow> <path> [...]",
            2,
        );
    };
    let replica = ReplicaId::from_bytes([0x01; 32]);
    let load = |path: VfsPath| async move {
        let bytes = ns.read(&path).await?;
        if bytes.is_empty() {
            Ok(CrdtDoc::new())
        } else {
            CrdtDoc::from_snapshot(&bytes).map_err(|e| VfsError::InvalidInput(e.to_string()))
        }
    };
    match sub {
        "init" => {
            let Some(raw) = args.get(1) else {
                return BuiltinOutcome::err("usage: crdt init <path>", 2);
            };
            let Ok(path) = VfsPath::resolve(&session.cwd, raw) else {
                return BuiltinOutcome::err("crdt: invalid path", 1);
            };
            let doc = CrdtDoc::new();
            if let Err(e) = ns.write(&path, &doc.export_snapshot()).await {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            BuiltinOutcome::ok(format!("{}\n", doc.to_json_summary()))
        }
        "show" => {
            let Some(raw) = args.get(1) else {
                return BuiltinOutcome::err("usage: crdt show <path>", 2);
            };
            let Ok(path) = VfsPath::resolve(&session.cwd, raw) else {
                return BuiltinOutcome::err("crdt: invalid path", 1);
            };
            match load(path).await {
                Ok(doc) => BuiltinOutcome::ok(format!("{}\n", doc.to_json_summary())),
                Err(e) => BuiltinOutcome::err(format!("crdt: {e}"), 1),
            }
        }
        "insert" => {
            if args.len() < 4 {
                return BuiltinOutcome::err("usage: crdt insert <path> <pos> <text>", 2);
            }
            let Ok(path) = VfsPath::resolve(&session.cwd, &args[1]) else {
                return BuiltinOutcome::err("crdt: invalid path", 1);
            };
            let Ok(pos) = args[2].parse::<usize>() else {
                return BuiltinOutcome::err("crdt: invalid pos", 2);
            };
            let mut doc = match ns.stat(&path).await {
                Ok(_) => match load(path.clone()).await {
                    Ok(d) => d,
                    Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
                },
                Err(VfsError::NotFound) => CrdtDoc::new(),
                Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
            };
            let text = args[3..].join(" ");
            if let Err(e) = doc.apply_edit(replica, DocEdit::TextInsert { pos, text }) {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            if let Err(e) = ns.write(&path, &doc.export_snapshot()).await {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            BuiltinOutcome::ok(format!("{}\n", doc.to_json_summary()))
        }
        "delete" => {
            if args.len() < 4 {
                return BuiltinOutcome::err("usage: crdt delete <path> <pos> <len>", 2);
            }
            let Ok(path) = VfsPath::resolve(&session.cwd, &args[1]) else {
                return BuiltinOutcome::err("crdt: invalid path", 1);
            };
            let (Ok(pos), Ok(len)) = (args[2].parse::<usize>(), args[3].parse::<usize>()) else {
                return BuiltinOutcome::err("crdt: invalid pos/len", 2);
            };
            let mut doc = match load(path.clone()).await {
                Ok(d) => d,
                Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
            };
            if let Err(e) = doc.apply_edit(replica, DocEdit::TextDelete { pos, len }) {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            if let Err(e) = ns.write(&path, &doc.export_snapshot()).await {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            BuiltinOutcome::ok(format!("{}\n", doc.to_json_summary()))
        }
        "set" => {
            if args.len() < 4 {
                return BuiltinOutcome::err("usage: crdt set <path> <key> <value>", 2);
            }
            let Ok(path) = VfsPath::resolve(&session.cwd, &args[1]) else {
                return BuiltinOutcome::err("crdt: invalid path", 1);
            };
            let mut doc = match ns.stat(&path).await {
                Ok(_) => match load(path.clone()).await {
                    Ok(d) => d,
                    Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
                },
                Err(VfsError::NotFound) => CrdtDoc::new(),
                Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
            };
            let value = CrdtValue::Str(args[3..].join(" "));
            if let Err(e) = doc.apply_edit(
                replica,
                DocEdit::MapSet {
                    key: args[2].clone(),
                    value,
                },
            ) {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            if let Err(e) = ns.write(&path, &doc.export_snapshot()).await {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            BuiltinOutcome::ok(format!("{}\n", doc.to_json_summary()))
        }
        "shallow" => {
            if args.len() < 3 {
                return BuiltinOutcome::err("usage: crdt shallow <src> <dst>", 2);
            }
            let (Ok(src), Ok(dst)) = (
                VfsPath::resolve(&session.cwd, &args[1]),
                VfsPath::resolve(&session.cwd, &args[2]),
            ) else {
                return BuiltinOutcome::err("crdt: invalid path", 1);
            };
            let doc = match load(src).await {
                Ok(d) => d,
                Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
            };
            let fresh = ReplicaId::from_bytes([0x99; 32]);
            let shallow = match doc.export_shallow_snapshot(fresh) {
                Ok(b) => b,
                Err(e) => return BuiltinOutcome::err(format!("crdt: {e}"), 1),
            };
            if let Err(e) = ns.write(&dst, &shallow).await {
                return BuiltinOutcome::err(format!("crdt: {e}"), 1);
            }
            BuiltinOutcome::ok(format!("exported clean shallow snapshot to {dst}\n"))
        }
        other => BuiltinOutcome::err(format!("crdt: unknown subcommand '{other}'"), 2),
    }
}

async fn cmd_app_copy(session: &ShellSession, ns: &Namespace, args: &[String]) -> BuiltinOutcome {
    if args.len() != 2 {
        return BuiltinOutcome::err("usage: app-copy <src_app_dir> <dst_app_dir>", 2);
    }
    let (Ok(src), Ok(dst)) = (
        VfsPath::resolve(&session.cwd, &args[0]),
        VfsPath::resolve(&session.cwd, &args[1]),
    ) else {
        return BuiltinOutcome::err("app-copy: invalid path", 1);
    };
    if let Err(e) = copy_recursive(ns, &src, &dst, true).await {
        return BuiltinOutcome::err(format!("app-copy: {e}"), 1);
    }
    // Rewrite manifest id/name to match destination directory cleanly.
    if let Ok(manifest_path) = dst.join("manifest.json")
        && let Ok(bytes) = ns.read(&manifest_path).await
        && let Ok(mut json) = serde_json::from_slice::<serde_json::Value>(&bytes)
        && let Some(dst_name) = dst.file_name()
    {
        if let Some(obj) = json.as_object_mut() {
            obj.insert("id".into(), serde_json::Value::String(dst_name.to_owned()));
        }
        if let Ok(updated) = serde_json::to_vec_pretty(&json) {
            let _ = ns.write(&manifest_path, &updated).await;
        }
    }
    BuiltinOutcome::ok(format!("copied {src} -> {dst}\n"))
}

fn kind_tag(kind: VfsNodeKind) -> &'static str {
    match kind {
        VfsNodeKind::Directory => "d",
        VfsNodeKind::CrdtDoc => "c",
        VfsNodeKind::File => "-",
    }
}
