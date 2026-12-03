//! Zero-dependency native desktop OS file/directory/save dialog adapter.
//!
//! Security invariants:
//! - Strictly passes arguments via OS argv / environment variables (never shell interpolation).
//! - Selected `PathBuf`s stay strictly inside Rust and are passed directly to
//!   `space_os::runtime_services::host::portal_grant_picked_host_path` (never serialized to JS).
//! - Returns `NativePickOutcome::Unsupported` cleanly on mobile or headless environments so the
//!   frontend falls back to browser File System Access / streaming `<input>` pickers.
#![cfg(not(target_arch = "wasm32"))]

use std::path::PathBuf;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePickKind {
    File,
    Directory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePickIntent {
    Open,
    Save,
}

#[derive(Debug, Eq, PartialEq)]
pub enum NativePickOutcome {
    Selected(Vec<PathBuf>),
    Cancelled,
    Unsupported,
}

/// Sanitizes an optional suggested file name so it never carries path separators, NULs,
/// control characters, or traversal segments into native dialog defaults.
pub fn sanitize_suggested_file_name(raw: Option<&str>) -> String {
    let trimmed = raw.unwrap_or("").trim();
    let leaf = trimmed.rsplit(['/', '\\']).next().unwrap_or("").trim();
    let cleaned: String = leaf
        .chars()
        .filter(|c| !c.is_control() && *c != '\0' && *c != '/' && *c != '\\')
        .take(180)
        .collect();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        "untitled".to_owned()
    } else {
        cleaned
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn parse_newline_paths(stdout: &[u8]) -> Vec<PathBuf> {
    String::from_utf8_lossy(stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .collect()
}

/// Opens a native OS open/save file or folder dialog synchronously (invoke via `spawn_blocking`).
pub fn pick_os_paths(
    kind: NativePickKind,
    intent: NativePickIntent,
    multiple: bool,
    suggested_name: Option<&str>,
) -> Result<NativePickOutcome, String> {
    #[cfg(target_os = "linux")]
    {
        pick_linux(kind, intent, multiple, suggested_name)
    }
    #[cfg(target_os = "macos")]
    {
        pick_macos(kind, intent, multiple, suggested_name)
    }
    #[cfg(target_os = "windows")]
    {
        pick_windows(kind, intent, multiple, suggested_name)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        let _ = (kind, intent, multiple, suggested_name);
        Ok(NativePickOutcome::Unsupported)
    }
}

#[cfg(target_os = "linux")]
fn pick_linux(
    kind: NativePickKind,
    intent: NativePickIntent,
    multiple: bool,
    suggested_name: Option<&str>,
) -> Result<NativePickOutcome, String> {
    use std::process::Command;

    if std::env::var_os("DISPLAY").is_none() && std::env::var_os("WAYLAND_DISPLAY").is_none() {
        return Ok(NativePickOutcome::Unsupported);
    }

    // 1. Try zenity (GTK / GNOME / XFCE / standard Linux desktops).
    let mut zenity_args: Vec<String> = vec!["--file-selection".to_owned()];
    match (kind, intent) {
        (NativePickKind::Directory, _) => {
            zenity_args.push("--directory".to_owned());
            zenity_args.push("--separator=\n".to_owned());
        }
        (NativePickKind::File, NativePickIntent::Open) => {
            zenity_args.push("--separator=\n".to_owned());
            if multiple {
                zenity_args.push("--multiple".to_owned());
            }
        }
        (NativePickKind::File, NativePickIntent::Save) => {
            zenity_args.push("--save".to_owned());
            zenity_args.push("--confirm-overwrite".to_owned());
            let name = sanitize_suggested_file_name(suggested_name);
            zenity_args.push(format!("--filename={name}"));
        }
    }
    match Command::new("zenity").args(&zenity_args).output() {
        Ok(out) => {
            if out.status.success() {
                let paths = parse_newline_paths(&out.stdout);
                return if paths.is_empty() {
                    Ok(NativePickOutcome::Cancelled)
                } else {
                    Ok(NativePickOutcome::Selected(paths))
                };
            }
            if matches!(out.status.code(), Some(1 | 5)) {
                return Ok(NativePickOutcome::Cancelled);
            }
            return Ok(NativePickOutcome::Unsupported);
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(format!("launch zenity: {err}")),
    }

    // 2. Fallback: kdialog (KDE Plasma).
    let mut kdialog_args: Vec<String> = Vec::new();
    match (kind, intent) {
        (NativePickKind::Directory, _) => {
            kdialog_args.push("--getexistingdirectory".to_owned());
        }
        (NativePickKind::File, NativePickIntent::Open) => {
            kdialog_args.push("--getopenfilename".to_owned());
            if multiple {
                kdialog_args.push("--multiple".to_owned());
                kdialog_args.push("--separate-output".to_owned());
            }
        }
        (NativePickKind::File, NativePickIntent::Save) => {
            kdialog_args.push("--getsavefilename".to_owned());
            kdialog_args.push(sanitize_suggested_file_name(suggested_name));
        }
    }
    match Command::new("kdialog").args(&kdialog_args).output() {
        Ok(out) => {
            if out.status.success() {
                let paths = parse_newline_paths(&out.stdout);
                return if paths.is_empty() {
                    Ok(NativePickOutcome::Cancelled)
                } else {
                    Ok(NativePickOutcome::Selected(paths))
                };
            }
            if out.status.code() == Some(1) {
                return Ok(NativePickOutcome::Cancelled);
            }
            Ok(NativePickOutcome::Unsupported)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            Ok(NativePickOutcome::Unsupported)
        }
        Err(err) => Err(format!("launch kdialog: {err}")),
    }
}

#[cfg(target_os = "macos")]
fn pick_macos(
    kind: NativePickKind,
    intent: NativePickIntent,
    multiple: bool,
    suggested_name: Option<&str>,
) -> Result<NativePickOutcome, String> {
    use std::process::Command;

    let (script, extra_arg): (&str, Option<String>) = match (kind, intent) {
        (NativePickKind::Directory, _) => (
            "on run argv\nreturn POSIX path of (choose folder)\nend run",
            None,
        ),
        (NativePickKind::File, NativePickIntent::Open) if multiple => (
            "on run argv\nset chosen to choose file with multiple selections allowed\nset outText to \"\"\nrepeat with f in chosen\nset outText to outText & (POSIX path of f) & linefeed\nend repeat\nreturn outText\nend run",
            None,
        ),
        (NativePickKind::File, NativePickIntent::Open) => (
            "on run argv\nreturn POSIX path of (choose file)\nend run",
            None,
        ),
        (NativePickKind::File, NativePickIntent::Save) => (
            "on run argv\nreturn POSIX path of (choose file name default name (item 1 of argv))\nend run",
            Some(sanitize_suggested_file_name(suggested_name)),
        ),
    };

    let mut cmd = Command::new("osascript");
    cmd.arg("-e").arg(script);
    if let Some(arg) = extra_arg {
        cmd.arg("--").arg(arg);
    }
    let out = cmd.output().map_err(|e| format!("launch osascript: {e}"))?;
    if out.status.success() {
        let paths = parse_newline_paths(&out.stdout);
        return if paths.is_empty() {
            Ok(NativePickOutcome::Cancelled)
        } else {
            Ok(NativePickOutcome::Selected(paths))
        };
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if stderr.contains("-128") {
        return Ok(NativePickOutcome::Cancelled);
    }
    Err(format!("osascript dialog failed: {}", stderr.trim()))
}

#[cfg(target_os = "windows")]
fn pick_windows(
    kind: NativePickKind,
    intent: NativePickIntent,
    multiple: bool,
    suggested_name: Option<&str>,
) -> Result<NativePickOutcome, String> {
    use std::process::Command;

    let script = match (kind, intent) {
        (NativePickKind::Directory, _) => concat!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$d = New-Object System.Windows.Forms.FolderBrowserDialog; ",
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.SelectedPath }"
        ),
        (NativePickKind::File, NativePickIntent::Open) if multiple => concat!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$d = New-Object System.Windows.Forms.OpenFileDialog; ",
            "$d.Multiselect = $true; ",
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $d.FileNames | ForEach-Object { Write-Output $_ } }"
        ),
        (NativePickKind::File, NativePickIntent::Open) => concat!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$d = New-Object System.Windows.Forms.OpenFileDialog; ",
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }"
        ),
        (NativePickKind::File, NativePickIntent::Save) => concat!(
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; ",
            "Add-Type -AssemblyName System.Windows.Forms; ",
            "$d = New-Object System.Windows.Forms.SaveFileDialog; ",
            "$d.OverwritePrompt = $true; ",
            "$d.FileName = $env:SPACE_PICKER_DEFAULT_NAME; ",
            "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $d.FileName }"
        ),
    };

    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-STA", "-Command", script]);
    if intent == NativePickIntent::Save {
        cmd.env(
            "SPACE_PICKER_DEFAULT_NAME",
            sanitize_suggested_file_name(suggested_name),
        );
    }
    let out = cmd
        .output()
        .map_err(|e| format!("launch powershell: {e}"))?;
    if !out.status.success() {
        return Ok(NativePickOutcome::Unsupported);
    }
    let paths = parse_newline_paths(&out.stdout);
    if paths.is_empty() {
        Ok(NativePickOutcome::Cancelled)
    } else {
        Ok(NativePickOutcome::Selected(paths))
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_suggested_file_name;

    #[test]
    fn sanitize_suggested_name_strips_paths_and_controls() {
        assert_eq!(sanitize_suggested_file_name(None), "untitled");
        assert_eq!(sanitize_suggested_file_name(Some("")), "untitled");
        assert_eq!(sanitize_suggested_file_name(Some("..")), "untitled");
        assert_eq!(sanitize_suggested_file_name(Some("/etc/passwd")), "passwd");
        assert_eq!(
            sanitize_suggested_file_name(Some("C:\\Users\\a\\report\n.pdf")),
            "report.pdf"
        );
    }
}
