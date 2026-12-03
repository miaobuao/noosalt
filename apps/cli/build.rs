#![allow(
    clippy::print_stdout,
    reason = "Cargo build script emits cargo::rerun-if-changed directives on stdout"
)]

use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

const TOP_LEVEL_FILES: &[&str] = &["index.html", "favicon.svg", "manifest.webmanifest"];
const INCLUDED_DIRS: &[&str] = &["assets", "icons"];

fn collect_dir(base: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) {
    println!("cargo::rerun-if-changed={}", dir.display());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_dir(base, &path, out);
        } else if path.is_file() {
            println!("cargo::rerun-if-changed={}", path.display());
            if let Ok(rel) = path.strip_prefix(base) {
                let mut web_path = String::from("/");
                for (i, comp) in rel.components().enumerate() {
                    if i > 0 {
                        web_path.push('/');
                    }
                    web_path.push_str(&comp.as_os_str().to_string_lossy());
                }
                out.push((web_path, path));
            }
        }
    }
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let dist_dir = manifest_dir.join("../host/dist");
    println!("cargo::rerun-if-changed={}", dist_dir.display());

    let mut assets: Vec<(String, PathBuf)> = Vec::new();
    if dist_dir.join("index.html").is_file() {
        for name in TOP_LEVEL_FILES {
            let p = dist_dir.join(name);
            if p.is_file() {
                println!("cargo::rerun-if-changed={}", p.display());
                assets.push((format!("/{name}"), p));
            }
        }
        for dir_name in INCLUDED_DIRS {
            let sub = dist_dir.join(dir_name);
            if sub.is_dir() {
                collect_dir(&dist_dir, &sub, &mut assets);
            }
        }
    }
    assets.sort_by(|a, b| a.0.cmp(&b.0));

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap_or_default());
    let dest = out_dir.join("embedded_web_dist.rs");
    let mut file = fs::File::create(&dest).unwrap_or_else(|e| {
        panic!("create {}: {e}", dest.display());
    });

    writeln!(file, "pub const EMBEDDED_WEB_ASSETS: &[(&str, &[u8])] = &[")
        .unwrap_or_else(|e| panic!("write header: {e}"));
    for (web_path, disk_path) in assets {
        let abs = fs::canonicalize(&disk_path).unwrap_or(disk_path);
        writeln!(
            file,
            "    ({web_path:?}, include_bytes!({:?})),",
            abs.to_string_lossy()
        )
        .unwrap_or_else(|e| panic!("write entry: {e}"));
    }
    writeln!(file, "];").unwrap_or_else(|e| panic!("write footer: {e}"));
}
