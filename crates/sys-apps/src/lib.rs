//! Embedded self-contained bootstrap system application bundle (`dist/`).
//! Built from `frontend/` (SolidJS + TypeScript + Vite 8 / Rolldown) and kept
//! strictly separate from `space-vfs` and `space-apps`.
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

include!(concat!(env!("OUT_DIR"), "/generated_assets.rs"));

/// Return all embedded `/sys` bootstrap assets as `(canonical_sys_path, bytes)`.
pub fn system_assets() -> &'static [(&'static str, &'static [u8])] {
    SYSTEM_ASSETS
}

/// Look up an embedded `/sys/...` asset by `/sys/...` or tree-relative `/...` path.
pub fn read_system_asset(path: &str) -> Option<&'static [u8]> {
    let rel = path.strip_prefix("/sys").unwrap_or(path);
    SYSTEM_ASSETS
        .iter()
        .find(|(p, _)| *p == rel)
        .map(|(_, bytes)| *bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_sdk_and_six_multifile_system_apps() {
        assert!(read_system_asset("/sys/sdk/noosalt.js").is_some());
        assert!(read_system_asset("/sys/sdk/loader.js").is_some());
        assert!(read_system_asset("/sys/sdk/ui.css").is_some());

        for app in [
            "com.noosalt.desktop",
            "com.noosalt.files",
            "com.noosalt.markdown",
            "com.noosalt.text-editor",
            "com.noosalt.members",
            "com.noosalt.app-store",
            "com.noosalt.terminal",
        ] {
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/manifest.json")).is_some(),
                "missing manifest for {app}"
            );
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/index.html")).is_some(),
                "missing index.html for {app}"
            );
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/assets/icon.svg")).is_some(),
                "missing assets/icon.svg for {app}"
            );
            let prefix = format!("/apps/{app}/");
            assert!(
                system_assets()
                    .iter()
                    .any(|(p, _)| p.starts_with(&prefix) && p.ends_with(".js")),
                "missing compiled JS bundle for {app}"
            );
            assert!(
                system_assets()
                    .iter()
                    .any(|(p, _)| p.starts_with(&prefix) && p.ends_with(".css")),
                "missing compiled CSS bundle for {app}"
            );
        }
    }
}
