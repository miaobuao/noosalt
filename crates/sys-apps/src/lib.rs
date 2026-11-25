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
/// Under `feature = "web-lazy-assets"`, only lightweight manifests and app icons
/// are embedded directly; executable JS/CSS/HTML payloads live in `/sys-apps/`.
pub fn system_assets() -> &'static [(&'static str, &'static [u8])] {
    SYSTEM_ASSETS
}

/// Complete catalog index of all `/sys` assets (path, byte length, BLAKE3 digest).
pub fn system_asset_index() -> &'static [SystemAssetMeta] {
    SYSTEM_ASSET_INDEX
}

/// Precomputed `(app_id, tree_hash_hex)` index for every embedded system app.
pub fn system_app_index() -> &'static [SystemAppMeta] {
    SYSTEM_APP_INDEX
}

/// Return the build-time precomputed BLAKE3 tree hash hex for a built-in system app.
pub fn system_app_tree_hash(app_id: &str) -> Option<&'static str> {
    SYSTEM_APP_INDEX
        .iter()
        .find(|entry| entry.app_id == app_id)
        .map(|entry| entry.tree_hash_hex)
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
    fn bundles_sdk_and_nine_multifile_system_apps() {
        let index = system_asset_index();
        assert!(index.iter().any(|m| m.path == "/sdk/noosalt.js"));
        assert!(index.iter().any(|m| m.path == "/sdk/loader.js"));
        assert!(index.iter().any(|m| m.path == "/sdk/ui.css"));

        let app_index = system_app_index();
        assert_eq!(app_index.len(), 9);
        for app in [
            "com.noosalt.desktop",
            "com.noosalt.files",
            "com.noosalt.chat",
            "com.noosalt.markdown",
            "com.noosalt.text-editor",
            "com.noosalt.members",
            "com.noosalt.app-store",
            "com.noosalt.terminal",
            "com.noosalt.agent",
        ] {
            let tree_hash = system_app_tree_hash(app).expect("precomputed tree hash");
            assert_eq!(tree_hash.len(), 64, "invalid tree hash len for {app}");
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/manifest.json")).is_some(),
                "missing manifest for {app}"
            );
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/assets/icon.svg")).is_some(),
                "missing assets/icon.svg for {app}"
            );
            let prefix = format!("/apps/{app}/");
            assert!(
                index
                    .iter()
                    .any(|m| m.path == format!("/apps/{app}/index.html")),
                "missing index.html in asset index for {app}"
            );
            assert!(
                index
                    .iter()
                    .any(|m| m.path.starts_with(&prefix) && m.path.ends_with(".js")),
                "missing compiled JS bundle in asset index for {app}"
            );
            assert!(
                index
                    .iter()
                    .any(|m| m.path.starts_with(&prefix) && m.path.ends_with(".css")),
                "missing compiled CSS bundle in asset index for {app}"
            );
            #[cfg(not(feature = "web-lazy-assets"))]
            {
                assert!(
                    read_system_asset(&format!("/sys/apps/{app}/index.html")).is_some(),
                    "missing embedded index.html for {app}"
                );
                assert!(
                    system_assets()
                        .iter()
                        .any(|(p, _)| p.starts_with(&prefix) && p.ends_with(".js")),
                    "missing embedded compiled JS bundle for {app}"
                );
                assert!(
                    system_assets()
                        .iter()
                        .any(|(p, _)| p.starts_with(&prefix) && p.ends_with(".css")),
                    "missing embedded compiled CSS bundle for {app}"
                );
            }
            #[cfg(feature = "web-lazy-assets")]
            {
                assert!(
                    !system_assets()
                        .iter()
                        .any(|(p, _)| p.starts_with(&prefix) && p.ends_with(".js")),
                    "web-lazy-assets must exclude compiled JS bundle for {app}"
                );
            }
        }
        #[cfg(not(feature = "web-lazy-assets"))]
        {
            assert!(read_system_asset("/sys/sdk/noosalt.js").is_some());
            assert!(read_system_asset("/sys/sdk/loader.js").is_some());
            assert!(read_system_asset("/sys/sdk/ui.css").is_some());
        }
    }
}
