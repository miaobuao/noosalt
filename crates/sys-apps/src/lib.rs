//! Embedded self-contained bootstrap system application bundle (`assets/`).
//! Kept strictly separate from `space-vfs` and `space-apps` so kernel and tests
//! remain decoupled from UI frontend assets.

const SYSTEM_ASSETS: &[(&str, &[u8])] = &[
    (
        "/sdk/noosalt.js",
        include_bytes!("../assets/sdk/noosalt.js"),
    ),
    ("/sdk/ui.css", include_bytes!("../assets/sdk/ui.css")),
    (
        "/apps/desktop/manifest.json",
        include_bytes!("../assets/desktop/manifest.json"),
    ),
    (
        "/apps/desktop/index.html",
        include_bytes!("../assets/desktop/index.html"),
    ),
    (
        "/apps/files/manifest.json",
        include_bytes!("../assets/files/manifest.json"),
    ),
    (
        "/apps/files/index.html",
        include_bytes!("../assets/files/index.html"),
    ),
    (
        "/apps/text-editor/manifest.json",
        include_bytes!("../assets/text-editor/manifest.json"),
    ),
    (
        "/apps/text-editor/index.html",
        include_bytes!("../assets/text-editor/index.html"),
    ),
    (
        "/apps/app-store/manifest.json",
        include_bytes!("../assets/app-store/manifest.json"),
    ),
    (
        "/apps/app-store/index.html",
        include_bytes!("../assets/app-store/index.html"),
    ),
];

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
    fn bundles_exactly_four_system_apps_and_sdk() {
        assert_eq!(system_assets().len(), 10);
        for app in ["desktop", "files", "text-editor", "app-store"] {
            assert!(read_system_asset(&format!("/sys/apps/{app}/manifest.json")).is_some());
            assert!(read_system_asset(&format!("/sys/apps/{app}/index.html")).is_some());
        }
        assert!(read_system_asset("/sys/sdk/noosalt.js").is_some());
        assert!(read_system_asset("/sys/sdk/ui.css").is_some());
    }
}
