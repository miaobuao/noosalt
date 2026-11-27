//! Embedded self-contained bootstrap system application bundle (`dist/`).
//! Built from the root workspace (`packages/` and `apps/builtin/`) and kept
//! strictly leaf-level (zero workspace dependencies).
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

#[cfg(any(all(target_arch = "wasm32", feature = "web-lazy-assets"), test))]
pub fn resolve_sys_asset_url(
    base_href: &str,
    rel_path: &str,
    version_prefix: &str,
) -> Result<String, String> {
    if !rel_path.starts_with('/') {
        return Err("invalid relative sys asset path".to_owned());
    }
    let no_hash = base_href.split('#').next().unwrap_or(base_href);
    let no_query = no_hash.split('?').next().unwrap_or(no_hash);
    let base_dir = match no_query.rfind('/') {
        Some(idx) => {
            let scheme_end = no_query.find("://").map_or(0, |p| p + 3);
            if idx >= scheme_end {
                &no_query[..idx]
            } else {
                no_query
            }
        }
        None => no_query,
    };
    Ok(format!("{base_dir}/sys-apps{rel_path}?v={version_prefix}"))
}

#[cfg(all(target_arch = "wasm32", feature = "web-lazy-assets"))]
pub async fn fetch_lazy_asset(rel_path: &str, blake3_hex_prefix: &str) -> Result<Vec<u8>, String> {
    use wasm_bindgen::{JsCast, JsValue};

    let global = js_sys::global();
    let doc_base_uri = js_sys::Reflect::get(&global, &JsValue::from_str("document"))
        .ok()
        .filter(|d| d.is_object())
        .and_then(|d| js_sys::Reflect::get(&d, &JsValue::from_str("baseURI")).ok())
        .and_then(|v| v.as_string())
        .filter(|s| !s.is_empty());
    let base_href = match doc_base_uri {
        Some(uri) => uri,
        None => {
            let loc = js_sys::Reflect::get(&global, &JsValue::from_str("location"))
                .map_err(|_| "globalThis.location unavailable".to_owned())?;
            js_sys::Reflect::get(&loc, &JsValue::from_str("href"))
                .ok()
                .and_then(|v| v.as_string())
                .ok_or_else(|| "location.href unavailable".to_owned())?
        }
    };
    let url = resolve_sys_asset_url(&base_href, rel_path, blake3_hex_prefix)?;
    let fetch_fn = js_sys::Reflect::get(&global, &JsValue::from_str("fetch"))
        .map_err(|_| "globalThis.fetch unavailable".to_owned())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "globalThis.fetch is not callable".to_owned())?;
    let fetch_promise = fetch_fn
        .call1(&global, &JsValue::from_str(&url))
        .map_err(|_| format!("fetch('{url}') threw synchronously"))?
        .dyn_into::<js_sys::Promise>()
        .map_err(|_| "fetch did not return a Promise".to_owned())?;
    let resp = wasm_bindgen_futures::JsFuture::from(fetch_promise)
        .await
        .map_err(|_| format!("fetch('{url}') failed"))?;
    let ok = js_sys::Reflect::get(&resp, &JsValue::from_str("ok"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !ok {
        let status = js_sys::Reflect::get(&resp, &JsValue::from_str("status"))
            .ok()
            .and_then(|v| v.as_f64());
        return Err(format!("fetch('{url}') returned HTTP status {status:?}"));
    }
    if !rel_path.ends_with(".html")
        && !rel_path.ends_with(".htm")
        && let Ok(headers) = js_sys::Reflect::get(&resp, &JsValue::from_str("headers"))
        && headers.is_object()
        && let Ok(get_val) = js_sys::Reflect::get(&headers, &JsValue::from_str("get"))
        && let Ok(get_fn) = get_val.dyn_into::<js_sys::Function>()
        && let Ok(ct_val) = get_fn.call1(&headers, &JsValue::from_str("content-type"))
        && let Some(ct) = ct_val.as_string()
        && ct.to_ascii_lowercase().starts_with("text/html")
    {
        return Err(format!(
            "fetch('{url}') returned text/html (SPA fallback or missing /sys-apps asset)"
        ));
    }
    let ab_fn = js_sys::Reflect::get(&resp, &JsValue::from_str("arrayBuffer"))
        .map_err(|_| "Response.arrayBuffer missing".to_owned())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "Response.arrayBuffer is not callable".to_owned())?;
    let ab_promise = ab_fn
        .call0(&resp)
        .map_err(|_| "Response.arrayBuffer() threw".to_owned())?
        .dyn_into::<js_sys::Promise>()
        .map_err(|_| "arrayBuffer() did not return a Promise".to_owned())?;
    let buf = wasm_bindgen_futures::JsFuture::from(ab_promise)
        .await
        .map_err(|_| "Response.arrayBuffer() rejected".to_owned())?;
    Ok(js_sys::Uint8Array::new(&buf).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundles_sdk_and_eleven_multifile_system_apps() {
        let index = system_asset_index();
        assert!(index.iter().any(|m| m.path == "/sdk/noosalt.js"));
        assert!(index.iter().any(|m| m.path == "/sdk/loader.js"));
        assert!(index.iter().any(|m| m.path == "/sdk/ui.css"));

        let app_index = system_app_index();
        assert_eq!(app_index.len(), 11);
        for app in [
            "com.noosalt.workbench",
            "com.noosalt.files",
            "com.noosalt.chat",
            "com.noosalt.markdown",
            "com.noosalt.text-editor",
            "com.noosalt.media-viewer",
            "com.noosalt.members",
            "com.noosalt.app-store",
            "com.noosalt.terminal",
            "com.noosalt.agent",
            "com.noosalt.settings",
        ] {
            let tree_hash = system_app_tree_hash(app).expect("precomputed tree hash");
            assert_eq!(tree_hash.len(), 64, "invalid tree hash len for {app}");
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/package.json")).is_some(),
                "missing package.json for {app}"
            );
            assert!(
                read_system_asset(&format!("/sys/apps/{app}/assets/icon.svg")).is_some(),
                "missing assets/icon.svg for {app}"
            );
        }
        assert!(
            read_system_asset("/sys/apps/com.noosalt.agent/skills/noosalt-architecture/SKILL.md")
                .is_some(),
            "missing bundled agent skill noosalt-architecture"
        );
        assert!(
            read_system_asset("/sys/apps/com.noosalt.agent/skills/agent-extensions/SKILL.md")
                .is_some(),
            "missing bundled agent skill agent-extensions"
        );
        assert!(
            read_system_asset("/sys/apps/com.noosalt.agent/skills/mcp-usage/SKILL.md").is_some(),
            "missing bundled agent skill mcp-usage"
        );
        assert!(
            !index.iter().any(|m| m.path.starts_with("/skills/")),
            "skills must live under /apps/com.noosalt.agent/skills, not global /sys/skills"
        );
    }
}
