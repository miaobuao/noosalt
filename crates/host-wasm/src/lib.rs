//! Minimal `wasm-bindgen` entrypoint bridging the Web host shell directly to `space-os`.
//!
//! Exposes a single typed JSON + raw binary (`Uint8Array`) envelope without code generation
//! or intermediate DTO layers.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

use serde_json::{Value, json};
use space_os::runtime_services::error::{ClientError, ClientErrorCode};
use space_os::runtime_services::host_dispatch::{HostDispatchResponse, dispatch_host_command};

pub mod push_preview_ring;

/// Ensures the platform runtime driver (`node-bootstrap`) is registered once.
pub fn ensure_initialized() {
    node_bootstrap::ensure_platform_driver_registered();
}

/// Dispatches a JSON + optional binary command through `space-os::runtime_services::host_dispatch`.
pub async fn invoke_json(
    command: &str,
    params_json: &str,
    binary: Option<Vec<u8>>,
) -> (String, Option<Vec<u8>>) {
    ensure_initialized();
    let trimmed = params_json.trim();
    let parsed: Result<Value, ClientError> = if trimmed.is_empty() {
        Ok(Value::Object(serde_json::Map::new()))
    } else {
        serde_json::from_str(trimmed)
            .map_err(|e| ClientError::invalid_input(format!("invalid params JSON: {e}")))
    };
    let command_meta = parsed
        .as_ref()
        .ok()
        .map(push_preview_ring::PreviewCommandMeta::from_params)
        .unwrap_or_default();
    let start_gen = push_preview_ring::current_generation();
    let outcome = match parsed {
        Ok(params) => dispatch_host_command(command, params, binary).await,
        Err(err) => Err(err),
    };
    if let Some(planned) = push_preview_ring::plan_command_lifecycle(
        command,
        start_gen,
        &command_meta,
        outcome.as_ref().ok().map(|resp| &resp.result),
    ) {
        push_preview_ring::apply_planned_action(planned).await;
    }
    encode_outcome(outcome)
}

fn encode_outcome(outcome: Result<HostDispatchResponse, ClientError>) -> (String, Option<Vec<u8>>) {
    match outcome {
        Ok(resp) => {
            let envelope = json!({
                "ok": true,
                "result": resp.result,
            });
            let header = serde_json::to_string(&envelope).unwrap_or_else(|e| {
                json!({
                    "ok": false,
                    "code": ClientErrorCode::Internal,
                    "message": format!("encode response: {e}"),
                })
                .to_string()
            });
            (header, resp.binary)
        }
        Err(err) => {
            let envelope = json!({
                "ok": false,
                "code": err.code,
                "message": err.message,
            });
            (envelope.to_string(), None)
        }
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_api {
    use js_sys::{Array, Function, Uint8Array};
    use send_wrapper::SendWrapper;
    use serde_json::json;
    use space_os::runtime_services::host;
    use wasm_bindgen::prelude::*;

    use super::{ensure_initialized, invoke_json, push_preview_ring};

    fn js_number_to_u64(raw: f64, field: &str) -> Result<u64, String> {
        if !raw.is_finite() || raw < 0.0 || raw.fract() != 0.0 || raw > 9_007_199_254_740_991.0 {
            return Err(format!("{field} must be a non-negative safe integer"));
        }
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "bounds checked above to exact non-negative integer within 2^53 - 1"
        )]
        Ok(raw as u64)
    }

    #[wasm_bindgen]
    pub fn host_init() -> String {
        ensure_initialized();
        json!({
            "version": env!("CARGO_PKG_VERSION"),
            "embeddedSysApps": node_bootstrap::embedded_sys_apps_available(),
        })
        .to_string()
    }

    #[wasm_bindgen]
    pub async fn host_invoke(
        command: String,
        params_json: String,
        binary: Option<Uint8Array>,
    ) -> Array {
        let raw_bytes = binary.map(|arr| arr.to_vec());
        let (header, out_bin) = invoke_json(&command, &params_json, raw_bytes).await;
        let pair = Array::new_with_length(2);
        pair.set(0, JsValue::from_str(&header));
        match out_bin {
            Some(bytes) => pair.set(1, Uint8Array::from(bytes.as_slice()).into()),
            None => pair.set(1, JsValue::NULL),
        }
        pair
    }

    #[wasm_bindgen]
    pub fn host_subscribe_events(node_id: f64, cursor: f64, on_batch: Function) -> String {
        ensure_initialized();
        let node_id = match js_number_to_u64(node_id, "nodeId") {
            Ok(v) => v,
            Err(msg) => {
                return json!({
                    "ok": false,
                    "code": "InvalidInput",
                    "message": msg,
                })
                .to_string();
            }
        };
        let cursor = match js_number_to_u64(cursor, "cursor") {
            Ok(v) => v,
            Err(msg) => {
                return json!({
                    "ok": false,
                    "code": "InvalidInput",
                    "message": msg,
                })
                .to_string();
            }
        };
        let wrapped = SendWrapper::new(on_batch);
        match host::subscribe_events(node_id, cursor, move |mut batch| {
            let planned_preview = push_preview_ring::plan_watch_batch_lifecycle(node_id, &batch);
            let binaries = Array::new();
            let mut has_binary = false;
            for (idx, sev) in batch.service_events.iter_mut().enumerate() {
                let Ok(slot) = u32::try_from(idx) else {
                    break;
                };
                if let Some(bytes) = sev.binary_payload.take() {
                    has_binary = true;
                    binaries.set(slot, Uint8Array::from(bytes.as_slice()).into());
                } else {
                    binaries.set(slot, JsValue::NULL);
                }
            }
            let Ok(encoded) = serde_json::to_string(&batch) else {
                return true;
            };
            let bin_arg = if has_binary {
                JsValue::from(binaries)
            } else {
                JsValue::NULL
            };
            let keep_subscribed =
                match wrapped.call2(&JsValue::NULL, &JsValue::from_str(&encoded), &bin_arg) {
                    Ok(val) => val.as_bool().unwrap_or(true),
                    Err(_) => false,
                };
            if keep_subscribed && let Some(planned) = planned_preview {
                wasm_bindgen_futures::spawn_local(push_preview_ring::apply_planned_action(planned));
            }
            keep_subscribed
        }) {
            Ok(()) => json!({ "ok": true }).to_string(),
            Err(err) => json!({
                "ok": false,
                "code": err.code,
                "message": err.message,
            })
            .to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn invoke_json_rejects_malformed_json_and_unknown_commands() {
        let (hdr_bad, bin_bad) = invoke_json("node_status", "{not-json", None).await;
        assert!(bin_bad.is_none());
        let val_bad: Value = serde_json::from_str(&hdr_bad).expect("valid error envelope");
        assert_eq!(val_bad["ok"], false);
        assert_eq!(val_bad["code"], "InvalidInput");

        let (hdr_unknown, bin_unknown) = invoke_json("nonexistent_cmd", "{}", None).await;
        assert!(bin_unknown.is_none());
        let val_unknown: Value = serde_json::from_str(&hdr_unknown).expect("valid error envelope");
        assert_eq!(val_unknown["ok"], false);
        assert_eq!(val_unknown["code"], "NotFound");
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test::wasm_bindgen_test]
    fn wasm_init_returns_metadata_json() {
        let meta = wasm_api::host_init();
        let parsed: Value = serde_json::from_str(&meta).expect("json");
        assert!(parsed["version"].is_string());
    }

    #[cfg(target_arch = "wasm32")]
    #[wasm_bindgen_test::wasm_bindgen_test]
    async fn wasm_invoke_validates_bundle_and_recovery_helpers() {
        let (hdr_pair, _) =
            invoke_json("inspect_pairing_bundle", r#"{"bundleHex":"zz"}"#, None).await;
        let val_pair: Value = serde_json::from_str(&hdr_pair).expect("json");
        assert_eq!(val_pair["ok"], false);

        let (hdr_card, _) = invoke_json("inspect_recovery_card", "{}", Some(Vec::new())).await;
        let val_card: Value = serde_json::from_str(&hdr_card).expect("json");
        assert_eq!(val_card["ok"], false);

        let (hdr_export, _) =
            invoke_json("export_recovery_card", r#"{"nodeId":999999}"#, None).await;
        let val_export: Value = serde_json::from_str(&hdr_export).expect("json");
        assert_eq!(val_export["ok"], false);
        assert_eq!(val_export["code"], "NotFound");
    }
}
