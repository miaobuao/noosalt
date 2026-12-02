#![cfg(target_arch = "wasm32")]

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use bytes::Bytes;
use driver_storage::{WasmIdbRawStore, destroy_namespace};
use js_sys::{Array, Function, Object, Promise, Reflect};
use node_substrate::hal::{BlobChunkId, HalError, RawStorePort};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_dedicated_worker);

fn unique_worker_ns(prefix: &str) -> String {
    format!(
        "{prefix}-{:x}-{:x}",
        js_sys::Date::now().to_bits(),
        js_sys::Math::random().to_bits()
    )
}

async fn call_js_promise(
    target: &JsValue,
    method: &str,
    args: &[JsValue],
) -> Result<JsValue, JsValue> {
    let func = Reflect::get(target, &JsValue::from_str(method))?
        .dyn_into::<Function>()
        .expect("method callable");
    let js_args = Array::new();
    for a in args {
        js_args.push(a);
    }
    let promise = func
        .apply(target, &js_args)?
        .dyn_into::<Promise>()
        .expect("method returns promise");
    JsFuture::from(promise).await
}

fn create_true_opt() -> JsValue {
    let opts = Object::new();
    Reflect::set(&opts, &JsValue::from_str("create"), &JsValue::TRUE).expect("set create");
    opts.into()
}

#[wasm_bindgen_test]
async fn dedicated_worker_opfs_blobs_sync_access_and_multibyte_corrupt_guard() {
    let ns_name = unique_worker_ns("worker-opfs");
    destroy_namespace(&ns_name).await.expect("cleanup 1");

    let store = WasmIdbRawStore::open(&ns_name)
        .await
        .expect("open worker store");

    let c1 = BlobChunkId::from_bytes([0x11; 32]);
    let c2 = BlobChunkId::from_bytes([0x22; 32]);
    let b1 = Bytes::from(vec![0xAB; 8192]);
    let b2 = Bytes::from_static(b"worker-opfs-sync-access-handle-payload");

    store
        .put_blob_chunk(c1, b1.clone())
        .await
        .expect("put c1 in worker OPFS");
    store
        .put_blob_chunk(c2, b2.clone())
        .await
        .expect("put c2 in worker OPFS");

    assert_eq!(
        store.get_blob_chunk(c1).await.expect("get c1"),
        Some(b1.clone())
    );
    assert_eq!(
        store.get_blob_chunk(c2).await.expect("get c2"),
        Some(b2.clone())
    );
    assert_eq!(
        store
            .has_blob_chunks(&[c1, c2, BlobChunkId::from_bytes([0x33; 32])])
            .await
            .expect("has_blob_chunks"),
        BTreeSet::from([c1, c2])
    );

    let (page1, next1) = store
        .list_blob_chunks_page(None, NonZeroU32::new(1).expect("nz"))
        .await
        .expect("page 1")
        .into_parts();
    assert_eq!(page1, vec![(c1, b1.len() as u64)]);
    assert_eq!(next1, Some(c1));

    let (page2, next2) = store
        .list_blob_chunks_page(next1, NonZeroU32::new(4).expect("nz"))
        .await
        .expect("page 2")
        .into_parts();
    assert_eq!(page2, vec![(c2, b2.len() as u64)]);
    assert_eq!(next2, None);

    // Plant a malformed 64-byte multi-byte UTF-8 filename directly in the OPFS shard dir:
    // listing MUST fail closed as HalError::Corrupt without panicking on UTF-8 slice boundaries!
    let global = js_sys::global();
    let navigator = Reflect::get(&global, &JsValue::from_str("navigator")).expect("navigator");
    let storage = Reflect::get(&navigator, &JsValue::from_str("storage")).expect("storage");
    let root = call_js_promise(&storage, "getDirectory", &[])
        .await
        .expect("OPFS root");
    let blobs_root = call_js_promise(
        &root,
        "getDirectoryHandle",
        &[JsValue::from_str("spacekernel-blobs"), create_true_opt()],
    )
    .await
    .expect("spacekernel-blobs dir");
    let ns_seg = format!("ns_{ns_name}");
    let ns_dir = call_js_promise(
        &blobs_root,
        "getDirectoryHandle",
        &[JsValue::from_str(&ns_seg), create_true_opt()],
    )
    .await
    .expect("ns dir");
    let shard1_dir = call_js_promise(
        &ns_dir,
        "getDirectoryHandle",
        &[JsValue::from_str("aa"), create_true_opt()],
    )
    .await
    .expect("shard level 1 dir");
    let shard2_dir = call_js_promise(
        &shard1_dir,
        "getDirectoryHandle",
        &[JsValue::from_str("bb"), create_true_opt()],
    )
    .await
    .expect("shard level 2 dir");
    let bad_utf8_name = format!("aa€{}", "0".repeat(59));
    assert_eq!(bad_utf8_name.len(), 64);
    let _fh = call_js_promise(
        &shard2_dir,
        "getFileHandle",
        &[JsValue::from_str(&bad_utf8_name), create_true_opt()],
    )
    .await
    .expect("create corrupt utf8 blob file");

    let list_err = store
        .list_blob_chunks_page(None, NonZeroU32::new(8).expect("nz"))
        .await
        .expect_err("malformed multi-byte UTF-8 OPFS filename must fail closed");
    assert!(
        matches!(list_err, HalError::Corrupt(_)),
        "expected HalError::Corrupt, got {list_err:?}"
    );

    drop(store);
    destroy_namespace(&ns_name).await.expect("final cleanup");
}
