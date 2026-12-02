#![cfg(target_arch = "wasm32")]

use std::collections::BTreeSet;
use std::num::NonZeroU32;

use bytes::Bytes;
use driver_storage::{WasmIdbRawStore, destroy_namespace};
use node_substrate::hal::{
    BlobChunkId, KeyRange, KvNamespace, KvWriteOp, PageCursor, RawStorePort, ScanDirection,
};
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};

wasm_bindgen_test_configure!(run_in_browser);

fn unique_test_ns(prefix: &str) -> String {
    format!(
        "{prefix}-{:x}-{:x}",
        js_sys::Date::now().to_bits(),
        js_sys::Math::random().to_bits()
    )
}

#[wasm_bindgen_test]
async fn browser_idb_raw_store_persists_forward_backward_scans_and_blob_sizes() {
    let ns_name = unique_test_ns("driver-storage-browser-v1");
    destroy_namespace(&ns_name).await.expect("cleanup 1");
    let store1 = WasmIdbRawStore::open(&ns_name).await.expect("open 1");
    let ns = KvNamespace::Kernel(3);
    let ns_other = KvNamespace::Kernel(4);
    let chunk_id = BlobChunkId::from_bytes([0x42; 32]);
    let chunk_bytes = Bytes::from_static(b"opaque-blob-payload");
    store1
        .commit_batch(vec![
            KvWriteOp::Put {
                ns,
                key: b"alpha/1".to_vec(),
                value: Bytes::from_static(b"hello-idb-1"),
            },
            KvWriteOp::Put {
                ns,
                key: b"alpha/2".to_vec(),
                value: Bytes::from_static(b"hello-idb-2"),
            },
            KvWriteOp::Put {
                ns,
                key: b"beta/1".to_vec(),
                value: Bytes::from_static(b"other-prefix"),
            },
            KvWriteOp::Put {
                ns: ns_other,
                key: b"alpha/1".to_vec(),
                value: Bytes::from_static(b"other-ns"),
            },
        ])
        .await
        .expect("commit");
    store1
        .put_blob_chunk(chunk_id, chunk_bytes.clone())
        .await
        .expect("put blob");
    store1.flush_durable().await.expect("flush");
    drop(store1);

    let store2 = WasmIdbRawStore::open(&ns_name).await.expect("reopen");
    assert_eq!(
        store2.get(ns, b"alpha/1").await.expect("get"),
        Some(Bytes::from_static(b"hello-idb-1"))
    );
    assert_eq!(
        store2
            .multi_get(
                ns,
                &[
                    b"alpha/1".to_vec(),
                    b"missing".to_vec(),
                    b"alpha/2".to_vec()
                ]
            )
            .await
            .expect("multi_get"),
        vec![
            Some(Bytes::from_static(b"hello-idb-1")),
            None,
            Some(Bytes::from_static(b"hello-idb-2")),
        ]
    );
    let page1 = store2
        .scan_range(
            ns,
            KeyRange {
                prefix: b"alpha/".to_vec(),
            },
            None,
            NonZeroU32::new(1).expect("nonzero"),
        )
        .await
        .expect("scan page 1");
    let (entries1, cursor1) = page1.into_parts();
    assert_eq!(
        entries1,
        vec![(b"alpha/1".to_vec(), Bytes::from_static(b"hello-idb-1"))]
    );
    assert!(cursor1.is_some());
    let page2 = store2
        .scan_range(
            ns,
            KeyRange {
                prefix: b"alpha/".to_vec(),
            },
            cursor1,
            NonZeroU32::new(4).expect("nonzero"),
        )
        .await
        .expect("scan page 2");
    let (entries2, cursor2) = page2.into_parts();
    assert_eq!(
        entries2,
        vec![(b"alpha/2".to_vec(), Bytes::from_static(b"hello-idb-2"))]
    );
    assert!(cursor2.is_none());

    let past_prefix = store2
        .scan_range(
            ns,
            KeyRange {
                prefix: b"alpha/".to_vec(),
            },
            Some(PageCursor(b"zeta".to_vec())),
            NonZeroU32::new(4).expect("nonzero"),
        )
        .await
        .expect("past prefix");
    assert!(past_prefix.into_parts().0.is_empty());

    let bpage1 = store2
        .scan_range_dir(
            ns,
            KeyRange {
                prefix: b"alpha/".to_vec(),
            },
            ScanDirection::Backward,
            None,
            NonZeroU32::new(1).expect("nonzero"),
        )
        .await
        .expect("backward scan page 1");
    let (bentries1, bcursor1) = bpage1.into_parts();
    assert_eq!(
        bentries1,
        vec![(b"alpha/2".to_vec(), Bytes::from_static(b"hello-idb-2"))]
    );
    assert!(bcursor1.is_some());
    let bpage2 = store2
        .scan_range_dir(
            ns,
            KeyRange {
                prefix: b"alpha/".to_vec(),
            },
            ScanDirection::Backward,
            bcursor1,
            NonZeroU32::new(4).expect("nonzero"),
        )
        .await
        .expect("backward scan page 2");
    let (bentries2, bcursor2) = bpage2.into_parts();
    assert_eq!(
        bentries2,
        vec![(b"alpha/1".to_vec(), Bytes::from_static(b"hello-idb-1"))]
    );
    assert!(bcursor2.is_none());
    let before_prefix = store2
        .scan_range_dir(
            ns,
            KeyRange {
                prefix: b"alpha/".to_vec(),
            },
            ScanDirection::Backward,
            Some(PageCursor(b"a".to_vec())),
            NonZeroU32::new(4).expect("nonzero"),
        )
        .await
        .expect("backward before prefix");
    assert!(before_prefix.into_parts().0.is_empty());

    assert_eq!(
        store2
            .has_blob_chunks(&[chunk_id, BlobChunkId::from_bytes([0x99; 32])])
            .await
            .expect("has_blob_chunks"),
        BTreeSet::from([chunk_id])
    );
    assert_eq!(
        store2.list_blob_chunk_ids().await.expect("list ids"),
        vec![chunk_id]
    );
    assert_eq!(
        store2.list_blob_chunk_sizes().await.expect("list sizes"),
        vec![(chunk_id, chunk_bytes.len() as u64)]
    );
    assert!(store2.has_any_blob_chunks().await.expect("has_any"));
    let blob_page = store2
        .list_blob_chunks_page(None, NonZeroU32::new(4).expect("nonzero"))
        .await
        .expect("list_blob_chunks_page");
    assert_eq!(
        blob_page.into_parts(),
        (vec![(chunk_id, chunk_bytes.len() as u64)], None)
    );
    assert_eq!(
        store2.get_blob_chunk(chunk_id).await.expect("get blob"),
        Some(chunk_bytes)
    );
    store2
        .delete_blob_chunks(&[chunk_id])
        .await
        .expect("delete blob");
    assert_eq!(
        store2.get_blob_chunk(chunk_id).await.expect("deleted"),
        None
    );
    assert!(!store2.has_any_blob_chunks().await.expect("has_any empty"));
    drop(store2);
    destroy_namespace(&ns_name).await.expect("final cleanup");
}

#[wasm_bindgen_test]
async fn browser_idb_raw_store_delete_range_bounds_isolation_and_reopen() {
    let ns_name = unique_test_ns("driver-storage-delete-range-v1");
    destroy_namespace(&ns_name).await.expect("cleanup 2");
    let store1 = WasmIdbRawStore::open(&ns_name).await.expect("open 1");
    let ns_wal = KvNamespace::Kernel(1);
    let ns_cold = KvNamespace::Kernel(5);
    let k1 = 1u64.to_be_bytes().to_vec();
    let k2 = 2u64.to_be_bytes().to_vec();
    let k3 = 3u64.to_be_bytes().to_vec();
    let k4 = 4u64.to_be_bytes().to_vec();
    store1
        .commit_batch(vec![
            KvWriteOp::Put {
                ns: ns_wal,
                key: k1.clone(),
                value: Bytes::from_static(b"wal-1"),
            },
            KvWriteOp::Put {
                ns: ns_wal,
                key: k2.clone(),
                value: Bytes::from_static(b"wal-2"),
            },
            KvWriteOp::Put {
                ns: ns_wal,
                key: k3.clone(),
                value: Bytes::from_static(b"wal-3"),
            },
            KvWriteOp::Put {
                ns: ns_wal,
                key: k4.clone(),
                value: Bytes::from_static(b"wal-4"),
            },
            KvWriteOp::Put {
                ns: ns_cold,
                key: k2.clone(),
                value: Bytes::from_static(b"cold-2"),
            },
        ])
        .await
        .expect("seed");
    assert_eq!(
        store1
            .delete_range(ns_wal, k3.clone(), k2.clone())
            .await
            .expect("inverted"),
        0
    );
    assert_eq!(
        store1
            .delete_range(ns_wal, k1.clone(), k3.clone())
            .await
            .expect("range"),
        3
    );
    store1.flush_durable().await.expect("flush");
    drop(store1);

    let store2 = WasmIdbRawStore::open(&ns_name).await.expect("reopen");
    assert_eq!(store2.get(ns_wal, &k1).await.expect("g1"), None);
    assert_eq!(store2.get(ns_wal, &k2).await.expect("g2"), None);
    assert_eq!(store2.get(ns_wal, &k3).await.expect("g3"), None);
    assert_eq!(
        store2.get(ns_wal, &k4).await.expect("g4"),
        Some(Bytes::from_static(b"wal-4"))
    );
    assert_eq!(
        store2.get(ns_cold, &k2).await.expect("cold"),
        Some(Bytes::from_static(b"cold-2"))
    );
    drop(store2);
    destroy_namespace(&ns_name).await.expect("final cleanup");
}
