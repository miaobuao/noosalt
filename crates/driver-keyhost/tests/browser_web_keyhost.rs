#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker};

use driver_keyhost::WebSubtleKeyPort;
use js_sys::{Function, Object, Promise, Reflect};
use node_substrate::hal::{HalError, KeyPort};
use wasm_bindgen::closure::Closure;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::{wasm_bindgen_test, wasm_bindgen_test_configure};
use web_sys::{Event, IdbDatabase, IdbFactory};

wasm_bindgen_test_configure!(run_in_browser);

const DB_PREFIX: &str = "spacekernel-keyhost:";
const LOCK_PREFIX: &str = "spacekernel-keyhost-lock:";

fn unique_test_ns(prefix: &str) -> String {
    format!(
        "{prefix}-{:x}-{:x}",
        js_sys::Date::now().to_bits(),
        js_sys::Math::random().to_bits()
    )
}

#[wasm_bindgen_test]
async fn browser_web_subtle_key_port_roundtrip_and_wipe() {
    let ns = unique_test_ns("driver-keyhost-browser-v1");
    let port = WebSubtleKeyPort::new(&ns).expect("port");
    port.wipe_master_key().await.expect("clean");
    let k1 = port.load_or_create_master_key().await.expect("create");
    let k2 = port.load_or_create_master_key().await.expect("reload");
    assert_eq!(*k1, *k2);
    port.wipe_master_key().await.expect("wipe");
    let k3 = port.load_or_create_master_key().await.expect("recreate");
    assert_ne!(*k1, *k3);
    port.wipe_master_key().await.expect("final wipe");
}

#[wasm_bindgen_test]
async fn browser_web_subtle_key_port_maps_future_idb_version_to_version_too_new() {
    let ns = unique_test_ns("driver-keyhost-version-future");
    let full_name = format!("{DB_PREFIX}{ns}");
    let global = js_sys::global();
    let factory = Reflect::get(&global, &JsValue::from_str("indexedDB"))
        .expect("indexedDB")
        .dyn_into::<IdbFactory>()
        .expect("IdbFactory");

    let req = factory.open_with_u32(&full_name, 2).expect("open v2");
    let mut on_ok_slot = None;
    let mut on_err_slot = None;
    let promise = Promise::new(&mut |resolve, reject| {
        let req_ok = req.clone();
        let on_ok = Closure::once(move |_e: Event| {
            let db = req_ok.result().expect("v2 result");
            let _ = resolve.call1(&JsValue::UNDEFINED, &db);
        });
        let on_err = Closure::once(move |e: Event| {
            let _ = reject.call1(&JsValue::UNDEFINED, &e);
        });
        req.set_onsuccess(Some(on_ok.as_ref().unchecked_ref()));
        req.set_onerror(Some(on_err.as_ref().unchecked_ref()));
        on_ok_slot = Some(on_ok);
        on_err_slot = Some(on_err);
    });
    let db = JsFuture::from(promise)
        .await
        .expect("v2 db open")
        .dyn_into::<IdbDatabase>()
        .expect("IdbDatabase");
    req.set_onsuccess(None);
    req.set_onerror(None);
    drop((on_ok_slot, on_err_slot));
    db.close();

    let port = WebSubtleKeyPort::new(&ns).expect("port");
    let err = port
        .load_or_create_master_key()
        .await
        .expect_err("v2 keyhost db must fail closed as VersionTooNew");
    assert!(
        matches!(err, HalError::VersionTooNew { .. }),
        "expected VersionTooNew, got {err:?}"
    );
    let _ = factory.delete_database(&full_name);
}

#[wasm_bindgen_test]
async fn browser_web_subtle_key_port_cancelled_web_lock_waiter_does_not_trap() {
    let ns = unique_test_ns("driver-keyhost-cancel-lock");
    let lock_name = format!("{LOCK_PREFIX}{ns}");
    let global = js_sys::global();
    let navigator = Reflect::get(&global, &JsValue::from_str("navigator")).expect("navigator");
    let locks = Reflect::get(&navigator, &JsValue::from_str("locks")).expect("navigator.locks");
    let request_fn = Reflect::get(&locks, &JsValue::from_str("request"))
        .expect("locks.request")
        .dyn_into::<Function>()
        .expect("callable");

    let release_holder: Rc<RefCell<Option<Function>>> = Rc::new(RefCell::new(None));
    let acquired_holder: Rc<RefCell<Option<Function>>> = Rc::new(RefCell::new(None));
    let acquired_promise = Promise::new(&mut |resolve, _reject| {
        *acquired_holder.borrow_mut() = Some(resolve);
    });

    let rel_clone = Rc::clone(&release_holder);
    let acq_clone = Rc::clone(&acquired_holder);
    let hold_cb = Closure::once(move |_lock: JsValue| -> Promise {
        Promise::new(&mut |resolve: Function, _reject: Function| {
            *rel_clone.borrow_mut() = Some(resolve);
            if let Some(acq) = acq_clone.borrow_mut().take() {
                let _ = acq.call0(&JsValue::UNDEFINED);
            }
        })
    });
    let opts = Object::new();
    Reflect::set(
        &opts,
        &JsValue::from_str("mode"),
        &JsValue::from_str("exclusive"),
    )
    .expect("mode");
    let hold_promise = request_fn
        .call3(
            &locks,
            &JsValue::from_str(&lock_name),
            &opts,
            hold_cb.as_ref().unchecked_ref(),
        )
        .expect("hold lock")
        .dyn_into::<Promise>()
        .expect("promise");
    JsFuture::from(acquired_promise)
        .await
        .expect("lock acquired");

    // Start a keyhost call while the Web Lock is held, poll it once so it queues on
    // `navigator.locks.request`, then drop/cancel the future BEFORE releasing the lock!
    let port = WebSubtleKeyPort::new(&ns).expect("port");
    {
        let mut fut = port.load_or_create_master_key();
        let mut cx = Context::from_waker(Waker::noop());
        let poll = Pin::new(&mut fut).poll(&mut cx);
        assert!(
            matches!(poll, Poll::Pending),
            "keyhost call must wait while exclusive Web Lock is held"
        );
        // Drop `fut` here while JS still holds the queued lock callback.
    }

    // Release the held Web Lock: the queued (cancelled) callback now fires in JS and MUST NOT
    // trap with "closure invoked recursively or after being dropped".
    if let Some(release) = release_holder.borrow_mut().take() {
        let _ = release.call0(&JsValue::UNDEFINED);
    }
    let _ = JsFuture::from(hold_promise).await;
    drop(hold_cb);

    // Yield microtasks and prove subsequent keyhost operations succeed cleanly.
    let _ = JsFuture::from(Promise::resolve(&JsValue::UNDEFINED)).await;
    let key = port
        .load_or_create_master_key()
        .await
        .expect("load_or_create after cancelled waiter");
    assert_ne!(*key, [0u8; 32]);
    port.wipe_master_key().await.expect("cleanup wipe");
}
