'use strict';

// Dedicated Web Worker host for gui_bridge_bg.wasm.
// Runs all async FRB PDE calls off the UI main thread without SharedArrayBuffer
// or COOP/COEP headers. Responses return over transferred MessagePorts, and
// StreamSink events flow over same-origin BroadcastChannels.

const RUST_TO_DART_ACTION_PANIC = 3;

let bridge = null;
let ready = false;
const pendingCalls = [];

function resolveWasmBindgen() {
  if (typeof wasm_bindgen !== 'undefined') {
    return wasm_bindgen;
  }
  if (typeof self !== 'undefined' && typeof self.wasm_bindgen !== 'undefined') {
    return self.wasm_bindgen;
  }
  return null;
}

function reportCallFailure(port, err) {
  const message =
    err && typeof err === 'object' && 'stack' in err && err.stack
      ? String(err.stack)
      : String(err);
  if (port && typeof port.postMessage === 'function') {
    try {
      port.postMessage([RUST_TO_DART_ACTION_PANIC, message]);
    } catch (_) {
      // Ignore postMessage errors if the port is already closed.
    }
  }
}

function dispatchCall(msg) {
  const { funcId, port, ptr, rustVecLen, dataLen } = msg;
  try {
    bridge.frb_pde_ffi_dispatcher_primary(
      funcId,
      port,
      ptr,
      rustVecLen,
      dataLen,
    );
  } catch (err) {
    reportCallFailure(port, err);
  }
}

self.onmessage = function onWorkerMessage(event) {
  const msg = event && event.data;
  if (!msg || typeof msg !== 'object') {
    return;
  }
  if (msg.type === 'call') {
    if (!ready) {
      pendingCalls.push(msg);
      return;
    }
    dispatchCall(msg);
  }
};

async function initWorker() {
  try {
    const baseHref =
      self.location && typeof self.location.href === 'string'
        ? self.location.href
        : '';
    const jsUrl = new URL('./pkg/gui_bridge.js', baseHref).href;
    const wasmUrl = new URL('./pkg/gui_bridge_bg.wasm', baseHref).href;

    importScripts(jsUrl);

    const wasmBindgen = resolveWasmBindgen();
    if (typeof wasmBindgen !== 'function') {
      throw new Error(
        'wasm_bindgen global was not defined after loading ' + jsUrl,
      );
    }

    await wasmBindgen({ module_or_path: wasmUrl });

    if (typeof wasmBindgen.frb_get_rust_content_hash !== 'function') {
      throw new Error('wasm_bindgen.frb_get_rust_content_hash is missing');
    }
    if (typeof wasmBindgen.frb_pde_ffi_dispatcher_primary !== 'function') {
      throw new Error('wasm_bindgen.frb_pde_ffi_dispatcher_primary is missing');
    }

    bridge = wasmBindgen;
    ready = true;
    const contentHash = bridge.frb_get_rust_content_hash();
    self.postMessage({ type: 'ready', contentHash });

    while (pendingCalls.length > 0) {
      dispatchCall(pendingCalls.shift());
    }
  } catch (err) {
    const message =
      err && typeof err === 'object' && 'message' in err && err.message
        ? String(err.message)
        : String(err);
    while (pendingCalls.length > 0) {
      const queued = pendingCalls.shift();
      reportCallFailure(queued.port, err);
    }
    self.postMessage({ type: 'init-error', message });
  }
}

void initWorker();
