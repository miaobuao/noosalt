'use strict';

// Dedicated Web Worker hosting host_wasm_bg.wasm off the UI main thread.
// Lives at the web root so relative lazy fetches to `/sys-apps/...` resolve cleanly.

let bridge = null;
let ready = false;
const pendingQueue = [];
const activeSubs = new Map();

function resolveWasmBindgen() {
  if (typeof wasm_bindgen !== 'undefined') return wasm_bindgen;
  if (typeof self !== 'undefined' && typeof self.wasm_bindgen !== 'undefined') {
    return self.wasm_bindgen;
  }
  return null;
}

function formatError(err) {
  if (err && typeof err === 'object' && 'message' in err && err.message) {
    return String(err.message);
  }
  return String(err);
}

async function handleInvoke(msg) {
  const { id, command, paramsJson, binary } = msg;
  try {
    const inputBytes =
      binary instanceof Uint8Array
        ? binary
        : binary instanceof ArrayBuffer
          ? new Uint8Array(binary)
          : undefined;
    const pair = await bridge.host_invoke(command, paramsJson || '{}', inputBytes);
    const headerJson = typeof pair[0] === 'string' ? pair[0] : '{"ok":false,"code":"Internal","message":"invalid bridge response"}';
    const rawBin = pair[1];
    if (rawBin instanceof Uint8Array) {
      const owned = rawBin.byteOffset === 0 && rawBin.byteLength === rawBin.buffer.byteLength
        ? rawBin
        : rawBin.slice();
      self.postMessage(
        { type: 'response', id, headerJson, binary: owned },
        [owned.buffer],
      );
    } else {
      self.postMessage({ type: 'response', id, headerJson, binary: null });
    }
  } catch (err) {
    self.postMessage({
      type: 'response',
      id,
      headerJson: JSON.stringify({
        ok: false,
        code: 'Internal',
        message: formatError(err),
      }),
      binary: null,
    });
  }
}

function handleSubscribe(msg) {
  const { subId, nodeId, cursor } = msg;
  const subState = { active: true, backendSubId: null };
  activeSubs.set(subId, subState);
  try {
    const resJson = bridge.host_subscribe_events(nodeId, cursor, function onBatch(batchJson, binaries) {
      if (!subState.active || !activeSubs.has(subId)) {
        return false;
      }
      try {
        if (Array.isArray(binaries) && binaries.length > 0) {
          const transfers = [];
          const owned = binaries.map((b) => {
            if (b instanceof Uint8Array) {
              const arr =
                b.byteOffset === 0 && b.byteLength === b.buffer.byteLength
                  ? b
                  : b.slice();
              transfers.push(arr.buffer);
              return arr;
            }
            return null;
          });
          self.postMessage({ type: 'event', subId, batchJson, binaries: owned }, transfers);
        } else {
          self.postMessage({ type: 'event', subId, batchJson });
        }
        return true;
      } catch {
        subState.active = false;
        activeSubs.delete(subId);
        return false;
      }
    });
    let ackOk = true;
    try {
      const parsed = JSON.parse(resJson);
      if (parsed && parsed.ok === false) {
        ackOk = false;
      } else if (parsed && (typeof parsed.subId === 'string' || typeof parsed.subId === 'number')) {
        subState.backendSubId = parsed.subId;
      }
    } catch {
      ackOk = false;
    }
    if (!ackOk) {
      subState.active = false;
      activeSubs.delete(subId);
    }
    self.postMessage({ type: 'subscribe-ack', subId, resultJson: resJson });
  } catch (err) {
    subState.active = false;
    activeSubs.delete(subId);
    self.postMessage({
      type: 'subscribe-ack',
      subId,
      resultJson: JSON.stringify({
        ok: false,
        code: 'Internal',
        message: formatError(err),
      }),
    });
  }
}

function handleUnsubscribe(subId) {
  const subState = activeSubs.get(subId);
  if (subState) {
    subState.active = false;
    activeSubs.delete(subId);
    if (bridge && typeof bridge.host_unsubscribe_events === 'function') {
      try {
        bridge.host_unsubscribe_events(subState.backendSubId !== null ? subState.backendSubId : subId);
      } catch {
        // Best-effort backend unsubscribe cleanup.
      }
    }
  }
}

function dispatchMessage(msg) {
  if (msg.type === 'invoke') {
    void handleInvoke(msg);
  } else if (msg.type === 'subscribe') {
    handleSubscribe(msg);
  } else if (msg.type === 'unsubscribe') {
    handleUnsubscribe(msg.subId);
  }
}

async function initWorker(jsUrl, wasmUrl) {
  try {
    const baseHref =
      self.location && typeof self.location.href === 'string'
        ? self.location.href
        : '';
    const resolvedJs = new URL(jsUrl || './pkg/host_wasm.js', baseHref).href;
    const resolvedWasm = new URL(wasmUrl || './pkg/host_wasm_bg.wasm', baseHref).href;

    importScripts(resolvedJs);

    const wasmBindgen = resolveWasmBindgen();
    if (typeof wasmBindgen !== 'function') {
      throw new Error('wasm_bindgen global missing after loading ' + resolvedJs);
    }

    await wasmBindgen({ module_or_path: resolvedWasm });

    if (typeof wasmBindgen.host_init !== 'function' || typeof wasmBindgen.host_invoke !== 'function') {
      throw new Error('host_wasm exports missing (host_init / host_invoke)');
    }

    bridge = wasmBindgen;
    const metaJson = bridge.host_init();
    ready = true;
    self.postMessage({ type: 'ready', metaJson });

    while (pendingQueue.length > 0) {
      dispatchMessage(pendingQueue.shift());
    }
  } catch (err) {
    const message = formatError(err);
    while (pendingQueue.length > 0) {
      const queued = pendingQueue.shift();
      if (queued.type === 'invoke') {
        self.postMessage({
          type: 'response',
          id: queued.id,
          headerJson: JSON.stringify({ ok: false, code: 'Internal', message }),
          binary: null,
        });
      } else if (queued.type === 'subscribe') {
        self.postMessage({
          type: 'subscribe-ack',
          subId: queued.subId,
          resultJson: JSON.stringify({ ok: false, code: 'Internal', message }),
        });
      }
    }
    self.postMessage({ type: 'init-error', message });
  }
}

let initStarted = false;

self.onmessage = function onWorkerMessage(event) {
  const msg = event && event.data;
  if (!msg || typeof msg !== 'object') return;
  if (msg.type === 'init') {
    if (initStarted) return;
    initStarted = true;
    void initWorker(msg.jsUrl, msg.wasmUrl);
    return;
  }
  if (!ready) {
    pendingQueue.push(msg);
    return;
  }
  dispatchMessage(msg);
};
