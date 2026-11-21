import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_SCRIPT_PATH = path.resolve(__dirname, '../web/gui_bridge_worker.js');
const WORKER_SOURCE = fs.readFileSync(WORKER_SCRIPT_PATH, 'utf8');

function createWorkerHarness({
  href = 'https://app.noosalt.test/sub/gui_bridge_worker.js',
  importScriptsImpl,
}) {
  const posted = [];
  const importedUrls = [];

  const sandbox = {
    URL,
    Uint8Array,
    ArrayBuffer,
    Error,
    Promise,
    console,
    location: { href },
    postMessage(msg) {
      posted.push(structuredClone(msg));
    },
    importScripts(...urls) {
      importedUrls.push(...urls);
      if (importScriptsImpl) {
        importScriptsImpl(context, urls);
      }
    },
  };
  sandbox.self = sandbox;

  const context = vm.createContext(sandbox);
  vm.runInContext(WORKER_SOURCE, context, { filename: WORKER_SCRIPT_PATH });

  return {
    context,
    sandbox,
    posted,
    importedUrls,
    sendToWorker(data) {
      assert.equal(typeof sandbox.onmessage, 'function');
      sandbox.onmessage({ data });
    },
  };
}

async function flushMicrotasks() {
  await new Promise((resolve) => setImmediate(resolve));
}

test('ready handshake resolves URLs, supports lexical let wasm_bindgen, and forwards calls', async () => {
  let initArg = null;
  let resolveInit;
  const initPromise = new Promise((resolve) => {
    resolveInit = resolve;
  });
  const dispatched = [];

  const harness = createWorkerHarness({
    importScriptsImpl(context) {
      context.__testInit = (arg) => {
        initArg = arg;
        return initPromise;
      };
      context.__testDispatched = dispatched;
      // Mirror real wasm-bindgen --target no-modules output: top-level `let wasm_bindgen`
      vm.runInContext(
        `
        let wasm_bindgen = Object.assign(
          (arg) => __testInit(arg),
          {
            frb_get_rust_content_hash() { return 424242; },
            frb_pde_ffi_dispatcher_primary(funcId, port, ptr, rustVecLen, dataLen) {
              __testDispatched.push({ funcId, port, ptr, rustVecLen, dataLen });
            },
          },
        );
        `,
        context,
      );
    },
  });

  assert.deepEqual(harness.importedUrls, [
    'https://app.noosalt.test/sub/pkg/gui_bridge.js',
  ]);
  assert.deepEqual(structuredClone(initArg), {
    module_or_path: 'https://app.noosalt.test/sub/pkg/gui_bridge_bg.wasm',
  });
  assert.equal(harness.posted.length, 0);

  // Queue a call while wasm initialization is still pending.
  const queuedPort = { postMessage() {} };
  const queuedPtr = new Uint8Array([1, 2, 3]);
  harness.sendToWorker({
    type: 'call',
    funcId: 7,
    port: queuedPort,
    ptr: queuedPtr,
    rustVecLen: 8,
    dataLen: 3,
  });
  assert.equal(dispatched.length, 0);

  resolveInit();
  await flushMicrotasks();

  assert.deepEqual(harness.posted, [{ type: 'ready', contentHash: 424242 }]);
  assert.equal(dispatched.length, 1);
  assert.equal(dispatched[0].funcId, 7);
  assert.equal(dispatched[0].port, queuedPort);
  assert.equal(dispatched[0].ptr, queuedPtr);
  assert.equal(dispatched[0].rustVecLen, 8);
  assert.equal(dispatched[0].dataLen, 3);

  // Subsequent call dispatches immediately.
  const livePort = { postMessage() {} };
  const livePtr = new Uint8Array([9, 8]);
  harness.sendToWorker({
    type: 'call',
    funcId: 12,
    port: livePort,
    ptr: livePtr,
    rustVecLen: 16,
    dataLen: 2,
  });

  assert.equal(dispatched.length, 2);
  assert.equal(dispatched[1].funcId, 12);
  assert.equal(dispatched[1].port, livePort);
  assert.equal(dispatched[1].ptr, livePtr);
  assert.equal(dispatched[1].rustVecLen, 16);
  assert.equal(dispatched[1].dataLen, 2);
});

test('synchronous dispatcher throw reports FRB panic action back to MessagePort', async () => {
  const harness = createWorkerHarness({
    importScriptsImpl(context) {
      const fn = async () => {};
      fn.frb_get_rust_content_hash = () => 99;
      fn.frb_pde_ffi_dispatcher_primary = () => {
        throw new Error('wasm unreachable trap');
      };
      context.wasm_bindgen = fn;
    },
  });

  await flushMicrotasks();
  assert.deepEqual(harness.posted, [{ type: 'ready', contentHash: 99 }]);

  const portMessages = [];
  const port = {
    postMessage(payload) {
      portMessages.push(payload);
    },
  };

  harness.sendToWorker({
    type: 'call',
    funcId: 55,
    port,
    ptr: new Uint8Array(0),
    rustVecLen: 0,
    dataLen: 0,
  });

  assert.equal(portMessages.length, 1);
  assert.equal(portMessages[0][0], 3);
  assert.match(portMessages[0][1], /wasm unreachable trap/);
});

test('initialization failure posts init-error and fails any queued calls', async () => {
  let rejectInit;
  const initPromise = new Promise((_, reject) => {
    rejectInit = reject;
  });

  const harness = createWorkerHarness({
    importScriptsImpl(context) {
      const fn = () => initPromise;
      fn.frb_get_rust_content_hash = () => 1;
      fn.frb_pde_ffi_dispatcher_primary = () => {};
      context.wasm_bindgen = fn;
    },
  });

  const portMessages = [];
  harness.sendToWorker({
    type: 'call',
    funcId: 3,
    port: {
      postMessage(payload) {
        portMessages.push(payload);
      },
    },
    ptr: new Uint8Array([1]),
    rustVecLen: 1,
    dataLen: 1,
  });

  rejectInit(new Error('wasm fetch 404'));
  await flushMicrotasks();

  assert.deepEqual(harness.posted, [
    { type: 'init-error', message: 'wasm fetch 404' },
  ]);
  assert.equal(portMessages.length, 1);
  assert.equal(portMessages[0][0], 3);
  assert.match(portMessages[0][1], /wasm fetch 404/);
});
