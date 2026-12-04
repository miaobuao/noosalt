import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import vm from "node:vm";
import { buildIsolatedWorkerPreludeJs } from "./workerSandbox.ts";
import { findSafeHeadInsertionOffset } from "./webSandbox.ts";
import { WebHostHttpProxy, parseSafeHttpRequest } from "./webHttpProxy.ts";
import {
  MAX_AUDIO_CAPTURE_DURATION_MS,
  MAX_AUDIO_CAPTURE_SAMPLES,
  WebAudioCaptureController,
} from "./webAudioCapture.ts";
import { describeCapability, isHighRiskCapability } from "../modals/permissionLabels.ts";
import { HostClientError } from "../transport/types.ts";

function createMockPortPair() {
  let leftHandler = null;
  let rightHandler = null;
  const left = {
    set onmessage(fn) {
      leftHandler = fn;
    },
    get onmessage() {
      return leftHandler;
    },
    start() {},
    postMessage(data) {
      if (rightHandler) rightHandler({ data });
    },
  };
  const right = {
    set onmessage(fn) {
      rightHandler = fn;
    },
    get onmessage() {
      return rightHandler;
    },
    start() {},
    postMessage(data) {
      if (leftHandler) leftHandler({ data });
    },
  };
  return { hostPort: left, workerPort: right };
}

test("worker prelude blocks Blob and URL.createObjectURL/revokeObjectURL, preserves SpaceKernelError, and delivers binary srv-events", async () => {
  const revokedUrls = [];
  let blobSeq = 0;
  const fakeUrlCtor = class FakeURL {};
  fakeUrlCtor.createObjectURL = () => `blob:mock-${++blobSeq}`;
  fakeUrlCtor.revokeObjectURL = (u) => {
    revokedUrls.push(u);
  };
  const fakeBlob = class FakeBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.opts = opts;
    }
  };

  const sandbox = {
    Blob: fakeBlob,
    URL: fakeUrlCtor,
    Worker: function MockWorker() {},
    SharedWorker: function MockSharedWorker() {},
    importScripts: function mockImportScripts() {},
    fetch: function mockFetch() {},
    TextDecoder,
    TextEncoder,
    Uint8Array,
    ArrayBuffer,
    Map,
    Set,
    Promise,
    Error,
    Object,
    Array,
    String,
    Number,
    Boolean,
    JSON,
    AbortController,
    atob,
    queueMicrotask,
    DataView,
    console,
    postMessage() {},
  };
  sandbox.self = sandbox;
  sandbox.globalThis = sandbox;

  const sdkRuntimeJs = readFileSync(
    new URL("../../../../crates/sys-apps/dist/sdk/spacekernel.js", import.meta.url),
    "utf8",
  );
  const ctx = vm.createContext(sandbox);
  vm.runInContext(buildIsolatedWorkerPreludeJs(sdkRuntimeJs), ctx);

  // Blob and URL object URL helpers must be blocked after prelude runs, and SDK loader must not leak.
  assert.equal(sandbox.Blob, undefined);
  assert.equal(sandbox.Worker, undefined);
  assert.equal(sandbox.URL.createObjectURL, undefined);
  assert.equal(sandbox.URL.revokeObjectURL, undefined);
  assert.equal(sandbox.SpaceKernelSdk, undefined);

  const { hostPort, workerPort } = createMockPortPair();
  const hostSeen = [];
  hostPort.onmessage = (ev) => {
    const msg = ev.data;
    hostSeen.push(msg);
    if (msg && msg.id !== undefined) {
      if (msg.method === "fs.stat") {
        hostPort.postMessage({
          id: msg.id,
          ok: false,
          errorCode: "PermissionDenied",
          errorMessage: "denied in test",
        });
      } else {
        hostPort.postMessage({ id: msg.id, ok: true, result: { ok: true } });
      }
    }
  };

  // Trigger worker-init with an entry that intentionally fails import() in vm (no module loader),
  // which still installs globalThis.spacekernel first!
  await sandbox.onmessage({
    data: {
      type: "spacekernel:worker-init",
      port: workerPort,
      meta: { pid: 5, appId: "com.worker.test", capabilities: [], mounts: [], env: {} },
      entryPath: "a.js",
      files: [
        { path: "a.js", base64: Buffer.from('import "./b.js";').toString("base64") },
        { path: "b.js", base64: Buffer.from('import "./a.js";').toString("base64") },
      ],
    },
  });

  // Circular ES module imports must fail cleanly with explicit cycle error and revoke created blob URLs.
  const initErr = hostSeen.find((m) => m && m.type === "spacekernel:worker-init-error");
  assert.ok(initErr, "expected worker-init-error for circular import");
  assert.match(initErr.message, /circular ES module import/i);

  // RPC rejection must produce an error with name === 'SpaceKernelError' and code === 'PermissionDenied'.
  await assert.rejects(
    () => sandbox.spacekernel.fs.stat("/denied"),
    (err) => err && err.name === "SpaceKernelError" && err.code === "PermissionDenied",
  );

  // Register a srv.serve handler and verify a binary srv-event delivers payload bytes instead of dropping.
  let receivedPayload = null;
  let receivedMethod = null;
  sandbox.spacekernel.srv.serve("com.worker.test.svc@1", {
    onCall(req) {
      receivedMethod = req.method;
      receivedPayload = req.bytes;
      return { handled: true };
    },
  });

  const binBytes = new Uint8Array([10, 20, 30, 40]);
  hostPort.postMessage({
    event: "srv-event",
    connectionId: "conn-bin-1",
    serviceId: "com.worker.test.svc@1",
    data: { kind: "srv.call", callId: "call-1", method: "ingest", paramsJson: "{}" },
    payload: binBytes,
  });

  // Allow microtask queue to flush async srv.serve invocation.
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(receivedMethod, "ingest");
  assert.ok(receivedPayload instanceof Uint8Array);
  assert.deepEqual(Array.from(receivedPayload), [10, 20, 30, 40]);
});

test("webSandbox findSafeHeadInsertionOffset skips well-formed HTML comments and fails closed on unclosed comments", () => {
  const withComment = "<!-- copyright banner --><!doctype html><html><head><title>x</title></head></html>";
  const offset = findSafeHeadInsertionOffset(withComment);
  assert.notEqual(offset, null);
  assert.equal(withComment.slice(0, offset).endsWith("<head>"), true);

  const commentedHead = "<!-- <head> fake --><html><head><title>real</title></head></html>";
  const realOffset = findSafeHeadInsertionOffset(commentedHead);
  assert.notEqual(realOffset, null);
  assert.equal(commentedHead.slice(realOffset).startsWith("<title>real</title>"), true);

  const unclosedComment = "<!-- unclosed comment <head><html><head></head></html>";
  assert.equal(findSafeHeadInsertionOffset(unclosedComment), null);
});

test("webHttpProxy rejects URLs with embedded credentials and delivers PermissionDenied on hot revocation", async () => {
  assert.throws(
    () => parseSafeHttpRequest({ url: "https://user:secret@example.com/api" }),
    (err) => err instanceof HostClientError && err.code === "InvalidInput",
  );
  assert.throws(
    () => parseSafeHttpRequest({ url: "https://user@example.com/api" }),
    (err) => err instanceof HostClientError && err.code === "InvalidInput",
  );

  const proxy = new WebHostHttpProxy();
  const prevWindow = globalThis.window;
  const prevFetch = globalThis.fetch;
  globalThis.window = { location: { origin: "https://app.example.test" } };
  globalThis.fetch = (_url, init) =>
    new Promise((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => {
        const err = new Error("Aborted");
        err.name = "AbortError";
        reject(err);
      });
    });

  try {
    const errors = [];
    proxy.startStream({
      pid: 77,
      streamId: "s-1",
      request: parseSafeHttpRequest({ url: "https://api.example.com/events" }),
      body: null,
      targetPolicy: async () => ({ allowed: true }),
      onMeta: () => {},
      onChunk: () => {},
      onDone: () => {},
      onError: (code, msg) => {
        errors.push({ code, msg });
      },
    });
    await new Promise((r) => setTimeout(r, 10));
    proxy.abortAllForPid(77);
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(errors.length, 1);
    assert.equal(errors[0].code, "PermissionDenied");
  } finally {
    globalThis.window = prevWindow;
    globalThis.fetch = prevFetch;
  }
});

test("webAudioCapture rejects cross-PID hijacking with Conflict and defines bounded capture limits", async () => {
  assert.ok(MAX_AUDIO_CAPTURE_DURATION_MS > 0 && MAX_AUDIO_CAPTURE_DURATION_MS <= 10 * 60 * 1000);
  assert.ok(MAX_AUDIO_CAPTURE_SAMPLES > 0 && MAX_AUDIO_CAPTURE_SAMPLES <= 48_000 * 60 * 10);

  const ctrl = new WebAudioCaptureController(
    () => {},
    () => true,
  );
  // Simulate PID 5 currently starting capture while PID 6 attempts to hijack it.
  let resolveMic = null;
  const prevNavigator = globalThis.navigator;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      mediaDevices: {
        getUserMedia: () =>
          new Promise((resolve) => {
            resolveMic = resolve;
          }),
      },
    },
  });

  try {
    const p1 = ctrl.start(5).catch(() => {});
    await assert.rejects(
      () => ctrl.start(6),
      (err) => err instanceof HostClientError && err.code === "Conflict",
    );
    ctrl.cancel(5);
    resolveMic?.({ getTracks: () => [{ stop() {} }] });
    await p1;
  } finally {
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: prevNavigator,
    });
  }
});

test("permissionLabels classifies critical system and wildcard capabilities as highRisk", () => {
  for (const cap of [
    "srv:connect:kernel.wm@1",
    "srv:connect:kernel.host.prefs.write@1",
    "srv:connect:kernel.portal.security.account@1",
    "srv:connect:kernel.portal.security.space@1",
    "srv:connect:*",
    "fs:mount:ro:/",
    "fs:mount:rw:/",
    "io:http:*",
    "io:shell",
  ]) {
    assert.equal(isHighRiskCapability(cap), true, `${cap} must be highRisk`);
    assert.equal(describeCapability(cap, "en").highRisk, true, `${cap} en description must be highRisk`);
    assert.equal(describeCapability(cap, "zh").highRisk, true, `${cap} zh description must be highRisk`);
  }
});
