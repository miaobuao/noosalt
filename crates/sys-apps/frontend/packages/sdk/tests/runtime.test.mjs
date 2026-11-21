import assert from "node:assert/strict";
import { test } from "node:test";
import { installNoosaltRuntime } from "../src/runtime.ts";
import { collectTransferables } from "../src/transferables.ts";

function createMockRuntimeHarness() {
  const parentWindow = { tag: "parent" };
  const otherWindow = { tag: "other" };
  const listeners = new Map();

  const win = {
    parent: parentWindow,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatch(type, event) {
      for (const fn of Array.from(listeners.get(type) || [])) {
        fn(event);
      }
    },
    listenerCount(type) {
      return listeners.get(type)?.size || 0;
    },
  };

  const styles = new Map();
  const root = {
    dataset: {},
    lang: "",
    appendChild(el) {
      if (el.id) styles.set(el.id, el);
    },
  };
  const doc = {
    documentElement: root,
    head: {
      appendChild(el) {
        if (el.id) styles.set(el.id, el);
      },
    },
    getElementById(id) {
      return styles.get(id) || null;
    },
    createElement(tag) {
      return { tagName: tag.toUpperCase(), id: "", textContent: "" };
    },
  };

  const globalTarget = {};
  const registeredMessageListeners = [];
  const origAdd = win.addEventListener.bind(win);
  win.addEventListener = (type, fn) => {
    if (type === "message") registeredMessageListeners.push(fn);
    origAdd(type, fn);
  };
  const api = installNoosaltRuntime({ globalTarget, win, doc });
  return { api, win, parentWindow, otherWindow, doc, registeredMessageListeners };
}

function createMockPort(label = "port") {
  const sent = [];
  let started = false;
  const port = {
    label,
    onmessage: null,
    start() {
      started = true;
    },
    postMessage(payload, transferables) {
      // Simulate real MessagePort structured clone check: AbortSignal throws DataCloneError.
      structuredClone(payload);
      sent.push({ payload, transferables });
    },
    respond(msg) {
      if (typeof port.onmessage === "function") {
        port.onmessage({ data: msg });
      }
    },
    get sent() {
      return sent;
    },
    get started() {
      return started;
    },
  };
  return port;
}

test("rejects init messages whose ev.source !== window.parent", async () => {
  const { api, win, parentWindow, otherWindow } = createMockRuntimeHarness();
  let resolved = false;
  const readyP = api.ready().then(() => {
    resolved = true;
  });

  const spoofPort = createMockPort("spoof");
  win.dispatch("message", {
    source: otherWindow,
    data: { type: "noosalt:init", meta: { appId: "evil.app" } },
    ports: [spoofPort],
  });
  win.dispatch("message", {
    source: null,
    data: { type: "noosalt:desktop-init", meta: { appId: "evil.desktop" } },
    ports: [spoofPort],
  });

  await Promise.resolve();
  assert.equal(resolved, false, "ready() must not resolve for non-parent source");
  assert.equal(spoofPort.started, false, "spoofed port must never be attached");
  assert.equal(win.listenerCount("message"), 1, "listener must stay active until valid parent init");

  const legitPort = createMockPort("legit");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.files" } },
    ports: [legitPort],
  });
  await readyP;
  assert.equal(resolved, true);
  assert.equal(legitPort.started, true);
  assert.equal(api.info().appId, "com.noosalt.files");
  assert.equal(win.listenerCount("message"), 0, "message listener must be removed after attach");
});

test("enforces one-shot hostPort guard against duplicate init messages", async () => {
  const { api, win, parentWindow, registeredMessageListeners } =
    createMockRuntimeHarness();
  assert.equal(registeredMessageListeners.length, 1);

  const firstPort = createMockPort("first");
  const secondPort = createMockPort("second");

  win.dispatch("message", {
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.first" } },
    ports: [firstPort],
  });
  await api.ready();
  assert.equal(win.listenerCount("message"), 0);

  // Even if the original listener is invoked directly again, one-shot guard blocks hijack.
  registeredMessageListeners[0]({
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.hijack" } },
    ports: [secondPort],
  });
  assert.equal(secondPort.started, false);
  assert.equal(api.info().appId, "com.noosalt.first");

  const callP = api.vfs.stat("/space/a.txt");
  await Promise.resolve();
  assert.equal(firstPort.sent.length, 1);
  assert.equal(secondPort.sent.length, 0);
  firstPort.respond({
    id: firstPort.sent[0].payload.id,
    ok: true,
    result: { path: "/space/a.txt" },
  });
  await callP;
});

test("strips AbortSignal from RPC params in saveAs, requestMount, spawn, and createInvite", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("main");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.test" } },
    ports: [port],
  });
  await api.ready();

  // 1. sys.saveAs
  const saveAc = new AbortController();
  const saveP = api.sys.saveAs("note.txt", "hello", {
    extraFlag: true,
    signal: saveAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 1);
  assert.equal("signal" in port.sent[0].payload.params, false);
  assert.equal(port.sent[0].payload.params.extraFlag, true);
  saveAc.abort();
  await assert.rejects(saveP, (err) => err.name === "NoosaltError" && err.code === "Cancelled");

  // 2. sys.requestMount (object form)
  const mountAc = new AbortController();
  const mountP = api.sys.requestMount({
    mountPoint: "/space/shared",
    spaceSubpath: "/",
    writable: true,
    signal: mountAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 2);
  assert.equal("signal" in port.sent[1].payload.params, false);
  assert.equal(port.sent[1].payload.params.mountPoint, "/space/shared");
  mountAc.abort();
  await assert.rejects(mountP, (err) => err.name === "NoosaltError" && err.code === "Cancelled");

  // 3. proc.spawn
  const spawnAc = new AbortController();
  const spawnP = api.proc.spawn("com.noosalt.files", {
    focus: true,
    signal: spawnAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 3);
  assert.equal("signal" in port.sent[2].payload.params, false);
  assert.equal(port.sent[2].payload.params.appId, "com.noosalt.files");
  assert.equal(port.sent[2].payload.params.focus, true);
  spawnAc.abort();
  await assert.rejects(spawnP, (err) => err.name === "NoosaltError" && err.code === "Cancelled");

  // 4. members.createInvite
  const inviteAc = new AbortController();
  const inviteP = api.members.createInvite({
    role: "Editor",
    maxUses: 1,
    signal: inviteAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 4);
  assert.equal("signal" in port.sent[3].payload.params, false);
  assert.equal(port.sent[3].payload.params.role, "Editor");
  assert.equal(port.sent[3].payload.params.maxUses, 1);
  inviteAc.abort();
  await assert.rejects(inviteP, (err) => err.name === "NoosaltError" && err.code === "Cancelled");
});

test("collects deduplicated transferable ArrayBuffers for full views and skips sub-slices", async () => {
  const full = new Uint8Array([1, 2, 3, 4]);
  const big = new Uint8Array(16);
  const slice = big.subarray(4, 8);

  const transfers = collectTransferables({
    a: full,
    b: full, // duplicate reference to same backing buffer
    c: slice, // partial view must NOT be transferred
  });
  assert.equal(transfers.length, 1);
  assert.equal(transfers[0], full.buffer);

  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("binary");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.files" } },
    ports: [port],
  });
  await api.ready();

  const bytes = new Uint8Array([10, 20, 30]);
  const writeP = api.vfs.writeBytes("/space/bin.dat", bytes);
  await Promise.resolve();
  assert.equal(port.sent.length, 1);
  assert.deepEqual(port.sent[0].transferables, [bytes.buffer]);
  port.respond({ id: port.sent[0].payload.id, ok: true, result: undefined });
  await writeP;

  const partial = new Uint8Array(10).subarray(2, 5);
  const partialP = api.vfs.writeBytes("/space/slice.dat", partial);
  await Promise.resolve();
  assert.equal(port.sent.length, 2);
  assert.equal(port.sent[1].transferables, undefined);
  port.respond({ id: port.sent[1].payload.id, ok: true, result: undefined });
  await partialP;
});
