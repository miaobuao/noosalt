import assert from "node:assert/strict";
import { test } from "node:test";
import {
  SPACEKERNEL_FRAME_MIME,
  decodeBinaryRpcFrame,
  encodeBinaryRpcFrame,
  extractRequestBinaryParam,
  installSpaceKernelRuntime,
} from "../src/runtime.ts";
import { setHostBackdropViaService } from "../src/hostAssets.ts";
import {
  CONTRACT_NOTIFICATIONS_HINT,
  sendNotificationHint,
} from "../src/notifications.ts";
import { formatMemberDisplayParts } from "../src/memberDisplay.ts";
import { collectTransferables } from "../src/transferables.ts";
import {
  AVATAR_MAX_BYTES,
  createAvatarLoader,
  memberAvatarPath,
} from "../src/avatarLoader.ts";

function createMockRuntimeHarness(extraOpts = {}) {
  const parentWindow = {
    tag: "parent",
    postMessageCalls: [],
    postMessage(data, targetOrigin, transferables) {
      this.postMessageCalls.push({ data, targetOrigin, transferables });
    },
  };
  const topWindow = {
    tag: "top",
    postMessageCalls: [],
    postMessage(data, targetOrigin, transferables) {
      this.postMessageCalls.push({ data, targetOrigin, transferables });
    },
  };
  const otherWindow = { tag: "other" };
  const listeners = new Map();
  const replaceStateCalls = [];

  const win = {
    parent: parentWindow,
    top: topWindow,
    history: {
      replaceState(state, title, url) {
        replaceStateCalls.push({ state, title, url });
      },
    },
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
  const api = installSpaceKernelRuntime({
    globalTarget,
    win,
    doc,
    ...extraOpts,
  });
  return {
    api,
    win,
    parentWindow,
    topWindow,
    otherWindow,
    doc,
    registeredMessageListeners,
    replaceStateCalls,
  };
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
    data: { type: "spacekernel:init", meta: { appId: "evil.app" } },
    ports: [spoofPort],
  });
  win.dispatch("message", {
    source: null,
    data: { type: "spacekernel:desktop-init", meta: { appId: "evil.desktop" } },
    ports: [spoofPort],
  });

  await Promise.resolve();
  assert.equal(resolved, false, "ready() must not resolve for non-parent source");
  assert.equal(spoofPort.started, false, "spoofed port must never be attached");
  assert.equal(win.listenerCount("message"), 1, "listener must stay active until valid parent init");

  const legitPort = createMockPort("legit");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.files" } },
    ports: [legitPort],
  });
  await readyP;
  assert.equal(resolved, true);
  assert.equal(legitPort.started, true);
  assert.equal(api.info().appId, "sys.files");
  assert.equal(win.listenerCount("message"), 0, "message listener must be removed after attach");
  assert.equal("proxy" in api.proc, false, "proc.proxy must be deleted");
});

test("enforces one-shot hostPort guard against duplicate init messages", async () => {
  const { api, win, parentWindow, registeredMessageListeners } =
    createMockRuntimeHarness();
  assert.equal(registeredMessageListeners.length, 1);

  const firstPort = createMockPort("first");
  const secondPort = createMockPort("second");

  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.first" } },
    ports: [firstPort],
  });
  await api.ready();
  assert.equal(win.listenerCount("message"), 0);

  registeredMessageListeners[0]({
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.hijack" } },
    ports: [secondPort],
  });
  assert.equal(secondPort.started, false);
  assert.equal(api.info().appId, "sys.first");

  const callP = api.fs.stat("/space/a.txt");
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

test("strips AbortSignal from RPC params in portal.pick (save/open) and createInvite", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("main");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.test" } },
    ports: [port],
  });
  await api.ready();

  // 1. portal.pick (intent: "save", strips AbortSignal and cancels cleanly with port cancel message)
  const saveAc = new AbortController();
  const saveP = api.portal.pick({
    intent: "save",
    kind: "file",
    suggestedName: "note.txt",
    signal: saveAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 1);
  assert.equal("signal" in port.sent[0].payload.params, false);
  assert.equal(port.sent[0].payload.method, "portal.pick");
  assert.equal(port.sent[0].payload.params.intent, "save");
  assert.equal(port.sent[0].payload.params.suggestedName, "note.txt");
  const saveId = port.sent[0].payload.id;
  saveAc.abort();
  await assert.rejects(saveP, (err) => err.name === "SpaceKernelError" && err.code === "Cancelled");
  assert.equal(port.sent.length, 2);
  assert.deepEqual(port.sent[1].payload, { type: "cancel", id: saveId });

  // 2. portal.pick (directory, strips AbortSignal and cancels cleanly)
  const pickAc = new AbortController();
  const pickP = api.portal.pick({
    kind: "directory",
    writable: true,
    persistent: true,
    signal: pickAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 3);
  assert.equal("signal" in port.sent[2].payload.params, false);
  assert.equal(port.sent[2].payload.method, "portal.pick");
  assert.equal(port.sent[2].payload.params.kind, "directory");
  const pickId = port.sent[2].payload.id;
  pickAc.abort();
  await assert.rejects(pickP, (err) => err.name === "SpaceKernelError" && err.code === "Cancelled");
  assert.equal(port.sent.length, 4);
  assert.deepEqual(port.sent[3].payload, { type: "cancel", id: pickId });

  // 3. members.createInvite
  const inviteAc = new AbortController();
  const inviteP = api.members.createInvite({
    role: "Editor",
    audience: { kind: "open", maxUses: 1 },
    signal: inviteAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 5);
  assert.equal("signal" in port.sent[4].payload.params, false);
  assert.equal(port.sent[4].payload.params.role, "Editor");
  assert.deepEqual(port.sent[4].payload.params.audience, { kind: "open", maxUses: 1 });
  const inviteId = port.sent[4].payload.id;
  inviteAc.abort();
  await assert.rejects(inviteP, (err) => err.name === "SpaceKernelError" && err.code === "Cancelled");
  assert.equal(port.sent.length, 6);
  assert.deepEqual(port.sent[5].payload, { type: "cancel", id: inviteId });
});

test("collects deduplicated transferable ArrayBuffers for full views and skips sub-slices", async () => {
  const full = new Uint8Array([1, 2, 3, 4]);
  const big = new Uint8Array(16);
  const slice = big.subarray(4, 8);

  const transfers = collectTransferables({
    a: full,
    b: full,
    c: slice,
  });
  assert.equal(transfers.length, 1);
  assert.equal(transfers[0], full.buffer);

  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("binary");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.files" } },
    ports: [port],
  });
  await api.ready();

  const bytes = new Uint8Array([10, 20, 30]);
  const writeP = api.fs.writeBytes("/space/bin.dat", bytes);
  await Promise.resolve();
  assert.equal(port.sent.length, 1);
  assert.equal(port.sent[0].transferables.length, 1);
  assert.notEqual(
    port.sent[0].transferables[0],
    bytes.buffer,
    "MessagePort transport must clone owned ArrayBuffer so caller buffer is never neutered",
  );
  assert.equal(port.sent[0].transferables[0].byteLength, 3);
  structuredClone(port.sent[0].payload, { transfer: port.sent[0].transferables });
  assert.deepEqual(Array.from(bytes), [10, 20, 30], "caller buffer stays intact after transfer");
  port.respond({ id: port.sent[0].payload.id, ok: true, result: undefined });
  await writeP;

  const parentBuf = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
  const partial = parentBuf.subarray(2, 5);
  const partialP = api.fs.writeBytes("/space/slice.dat", partial);
  await Promise.resolve();
  assert.equal(port.sent.length, 2);
  assert.equal(port.sent[1].transferables.length, 1);
  assert.notEqual(port.sent[1].transferables[0], parentBuf.buffer);
  assert.equal(port.sent[1].transferables[0].byteLength, 3, "subarray must only transfer its exact slice");
  assert.deepEqual(Array.from(port.sent[1].payload.params.bytes), [2, 3, 4]);
  structuredClone(port.sent[1].payload, { transfer: port.sent[1].transferables });
  assert.equal(parentBuf.byteLength, 10, "parent buffer must remain intact");
  port.respond({ id: port.sent[1].payload.id, ok: true, result: undefined });
  await partialP;
});

test("attaches strictly to window.parent via one-shot stageAttachNonce", async () => {
  const port1 = createMockPort("child-p1");
  const port2 = { tag: "child-p2" };
  const { api, parentWindow, topWindow } = createMockRuntimeHarness({
    stageAttachNonce: "stage-nonce-256-bit",
    messageChannelFactory: () => ({ port1, port2 }),
  });

  assert.equal(topWindow.postMessageCalls.length, 0);
  assert.equal(parentWindow.postMessageCalls.length, 1);
  assert.deepEqual(parentWindow.postMessageCalls[0].data, {
    type: "spacekernel:stage-attach",
    attachNonce: "stage-nonce-256-bit",
  });
  assert.deepEqual(parentWindow.postMessageCalls[0].transferables, [port2]);

  port1.respond({
    type: "spacekernel:init",
    meta: { pid: 99, appId: "sys.text-editor" },
  });
  await api.ready();
  assert.equal(api.info().pid, 99);
  assert.equal(api.info().appId, "sys.text-editor");
});

test("native loopback transport uses binary framing, X-SpaceKernel-Token, replaceState, and authenticated WS events", async () => {
  const fetchCalls = [];
  const mkdirParams = [];
  const wsSockets = [];
  const wsSent = [];

  const mockFetch = async (url, init) => {
    fetchCalls.push({ url, init });
    const ct = init.headers["Content-Type"];
    if (ct === SPACEKERNEL_FRAME_MIME) {
      const { header, payload } = decodeBinaryRpcFrame(init.body);
      if (header.method === "fs.write") {
        assert.deepEqual(Array.from(payload), [0, 1, 2, 255]);
        return new Response(JSON.stringify({ ok: true, result: null }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (header.method === "shell.ptyWrite") {
        assert.equal(header.binaryKey, "input");
        assert.deepEqual(Array.from(payload), [108, 115, 10]);
        const replyFrame = encodeBinaryRpcFrame(
          {
            ok: true,
            binaryMode: "field",
            binaryKey: "output",
            result: { status: "Idle" },
          },
          new Uint8Array([111, 107]),
        );
        return new Response(replyFrame, {
          status: 200,
          headers: { "Content-Type": SPACEKERNEL_FRAME_MIME },
        });
      }
    }
    const parsed = JSON.parse(init.body);
    if (parsed.method === "fs.read") {
      const replyFrame = encodeBinaryRpcFrame(
        { ok: true, binaryMode: "field", binaryKey: "bytes", result: {} },
        new Uint8Array([9, 8, 7]),
      );
      return new Response(replyFrame, {
        status: 200,
        headers: { "Content-Type": SPACEKERNEL_FRAME_MIME },
      });
    }
    if (parsed.method === "portal.pick") {
      return new Response(
        JSON.stringify({
          ok: true,
          result: [
            {
              handleId: "hi_1",
              kind: "file",
              path: "/open/hi_1/a.bin",
              displayName: "a.bin",
              writable: false,
              persistent: false,
              spaceHex: null,
              size: 2,
            },
            {
              handleId: "hi_2",
              kind: "file",
              path: "/open/hi_2/b.bin",
              displayName: "b.bin",
              writable: false,
              persistent: false,
              spaceHex: null,
              size: 3,
            },
          ],
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    }
    if (parsed.method === "fs.mkdir") {
      mkdirParams.push(parsed.params);
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (parsed.method === "fs.stat") {
      return new Response(
        JSON.stringify({
          ok: true,
          result: {
            path: "/space/apps",
            kind: "Directory",
            size: 0,
            readonly: false,
            writePolicy: "managers_only",
            creatorUserHex: "aa",
          },
        }),
        {
          status: 200,
          headers: { "Content-Type": "application/json" },
        },
      );
    }
    if (parsed.method === "wm.setActiveWindow" || parsed.method === "window.setMeta") {
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected method ${parsed.method}`);
  };

  const { api, replaceStateCalls } = createMockRuntimeHarness({
    nativeBoot: {
      rpcUrl: "/_spacekernel/rpc",
      eventsUrl: "ws://localhost:43210/_spacekernel/events",
      rpcToken: "secret-rpc-token",
      meta: { pid: 12, appId: "sys.workbench" },
    },
    fetchImpl: mockFetch,
    webSocketFactory: (url) => {
      const sock = {
        url,
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send(data) {
          wsSent.push(data);
        },
        close() {},
      };
      wsSockets.push(sock);
      return sock;
    },
  });

  await api.ready();
  assert.deepEqual(replaceStateCalls, [{ state: null, title: "", url: "/" }]);
  assert.equal(wsSockets.length, 1);
  wsSockets[0].onopen?.({});
  assert.deepEqual(JSON.parse(wsSent[0]), {
    type: "auth",
    token: "secret-rpc-token",
  });

  const wmEvents = [];
  api.wm.onWindowEvent((ev) => wmEvents.push(ev));
  wsSockets[0].onmessage?.({
    data: JSON.stringify({
      event: "wm-event",
      payload: { kind: "target-updated", pid: 77, target: { name: "doc.txt" } },
    }),
  });
  assert.equal(wmEvents.length, 1);
  assert.equal(wmEvents[0].kind, "target-updated");
  assert.equal(wmEvents[0].pid, 77);

  await api.fs.writeBytes("/space/raw.bin", new Uint8Array([0, 1, 2, 255]));
  assert.equal(fetchCalls[0].init.headers["X-SpaceKernel-Token"], "secret-rpc-token");
  assert.equal(fetchCalls[0].init.headers["Content-Type"], SPACEKERNEL_FRAME_MIME);

  const readBack = await api.fs.readBytes("/space/raw.bin");
  assert.deepEqual(Array.from(readBack), [9, 8, 7]);

  const ptyRes = await api.shell.ptyWrite(1, new Uint8Array([108, 115, 10]));
  assert.equal(ptyRes.status, "Idle");
  assert.equal("exitCode" in ptyRes, false, "Idle PTY result must omit exitCode");
  assert.deepEqual(Array.from(ptyRes.output), [111, 107]);

  const picked = await api.portal.pick({ kind: "file", source: "device", multiple: true });
  assert.equal(picked.length, 2);
  assert.equal(picked[0].displayName, "a.bin");
  assert.equal(picked[0].path, "/open/hi_1/a.bin");
  assert.equal(picked[1].displayName, "b.bin");
  assert.equal(picked[1].path, "/open/hi_2/b.bin");

  await api.fs.mkdir("/space/apps", { writePolicy: "managers_only" });
  await api.fs.mkdir("/space/default");
  assert.deepEqual(mkdirParams, [
    { path: "/space/apps", writePolicy: "managers_only" },
    { path: "/space/default" },
  ]);
  const st = await api.fs.stat("/space/apps");
  assert.equal(st.writePolicy, "managers_only");
  assert.equal(st.creatorUserHex, "aa");
  await api.wm.setActiveWindow(77);
  await api.window.setMeta({ title: "notes.md", dirty: true });
  const metaEvents = [];
  api.wm.subscribe((ev) => metaEvents.push(ev));
  wsSockets[0].onmessage?.({
    data: JSON.stringify({
      event: "wm-instance-event",
      payload: {
        seq: 10,
        kind: "instance_meta_changed",
        instanceId: "inst-1",
        surfaceId: "surf-1",
        windowTitle: "notes.md",
        windowSubtitle: null,
        windowDirty: true,
      },
    }),
  });
  assert.equal(metaEvents.length, 1);
  assert.equal(metaEvents[0].kind, "instance_meta_changed");
  assert.equal(metaEvents[0].windowTitle, "notes.md");
  assert.equal(metaEvents[0].windowDirty, true);
});

test("Web MessagePort http.stream & http.fetch relay meta/chunks/done, support abort, and expose Plan 9 mount & version RPCs", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("agent");
  win.dispatch("message", {
    source: parentWindow,
    data: {
      type: "spacekernel:init",
      meta: {
        appId: "sys.agent",
        capabilities: ["io:http"],
      },
    },
    ports: [port],
  });
  await api.ready();

  // 1. http.stream over MessagePort relay
  const chunks = [];
  const streamP = api.http.stream(
    {
      url: "https://api.openai.com/v1/chat/completions",
      method: "POST",
      body: { stream: true },
    },
    (b) => {
      chunks.push(new TextDecoder().decode(b));
    },
  );
  await Promise.resolve();
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "http.streamStart");
  const streamId = port.sent[0].payload.params.streamId;
  assert.ok(typeof streamId === "string" && streamId.length > 0);
  port.respond({ id: port.sent[0].payload.id, ok: true, result: { started: true } });

  port.respond({
    event: "http-stream",
    streamId,
    kind: "meta",
    status: 200,
    contentType: "text/event-stream",
  });
  port.respond({
    event: "http-stream",
    streamId,
    kind: "chunk",
    bytes: new TextEncoder().encode("data: hi\n\n"),
  });
  port.respond({
    event: "http-stream",
    streamId,
    kind: "done",
  });
  const metaSeen = await streamP;
  assert.deepEqual(metaSeen, { status: 200, contentType: "text/event-stream" });
  assert.deepEqual(chunks, ["data: hi\n\n"]);

  // 2. fs.readVersionText + portal.pick + permissions.revoke
  const verP = api.fs.versions.readText("/data/sessions/s1.jsonl", "ver_1");
  await Promise.resolve();
  assert.equal(port.sent[1].payload.method, "fs.readVersion");
  assert.equal(port.sent[1].payload.params.versionHex, "ver_1");
  port.respond({ id: port.sent[1].payload.id, ok: true, result: { text: "{\"v\":1}\n" } });
  assert.equal(await verP, "{\"v\":1}\n");

  const pickDirP = api.portal.pick({
    kind: "directory",
    writable: true,
    persistent: true,
  });
  await Promise.resolve();
  assert.equal(port.sent[2].payload.method, "portal.pick");
  port.respond({
    id: port.sent[2].payload.id,
    ok: true,
    result: [
      {
        handleId: "hs_alpha",
        kind: "directory",
        path: "/open/hs_alpha",
        displayName: "Alpha",
        writable: true,
        persistent: true,
        spaceHex: "space_a",
        size: null,
      },
    ],
  });
  const granted = await pickDirP;
  assert.equal(granted.length, 1);
  assert.equal(granted[0].path, "/open/hs_alpha");

  const revokeP = api.permissions.revoke({ kind: "handle", handleId: "hs_alpha" });
  await Promise.resolve();
  assert.equal(port.sent[3].payload.method, "permissions.revoke");
  assert.deepEqual(port.sent[3].payload.params, {
    target: { kind: "handle", handleId: "hs_alpha" },
  });
  port.respond({
    id: port.sent[3].payload.id,
    ok: true,
    result: { state: "prompt", persistence: null },
  });
  assert.deepEqual(await revokeP, { state: "prompt", persistence: null });

  // 3. shell.exec forwards readOnly only when enabled and strips AbortSignal
  const shellAc = new AbortController();
  const shRoP = api.shell.exec("/ctx/work", "ls", {
    readOnly: true,
    signal: shellAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent[4].payload.method, "shell.exec");
  assert.deepEqual(port.sent[4].payload.params, {
    cwd: "/ctx/work",
    command: "ls",
    readOnly: true,
  });
  assert.equal("signal" in port.sent[4].payload.params, false);
  port.respond({
    id: port.sent[4].payload.id,
    ok: true,
    result: { stdout: "a.txt\n", stderr: "", exitCode: 0, cwd: "/ctx/work" },
  });
  const shRoRes = await shRoP;
  assert.equal(shRoRes.exitCode, 0);

  const shRwP = api.shell.exec("/ctx/work", "touch a.txt");
  await Promise.resolve();
  assert.equal(port.sent[5].payload.method, "shell.exec");
  assert.deepEqual(port.sent[5].payload.params, {
    cwd: "/ctx/work",
    command: "touch a.txt",
  });
  port.respond({
    id: port.sent[5].payload.id,
    ok: true,
    result: { stdout: "", stderr: "", exitCode: 0, cwd: "/ctx/work" },
  });
  await shRwP;
});

test("connect() routes connectionId calls, binary frames, srv-event isolation, AppendLog FS, and close() cleanup across Web and Native transports", async () => {
  // 1. Web MessagePort transport
  const { api: webApi, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("srv-web");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.chat" } },
    ports: [port],
  });
  await webApi.ready();

  const c1P = webApi.connect("sys.domains@1", "^1");
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "sys.connect");
  assert.deepEqual(port.sent[0].payload.params, {
    serviceId: "sys.domains@1",
    versionRange: "^1",
  });
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: { connectionId: "srv-1-a", serviceId: "sys.domains@1" },
  });
  const c1 = await c1P;
  assert.equal(c1.connectionId, "srv-1-a");

  const c2P = webApi.connect("sys.pubsub@1");
  await Promise.resolve();
  port.respond({
    id: port.sent[1].payload.id,
    ok: true,
    result: { connectionId: "srv-2-b", serviceId: "sys.pubsub@1" },
  });
  const c2 = await c2P;
  assert.equal(c2.connectionId, "srv-2-b");

  const createChildP = c1.call("createChild", {
    label: "dm",
    memberUserHexes: ["bb".repeat(32)],
  });
  await Promise.resolve();
  assert.equal(port.sent[2].payload.method, "createChild");
  assert.equal(port.sent[2].payload.connectionId, "srv-1-a");
  port.respond({
    id: port.sent[2].payload.id,
    ok: true,
    result: { domainHex: "11".repeat(32), mountPath: `/domains/${"11".repeat(32)}` },
  });
  const childRes = await createChildP;
  assert.equal(childRes.domainHex, "11".repeat(32));

  // AppendLog FS RPCs
  const createLogP = webApi.fs.log.create("/space/channels/general/messages", { flags: 1 });
  await Promise.resolve();
  assert.equal(port.sent[3].payload.method, "fs.createLog");
  assert.deepEqual(port.sent[3].payload.params, {
    path: "/space/channels/general/messages",
    flags: 1,
  });
  port.respond({ id: port.sent[3].payload.id, ok: true, result: null });
  await createLogP;

  const appendLogP = webApi.fs.log.append("/space/channels/general/messages", "hello");
  await Promise.resolve();
  assert.equal(port.sent[4].payload.method, "fs.appendLog");
  assert.deepEqual(Array.from(port.sent[4].payload.params.bytes), [104, 101, 108, 108, 111]);
  port.respond({
    id: port.sent[4].payload.id,
    ok: true,
    result: {
      subkeyOwnerHex: "aa".repeat(32),
      subkeyNonceHex: "00".repeat(16),
      subkeyIdHex: "22".repeat(32),
      authorUserHex: "aa".repeat(32),
      latestCausalHeight: 1,
      latestRecordHex: "33".repeat(32),
      activeRecordHexes: ["33".repeat(32)],
      body: new Uint8Array([104, 101, 108, 108, 111]),
      redacted: false,
      hasConflict: false,
    },
  });
  const appended = await appendLogP;
  assert.equal(appended.latestRecordHex, "33".repeat(32));
  assert.deepEqual(Array.from(appended.body), [104, 101, 108, 108, 111]);

  const readLogP = webApi.fs.log.read("/space/channels/general/messages", {
    limit: 50,
    direction: "Backward",
  });
  await Promise.resolve();
  assert.equal(port.sent[5].payload.method, "fs.readLog");
  assert.deepEqual(port.sent[5].payload.params, {
    path: "/space/channels/general/messages",
    limit: 50,
    direction: "Backward",
  });
  port.respond({
    id: port.sent[5].payload.id,
    ok: true,
    result: { events: [appended], nextCursor: null },
  });
  const page = await readLogP;
  assert.equal(page.events.length, 1);

  const ev1 = [];
  const ev2 = [];
  const off1 = c1.onEvent((e) => ev1.push(e));
  c2.onEvent((e) => ev2.push(e));

  port.respond({
    event: "srv-event",
    connectionId: "srv-2-b",
    serviceId: "sys.pubsub@1",
    data: {
      kind: "ephemeral",
      subId: "sub-1",
      path: "/spaces/aa/data/chat",
      channel: "chat.typing",
      mode: "read",
      authorUserHex: "aa".repeat(32),
      authorDeviceHex: "bb".repeat(32),
    },
    payloadBase64: btoa("hello"),
  });
  assert.equal(ev1.length, 0);
  assert.equal(ev2.length, 1);
  assert.equal(ev2[0].channel, "chat.typing");
  assert.equal(ev2[0].raw.mode, "read");
  assert.deepEqual(Array.from(ev2[0].payload), [104, 101, 108, 108, 111]);

  // FS native watch/unwatch + honest lagged notification
  const watchedEvents = [];
  const watchP = webApi.fs.watch(
    "/spaces/aa/data/docs",
    (ev) => watchedEvents.push(ev),
    { recursive: true },
  );
  await Promise.resolve();
  assert.equal(port.sent[6].payload.method, "fs.watch");
  assert.deepEqual(port.sent[6].payload.params, {
    path: "/spaces/aa/data/docs",
    recursive: true,
  });
  port.respond({
    id: port.sent[6].payload.id,
    ok: true,
    result: { watchId: "watch-1", path: "/spaces/aa/data/docs", recursive: true },
  });
  const unwatch = await watchP;
  port.respond({
    event: "fs-watch",
    watchId: "watch-1",
    path: "/spaces/aa/data/docs",
    lagged: false,
  });
  port.respond({
    event: "fs-watch",
    lagged: true,
  });
  assert.equal(watchedEvents.length, 2);
  assert.equal(watchedEvents[0].lagged, false);
  assert.equal(watchedEvents[1].lagged, true);
  const unwatchP = unwatch();
  await Promise.resolve();
  assert.equal(port.sent[7].payload.method, "fs.unwatch");
  assert.deepEqual(port.sent[7].payload.params, { watchId: "watch-1" });
  port.respond({ id: port.sent[7].payload.id, ok: true, result: { unwatched: true } });
  await unwatchP;

  off1();
  const closeP = c2.close();
  await Promise.resolve();
  assert.equal(port.sent[8].payload.method, "sys.disconnect");
  assert.deepEqual(port.sent[8].payload.params, { connectionId: "srv-2-b" });
  port.respond({ id: port.sent[8].payload.id, ok: true, result: null });
  await closeP;

  port.respond({
    event: "srv-event",
    connectionId: "srv-2-b",
    serviceId: "sys.pubsub@1",
    data: { channel: "chat.typing" },
    payload: new Uint8Array([1, 2]),
  });
  assert.equal(ev2.length, 1);

  // 2. Native loopback binary frame transport with connectionId in header
  const wsSockets = [];
  const mockFetch = async (_url, init) => {
    const ct = init.headers["Content-Type"];
    if (ct === SPACEKERNEL_FRAME_MIME) {
      const { header, payload: reqBytes } = decodeBinaryRpcFrame(init.body);
      if (header.method === "publish") {
        assert.equal(header.connectionId, "srv-native-ps");
        assert.equal(header.binaryKey, "payload");
        assert.deepEqual(Array.from(reqBytes), [7, 8, 9]);
        return new Response(JSON.stringify({ ok: true, result: { ok: true } }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
    }
    const parsed = JSON.parse(init.body);
    if (parsed.method === "sys.connect") {
      return new Response(
        JSON.stringify({
          ok: true,
          result: { connectionId: "srv-native-ps", serviceId: parsed.params.serviceId },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    }
    if (parsed.method === "sys.disconnect") {
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected method ${parsed.method}`);
  };
  const { api: nativeApi } = createMockRuntimeHarness({
    nativeBoot: {
      rpcUrl: "/_spacekernel/rpc",
      eventsUrl: "ws://localhost:43211/_spacekernel/events",
      rpcToken: "tok",
      meta: { pid: 5, appId: "sys.chat" },
    },
    fetchImpl: mockFetch,
    webSocketFactory: () => {
      const s = { onopen: null, onmessage: null, onclose: null, onerror: null, send() {}, close() {} };
      wsSockets.push(s);
      return s;
    },
  });
  await nativeApi.ready();
  const nc = await nativeApi.connect("sys.pubsub@1");
  const nativeEvents = [];
  nc.onEvent((e) => nativeEvents.push(e));
  const pubOut = await nc.call("publish", {
    path: "/spaces/aa/data/chat",
    channel: "chat.typing",
    mode: "read",
    payload: new Uint8Array([7, 8, 9]),
  });
  assert.equal(pubOut.ok, true);

  assert.equal(wsSockets[0].binaryType, "arraybuffer");
  // Deliver true binary WebSocket frame via encodeBinaryRpcFrame (no JSON byte array!)
  const binFrame = encodeBinaryRpcFrame(
    {
      event: "srv-event",
      binaryKey: "payload",
      connectionId: "srv-native-ps",
      serviceId: "sys.pubsub@1",
      data: {
        kind: "ephemeral",
        subId: "sub-n1",
        path: "/spaces/aa/data/chat",
        channel: "chat.typing",
        mode: "read",
      },
    },
    new Uint8Array([99, 100]),
  );
  wsSockets[0].onmessage?.({
    data: binFrame.buffer.slice(binFrame.byteOffset, binFrame.byteOffset + binFrame.byteLength),
  });
  assert.equal(nativeEvents.length, 1);
  assert.equal(nativeEvents[0].raw.mode, "read");
  assert.deepEqual(Array.from(nativeEvents[0].payload), [99, 100]);
  await nc.close();
});

test("extractRequestBinaryParam and decodeBinaryRpcFrame preserve binary boundaries and isolation", async () => {
  const bytes = new Uint8Array([1, 2, 3]);
  const top = extractRequestBinaryParam({ path: "/space/a", bytes });
  assert.equal(top?.binaryKey, "bytes");
  assert.deepEqual(top?.scalarParams, { path: "/space/a" });
  assert.deepEqual(Array.from(top?.payload ?? []), [1, 2, 3]);

  const ab = new Uint8Array([9, 8]).buffer;
  const fromAb = extractRequestBinaryParam({ sessionId: "s1", data: ab });
  assert.equal(fromAb?.binaryKey, "data");
  assert.deepEqual(Array.from(fromAb?.payload ?? []), [9, 8]);

  const nestedOnly = extractRequestBinaryParam({
    uploadId: "u1",
    offset: 4,
    payload: { bytes: new Uint8Array([5, 6]) },
  });
  assert.equal(nestedOnly?.binaryKey, "bytes");
  assert.deepEqual(nestedOnly?.scalarParams, { uploadId: "u1", offset: 4 });
  assert.deepEqual(Array.from(nestedOnly?.payload ?? []), [5, 6]);

  const nestedWithScalar = extractRequestBinaryParam({
    payload: { data: new Uint8Array([7]), tag: "v1" },
  });
  assert.equal(nestedWithScalar?.binaryKey, "data");
  assert.deepEqual(nestedWithScalar?.scalarParams, { payload: { tag: "v1" } });

  const jsonPayload = extractRequestBinaryParam({
    topic: "chat.sync",
    payload: { data: [1, 2, 3], ok: true },
  });
  assert.equal(jsonPayload, null, "plain JSON object inside payload must remain JSON");

  const encoded = encodeBinaryRpcFrame({ ok: true, result: {} }, new Uint8Array([10, 20, 30]));
  const rawBuf = encoded.buffer.slice(encoded.byteOffset, encoded.byteOffset + encoded.byteLength);
  const decoded = decodeBinaryRpcFrame(rawBuf);
  assert.equal(decoded.payload.byteOffset, 0);
  assert.equal(decoded.payload.buffer.byteLength, 3);
  new Uint8Array(rawBuf).fill(0);
  assert.deepEqual(Array.from(decoded.payload), [10, 20, 30]);
});

test("streaming FS and Save-As work over Web MessagePort (safe copies) and Native HTTP", async () => {
  // 1. Web MessagePort streaming FS & Save-As
  const { api: webApi, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("stream-web");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.files" } },
    ports: [port],
  });
  await webApi.ready();

  const beginP = webApi.fs.beginWrite("/space/big.bin", { totalSize: 4 });
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "fs.beginWrite");
  assert.deepEqual(port.sent[0].payload.params, {
    path: "/space/big.bin",
    totalSize: 4,
  });
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: { sessionId: "fsw-1", maxChunkBytes: 4194304, chunkBytesHint: 2097152 },
  });
  const fsSess = await beginP;
  assert.equal(fsSess.sessionId, "fsw-1");

  const backing = new Uint8Array([1, 2, 10, 20, 30, 40, 99]);
  const view = backing.subarray(2, 6);
  const chunkP = webApi.fs.writeChunk(fsSess.sessionId, 0, view);
  await Promise.resolve();
  assert.equal(port.sent[1].payload.method, "fs.writeChunk");
  assert.equal(port.sent[1].transferables.length, 1);
  assert.notEqual(port.sent[1].transferables[0], backing.buffer);
  assert.equal(backing.byteLength, 7, "subarray parent buffer must never detach");
  assert.deepEqual(Array.from(port.sent[1].payload.params.data), [10, 20, 30, 40]);
  port.respond({
    id: port.sent[1].payload.id,
    ok: true,
    result: { sessionId: "fsw-1", receivedBytes: 4 },
  });
  const ack = await chunkP;
  assert.equal(ack.receivedBytes, 4);

  const emptyChunkP = webApi.fs.writeChunk(fsSess.sessionId, 4, new Uint8Array(0));
  await Promise.resolve();
  assert.equal(port.sent[2].transferables, undefined);
  port.respond({
    id: port.sent[2].payload.id,
    ok: true,
    result: { sessionId: "fsw-1", receivedBytes: 4 },
  });
  await emptyChunkP;

  const commitP = webApi.fs.commitWrite(fsSess.sessionId);
  await Promise.resolve();
  port.respond({ id: port.sent[3].payload.id, ok: true, result: "ver_1" });
  assert.equal(await commitP, "ver_1");

  const savePickP = webApi.portal.pick({ intent: "save", kind: "file", suggestedName: "cancelled.bin" });
  await Promise.resolve();
  assert.equal(port.sent[4].payload.method, "portal.pick");
  assert.equal(port.sent[4].payload.params.intent, "save");
  assert.equal(port.sent[4].payload.params.suggestedName, "cancelled.bin");
  port.respond({ id: port.sent[4].payload.id, ok: true, result: [] });
  assert.deepEqual(await savePickP, []);

  // 2. Native HTTP streaming FS & fs.copyStream
  const seen = [];
  const { api: nativeApi } = createMockRuntimeHarness({
    nativeBoot: {
      rpcUrl: "/_spacekernel/rpc",
      eventsUrl: "ws://localhost:43212/_spacekernel/events",
      rpcToken: "tok",
      meta: { pid: 8, appId: "sys.chat" },
    },
    fetchImpl: async (_url, init) => {
      const ct = init.headers["Content-Type"];
      if (ct === SPACEKERNEL_FRAME_MIME) {
        const { header, payload } = decodeBinaryRpcFrame(init.body);
        seen.push({ method: header.method, binaryKey: header.binaryKey, payload: Array.from(payload) });
        return new Response(
          JSON.stringify({
            ok: true,
            result: { sessionId: header.params.sessionId, receivedBytes: payload.byteLength },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      const parsed = JSON.parse(init.body);
      seen.push({ method: parsed.method, params: parsed.params });
      if (parsed.method === "fs.stat") {
        return new Response(
          JSON.stringify({ ok: true, result: { path: parsed.params.path, kind: "File", size: 2, readonly: true } }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (parsed.method === "fs.open") {
        return new Response(JSON.stringify({ ok: true, result: 42 }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (parsed.method === "fs.readRange") {
        const payload = new Uint8Array([7, 8]);
        const frame = encodeBinaryRpcFrame(
          { ok: true, binaryKey: "data", result: { totalSize: 2, eof: true } },
          payload,
        );
        return new Response(frame, {
          status: 200,
          headers: { "Content-Type": SPACEKERNEL_FRAME_MIME },
        });
      }
      if (parsed.method === "fs.beginWrite") {
        return new Response(
          JSON.stringify({
            ok: true,
            result: { sessionId: "s-nat-1", maxChunkBytes: 4194304, chunkBytesHint: 2097152 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (parsed.method === "fs.commitWrite") {
        return new Response(JSON.stringify({ ok: true, result: "ver_copy_1" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    webSocketFactory: () => ({ onopen: null, onmessage: null, onclose: null, onerror: null, send() {}, close() {} }),
  });
  await nativeApi.ready();

  const fsNat = await nativeApi.fs.beginWrite("/space/nat.bin", { totalSize: 2 });
  await nativeApi.fs.writeChunk(fsNat.sessionId, 0, new Uint8Array([5, 6]));
  await nativeApi.fs.abortWrite(fsNat.sessionId);

  const progressEvents = [];
  const copied = await nativeApi.fs.copyStream("/open/h1", "/open/h2", {
    onProgress: (done, total) => progressEvents.push([done, total]),
  });
  assert.deepEqual(copied, { bytesCopied: 2, versionHex: "ver_copy_1" });
  assert.deepEqual(progressEvents, [
    [0, 2],
    [2, 2],
  ]);

  assert.deepEqual(
    seen.map((s) => s.method),
    [
      "fs.beginWrite",
      "fs.writeChunk",
      "fs.abortWrite",
      "fs.stat",
      "fs.open",
      "fs.beginWrite",
      "fs.readRange",
      "fs.writeChunk",
      "fs.commitWrite",
      "fs.close",
    ],
  );
  assert.equal(seen[1].binaryKey, "data");
  assert.deepEqual(seen[1].payload, [5, 6]);
  assert.equal(seen[7].binaryKey, "data");
  assert.deepEqual(seen[7].payload, [7, 8]);
});

test("stageAttachNonce posts upward MessageChannel to window.parent and wires compositor/wm/spaces/lifecycle/nav/host APIs", async () => {
  const port1 = createMockPort("stage-p1");
  const port2 = { tag: "stage-p2" };
  const parentPosted = [];

  const customParent = {
    postMessage(data, targetOrigin, transferables) {
      parentPosted.push({ data, targetOrigin, transferables });
    },
  };
  const listeners = new Map();
  const win = {
    parent: customParent,
    top: customParent,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
  };
  const doc = {
    documentElement: { dataset: {}, lang: "", appendChild() {} },
    head: { appendChild() {} },
    getElementById() {
      return null;
    },
    createElement(tag) {
      return { tagName: tag.toUpperCase(), id: "", textContent: "" };
    },
  };
  const stageApi = installSpaceKernelRuntime({
    globalTarget: {},
    win,
    doc,
    stageAttachNonce: "stage-nonce-xyz",
    messageChannelFactory: () => ({ port1, port2 }),
  });

  assert.equal(parentPosted.length, 1);
  assert.deepEqual(parentPosted[0].data, {
    type: "spacekernel:stage-attach",
    attachNonce: "stage-nonce-xyz",
  });
  assert.deepEqual(parentPosted[0].transferables, [port2]);

  port1.respond({
    type: "spacekernel:init",
    meta: { pid: 1, appId: "sys.workbench" },
  });
  await stageApi.ready();

  // Compositor + WM + Spaces + Lifecycle + Nav + Host + Domain-scoped pkg.listInstalled
  const compEvents = [];
  stageApi.compositor.subscribe((ev) => compEvents.push(ev));
  port1.respond({
    event: "compositor-event",
    payload: {
      kind: "viewport_changed",
      viewport: {
        width: 1280,
        height: 800,
        safeArea: { top: 0, right: 0, bottom: 0, left: 0 },
        formFactor: "desktop",
        viewportRevision: 1,
        controlEpoch: 2,
      },
    },
  });
  assert.equal(compEvents.length, 1);
  assert.equal(compEvents[0].kind, "viewport_changed");

  const snapP = stageApi.wm.snapshot();
  await Promise.resolve();
  assert.equal(port1.sent[0].payload.method, "wm.snapshot");
  port1.respond({
    id: port1.sent[0].payload.id,
    ok: true,
    result: { wmSeq: 3, instances: [] },
  });
  assert.deepEqual(await snapP, { wmSeq: 3, instances: [] });

  const spaceA = "aa".repeat(32);
  const spaceB = "bb".repeat(32);
  const listP = stageApi.pkg.listInstalled({ spaceHex: spaceA });
  await Promise.resolve();
  assert.equal(port1.sent[1].payload.method, "fs.read");
  assert.deepEqual(port1.sent[1].payload.params, { path: "/sys/packages", encoding: "utf8" });
  port1.respond({
    id: port1.sent[1].payload.id,
    ok: true,
    result: {
      text: JSON.stringify({
        schemaVersion: 1,
        packages: [
          { appId: "org.a.one", sourceSpaceHex: spaceA, name: { en: "A" }, requestedCapabilities: [] },
          { appId: "org.b.two", sourceSpaceHex: spaceB, name: { en: "B" }, requestedCapabilities: [] },
        ],
      }),
    },
  });
  const filteredPkgs = await listP;
  assert.equal(filteredPkgs.length, 1);
  assert.equal(filteredPkgs[0].appId, "org.a.one");

  // Nav back & host action
  let backed = false;
  stageApi.nav.onBack(() => {
    backed = true;
  });
  port1.respond({ event: "nav-back" });
  assert.equal(backed, true);

  const secP = stageApi.host.openSecurityAction("create_space");
  await Promise.resolve();
  assert.equal(port1.sent[2].payload.method, "host.openSecurityAction");
  assert.deepEqual(port1.sent[2].payload.params, { action: "create_space" });
  port1.respond({ id: port1.sent[2].payload.id, ok: true, result: null });
  await secP;
});

test("formatMemberDisplayParts always appends short fingerprint, governance/media/host asset RPCs strip AbortSignal, and setHostBackdropViaService uses /srv handle passing", async () => {
  const bobHex = "b1c2d3" + "00".repeat(26) + "f9e8d7";
  assert.deepEqual(
    formatMemberDisplayParts(bobHex, {
      displayName: "Bob Ops",
      profileName: "Bob Ops",
      localAlias: null,
    }),
    {
      name: "Bob Ops",
      fingerprint: "b1c2d3",
      fullLabel: "Bob Ops · b1c2d3",
    },
  );
  assert.deepEqual(formatMemberDisplayParts(bobHex, null), {
    name: null,
    fingerprint: "b1c2d3…f9e8d7",
    fullLabel: "b1c2d3…f9e8d7",
  });

  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("members-prof");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.members" } },
    ports: [port],
  });
  await api.ready();

  // Governance + safe media + host.commitAssetFromFs + fs.writeBytes writePolicy
  const ac = new AbortController();
  const roleP = api.members.setRole(bobHex, "Manager", {
    spaceHex: "11".repeat(32),
    signal: ac.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "members.setRole");
  assert.deepEqual(port.sent[0].payload.params, {
    userHex: bobHex,
    role: "Manager",
    spaceHex: "11".repeat(32),
  });
  assert.equal("signal" in port.sent[0].payload.params, false);
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: { status: "updated", controlHex: "cc".repeat(32) },
  });
  assert.deepEqual(await roleP, { status: "updated", controlHex: "cc".repeat(32) });

  const removeP = api.members.removeMember(bobHex, { spaceHex: "11".repeat(32) });
  await Promise.resolve();
  assert.equal(port.sent[1].payload.method, "members.removeMember");
  port.respond({
    id: port.sent[1].payload.id,
    ok: true,
    result: { status: "cancelled" },
  });
  assert.deepEqual(await removeP, { status: "cancelled" });

  const xferP = api.members.transferOwnership(bobHex, { spaceHex: "11".repeat(32) });
  await Promise.resolve();
  assert.equal(port.sent[2].payload.method, "members.transferOwnership");
  assert.deepEqual(port.sent[2].payload.params, {
    newOwnerHex: bobHex,
    spaceHex: "11".repeat(32),
  });
  port.respond({
    id: port.sent[2].payload.id,
    ok: true,
    result: { status: "transferred", controlHex: "dd".repeat(32) },
  });
  assert.deepEqual(await xferP, { status: "transferred", controlHex: "dd".repeat(32) });

  const sanitizeP = api.media.sanitizeRaster(new Uint8Array([137, 80, 78, 71]), {
    maxBytes: 512 * 1024,
  });
  await Promise.resolve();
  assert.equal(port.sent[3].payload.method, "media.sanitizeRaster");
  assert.deepEqual(Array.from(port.sent[3].payload.params.bytes), [137, 80, 78, 71]);
  port.respond({
    id: port.sent[3].payload.id,
    ok: true,
    result: {
      bytes: new Uint8Array([137, 80, 78, 71]),
      mime: "image/png",
      digest: `blake3:${"ab".repeat(32)}`,
      width: 64,
      height: 64,
      sizeBytes: 4,
      frames: 1,
      animated: false,
      creatorUserHex: null,
    },
  });
  const sanitized = await sanitizeP;
  assert.equal(sanitized.mime, "image/png");
  assert.equal(sanitized.creatorUserHex, null);

  const commitP = api.host.commitAssetFromFs("workbench.backdrop", "/open/h1/bg.png");
  await Promise.resolve();
  assert.equal(port.sent[4].payload.method, "host.commitAssetFromFs");
  assert.deepEqual(port.sent[4].payload.params, {
    slot: "workbench.backdrop",
    path: "/open/h1/bg.png",
  });
  port.respond({
    id: port.sent[4].payload.id,
    ok: true,
    result: { asset: null, mediaUrl: null },
  });
  assert.deepEqual(await commitP, { asset: null, mediaUrl: null });

  const writePolP = api.fs.writeBytes(
    `/spaces/${"aa".repeat(32)}/.meta/members/avatars/a`,
    new Uint8Array([1, 2]),
    {
      writePolicy: "author_only",
    },
  );
  await Promise.resolve();
  assert.equal(port.sent[5].payload.method, "fs.write");
  assert.equal(port.sent[5].payload.params.writePolicy, "author_only");
  port.respond({ id: port.sent[5].payload.id, ok: true, result: null });
  await writePolP;

  // setHostBackdropViaService queries/requests permission and passes read-only call-scoped handle
  const srvCalls = [];
  const mockBackdropApi = {
    permissions: {
      async query(target) {
        srvCalls.push(["query", target]);
        return { state: "prompt", persistence: null };
      },
      async request(target) {
        srvCalls.push(["request", target]);
        return { state: "granted", persistence: "session" };
      },
    },
    srv: {
      async connect(target) {
        srvCalls.push(["connect", target]);
        return {
          async call(method, params, opts) {
            srvCalls.push(["call", method, params, opts?.handles]);
            return { data: { status: "applied" }, handles: [] };
          },
          async close() {
            srvCalls.push(["close"]);
          },
        };
      },
    },
  };
  const backdropRes = await setHostBackdropViaService(
    mockBackdropApi,
    "/spaces/11/files/bg.png",
    "workbench.backdrop",
  );
  assert.equal(backdropRes.status, "applied");
  assert.deepEqual(srvCalls, [
    ["query", { kind: "capability", key: "srv:connect:std.host.backdrop@1" }],
    ["request", { kind: "capability", key: "srv:connect:std.host.backdrop@1" }],
    ["connect", { kind: "contract", contract: "std.host.backdrop@1" }],
    [
      "call",
      "setBackdrop",
      { slot: "workbench.backdrop" },
      [{ path: "/spaces/11/files/bg.png", writable: false, scope: "call" }],
    ],
    ["close"],
  ]);
});

test("createAvatarLoader verifies digest, size cap, authoritative MIME, creator binding, reduced motion, and LRU eviction", async () => {
  const DIGEST_A = `blake3:${"a".repeat(64)}`;
  const DIGEST_B = `blake3:${"b".repeat(64)}`;
  const DIGEST_C = `blake3:${"c".repeat(64)}`;
  const ALICE = "11".repeat(32);
  const BOB = "22".repeat(32);

  assert.equal(
    memberAvatarPath("AA".repeat(32), "avatar.webp"),
    `/spaces/${"aa".repeat(32)}/.meta/members/avatars/avatar.webp`,
  );

  const created = [];
  const revoked = [];
  let seq = 1;
  let nextResp = null;

  const loader = createAvatarLoader(
    {
      media: {
        async readSafeImage() {
          return nextResp;
        },
        async sanitizeRaster() {
          throw new Error("unused");
        },
        async startAudioCapture() {
          throw new Error("unused");
        },
        async stopAudioCapture() {
          throw new Error("unused");
        },
        async cancelAudioCapture() {},
        onAudioCaptureLevel() {
          return () => {};
        },
      },
    },
    {
      matchReducedMotion: () => false,
      createObjectURL(blob) {
        const url = `blob:test/${seq++}`;
        created.push({ url, type: blob.type, size: blob.size });
        return url;
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
  );

  const path = memberAvatarPath("aa".repeat(32), `${ALICE}-blake3-${"a".repeat(64)}`);

  nextResp = {
    bytes: new Uint8Array([1, 2, 3, 4]),
    mime: "image/webp",
    digest: DIGEST_B,
    width: 64,
    height: 64,
    sizeBytes: 4,
    frames: 1,
    animated: false,
    creatorUserHex: ALICE,
  };
  assert.equal(
    await loader.load({ path, avatar: { digest: DIGEST_A, fileName: "a" }, expectedUserHex: ALICE }),
    null,
  );

  nextResp = { ...nextResp, digest: DIGEST_A, creatorUserHex: BOB };
  assert.equal(
    await loader.load({ path, avatar: { digest: DIGEST_A, fileName: "a" }, expectedUserHex: ALICE }),
    null,
  );

  nextResp = { ...nextResp, mime: "image/svg+xml", creatorUserHex: ALICE };
  assert.equal(
    await loader.load({ path, avatar: { digest: DIGEST_A, fileName: "a" }, expectedUserHex: ALICE }),
    null,
  );

  nextResp = { ...nextResp, mime: "image/png", sizeBytes: AVATAR_MAX_BYTES + 1 };
  assert.equal(
    await loader.load({ path, avatar: { digest: DIGEST_A, fileName: "a" }, expectedUserHex: ALICE }),
    null,
  );

  nextResp = {
    bytes: new Uint8Array([137, 80, 78, 71]),
    mime: "image/png",
    digest: DIGEST_A,
    width: 64,
    height: 64,
    sizeBytes: 4,
    frames: 1,
    animated: false,
    creatorUserHex: ALICE.toUpperCase(),
  };
  const url = await loader.load({
    path,
    avatar: { digest: DIGEST_A, fileName: "a" },
    expectedUserHex: ALICE,
  });
  assert.equal(url, "blob:test/1");
  assert.equal(created[0].type, "image/png");
  loader.dispose();
  assert.deepEqual(revoked, ["blob:test/1"]);

  // Reduced-motion freeze, in-flight deduplication, and LRU eviction
  const lruRevoked = [];
  let readCalls = 0;
  let freezeCalls = 0;
  let lruSeq = 1;
  const responses = new Map([
    [
      "p1",
      {
        bytes: new Uint8Array(10),
        mime: "image/gif",
        digest: DIGEST_A,
        width: 64,
        height: 64,
        sizeBytes: 10,
        frames: 8,
        animated: true,
        creatorUserHex: ALICE,
      },
    ],
    [
      "p2",
      {
        bytes: new Uint8Array(10),
        mime: "image/webp",
        digest: DIGEST_B,
        width: 64,
        height: 64,
        sizeBytes: 10,
        frames: 1,
        animated: false,
        creatorUserHex: ALICE,
      },
    ],
    [
      "p3",
      {
        bytes: new Uint8Array(10),
        mime: "image/webp",
        digest: DIGEST_C,
        width: 64,
        height: 64,
        sizeBytes: 10,
        frames: 1,
        animated: false,
        creatorUserHex: ALICE,
      },
    ],
  ]);

  const lruLoader = createAvatarLoader(
    {
      media: {
        async readSafeImage(p) {
          readCalls += 1;
          await new Promise((r) => setTimeout(r, 5));
          return responses.get(p);
        },
        async sanitizeRaster() {
          throw new Error("unused");
        },
        async startAudioCapture() {
          throw new Error("unused");
        },
        async stopAudioCapture() {
          throw new Error("unused");
        },
        async cancelAudioCapture() {},
        onAudioCaptureLevel() {
          return () => {};
        },
      },
    },
    {
      maxEntries: 2,
      maxTotalBytes: 1024,
      matchReducedMotion: () => true,
      async freezeAnimatedFrame() {
        freezeCalls += 1;
        return new Blob([new Uint8Array([1, 2, 3, 4])], { type: "image/png" });
      },
      createObjectURL() {
        return `blob:lru/${lruSeq++}`;
      },
      revokeObjectURL(u) {
        lruRevoked.push(u);
      },
    },
  );

  const [u1a, u1b] = await Promise.all([
    lruLoader.load({ path: "p1", avatar: { digest: DIGEST_A, fileName: "1" }, expectedUserHex: ALICE }),
    lruLoader.load({ path: "p1", avatar: { digest: DIGEST_A, fileName: "1" }, expectedUserHex: ALICE }),
  ]);
  assert.equal(u1a, "blob:lru/1");
  assert.equal(u1b, "blob:lru/1");
  assert.equal(readCalls, 1);
  assert.equal(freezeCalls, 1);

  assert.equal(
    await lruLoader.load({ path: "p2", avatar: { digest: DIGEST_B, fileName: "2" }, expectedUserHex: ALICE }),
    "blob:lru/2",
  );
  assert.equal(lruLoader.peek("p1", DIGEST_A, true), "blob:lru/1");
  assert.equal(
    await lruLoader.load({ path: "p3", avatar: { digest: DIGEST_C, fileName: "3" }, expectedUserHex: ALICE }),
    "blob:lru/3",
  );
  assert.equal(lruLoader.size, 2);
  assert.deepEqual(lruRevoked, ["blob:lru/2"]);
  lruLoader.dispose();
  assert.deepEqual(lruRevoked, ["blob:lru/2", "blob:lru/1", "blob:lru/3"]);
});

test("api.srv supports symmetric userland serve/connect, async* streaming, AbortSignal cancel, handles, and events", async () => {
  const clientH = createMockRuntimeHarness();
  const serverH = createMockRuntimeHarness();
  const clientPort = createMockPort("client");
  const serverPort = createMockPort("server");

  clientH.win.dispatch("message", {
    source: clientH.parentWindow,
    data: { type: "spacekernel:init", meta: { pid: 10, appId: "org.example.client" } },
    ports: [clientPort],
  });
  serverH.win.dispatch("message", {
    source: serverH.parentWindow,
    data: { type: "spacekernel:init", meta: { pid: 20, appId: "org.example.llm" } },
    ports: [serverPort],
  });
  await Promise.all([clientH.api.ready(), serverH.api.ready()]);

  // Mini in-memory bus bridge between clientPort and serverPort.
  let readyContracts = [];
  let seq = 1;
  const connId = "srv-conn-1";
  const receivedCancels = [];
  const emittedEvents = [];

  const origServerPost = serverPort.postMessage.bind(serverPort);
  serverPort.postMessage = (payload, transfers) => {
    origServerPost(payload, transfers);
    queueMicrotask(() => {
      if (payload.method === "srv.ready") {
        readyContracts = payload.params.contracts;
        serverPort.respond({ id: payload.id, ok: true, result: null });
      } else if (payload.method === "srv.unready") {
        readyContracts = [];
        serverPort.respond({ id: payload.id, ok: true, result: null });
      } else if (payload.method === "srv.callChunk") {
        serverPort.respond({ id: payload.id, ok: true, result: null });
        clientPort.respond({
          event: "srv-event",
          connectionId: payload.params.connectionId,
          serviceId: "org.example.llm@1",
          data: { kind: "srv.chunk", callId: payload.params.callId, data: payload.params.data },
        });
      } else if (payload.method === "srv.callReply") {
        serverPort.respond({ id: payload.id, ok: true, result: null });
        clientPort.respond({
          event: "srv-event",
          connectionId: payload.params.connectionId,
          serviceId: "org.example.llm@1",
          data: {
            kind: "srv.reply",
            callId: payload.params.callId,
            data: payload.params.data,
            handles: (payload.params.handles || []).map((h, i) => ({
              handleId: `out_${i}`,
              path: `/open/out_${i}/reply.txt`,
              displayName: "reply.txt",
              kind: "file",
              writable: Boolean(h.writable),
            })),
          },
        });
      } else if (payload.method === "srv.emit") {
        serverPort.respond({ id: payload.id, ok: true, result: null });
        clientPort.respond({
          event: "srv-event",
          connectionId: payload.params.connectionId,
          serviceId: "org.example.llm@1",
          data: { kind: "srv.emit", event: payload.params.event, data: payload.params.data },
        });
      } else {
        serverPort.respond({ id: payload.id, ok: true, result: null });
      }
    });
  };

  const origClientPost = clientPort.postMessage.bind(clientPort);
  clientPort.postMessage = (payload, transfers) => {
    origClientPost(payload, transfers);
    queueMicrotask(() => {
      if (payload.method === "srv.listInstances") {
        clientPort.respond({
          id: payload.id,
          ok: true,
          result: [
            {
              instanceId: "svc:20",
              pid: 20,
              appId: "org.example.llm",
              sourceSpaceHex: null,
              unitId: "gateway",
              unitKind: "service",
              contracts: readyContracts,
            },
          ],
        });
      } else if (payload.method === "srv.connect") {
        clientPort.respond({
          id: payload.id,
          ok: true,
          result: {
            connectionId: connId,
            serviceId: "org.example.llm@1",
            endpointKind: "userland",
            providerPid: 20,
            providerAppId: "org.example.llm",
          },
        });
        serverPort.respond({
          event: "srv-event",
          connectionId: connId,
          serviceId: "org.example.llm@1",
          data: {
            kind: "srv.connected",
            contract: "org.example.llm@1",
            caller: {
              pid: 10,
              appId: "org.example.client",
              sourceSpaceHex: null,
              packageRefKey: "bundled:org.example.client",
              unitId: "main",
              instanceId: "inst-10",
            },
          },
        });
      } else if (payload.method === "srv.call") {
        const callId = `call-${seq++}`;
        clientPort.respond({ id: payload.id, ok: true, result: { callId, async: true } });
        serverPort.respond({
          event: "srv-event",
          connectionId: payload.params.connectionId,
          serviceId: "org.example.llm@1",
          data: {
            kind: "srv.call",
            callId,
            method: payload.params.method,
            params: payload.params.params,
            caller: {
              pid: 10,
              appId: "org.example.client",
              sourceSpaceHex: null,
              packageRefKey: "bundled:org.example.client",
              unitId: "main",
              instanceId: "inst-10",
            },
            handles: (payload.params.handles || []).map((h, i) => ({
              handleId: `sh_${i}`,
              path: `/open/sh_${i}/input.png`,
              displayName: "input.png",
              kind: "file",
              writable: false,
              scope: h.scope || "call",
            })),
            callDepth: 1,
          },
        });
      } else if (payload.method === "srv.callCancel") {
        receivedCancels.push(payload.params.callId);
        clientPort.respond({ id: payload.id, ok: true, result: null });
        serverPort.respond({
          event: "srv-event",
          connectionId: payload.params.connectionId,
          serviceId: "org.example.llm@1",
          data: { kind: "srv.cancel", callId: payload.params.callId, reason: "caller_cancelled" },
        });
      } else {
        clientPort.respond({ id: payload.id, ok: true, result: null });
      }
    });
  };

  let connectedCaller = null;
  let serverSawAbort = false;
  const stop = await serverH.api.srv.serve("org.example.llm@1", {
    onConnect(ctx) {
      connectedCaller = ctx.caller.appId;
    },
    async *onCall(req) {
      if (req.method === "complete") {
        await req.emit("status", { phase: "running" });
        yield { data: { token: "Hello " } };
        yield { data: { token: req.params.name } };
        return {
          data: { caller: req.caller.appId, inHandle: req.handles[0]?.path },
          handles: [{ path: "/data/reply.txt", writable: false }],
        };
      }
      if (req.method === "hang") {
        await new Promise((resolve) => {
          req.signal.addEventListener("abort", () => {
            serverSawAbort = true;
            resolve();
          });
        });
      }
      return { data: null };
    },
  });

  const instances = await clientH.api.srv.listInstances("org.example.llm@1");
  assert.equal(instances.length, 1);
  assert.equal(instances[0].appId, "org.example.llm");

  const conn = await clientH.api.srv.connect({
    kind: "contract",
    contract: "org.example.llm@1",
  });
  conn.onEvent((ev) => emittedEvents.push(ev));

  const stream = conn.callStream(
    "complete",
    { name: "World" },
    { handles: [{ path: "/space/input.png", writable: false, scope: "call" }] },
  );
  const tokens = [];
  for await (const chunk of stream) {
    tokens.push(chunk.data.token);
  }
  const reply = await stream.result;
  assert.equal(connectedCaller, "org.example.client");
  assert.deepEqual(tokens, ["Hello ", "World"]);
  assert.equal(reply.data.caller, "org.example.client");
  assert.equal(reply.data.inHandle, "/open/sh_0/input.png");
  assert.equal(reply.handles[0].path, "/open/out_0/reply.txt");
  assert.equal(emittedEvents.length, 1);
  assert.equal(emittedEvents[0].channel, "status");

  // AbortSignal cancellation propagates srv.cancel and aborts server req.signal!
  const ac = new AbortController();
  const hangStream = conn.callStream("hang", {}, { signal: ac.signal });
  await hangStream.callId;
  ac.abort();
  await assert.rejects(() => hangStream.result, (err) => err.code === "Cancelled");
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(receivedCancels.length, 1);
  assert.equal(serverSawAbort, true);

  await conn.disconnect();
  await stop();
  assert.deepEqual(readyContracts, []);
});

test("fs.getReadUrl returns handle-backed Native URL or null on Web", async () => {
  const harness = createMockRuntimeHarness();
  const port = createMockPort("read-url");
  harness.win.dispatch("message", {
    source: harness.parentWindow,
    data: { type: "spacekernel:init", meta: { pid: 10, appId: "sys.media-viewer" } },
    ports: [port],
  });
  await harness.api.ready();

  const origPost = port.postMessage.bind(port);
  port.postMessage = (payload, transfers) => {
    origPost(payload, transfers);
    queueMicrotask(() => {
      if (payload.method === "fs.getReadUrl") {
        const id = payload.params.handleId;
        port.respond({
          id: payload.id,
          ok: true,
          result: id === 11 ? { url: "http://127.0.0.1:41234/_spacekernel/fs-media/abc/11" } : null,
        });
      } else {
        port.respond({ id: payload.id, ok: true, result: null });
      }
    });
  };
  assert.equal(
    await harness.api.fs.getReadUrl(11),
    "http://127.0.0.1:41234/_spacekernel/fs-media/abc/11",
  );
  assert.equal(await harness.api.fs.getReadUrl(12), null);
});

test("sys.open forwards external URL object target and file path targets cleanly", async () => {
  const harness = createMockRuntimeHarness();
  const port = createMockPort("sys-open");
  harness.win.dispatch("message", {
    source: harness.parentWindow,
    data: { type: "spacekernel:init", meta: { pid: 12, appId: "sys.markdown" } },
    ports: [port],
  });
  await harness.api.ready();

  const seen = [];
  const origPost = port.postMessage.bind(port);
  port.postMessage = (payload, transfers) => {
    origPost(payload, transfers);
    seen.push(payload);
    queueMicrotask(() => {
      if (payload.method === "sys.open" && payload.params.url) {
        port.respond({
          id: payload.id,
          ok: true,
          result: {
            status: "opened",
            mime: "text/uri-list",
            targetName: payload.params.url,
            url: payload.params.url,
          },
        });
      } else if (payload.method === "sys.open") {
        port.respond({
          id: payload.id,
          ok: true,
          result: {
            status: "opened",
            mime: "text/markdown",
            targetName: "readme.md",
          },
        });
      }
    });
  };

  const urlRes = await harness.api.sys.open({ url: "https://example.com/guide" });
  assert.deepEqual(urlRes, {
    status: "opened",
    mime: "text/uri-list",
    targetName: "https://example.com/guide",
    url: "https://example.com/guide",
  });
  assert.deepEqual(seen[0].params, { url: "https://example.com/guide" });

  const fileRes = await harness.api.sys.open("/data/readme.md", {
    action: "view",
    forceChooser: true,
  });
  assert.deepEqual(fileRes, {
    status: "opened",
    mime: "text/markdown",
    targetName: "readme.md",
  });
  assert.deepEqual(seen[1].params, {
    path: "/data/readme.md",
    action: "view",
    forceChooser: true,
  });
});

test("spaces.list refreshes fs.mounts so Spaces created after boot resolve userland metadata", async () => {
  const personalHex = "11".repeat(32);
  const newSpaceHex = "22".repeat(32);
  const harness = createMockRuntimeHarness();
  const port = createMockPort("spaces-meta-refresh");
  harness.win.dispatch("message", {
    source: harness.parentWindow,
    data: {
      type: "spacekernel:init",
      meta: {
        pid: 42,
        appId: "sys.settings",
        mounts: [{ mountPoint: `/spaces/${personalHex}/.meta`, writable: true }],
      },
    },
    ports: [port],
  });
  await harness.api.ready();

  let currentSpaceName = "Design Studio";
  const watchIdsByPath = new Map();
  const unwatchedIds = [];
  let nextWatchSeq = 1;

  const origPost = port.postMessage.bind(port);
  port.postMessage = (payload, transfers) => {
    origPost(payload, transfers);
    queueMicrotask(() => {
      if (payload.method === "fs.read") {
        if (payload.params.path === "/sys/spaces") {
          const text = JSON.stringify({
            schemaVersion: 1,
            spaces: [
              {
                spaceHex: personalHex,
                domainHex: personalHex,
                rootResourceHex: personalHex,
                ownerHex: personalHex,
                role: "Owner",
                canWrite: true,
                isPersonal: true,
                cryptoReady: true,
                memberCount: 1,
                syncState: "synced",
                syncProgress: null,
              },
              {
                spaceHex: newSpaceHex,
                domainHex: newSpaceHex,
                rootResourceHex: newSpaceHex,
                ownerHex: personalHex,
                role: "Owner",
                canWrite: true,
                isPersonal: false,
                cryptoReady: true,
                memberCount: 1,
                syncState: "synced",
                syncProgress: null,
              },
            ],
          });
          port.respond({ id: payload.id, ok: true, result: { text } });
        } else if (payload.params.path === "/dev/mounts") {
          const text = JSON.stringify({
            schemaVersion: 1,
            mounts: [
              { mountPoint: `/spaces/${personalHex}/.meta`, writable: true, readonly: false, source: "space" },
              { mountPoint: `/spaces/${newSpaceHex}/.meta`, writable: true, readonly: false, source: "space" },
            ],
          });
          port.respond({ id: payload.id, ok: true, result: { text } });
        } else if (payload.params.path === `/spaces/${newSpaceHex}/.meta/space/info.json`) {
          const text = JSON.stringify({ schema_version: 1, name: currentSpaceName });
          port.respond({ id: payload.id, ok: true, result: { text } });
        } else {
          port.respond({ id: payload.id, ok: false, error: { code: "NotFound", message: "missing" } });
        }
      } else if (payload.method === "fs.watch") {
        const watchId = `w-${nextWatchSeq++}`;
        watchIdsByPath.set(payload.params.path, watchId);
        port.respond({ id: payload.id, ok: true, result: { watchId, path: payload.params.path } });
      } else if (payload.method === "fs.unwatch") {
        unwatchedIds.push(payload.params.watchId);
        port.respond({ id: payload.id, ok: true, result: true });
      }
    });
  };

  const spaces = await harness.api.spaces.list();
  assert.equal(spaces.length, 2);
  assert.equal(spaces[0].name, "Personal");
  assert.equal(spaces[1].name, "Design Studio");

  // Verify spaces.subscribe and onPackagesChange are driven purely via 9P fs.watch
  const spaceUpdates = [];
  const offSpaces = harness.api.spaces.subscribe((list) => spaceUpdates.push(list));
  const pkgUpdates = [];
  const offPkgs = harness.api.onPackagesChange((ev) => pkgUpdates.push(ev));
  await new Promise((r) => setTimeout(r, 15));

  assert.ok(watchIdsByPath.has("/sys/spaces"));
  assert.ok(watchIdsByPath.has("/sys/packages"));

  // Trigger a /sys/spaces update and verify refreshed userland name delivery
  currentSpaceName = "Renamed Studio";
  port.respond({
    event: "fs-watch",
    watchId: watchIdsByPath.get("/sys/spaces"),
    path: "/sys/spaces",
    lagged: false,
  });
  port.respond({
    event: "fs-watch",
    watchId: watchIdsByPath.get("/sys/packages"),
    path: "/sys/packages",
    lagged: false,
  });
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(spaceUpdates.length, 1);
  assert.equal(spaceUpdates[0][1].name, "Renamed Studio");
  assert.equal(pkgUpdates.length, 1);
  assert.equal(pkgUpdates[0].event, "packages-changed");
  assert.equal(pkgUpdates[0].seq, 1);

  offSpaces();
  offPkgs();
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(unwatchedIds.includes(watchIdsByPath.get("/sys/spaces")));
  assert.ok(unwatchedIds.includes(watchIdsByPath.get("/sys/packages")));
});

test("runtime preserves DiskFull, QuotaExceeded, IndeterminateCommit, and Unavailable without coercing to Internal", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("err-codes");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.files" } },
    ports: [port],
  });
  await api.ready();

  for (const code of ["DiskFull", "QuotaExceeded", "IndeterminateCommit", "Unavailable"]) {
    const p = api.fs.stat("/data/test");
    await Promise.resolve();
    const last = port.sent[port.sent.length - 1];
    port.respond({
      id: last.payload.id,
      ok: false,
      errorCode: code,
      errorMessage: `${code} failure`,
    });
    await assert.rejects(
      p,
      (err) => err.name === "SpaceKernelError" && err.code === code,
      `${code} must be preserved verbatim`,
    );
  }
});

test("/srv backpressure drives srv.ack from consumer pull, flushes small bursts, and cleans up earlySrvClientFrames", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("srv-bp");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { pid: 11, appId: "org.example.client" } },
    ports: [port],
  });
  await api.ready();

  const acks = [];
  const origPost = port.postMessage.bind(port);
  let callSeq = 1;
  port.postMessage = (payload, transfers) => {
    origPost(payload, transfers);
    queueMicrotask(() => {
      if (payload.method === "srv.connect") {
        port.respond({
          id: payload.id,
          ok: true,
          result: {
            connectionId: "conn-bp",
            serviceId: "org.example.stream@1",
            endpointKind: "userland",
          },
        });
      } else if (payload.method === "srv.call") {
        if (payload.params.method === "fail_call") {
          port.respond({
            id: payload.id,
            ok: false,
            errorCode: "Unavailable",
            errorMessage: "service busy",
          });
          return;
        }
        port.respond({
          id: payload.id,
          ok: true,
          result: { callId: `c-${callSeq++}` },
        });
      } else if (payload.method === "srv.ack") {
        acks.push(payload.params);
        port.respond({ id: payload.id, ok: true, result: null });
      } else {
        port.respond({ id: payload.id, ok: true, result: null });
      }
    });
  };

  const conn = await api.srv.connect({ kind: "contract", contract: "org.example.stream@1" });
  const stream = conn.callStream("burst");
  const cid = await stream.callId;

  // Push 5 chunks BEFORE consumer calls next() -> ZERO srv.ack should be sent!
  for (let i = 0; i < 5; i += 1) {
    port.respond({
      event: "srv-event",
      connectionId: "conn-bp",
      serviceId: "org.example.stream@1",
      data: { kind: "srv.chunk", callId: cid, data: { idx: i } },
      payload: new Uint8Array([1, 2, 3, 4]),
    });
  }
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(acks.length, 0, "srv.ack must NOT be sent until consumer pulls chunks");

  // Pull 2 chunks -> small burst (<16 frames) must flush credits via microtask batch
  const iter = stream[Symbol.asyncIterator]();
  const c0 = await iter.next();
  const c1 = await iter.next();
  assert.equal(c0.value.data.idx, 0);
  assert.equal(c1.value.data.idx, 1);
  await new Promise((r) => setTimeout(r, 15));
  assert.ok(acks.length >= 1, "small burst <16 frames must flush credits");
  const totalAckedAfter2 = acks.reduce((acc, a) => acc + a.frameCount, 0);
  assert.equal(totalAckedAfter2, 2, "only pulled frames may be acked");

  // Finish remaining 3 chunks + reply
  port.respond({
    event: "srv-event",
    connectionId: "conn-bp",
    serviceId: "org.example.stream@1",
    data: { kind: "srv.reply", callId: cid, data: { done: true } },
  });
  for (let i = 2; i < 5; i += 1) {
    const step = await iter.next();
    assert.equal(step.value.data.idx, i);
  }
  const end = await iter.next();
  assert.equal(end.done, true);
  await new Promise((r) => setTimeout(r, 15));
  const totalAckedAll = acks.reduce((acc, a) => acc + a.frameCount, 0);
  assert.equal(totalAckedAll, 5, "all 5 consumed frames must be acked by stream end");

  // Failed call cleans up early buffered frames cleanly
  port.respond({
    event: "srv-event",
    connectionId: "conn-bp",
    serviceId: "org.example.stream@1",
    data: { kind: "srv.chunk", callId: "orphan-early", data: { stale: true } },
    payload: new Uint8Array([9]),
  });
  await assert.rejects(
    conn.call("fail_call"),
    (err) => err.name === "SpaceKernelError" && err.code === "Unavailable",
  );
  await conn.disconnect();
});

test("DOM-free createWorkerSpaceKernelApi works without window or document", async () => {
  const { createWorkerSpaceKernelApi } = await import("../src/runtimeCore.ts");
  const port = createMockPort("worker-core");
  const api = createWorkerSpaceKernelApi(port, { pid: 55, appId: "org.worker.svc" });
  await api.ready();
  assert.equal(api.info().appId, "org.worker.svc");
  const statP = api.fs.stat("/data/hello.txt");
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "fs.stat");
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: { path: "/data/hello.txt", kind: "File", size: 12, readonly: false },
  });
  const st = await statP;
  assert.equal(st.size, 12);
});

test("spaces.subscribe performs O(1) incremental meta updates and watches >32 spaces without cliff", async () => {
  const SPACE_COUNT = 40;
  const spaceHexes = Array.from({ length: SPACE_COUNT }, (_, i) =>
    (i + 1).toString(16).padStart(64, "0"),
  );
  const spaceNames = new Map(spaceHexes.map((hex, i) => [hex, `Space ${i + 1}`]));
  const harness = createMockRuntimeHarness();
  const port = createMockPort("spaces-incremental");
  harness.win.dispatch("message", {
    source: harness.parentWindow,
    data: {
      type: "spacekernel:init",
      meta: {
        pid: 70,
        appId: "sys.workbench",
        mounts: spaceHexes.map((hex) => ({
          mountPoint: `/spaces/${hex}/.meta`,
          writable: true,
          source: "space",
        })),
      },
    },
    ports: [port],
  });
  await harness.api.ready();

  const metaReads = [];
  let sysSpacesReads = 0;
  const watchIdsByPath = new Map();
  let wSeq = 1;
  const origPost = port.postMessage.bind(port);
  port.postMessage = (payload, transfers) => {
    origPost(payload, transfers);
    queueMicrotask(() => {
      if (payload.method === "fs.read") {
        const p = payload.params.path;
        if (p === "/sys/spaces") {
          sysSpacesReads += 1;
          port.respond({
            id: payload.id,
            ok: true,
            result: {
              text: JSON.stringify({
                schemaVersion: 1,
                spaces: spaceHexes.map((hex, idx) => ({
                  spaceHex: hex,
                  domainHex: hex,
                  rootResourceHex: hex,
                  ownerHex: spaceHexes[0],
                  role: "Owner",
                  canWrite: true,
                  isPersonal: idx === 0,
                  cryptoReady: true,
                  memberCount: 1,
                  syncState: "synced",
                  syncProgress: null,
                })),
              }),
            },
          });
          return;
        }
        if (p === "/dev/mounts") {
          port.respond({
            id: payload.id,
            ok: true,
            result: {
              text: JSON.stringify({
                schemaVersion: 1,
                mounts: spaceHexes.map((hex) => ({
                  mountPoint: `/spaces/${hex}/.meta`,
                  writable: true,
                  readonly: false,
                  source: "space",
                })),
              }),
            },
          });
          return;
        }
        const m = /^\/spaces\/([0-9a-f]{64})\/\.meta\/space\/info\.json$/.exec(p);
        if (m?.[1]) {
          metaReads.push(m[1]);
          port.respond({
            id: payload.id,
            ok: true,
            result: {
              text: JSON.stringify({
                schema_version: 1,
                name: spaceNames.get(m[1]) ?? "Fallback",
              }),
            },
          });
          return;
        }
        port.respond({ id: payload.id, ok: false, errorCode: "NotFound", errorMessage: "missing" });
      } else if (payload.method === "fs.watch") {
        const watchId = `w-${wSeq++}`;
        watchIdsByPath.set(payload.params.path, watchId);
        port.respond({ id: payload.id, ok: true, result: { watchId, path: payload.params.path } });
      } else if (payload.method === "fs.unwatch") {
        port.respond({ id: payload.id, ok: true, result: true });
      }
    });
  };

  const updates = [];
  const off = harness.api.spaces.subscribe((list) => updates.push(list));
  await new Promise((r) => setTimeout(r, 25));

  // Verify ALL 40 spaces (beyond old 32-space cliff) registered meta watches!
  const watchedMetaSpaces = Array.from(watchIdsByPath.keys()).filter((p) =>
    p.endsWith("/.meta/space"),
  );
  assert.equal(watchedMetaSpaces.length, SPACE_COUNT, "all 40 spaces must be watched");

  // Seed initial /sys/spaces snapshot
  port.respond({
    event: "fs-watch",
    watchId: watchIdsByPath.get("/sys/spaces"),
    path: "/sys/spaces",
    lagged: false,
  });
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(updates.length, 1);
  assert.equal(updates[0].length, SPACE_COUNT);
  assert.equal(updates[0][39].name, "Space 40");

  // Rename ONLY Space #40 (past index 32) and fire ONLY Space #40's meta watch
  metaReads.length = 0;
  const prevSysReads = sysSpacesReads;
  const targetHex = spaceHexes[39];
  spaceNames.set(targetHex, "Space Forty Renamed");
  port.respond({
    event: "fs-watch",
    watchId: watchIdsByPath.get(`/spaces/${targetHex}/.meta/space`),
    path: `/spaces/${targetHex}/.meta/space/info.json`,
    lagged: false,
  });
  await new Promise((r) => setTimeout(r, 25));

  assert.equal(updates.length, 2);
  assert.equal(updates[1][39].name, "Space Forty Renamed");
  assert.deepEqual(
    metaReads,
    [targetHex],
    "renaming one space must read ONLY that space's info.json (O(1))",
  );
  assert.equal(sysSpacesReads, prevSysReads, "meta rename must not re-read /sys/spaces");

  // Subsequent /sys/spaces sync tick must reuse cached meta names without O(N) info.json fan-out
  metaReads.length = 0;
  port.respond({
    event: "fs-watch",
    watchId: watchIdsByPath.get("/sys/spaces"),
    path: "/sys/spaces",
    lagged: false,
  });
  await new Promise((r) => setTimeout(r, 25));
  assert.equal(updates.length, 3);
  assert.equal(metaReads.length, 0, "subsequent /sys/spaces updates must not re-read all info.json files");

  off();
});

test("spaces.touchHot sends spaces.touchHot RPC with spaceHex", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("touch-hot");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "spacekernel:init", meta: { appId: "sys.chat" } },
    ports: [port],
  });
  await api.ready();

  const spaceHex = "a".repeat(64);
  const p = api.spaces.touchHot(spaceHex);
  await Promise.resolve();
  assert.equal(port.sent.length, 1);
  assert.equal(port.sent[0].payload.method, "spaces.touchHot");
  assert.deepEqual(port.sent[0].payload.params, { spaceHex });
  port.respond({ id: port.sent[0].payload.id, ok: true, result: null });
  await p;
});

test("sendNotificationHint supports direct service connections and ephemeral connect-and-close", async () => {
  const sample = {
    domainId: "a".repeat(64),
    recipients: ["b".repeat(64)],
    kind: "direct_message",
    spaceTitle: "Direct",
    senderLabel: "Alice",
    excerpt: "Hello",
    routeRef: `/chat/${"a".repeat(64)}`,
  };

  // 1) Direct connection path
  const directCalls = [];
  const directRes = await sendNotificationHint(
    {
      async call(method, params) {
        directCalls.push({ method, params });
        return { sentCount: 1, skippedSelf: false };
      },
    },
    sample,
  );
  assert.deepEqual(directRes, { sentCount: 1, skippedSelf: false });
  assert.equal(directCalls.length, 1);
  assert.equal(directCalls[0].method, "send_hint");
  assert.deepEqual(directCalls[0].params, sample);

  // 2) Client connect-and-close path (always closes connection even on error)
  let connectedContract = null;
  let closedCount = 0;
  await assert.rejects(
    () =>
      sendNotificationHint(
        {
          async connect(contract) {
            connectedContract = contract;
            return {
              connectionId: "c1",
              async call() {
                throw new Error("boom");
              },
              onEvent() {
                return () => {};
              },
              async close() {
                closedCount += 1;
              },
            };
          },
        },
        sample,
      ),
    /boom/,
  );
  assert.equal(connectedContract, CONTRACT_NOTIFICATIONS_HINT);
  assert.equal(closedCount, 1);
});
