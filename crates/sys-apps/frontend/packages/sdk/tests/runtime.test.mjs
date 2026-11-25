import assert from "node:assert/strict";
import { test } from "node:test";
import {
  NOOSALT_FRAME_MIME,
  decodeBinaryRpcFrame,
  encodeBinaryRpcFrame,
  installNoosaltRuntime,
} from "../src/runtime.ts";
import { collectTransferables } from "../src/transferables.ts";

function createMockRuntimeHarness(extraOpts = {}) {
  const parentWindow = { tag: "parent", postMessageCalls: [] };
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
  const api = installNoosaltRuntime({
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
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.first" } },
    ports: [firstPort],
  });
  await api.ready();
  assert.equal(win.listenerCount("message"), 0);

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

test("strips AbortSignal from RPC params in saveAs, requestMount, spawn, grantMount, and createInvite", async () => {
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

  // 4. wm.grantMount
  const wmGrantAc = new AbortController();
  const wmGrantP = api.wm.grantMount(42, {
    mountPoint: "/space/shared",
    spaceSubpath: "/docs",
    writable: true,
    signal: wmGrantAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 4);
  assert.equal(port.sent[3].payload.method, "wm.grantMount");
  assert.equal("signal" in port.sent[3].payload.params, false);
  assert.equal(port.sent[3].payload.params.targetPid, 42);
  wmGrantAc.abort();
  await assert.rejects(wmGrantP, (err) => err.name === "NoosaltError" && err.code === "Cancelled");

  // 5. members.createInvite
  const inviteAc = new AbortController();
  const inviteP = api.members.createInvite({
    role: "Editor",
    maxUses: 1,
    signal: inviteAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 5);
  assert.equal("signal" in port.sent[4].payload.params, false);
  assert.equal(port.sent[4].payload.params.role, "Editor");
  assert.equal(port.sent[4].payload.params.maxUses, 1);
  inviteAc.abort();
  await assert.rejects(inviteP, (err) => err.name === "NoosaltError" && err.code === "Cancelled");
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

test("attaches directly to window.top with one-shot webAttachNonce", async () => {
  const port1 = createMockPort("child-p1");
  const port2 = { tag: "child-p2" };
  const { api, topWindow } = createMockRuntimeHarness({
    webAttachNonce: "nonce-256-bit",
    messageChannelFactory: () => ({ port1, port2 }),
  });

  assert.equal(topWindow.postMessageCalls.length, 1);
  assert.deepEqual(topWindow.postMessageCalls[0].data, {
    type: "noosalt:attach",
    attachNonce: "nonce-256-bit",
  });
  assert.deepEqual(topWindow.postMessageCalls[0].transferables, [port2]);

  port1.respond({
    type: "noosalt:init",
    meta: { pid: 99, appId: "com.noosalt.text-editor" },
  });
  await api.ready();
  assert.equal(api.info().pid, 99);
  assert.equal(api.info().appId, "com.noosalt.text-editor");
});

test("native loopback transport uses binary framing, X-Noosalt-Token, replaceState, and authenticated WS events", async () => {
  const fetchCalls = [];
  const mkdirParams = [];
  const wsSockets = [];
  const wsSent = [];

  const mockFetch = async (url, init) => {
    fetchCalls.push({ url, init });
    const ct = init.headers["Content-Type"];
    if (ct === NOOSALT_FRAME_MIME) {
      const { header, payload } = decodeBinaryRpcFrame(init.body);
      if (header.method === "vfs.write") {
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
            result: { status: "Idle", exitCode: null },
          },
          new Uint8Array([111, 107]),
        );
        return new Response(replyFrame, {
          status: 200,
          headers: { "Content-Type": NOOSALT_FRAME_MIME },
        });
      }
    }
    const parsed = JSON.parse(init.body);
    if (parsed.method === "vfs.read") {
      const replyFrame = encodeBinaryRpcFrame(
        { ok: true, binaryMode: "field", binaryKey: "bytes", result: {} },
        new Uint8Array([9, 8, 7]),
      );
      return new Response(replyFrame, {
        status: 200,
        headers: { "Content-Type": NOOSALT_FRAME_MIME },
      });
    }
    if (parsed.method === "sys.pickFiles") {
      const replyFrame = encodeBinaryRpcFrame(
        {
          ok: true,
          binaryMode: "files",
          files: [
            { name: "a.bin", offset: 0, length: 2 },
            { name: "b.bin", offset: 2, length: 3 },
          ],
        },
        new Uint8Array([1, 2, 3, 4, 5]),
      );
      return new Response(replyFrame, {
        status: 200,
        headers: { "Content-Type": NOOSALT_FRAME_MIME },
      });
    }
    if (parsed.method === "vfs.mkdir") {
      mkdirParams.push(parsed.params);
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (parsed.method === "vfs.stat") {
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
    if (parsed.method === "wm.setActiveWindow") {
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    throw new Error(`unexpected method ${parsed.method}`);
  };

  const { api, replaceStateCalls } = createMockRuntimeHarness({
    nativeBoot: {
      rpcUrl: "/_noosalt/rpc",
      eventsUrl: "ws://localhost:43210/_noosalt/events",
      rpcToken: "secret-rpc-token",
      meta: { pid: 12, appId: "com.noosalt.desktop" },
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

  await api.vfs.writeBytes("/space/raw.bin", new Uint8Array([0, 1, 2, 255]));
  assert.equal(fetchCalls[0].init.headers["X-Noosalt-Token"], "secret-rpc-token");
  assert.equal(fetchCalls[0].init.headers["Content-Type"], NOOSALT_FRAME_MIME);

  const readBack = await api.vfs.readBytes("/space/raw.bin");
  assert.deepEqual(Array.from(readBack), [9, 8, 7]);

  const ptyRes = await api.shell.ptyWrite(1, new Uint8Array([108, 115, 10]));
  assert.equal(ptyRes.status, "Idle");
  assert.deepEqual(Array.from(ptyRes.output), [111, 107]);

  const picked = await api.sys.pickFiles();
  assert.equal(picked.length, 2);
  assert.equal(picked[0].name, "a.bin");
  assert.deepEqual(Array.from(picked[0].bytes), [1, 2]);
  assert.equal(picked[1].name, "b.bin");
  assert.deepEqual(Array.from(picked[1].bytes), [3, 4, 5]);

  await api.vfs.mkdir("/space/apps", { writePolicy: "managers_only" });
  await api.vfs.mkdir("/space/default");
  assert.deepEqual(mkdirParams, [
    { path: "/space/apps", writePolicy: "managers_only" },
    { path: "/space/default" },
  ]);
  const st = await api.vfs.stat("/space/apps");
  assert.equal(st.writePolicy, "managers_only");
  assert.equal(st.creatorUserHex, "aa");
  await api.wm.setActiveWindow(77);
});

test("Web MessagePort http.stream & http.fetch relay meta/chunks/done, support abort, and expose Plan 9 mount & version RPCs", async () => {
  const { api, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("agent");
  win.dispatch("message", {
    source: parentWindow,
    data: {
      type: "noosalt:init",
      meta: {
        appId: "com.noosalt.agent",
        capabilities: ["com.noosalt.net@1:http", "com.noosalt.home@1:agent"],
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

  // 2. vfs.readVersionText + sys.requestSpaceMount + sys.revokeMount
  const verP = api.vfs.readVersionText("/home/sessions/s1.jsonl", "ver_1");
  await Promise.resolve();
  assert.equal(port.sent[1].payload.method, "vfs.readVersion");
  assert.equal(port.sent[1].payload.params.versionHex, "ver_1");
  port.respond({ id: port.sent[1].payload.id, ok: true, result: { text: "{\"v\":1}\n" } });
  assert.equal(await verP, "{\"v\":1}\n");

  const mountP = api.sys.requestSpaceMount({
    spaceHex: "space_a",
    mountPoint: "/ctx/alpha",
    spaceSubpath: "/",
    writable: true,
  });
  await Promise.resolve();
  assert.equal(port.sent[2].payload.method, "sys.requestSpaceMount");
  port.respond({
    id: port.sent[2].payload.id,
    ok: true,
    result: [{ mountPoint: "/ctx/alpha", writable: true, source: "space:space_a:/" }],
  });
  const granted = await mountP;
  assert.equal(granted.length, 1);
  assert.equal(granted[0].mountPoint, "/ctx/alpha");

  const revokeP = api.sys.revokeMount("/ctx/alpha");
  await Promise.resolve();
  assert.equal(port.sent[3].payload.method, "sys.revokeMount");
  port.respond({ id: port.sent[3].payload.id, ok: true, result: [] });
  assert.deepEqual(await revokeP, []);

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
