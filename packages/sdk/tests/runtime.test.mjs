import assert from "node:assert/strict";
import { test } from "node:test";
import {
  NOOSALT_FRAME_MIME,
  decodeBinaryRpcFrame,
  encodeBinaryRpcFrame,
  extractRequestBinaryParam,
  installNoosaltRuntime,
} from "../src/runtime.ts";
import { formatMemberDisplayParts } from "../src/memberDisplay.ts";
import { collectTransferables } from "../src/transferables.ts";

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
    audience: { kind: "open", maxUses: 1 },
    signal: inviteAc.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent.length, 5);
  assert.equal("signal" in port.sent[4].payload.params, false);
  assert.equal(port.sent[4].payload.params.role, "Editor");
  assert.deepEqual(port.sent[4].payload.params.audience, { kind: "open", maxUses: 1 });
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
    type: "noosalt:stage-attach",
    attachNonce: "stage-nonce-256-bit",
  });
  assert.deepEqual(parentWindow.postMessageCalls[0].transferables, [port2]);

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
            result: { status: "Idle" },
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
      rpcUrl: "/_noosalt/rpc",
      eventsUrl: "ws://localhost:43210/_noosalt/events",
      rpcToken: "secret-rpc-token",
      meta: { pid: 12, appId: "com.noosalt.workbench" },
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
  assert.equal("exitCode" in ptyRes, false, "Idle PTY result must omit exitCode");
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
      type: "noosalt:init",
      meta: {
        appId: "com.noosalt.agent",
        capabilities: ["com.noosalt.net@1:http"],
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
  const verP = api.vfs.readVersionText("/data/sessions/s1.jsonl", "ver_1");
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

test("connect() routes connectionId calls, binary frames, srv-event isolation, AppendLog VFS, and close() cleanup across Web and Native transports", async () => {
  // 1. Web MessagePort transport
  const { api: webApi, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("srv-web");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.chat" } },
    ports: [port],
  });
  await webApi.ready();

  const c1P = webApi.connect("com.noosalt.domains@1", "^1");
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "sys.connect");
  assert.deepEqual(port.sent[0].payload.params, {
    serviceId: "com.noosalt.domains@1",
    versionRange: "^1",
  });
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: { connectionId: "srv-1-a", serviceId: "com.noosalt.domains@1" },
  });
  const c1 = await c1P;
  assert.equal(c1.connectionId, "srv-1-a");

  const c2P = webApi.connect("com.noosalt.pubsub@1");
  await Promise.resolve();
  port.respond({
    id: port.sent[1].payload.id,
    ok: true,
    result: { connectionId: "srv-2-b", serviceId: "com.noosalt.pubsub@1" },
  });
  const c2 = await c2P;
  assert.equal(c2.connectionId, "srv-2-b");

  const createChildP = c1.call("createChild", {
    label: "dm",
    appTag: "com.noosalt.chat",
    participantUserHexes: ["bb".repeat(32)],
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

  // AppendLog VFS RPCs
  const createLogP = webApi.vfs.createLog("/space/channels/general/messages", { flags: 1 });
  await Promise.resolve();
  assert.equal(port.sent[3].payload.method, "vfs.createLog");
  assert.deepEqual(port.sent[3].payload.params, {
    path: "/space/channels/general/messages",
    flags: 1,
  });
  port.respond({ id: port.sent[3].payload.id, ok: true, result: null });
  await createLogP;

  const appendLogP = webApi.vfs.appendLog("/space/channels/general/messages", "hello");
  await Promise.resolve();
  assert.equal(port.sent[4].payload.method, "vfs.appendLog");
  assert.deepEqual(Array.from(port.sent[4].payload.params.bytes), [104, 101, 108, 108, 111]);
  port.respond({
    id: port.sent[4].payload.id,
    ok: true,
    result: {
      subkeyOwnerHex: "aa".repeat(32),
      subkeyNonceHex: "00".repeat(16),
      subkeyIdHex: "22".repeat(32),
      authorUserHex: "aa".repeat(32),
      storageEpoch: 1,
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

  const readLogP = webApi.vfs.readLog("/space/channels/general/messages", {
    limit: 50,
    direction: "Backward",
  });
  await Promise.resolve();
  assert.equal(port.sent[5].payload.method, "vfs.readLog");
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
    serviceId: "com.noosalt.pubsub@1",
    data: {
      kind: "ephemeral",
      channel: "chat.typing",
      class: "Presence",
      authorUserHex: "aa".repeat(32),
      authorDeviceHex: "bb".repeat(32),
    },
    payloadBase64: btoa("hello"),
  });
  assert.equal(ev1.length, 0);
  assert.equal(ev2.length, 1);
  assert.equal(ev2[0].channel, "chat.typing");
  assert.deepEqual(Array.from(ev2[0].payload), [104, 101, 108, 108, 111]);

  off1();
  const closeP = c2.close();
  await Promise.resolve();
  assert.equal(port.sent[6].payload.method, "sys.disconnect");
  assert.deepEqual(port.sent[6].payload.params, { connectionId: "srv-2-b" });
  port.respond({ id: port.sent[6].payload.id, ok: true, result: null });
  await closeP;

  port.respond({
    event: "srv-event",
    connectionId: "srv-2-b",
    serviceId: "com.noosalt.pubsub@1",
    data: { channel: "chat.typing" },
    payload: new Uint8Array([1, 2]),
  });
  assert.equal(ev2.length, 1);

  // 2. Native loopback binary frame transport with connectionId in header
  const wsSockets = [];
  const mockFetch = async (_url, init) => {
    const ct = init.headers["Content-Type"];
    if (ct === NOOSALT_FRAME_MIME) {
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
      rpcUrl: "/_noosalt/rpc",
      eventsUrl: "ws://localhost:43211/_noosalt/events",
      rpcToken: "tok",
      meta: { pid: 5, appId: "com.noosalt.chat" },
    },
    fetchImpl: mockFetch,
    webSocketFactory: () => {
      const s = { onopen: null, onmessage: null, onclose: null, onerror: null, send() {}, close() {} };
      wsSockets.push(s);
      return s;
    },
  });
  await nativeApi.ready();
  const nc = await nativeApi.connect("com.noosalt.pubsub@1");
  const nativeEvents = [];
  nc.onEvent((e) => nativeEvents.push(e));
  const pubOut = await nc.call("publish", {
    channel: "chat.typing",
    class: "Presence",
    payload: new Uint8Array([7, 8, 9]),
  });
  assert.equal(pubOut.ok, true);

  wsSockets[0].onmessage?.({
    data: JSON.stringify({
      event: "srv-event",
      connectionId: "srv-native-ps",
      serviceId: "com.noosalt.pubsub@1",
      data: { kind: "ephemeral", channel: "chat.typing", class: "Presence" },
      payload: [99, 100],
    }),
  });
  assert.equal(nativeEvents.length, 1);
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

test("streaming VFS and Save-As work over Web MessagePort (safe copies) and Native HTTP", async () => {
  // 1. Web MessagePort streaming VFS & Save-As
  const { api: webApi, win, parentWindow } = createMockRuntimeHarness();
  const port = createMockPort("stream-web");
  win.dispatch("message", {
    source: parentWindow,
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.files" } },
    ports: [port],
  });
  await webApi.ready();

  const beginP = webApi.vfs.beginWrite("/space/big.bin", { totalSize: 4 });
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "vfs.beginWrite");
  assert.deepEqual(port.sent[0].payload.params, {
    path: "/space/big.bin",
    totalSize: 4,
  });
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: { sessionId: "vfsw-1", maxChunkBytes: 4194304, chunkBytesHint: 2097152 },
  });
  const vfsSess = await beginP;
  assert.equal(vfsSess.sessionId, "vfsw-1");

  const backing = new Uint8Array([1, 2, 10, 20, 30, 40, 99]);
  const view = backing.subarray(2, 6);
  const chunkP = webApi.vfs.writeChunk(vfsSess.sessionId, 0, view);
  await Promise.resolve();
  assert.equal(port.sent[1].payload.method, "vfs.writeChunk");
  assert.equal(port.sent[1].transferables.length, 1);
  assert.notEqual(port.sent[1].transferables[0], backing.buffer);
  assert.equal(backing.byteLength, 7, "subarray parent buffer must never detach");
  assert.deepEqual(Array.from(port.sent[1].payload.params.data), [10, 20, 30, 40]);
  port.respond({
    id: port.sent[1].payload.id,
    ok: true,
    result: { sessionId: "vfsw-1", receivedBytes: 4 },
  });
  const ack = await chunkP;
  assert.equal(ack.receivedBytes, 4);

  const emptyChunkP = webApi.vfs.writeChunk(vfsSess.sessionId, 4, new Uint8Array(0));
  await Promise.resolve();
  assert.equal(port.sent[2].transferables, undefined);
  port.respond({
    id: port.sent[2].payload.id,
    ok: true,
    result: { sessionId: "vfsw-1", receivedBytes: 4 },
  });
  await emptyChunkP;

  const commitP = webApi.vfs.commitWrite(vfsSess.sessionId);
  await Promise.resolve();
  port.respond({ id: port.sent[3].payload.id, ok: true, result: "ver_1" });
  assert.equal(await commitP, "ver_1");

  const saveBeginP = webApi.sys.beginSaveAs("cancelled.bin");
  await Promise.resolve();
  assert.equal(port.sent[4].payload.method, "sys.beginSaveAs");
  port.respond({ id: port.sent[4].payload.id, ok: true, result: null });
  assert.equal(await saveBeginP, null);

  // 2. Native HTTP streaming VFS & Save-As
  const seen = [];
  const { api: nativeApi } = createMockRuntimeHarness({
    nativeBoot: {
      rpcUrl: "/_noosalt/rpc",
      eventsUrl: "ws://localhost:43212/_noosalt/events",
      rpcToken: "tok",
      meta: { pid: 8, appId: "com.noosalt.chat" },
    },
    fetchImpl: async (_url, init) => {
      const ct = init.headers["Content-Type"];
      if (ct === NOOSALT_FRAME_MIME) {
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
      if (parsed.method === "vfs.beginWrite" || parsed.method === "sys.beginSaveAs") {
        return new Response(
          JSON.stringify({
            ok: true,
            result: { sessionId: "s-nat-1", maxChunkBytes: 4194304, chunkBytesHint: 2097152 },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (parsed.method === "sys.commitSaveAsStream") {
        return new Response(
          JSON.stringify({
            ok: true,
            result: {
              handleId: "h-1",
              path: "/space/out.bin",
              displayPath: "/out.bin",
              name: "out.bin",
              mime: "application/octet-stream",
              action: "edit",
              writable: true,
            },
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      return new Response(JSON.stringify({ ok: true, result: null }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    },
    webSocketFactory: () => ({ onopen: null, onmessage: null, onclose: null, onerror: null, send() {}, close() {} }),
  });
  await nativeApi.ready();

  const vfsNat = await nativeApi.vfs.beginWrite("/space/nat.bin", { totalSize: 2 });
  await nativeApi.vfs.writeChunk(vfsNat.sessionId, 0, new Uint8Array([5, 6]));
  await nativeApi.vfs.abortWrite(vfsNat.sessionId);

  const saveNat = await nativeApi.sys.beginSaveAs("out.bin", { totalSize: 2 });
  assert.ok(saveNat);
  await nativeApi.sys.writeSaveAsChunk(saveNat.sessionId, 0, new Uint8Array([7, 8]));
  const savedTarget = await nativeApi.sys.commitSaveAsStream(saveNat.sessionId);
  assert.equal(savedTarget.name, "out.bin");

  const abortSaveNat = await nativeApi.sys.beginSaveAs("abort.bin");
  assert.ok(abortSaveNat);
  await nativeApi.sys.abortSaveAs(abortSaveNat.sessionId);

  assert.deepEqual(
    seen.map((s) => s.method),
    [
      "vfs.beginWrite",
      "vfs.writeChunk",
      "vfs.abortWrite",
      "sys.beginSaveAs",
      "sys.writeSaveAsChunk",
      "sys.commitSaveAsStream",
      "sys.beginSaveAs",
      "sys.abortSaveAs",
    ],
  );
  assert.equal(seen[1].binaryKey, "data");
  assert.deepEqual(seen[1].payload, [5, 6]);
  assert.equal(seen[4].binaryKey, "data");
  assert.deepEqual(seen[4].payload, [7, 8]);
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
  const stageApi = installNoosaltRuntime({
    globalTarget: {},
    win,
    doc,
    stageAttachNonce: "stage-nonce-xyz",
    messageChannelFactory: () => ({ port1, port2 }),
  });

  assert.equal(parentPosted.length, 1);
  assert.deepEqual(parentPosted[0].data, {
    type: "noosalt:stage-attach",
    attachNonce: "stage-nonce-xyz",
  });
  assert.deepEqual(parentPosted[0].transferables, [port2]);

  port1.respond({
    type: "noosalt:init",
    meta: { pid: 1, appId: "com.noosalt.workbench" },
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

  const listP = stageApi.pkg.listInstalled({ spaceHex: "aa".repeat(32) });
  await Promise.resolve();
  assert.equal(port1.sent[1].payload.method, "pkg.listInstalled");
  assert.deepEqual(port1.sent[1].payload.params, { spaceHex: "aa".repeat(32) });
  port1.respond({ id: port1.sent[1].payload.id, ok: true, result: [] });
  assert.deepEqual(await listP, []);

  // Before-suspend callback triggers lifecycle.ackSuspend
  let checkpointed = false;
  stageApi.lifecycle.onBeforeSuspend(async () => {
    checkpointed = true;
  });
  port1.respond({
    event: "lifecycle-before-suspend",
    suspendReqId: "susp-7",
  });
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(checkpointed, true);
  assert.equal(port1.sent[2].payload.method, "lifecycle.ackSuspend");
  assert.deepEqual(port1.sent[2].payload.params, { suspendReqId: "susp-7" });

  // Nav back & host action
  let backed = false;
  stageApi.nav.onBack(() => {
    backed = true;
  });
  port1.respond({ event: "nav-back" });
  assert.equal(backed, true);

  const secP = stageApi.host.openSecurityAction("create_space");
  await Promise.resolve();
  assert.equal(port1.sent[3].payload.method, "host.openSecurityAction");
  assert.deepEqual(port1.sent[3].payload.params, { action: "create_space" });
  port1.respond({ id: port1.sent[3].payload.id, ok: true, result: null });
  await secP;
});

test("formatMemberDisplayParts always appends short fingerprint and members profile RPCs strip AbortSignal", async () => {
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
    data: { type: "noosalt:init", meta: { appId: "com.noosalt.members" } },
    ports: [port],
  });
  await api.ready();

  const ac = new AbortController();
  const setSpaceP = api.members.setSpaceProfile("Alice Ops", {
    spaceHex: "11".repeat(32),
    signal: ac.signal,
  });
  await Promise.resolve();
  assert.equal(port.sent[0].payload.method, "members.setSpaceProfile");
  assert.deepEqual(port.sent[0].payload.params, {
    displayName: "Alice Ops",
    spaceHex: "11".repeat(32),
  });
  port.respond({
    id: port.sent[0].payload.id,
    ok: true,
    result: {
      defaultDisplayName: "Alice",
      spaceDisplayName: "Alice Ops",
      hasSpaceOverride: true,
    },
  });
  const prof = await setSpaceP;
  assert.equal(prof.hasSpaceOverride, true);

  const aliasP = api.members.setAlias(bobHex, "Bobby");
  await Promise.resolve();
  assert.equal(port.sent[1].payload.method, "members.setAlias");
  assert.deepEqual(port.sent[1].payload.params, {
    targetUserHex: bobHex,
    alias: "Bobby",
  });
  port.respond({ id: port.sent[1].payload.id, ok: true, result: { alias: "Bobby" } });
  assert.deepEqual(await aliasP, { alias: "Bobby" });
});
