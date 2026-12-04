import assert from "node:assert/strict";
import { test } from "node:test";
import { bootstrapAgentKernel } from "../src/bootstrap.ts";
import { createKernel } from "../src/kernel/kernel.ts";
import { TOKENS } from "../src/kernel/tokens.ts";
import { createContextRegistryPlugin } from "../src/plugins/core/contextRegistryPlugin.ts";
import { eventBusPlugin } from "../src/plugins/core/eventBusPlugin.ts";
import { createToolRegistryPlugin } from "../src/plugins/core/toolRegistryPlugin.ts";
import {
  createSpaceServicesPlugin,
  extractExportedUserlandContracts,
} from "../src/plugins/features/services/spaceServicesPlugin.ts";

function createMinimalFs() {
  const files = new Map();
  const dirs = new Set(["/", "/data", "/var"]);
  return {
    async stat(path) {
      if (files.has(path)) {
        return { path, kind: "File", size: files.get(path).length, readonly: false };
      }
      if (dirs.has(path)) {
        return { path, kind: "Directory", size: 0, readonly: false };
      }
      const err = new Error(`not found: ${path}`);
      err.code = "NotFound";
      throw err;
    },
    async readdir() {
      return [];
    },
    async readText(path) {
      if (!files.has(path)) {
        const err = new Error(`not found: ${path}`);
        err.code = "NotFound";
        throw err;
      }
      return files.get(path);
    },
    async readBytes(path) {
      return new TextEncoder().encode(await this.readText(path));
    },
    async writeText(path, text) {
      files.set(path, String(text));
    },
    async writeBytes(path, bytes) {
      files.set(path, new TextDecoder().decode(bytes));
    },
    async mkdir(path) {
      dirs.add(path);
    },
    async remove(path) {
      files.delete(path);
    },
    async mounts() {
      return [];
    },
  };
}

function makeToolRunContext(signal) {
  return {
    threadId: "t-srv-1",
    originKind: "main",
    policy: {
      runtimeMode: "auto",
      interactionMode: "default",
    },
    signal,
  };
}

test("spaceServicesPlugin discovers userland contracts, enforces permission prompt/deny/grant, runs meta.describe, and streams callStream with handles and cancel", async () => {
  const permState = new Map([
    ["srv:connect:std.members.directory@1", "prompt"],
    ["srv:connect:org.example.denied@1", "denied"],
  ]);
  const calls = [];
  let userAllowsNextPrompt = true;

  const api = {
    fs: createMinimalFs(),
    http: {
      async fetch() {
        throw new Error("unused");
      },
      async stream() {
        throw new Error("unused");
      },
    },
    shell: {
      async exec() {
        return { stdout: "", stderr: "", exitCode: 0, cwd: "/" };
      },
    },
    pkg: {
      async listInstalled() {
        return [
          {
            appId: "sys.members",
            name: { en: "Members" },
            version: "0.1.0",
            entry: "index.html",
            sourcePath: "/sys/apps/sys.members",
            installStatus: "Installed",
            sourceHashHex: null,
            uiKit: true,
            launchType: "singleton",
            requestedCapabilities: [],
            approvedCapabilities: [],
            fileHandlers: [],
            services: [],
            provides: ["std.members.directory@1", "kernel.should.be.ignored@1"],
            units: [
              {
                id: "directory",
                kind: "Service",
                activation: "OnDemand",
                launchType: "singleton",
                exported: true,
                provides: ["std.members.directory@1"],
              },
            ],
          },
          {
            appId: "org.example.denied",
            name: { en: "Denied Svc" },
            version: "1.0.0",
            entry: "index.html",
            sourcePath: `/spaces/${"aa".repeat(32)}/data/apps/org.example.denied`,
            installStatus: "Installed",
            sourceHashHex: null,
            uiKit: false,
            launchType: "singleton",
            requestedCapabilities: [],
            approvedCapabilities: [],
            fileHandlers: [],
            services: [],
            provides: ["org.example.denied@1"],
            units: [
              {
                id: "svc",
                kind: "Service",
                activation: "OnDemand",
                launchType: "singleton",
                exported: true,
                provides: ["org.example.denied@1"],
              },
            ],
          },
        ];
      },
    },
    permissions: {
      async query(target) {
        return { state: permState.get(target.key) ?? "prompt", persistence: null };
      },
      async request(target, opts) {
        calls.push(["request", target.key, opts?.reason ?? ""]);
        if (!userAllowsNextPrompt) {
          return { state: "prompt", persistence: null };
        }
        permState.set(target.key, "granted");
        return { state: "granted", persistence: "session" };
      },
    },
    srv: {
      async listInstances(contract) {
        return [
          {
            instanceId: "svc:42",
            pid: 42,
            appId: "sys.members",
            sourceSpaceHex: null,
            unitId: "directory",
            unitKind: "service",
            contracts: [contract],
          },
        ];
      },
      async connect(target) {
        calls.push(["connect", target]);
        return {
          serviceId: typeof target === "string" ? target : target.contract,
          connectionId: "conn-1",
          endpointKind: "userland",
          providerAppId: "sys.members",
          async call(method, params, opts) {
            calls.push(["call", method, params, opts?.handles]);
            if (method === "meta.describe") {
              return {
                data: { contract: "std.members.directory@1", methods: { streamMembers: {} } },
                handles: [],
              };
            }
            return {
              data: { ok: true, method },
              handles: [{ handleId: "h1", path: "/open/h1/out.txt", displayName: "out.txt", kind: "file", writable: false }],
            };
          },
          callStream(method, params, opts) {
            calls.push(["callStream", method, params, opts?.handles]);
            const signal = opts?.signal;
            let cancelled = false;
            return {
              callId: Promise.resolve("call-1"),
              async cancel() {
                cancelled = true;
              },
              async *[Symbol.asyncIterator]() {
                if (method === "hang") {
                  await new Promise((_res, rej) => {
                    signal?.addEventListener("abort", () => {
                      const err = new Error("aborted");
                      err.code = "Cancelled";
                      rej(err);
                    });
                  });
                }
                yield { data: { batch: 1 } };
                yield { data: { batch: 2 } };
              },
              result: Promise.resolve({
                data: { total: 2, cancelled },
                handles: [],
              }),
            };
          },
          onEvent() {
            return () => {};
          },
          async disconnect() {},
          async close() {
            calls.push(["close"]);
          },
        };
      },
    },
  };

  const kernel = await bootstrapAgentKernel({ api, initialStorageMode: "local" });
  const tools = kernel.require(TOKENS.tools);
  const spaceServices = kernel.require(TOKENS.spaceServices);
  const ctx = makeToolRunContext();

  // 1. Discovery ignores reserved kernel.* contracts and surfaces userland contracts
  const discovered = await spaceServices.discoverContracts();
  assert.deepEqual(
    discovered.map((d) => d.contract),
    ["org.example.denied@1", "std.members.directory@1"],
  );

  const discRes = await tools.executeToolCall(ctx, "srv_discover", {});
  assert.equal(discRes.isError, undefined);
  assert.equal(discRes.details.count, 2);

  // 2. Denied contract fails cleanly without connecting
  const deniedRes = await tools.executeToolCall(ctx, "srv_describe", {
    contract: "org.example.denied@1",
  });
  assert.equal(deniedRes.isError, true);
  assert.match(deniedRes.content[0].text, /denied/i);

  // 3. Reserved kernel.* contract is strictly blocked
  const kernelBlocked = await tools.executeToolCall(ctx, "srv_call", {
    contract: "kernel.wm@1",
    method: "launch",
  });
  assert.equal(kernelBlocked.isError, true);

  // 4. Prompt declined by user -> returns error without connecting
  userAllowsNextPrompt = false;
  const declinedRes = await tools.executeToolCall(ctx, "srv_describe", {
    contract: "std.members.directory@1",
  });
  assert.equal(declinedRes.isError, true);
  assert.equal(calls.filter((c) => c[0] === "connect").length, 0);

  // 5. Prompt granted -> connects, runs meta.describe, caches description
  userAllowsNextPrompt = true;
  const describeRes = await tools.executeToolCall(ctx, "srv_describe", {
    contract: "std.members.directory@1",
    reason: "Inspect member directory schema",
  });
  assert.equal(describeRes.isError, undefined);
  assert.deepEqual(spaceServices.getCachedDescription("std.members.directory@1"), {
    contract: "std.members.directory@1",
    methods: { streamMembers: {} },
  });

  // 6. Streaming call with /open/<handle> passing + live onUpdate progress
  const updates = [];
  const streamRes = await tools.executeToolCall(
    ctx,
    "srv_call",
    {
      contract: "std.members.directory@1",
      method: "streamMembers",
      params: { chunkSize: 10 },
      handles: [{ path: "/open/hs_1/input.txt", writable: false, scope: "call" }],
      stream: true,
    },
    {
      onUpdate: (partial) => updates.push(partial),
    },
  );
  assert.equal(streamRes.isError, undefined);
  assert.equal(updates.length, 2);
  const parsedStream = JSON.parse(streamRes.content[0].text);
  assert.deepEqual(parsedStream.chunks, [{ batch: 1 }, { batch: 2 }]);
  assert.deepEqual(
    calls.find((c) => c[0] === "callStream")[3],
    [{ path: "/open/hs_1/input.txt", writable: false, scope: "call" }],
  );

  // 7. AbortSignal cancellation aborts streaming srv_call cleanly
  const ac = new AbortController();
  const hangPromise = tools.executeToolCall(
    makeToolRunContext(ac.signal),
    "srv_call",
    {
      contract: "std.members.directory@1",
      method: "hang",
      stream: true,
    },
  );
  setTimeout(() => ac.abort(), 10);
  const hangOut = await hangPromise;
  assert.equal(hangOut.isError, true);

  await kernel.dispose();
});

test("spaceServicesPlugin fails closed without api.permissions and excludes sys.* control surfaces unless explicitly opted in", async () => {
  const packages = [
    {
      appId: "sys.workbench",
      name: { en: "Workbench" },
      version: "0.1.0",
      entry: "index.html",
      sourcePath: "/sys/apps/sys.workbench",
      installStatus: "Installed",
      sourceHashHex: null,
      uiKit: true,
      launchType: "singleton",
      requestedCapabilities: [],
      approvedCapabilities: [],
      fileHandlers: [],
      services: [],
      provides: ["sys.surface.wm@1", "sys.host.backdrop@1"],
      units: [
        {
          id: "main",
          kind: "Surface",
          activation: "OnDemand",
          launchType: "singleton",
          exported: true,
          provides: ["sys.surface.wm@1", "sys.host.backdrop@1"],
        },
      ],
    },
    {
      appId: "org.example.notes",
      name: { en: "Notes" },
      version: "1.0.0",
      entry: "index.html",
      sourcePath: `/spaces/${"bb".repeat(32)}/data/apps/org.example.notes`,
      installStatus: "Installed",
      sourceHashHex: null,
      uiKit: true,
      launchType: "singleton",
      requestedCapabilities: [],
      approvedCapabilities: [],
      fileHandlers: [],
      services: [],
      provides: ["org.example.notes@1"],
      units: [
        {
          id: "svc",
          kind: "Service",
          activation: "OnDemand",
          launchType: "singleton",
          exported: true,
          provides: ["org.example.notes@1"],
        },
      ],
    },
  ];

  // 1) Default extraction hides sys.* control surfaces and exposes only userland contracts
  assert.deepEqual(
    extractExportedUserlandContracts(packages).map((c) => c.contract),
    ["org.example.notes@1"],
  );
  // Explicit opt-in exposes only the allowlisted sys.* contract
  assert.deepEqual(
    extractExportedUserlandContracts(packages, {
      allowedSysContracts: ["sys.surface.wm@1"],
    }).map((c) => c.contract),
    ["org.example.notes@1", "sys.surface.wm@1"],
  );

  // 2) Missing api.permissions MUST fail closed (never connect)
  let connectCount = 0;
  const noPermApi = {
    fs: createMinimalFs(),
    http: {
      async fetch() {
        throw new Error("unused");
      },
      async stream() {
        throw new Error("unused");
      },
    },
    shell: {
      async exec() {
        return { stdout: "", stderr: "", exitCode: 0, cwd: "/" };
      },
    },
    pkg: {
      async listInstalled() {
        return packages;
      },
    },
    srv: {
      async listInstances() {
        return [];
      },
      async connect() {
        connectCount += 1;
        throw new Error("should never connect without api.permissions");
      },
    },
  };

  const noPermKernel = await bootstrapAgentKernel({ api: noPermApi, initialStorageMode: "local" });
  const noPermTools = noPermKernel.require(TOKENS.tools);
  const ctx = makeToolRunContext();

  const discoverNoPerm = await noPermTools.executeToolCall(ctx, "srv_discover", {});
  assert.equal(discoverNoPerm.isError, undefined);
  assert.deepEqual(
    discoverNoPerm.details.contracts.map((c) => ({ contract: c.contract, permission: c.permission })),
    [{ contract: "org.example.notes@1", permission: "denied" }],
  );

  const callNoPerm = await noPermTools.executeToolCall(ctx, "srv_call", {
    contract: "org.example.notes@1",
    method: "list",
  });
  assert.equal(callNoPerm.isError, true);
  assert.equal(callNoPerm.details.state, "denied");
  assert.equal(connectCount, 0);

  const describeNoPerm = await noPermTools.executeToolCall(ctx, "srv_describe", {
    contract: "org.example.notes@1",
  });
  assert.equal(describeNoPerm.isError, true);
  assert.equal(connectCount, 0);

  // 3) Even when permissions are granted, sys.* contracts are blocked unless explicitly opted in
  const grantedCalls = [];
  const grantedApi = {
    pkg: {
      async listInstalled() {
        return packages;
      },
    },
    permissions: {
      async query() {
        return { state: "granted", persistence: "always" };
      },
      async request() {
        return { state: "granted", persistence: "always" };
      },
    },
    srv: {
      async listInstances() {
        return [];
      },
      async connect(target) {
        grantedCalls.push(target);
        return {
          serviceId: typeof target === "string" ? target : target.contract,
          connectionId: "c1",
          endpointKind: "userland",
          providerAppId: "sys.workbench",
          async call(method) {
            return { data: { ok: true, method }, handles: [] };
          },
          callStream() {
            throw new Error("unused");
          },
          onEvent() {
            return () => {};
          },
          async disconnect() {},
          async close() {},
        };
      },
    },
  };

  const defaultKernel = createKernel();
  await defaultKernel.use(eventBusPlugin);
  await defaultKernel.use(createContextRegistryPlugin());
  await defaultKernel.use(createToolRegistryPlugin(createMinimalFs()));
  await defaultKernel.use(createSpaceServicesPlugin(grantedApi));
  const defaultTools = defaultKernel.require(TOKENS.tools);

  const sysBlocked = await defaultTools.executeToolCall(ctx, "srv_call", {
    contract: "sys.surface.wm@1",
    method: "focusWindow",
  });
  assert.equal(sysBlocked.isError, true);
  assert.equal(grantedCalls.length, 0);

  // Opt-in allows ONLY the allowlisted sys.* contract, keeping other sys.* contracts blocked
  const optInKernel = createKernel();
  await optInKernel.use(eventBusPlugin);
  await optInKernel.use(createContextRegistryPlugin());
  await optInKernel.use(createToolRegistryPlugin(createMinimalFs()));
  await optInKernel.use(
    createSpaceServicesPlugin(grantedApi, {
      allowedSysContracts: ["sys.surface.wm@1"],
    }),
  );
  const optInTools = optInKernel.require(TOKENS.tools);

  const allowedSysCall = await optInTools.executeToolCall(ctx, "srv_call", {
    contract: "sys.surface.wm@1",
    method: "focusWindow",
  });
  assert.equal(allowedSysCall.isError, undefined);
  assert.equal(grantedCalls.length, 1);

  const nonAllowedSysCall = await optInTools.executeToolCall(ctx, "srv_call", {
    contract: "sys.host.backdrop@1",
    method: "set",
  });
  assert.equal(nonAllowedSysCall.isError, true);
  assert.equal(grantedCalls.length, 1);

  await noPermKernel.dispose();
  await defaultKernel.dispose();
  await optInKernel.dispose();
});
