import assert from "node:assert/strict";
import { test } from "node:test";
import { bootstrapAgentKernel } from "../src/bootstrap.ts";
import { TOKENS } from "../src/kernel/tokens.ts";

function createMinimalVfs() {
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
    vfs: createMinimalVfs(),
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
            requestedMounts: [],
            approvedMounts: [],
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
            sourcePath: "/space/apps/org.example.denied",
            installStatus: "Installed",
            sourceHashHex: null,
            uiKit: false,
            launchType: "singleton",
            requestedMounts: [],
            approvedMounts: [],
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
            contextDomainHex: "00".repeat(32),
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
