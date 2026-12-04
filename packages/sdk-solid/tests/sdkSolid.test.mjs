import { execFileSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const pkgDir = fileURLToPath(new URL("..", import.meta.url));

test("sdk-solid fine-grained store prevents useLocale re-runs on unrelated env updates and cleans up reactive primitives", () => {
  const script = `
import assert from "node:assert/strict";
import { createEffect, createRoot, createSignal } from "solid-js";
import {
  createFsWatch,
  createOpenTarget,
  createSpaces,
  resetSpaceKernelSolidStore,
  useLocale,
  useSpaceKernelEnv,
  useSpaceKernelMeta,
} from "./src/index.ts";

// Mock SpaceKernel API
let envSubCount = 0;
const envListeners = new Set();
let currentMeta = {
  abiVersion: 1,
  mounts: [{ mountPoint: "/data", writable: true, source: "space" }],
  capabilities: [],
  launchTarget: { handleId: "h1", path: "/data/a.md", displayPath: "/a.md", name: "a.md", mime: "text/markdown", action: "view", writable: true },
  env: {
    locale: "en-US",
    isDark: false,
    pointer: "fine",
    viewportWidth: 1024,
    viewportHeight: 768,
    spaceHex: "aa".repeat(32),
    spaceName: "Alpha",
    spaceRole: "Owner",
    canWriteSpace: true,
  },
  tokens: {},
};
const openTargetListeners = new Set();
const watchCalls = [];
const unwatchCalls = [];
let pendingWatchResolve = null;

globalThis.spacekernel = {
  info: () => structuredClone(currentMeta),
  onEnvChange: (fn) => {
    envSubCount += 1;
    envListeners.add(fn);
    // Simulate real SDK immediate synchronous callback on attach
    fn(structuredClone(currentMeta));
    return () => envListeners.delete(fn);
  },
  onOpenTarget: (fn) => {
    openTargetListeners.add(fn);
    return () => openTargetListeners.delete(fn);
  },
  sys: {
    launchTarget: () => currentMeta.launchTarget,
  },
  fs: {
    watch: (path, onChange, opts) => {
      watchCalls.push({ path, opts, onChange });
      return new Promise((resolve) => {
        pendingWatchResolve = (stopFn) => resolve(stopFn);
      });
    },
  },
  spaces: {
    list: async (opts) => {
      await new Promise((r) => setTimeout(r, 15));
      if (opts?.signal?.aborted) throw new Error("Cancelled");
      return [{ spaceHex: "11".repeat(32), name: "Stale List", role: "Owner", canWrite: true, isPersonal: true, memberCount: 1, syncState: "synced" }];
    },
    subscribe: (fn) => {
      globalThis.__pushSpaces = fn;
      return () => { globalThis.__spacesUnsubbed = true; };
    },
  },
};

function emitHostUpdate(patch) {
  currentMeta = {
    ...currentMeta,
    ...(patch.mounts ? { mounts: patch.mounts } : {}),
    env: { ...currentMeta.env, ...(patch.env ?? {}) },
  };
  for (const fn of envListeners) fn(structuredClone(currentMeta));
}

let localeRuns = 0;
let viewportRuns = 0;
let openTargetSeen = null;
let watchEvents = [];

const dispose = createRoot((d) => {
  const locale = useLocale();
  const locale2 = useLocale();
  const env = useSpaceKernelEnv();
  const meta = useSpaceKernelMeta();
  assert.equal(locale, locale2, "useLocale must share a single memoized accessor");
  assert.equal(envSubCount, 1, "must maintain exactly one shared api.onEnvChange subscription");

  createEffect(() => {
    void locale();
    localeRuns += 1;
  });
  createEffect(() => {
    void env().viewportWidth;
    void meta().mounts.length;
    viewportRuns += 1;
  });

  const target = createOpenTarget();
  createEffect(() => {
    openTargetSeen = target()?.name ?? null;
  });

  const [watchedPath, setWatchedPath] = createSignal("/data/dirA");
  createFsWatch(watchedPath, (ev) => watchEvents.push(ev));
  globalThis.__setWatchedPath = setWatchedPath;

  const spacesRes = createSpaces();
  globalThis.__spacesRes = spacesRes;

  return d;
});

assert.equal(localeRuns, 1);
assert.equal(viewportRuns, 1);
assert.equal(openTargetSeen, "a.md");

// Window resize & mounts update MUST NOT re-run useLocale() subscribers!
emitHostUpdate({ env: { viewportWidth: 1440 }, mounts: [...currentMeta.mounts, { mountPoint: "/extra", writable: false, source: "space" }] });
assert.equal(viewportRuns, 2);
assert.equal(localeRuns, 1, "useLocale must NOT re-run on viewport resize or mount update");

// Actual locale flip MUST trigger useLocale()
emitHostUpdate({ env: { locale: "zh-CN" } });
assert.equal(localeRuns, 2);
assert.equal(useLocale()(), "zh");

// OpenTarget live update
for (const fn of openTargetListeners) {
  fn({ handleId: "h2", path: "/data/b.md", displayPath: "/b.md", name: "b.md", mime: "text/markdown", action: "edit", writable: true });
}
assert.equal(openTargetSeen, "b.md");

// Stale-response cancellation for createFsWatch: switch path BEFORE first watch resolves
assert.equal(watchCalls.length, 1);
assert.equal(watchCalls[0].path, "/data/dirA");
const firstResolve = pendingWatchResolve;
globalThis.__setWatchedPath("/data/dirB");
assert.equal(watchCalls.length, 2);
assert.equal(watchCalls[0].opts.signal.aborted, true, "stale watch registration must be aborted");
firstResolve(async () => { unwatchCalls.push("dirA"); });
await Promise.resolve();
await Promise.resolve();
assert.deepEqual(unwatchCalls, ["dirA"], "late-resolving stale watch must immediately unwatch");

// Stale-response cancellation for createSpaces: subscribe pushes newer snapshot before slow list() resolves
globalThis.__pushSpaces([{ spaceHex: "22".repeat(32), name: "Fresh Push", role: "Owner", canWrite: true, isPersonal: false, memberCount: 2, syncState: "synced" }]);
await new Promise((r) => setTimeout(r, 30));
assert.equal(globalThis.__spacesRes.spaces()[0].name, "Fresh Push", "stale list() must never overwrite newer subscribe snapshot");

dispose();
assert.equal(globalThis.__spacesUnsubbed, true);
assert.equal(openTargetListeners.size, 0);
resetSpaceKernelSolidStore();
assert.equal(envListeners.size, 0);
`;

  execFileSync(process.execPath, ["--conditions=browser", "--input-type=module", "-e", script], {
    cwd: pkgDir,
    stdio: "pipe",
  });
});
