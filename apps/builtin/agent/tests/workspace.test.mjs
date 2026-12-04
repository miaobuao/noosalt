import assert from "node:assert/strict";
import test from "node:test";
import { bootstrapAgentKernel } from "../src/bootstrap.ts";
import {
  agentHomeRootForSpace,
  setActiveAgentHomeRoot,
} from "../src/config/homeRoot.ts";
import {
  buildScratchDirPath,
  loadWorkspaces,
  normalizeOpenHandleMountPoint,
  removeWorkspaceRecord,
  upsertWorkspaceRecord,
  WorkspaceStoreVersionError,
} from "../src/config/workspaceStore.ts";
import {
  discoverWorkspaceProjectInstructions,
  formatWorkspaceInstructionsSection,
} from "../src/context/workspaceContext.ts";
import { SCRATCH_WORKSPACE_ID } from "../src/domain/types.ts";
import { TOKENS } from "../src/kernel/tokens.ts";
import { normalizeReadablePath, normalizeWritablePath } from "../src/plugins/tools/workspace/pathPolicy.ts";
import {
  buildAgentShellAllowedRoots,
  createBashTool,
} from "../src/plugins/tools/workspace/shell/bashTool.ts";

const TEST_HOME_ROOT = agentHomeRootForSpace("0".repeat(64));
setActiveAgentHomeRoot(TEST_HOME_ROOT);

function createMemoryFs(initialMounts = [], initialFiles = {}) {
  const files = new Map(Object.entries(initialFiles));
  const dirs = new Set([
    "/",
    "/open",
    "/scratch",
    TEST_HOME_ROOT,
    `${TEST_HOME_ROOT}/config`,
    `${TEST_HOME_ROOT}/sessions`,
    "/var",
    "/var/config",
    "/var/sessions",
  ]);
  for (const p of files.keys()) {
    const parts = p.split("/").filter(Boolean);
    let cur = "";
    for (let i = 0; i < parts.length - 1; i += 1) {
      cur += `/${parts[i]}`;
      dirs.add(cur);
    }
  }
  const mounts = [...initialMounts];

  return {
    files,
    dirs,
    mountsList: mounts,
    fs: {
      async mounts() {
        return mounts.map((m) => ({ ...m }));
      },
      async mkdir(path) {
        const clean = path.replace(/\/+$/, "");
        dirs.add(clean);
      },
      async readdir(path) {
        const clean = path.replace(/\/+$/, "") || "/";
        const prefix = clean === "/" ? "/" : `${clean}/`;
        const entries = new Map();
        for (const d of dirs) {
          if (!d.startsWith(prefix) || d === clean) continue;
          const rest = d.slice(prefix.length);
          if (!rest || rest.includes("/")) continue;
          entries.set(rest, { name: rest, kind: "Directory" });
        }
        for (const f of files.keys()) {
          if (!f.startsWith(prefix)) continue;
          const rest = f.slice(prefix.length);
          if (!rest || rest.includes("/")) continue;
          entries.set(rest, { name: rest, kind: "File" });
        }
        return Array.from(entries.values());
      },
      async readText(path) {
        if (!files.has(path)) {
          throw new Error(`NotFound: ${path}`);
        }
        return files.get(path);
      },
      async readBytes(path) {
        return new TextEncoder().encode(await this.readText(path));
      },
      async writeText(path, text) {
        files.set(path, text);
      },
      async remove(path) {
        files.delete(path);
      },
      versions: {
        async tips(path) {
          return files.has(path) ? [{ versionHex: "tip_1" }] : [];
        },
        async readText(path) {
          if (!files.has(path)) {
            const err = new Error(`NotFound: ${path}`);
            err.code = "NotFound";
            throw err;
          }
          return files.get(path);
        },
        async merge(path, _parents, text) {
          files.set(path, text);
          return "tip_2";
        },
      },
    },
  };
}

test("workspaceStore: v1 CRUD, tombstones, fail-closed version > 1, and slug helpers", async () => {
  const mem = createMemoryFs([{ mountPoint: TEST_HOME_ROOT, writable: true, source: "home" }]);

  assert.equal(
    normalizeOpenHandleMountPoint("/open/hs_frontend/"),
    "/open/hs_frontend",
  );
  assert.equal(normalizeOpenHandleMountPoint("/ctx/legacy"), null);
  const scratchPath = buildScratchDirPath("thr_abc12345", Date.UTC(2026, 10, 28));
  assert.equal(scratchPath, `${TEST_HOME_ROOT}/scratch/2026-11-28-abc12345`);
  assert.equal(
    buildScratchDirPath("thr_abc12345", Date.UTC(2026, 10, 28), "var"),
    "/var/scratch/2026-11-28-abc12345",
  );

  const wsA = {
    id: "ws_alpha",
    name: "Alpha Stack",
    folders: [
      {
        kind: "space",
        id: "fld_1",
        label: "Frontend",
        handleId: "hs_frontend",
        spaceHex: "aaaa",
        mountPoint: "/open/hs_frontend",
        writable: true,
      },
      {
        kind: "space",
        id: "fld_2",
        label: "Backend",
        handleId: "hs_backend",
        spaceHex: "bbbb",
        mountPoint: "/open/hs_backend",
        writable: false,
      },
    ],
    primaryFolderId: "fld_1",
    createdAt: 1000,
    updatedAtMs: 1000,
  };

  const saved = await upsertWorkspaceRecord(mem.fs, true, wsA);
  assert.equal(saved.length, 1);
  assert.equal(saved[0].name, "Alpha Stack");
  assert.equal(saved[0].folders.length, 2);

  const loaded = await loadWorkspaces(mem.fs, true);
  assert.equal(loaded.length, 1);
  assert.equal(loaded[0].primaryFolderId, "fld_1");

  const afterRemove = await removeWorkspaceRecord(mem.fs, true, "ws_alpha");
  assert.equal(afterRemove.length, 0);

  // Version 2 fails closed rather than silently swallowing or overwriting
  mem.files.set(
    `${TEST_HOME_ROOT}/config/workspaces.json`,
    JSON.stringify({ version: 2, items: [] }),
  );
  await assert.rejects(
    () => loadWorkspaces(mem.fs, true),
    WorkspaceStoreVersionError,
  );
});

test("multi-folder AGENTS.md: preserves workspace folder order, scopes, and fair budget", async () => {
  const longA = `Frontend Rules\n${"a".repeat(11_000)}`;
  const longB = `Backend Rules\n${"b".repeat(11_000)}`;
  const longC = `Docs Rules\n${"c".repeat(11_000)}`;

  const mem = createMemoryFs(
    [
      { mountPoint: "/open/hs_backend", writable: true, source: "handle:hs_backend" },
      { mountPoint: "/open/hs_frontend", writable: true, source: "handle:hs_frontend" },
      { mountPoint: "/open/hs_docs", writable: false, source: "handle:hs_docs" },
      { mountPoint: "/open/hs_unrelated", writable: true, source: "handle:hs_unrelated" },
    ],
    {
      "/open/hs_frontend/AGENTS.md": longA,
      "/open/hs_backend/CLAUDE.md": longB,
      "/open/hs_docs/AGENTS.md": longC,
      "/open/hs_unrelated/AGENTS.md": "Unrelated secret repo rules",
    },
  );

  // Explicit order: primary = /open/hs_frontend, then /open/hs_backend, then /open/hs_docs
  const discovered = await discoverWorkspaceProjectInstructions(
    { fs: mem.fs },
    [
      { path: "/open/hs_backend", primary: false },
      { path: "/open/hs_frontend", primary: true },
      { path: "/open/hs_docs", primary: false },
    ],
  );

  assert.equal(discovered.length, 3);
  assert.equal(discovered[0].path, "/open/hs_frontend/AGENTS.md");
  assert.equal(discovered[0].primary, true);
  assert.equal(discovered[1].path, "/open/hs_backend/CLAUDE.md");
  assert.equal(discovered[2].path, "/open/hs_docs/AGENTS.md");

  // Under tight 6KB total budget, ALL THREE projects must still appear (no starvation!)
  const formatted = formatWorkspaceInstructionsSection(discovered, 6 * 1024);
  assert.ok(formatted);
  const idxFront = formatted.indexOf('path="/open/hs_frontend/AGENTS.md"');
  const idxBack = formatted.indexOf('path="/open/hs_backend/CLAUDE.md"');
  const idxDocs = formatted.indexOf('path="/open/hs_docs/AGENTS.md"');
  assert.ok(idxFront >= 0 && idxBack > idxFront && idxDocs > idxBack);
  assert.ok(formatted.includes('scope="/open/hs_frontend" primary="true"'));
  assert.ok(formatted.includes("Frontend Rules"));
  assert.ok(formatted.includes("Backend Rules"));
  assert.ok(formatted.includes("Docs Rules"));
  assert.ok(!formatted.includes("Unrelated secret repo rules"));
});

test("agent kernel: automatic scratch workspace, multi-folder resolution, relative paths & out-of-workspace write guard", async () => {
  const shellCalls = [];
  const mem = createMemoryFs(
    [
      { mountPoint: TEST_HOME_ROOT, writable: true, source: "home" },
      { mountPoint: "/var", writable: true, source: "var:sys.agent:main" },
      { mountPoint: "/open/hs_frontend", writable: true, source: "handle:hs_frontend" },
      { mountPoint: "/open/hs_backend", writable: true, source: "handle:hs_backend" },
      { mountPoint: "/open/hs_other", writable: true, source: "handle:hs_other" },
    ],
    {
      "/open/hs_frontend/AGENTS.md": "Use SolidJS in frontend.",
      "/open/hs_backend/AGENTS.md": "Use Rust in backend.",
      "/open/hs_other/AGENTS.md": "Other space instructions.",
      "/open/hs_other/note.txt": "cross-namespace readable",
    },
  );

  const kernel = await bootstrapAgentKernel({
    api: {
      fs: mem.fs,
      http: { fetch: async () => ({ status: 200, headers: {}, body: "" }) },
      shell: {
        async exec(cwd, command, opts) {
          shellCalls.push({ cwd, command, readOnly: opts?.readOnly });
          return { stdout: `ran in ${cwd}`, stderr: "", exitCode: 0, cwd: cwd ?? "/" };
        },
      },
    },
    initialStorageMode: "home",
  });

  try {
    const wsSvc = kernel.require(TOKENS.workspace);
    const thrSvc = kernel.require(TOKENS.threads);
    const ctxSvc = kernel.require(TOKENS.context);
    const toolsSvc = kernel.require(TOKENS.tools);
    const permSvc = kernel.require(TOKENS.permissions);

    // 1. Scratch thread automatically gets its own /data/scratch/<date>-<id> folder
    const scratchThread = await thrSvc.create({
      title: "Quick script",
      policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
    });
    assert.equal(scratchThread.workspaceId, SCRATCH_WORKSPACE_ID);
    assert.ok(scratchThread.scratchDir?.startsWith(`${TEST_HOME_ROOT}/scratch/`));

    const scratchResolved = wsSvc.resolveThreadWorkspace(
      scratchThread.workspaceId,
      scratchThread.scratchDir,
    );
    assert.equal(scratchResolved.isScratch, true);
    assert.equal(scratchResolved.primaryRoot, scratchThread.scratchDir);
    assert.equal(scratchResolved.otherNamespaceMounts.length, 3);

    // Relative write & bash default cwd both target scratchDir!
    const scratchToolCtx = {
      threadId: scratchThread.id,
      originKind: "root",
      policy: scratchThread.policy,
      workspaceId: scratchThread.workspaceId,
      scratchDir: scratchThread.scratchDir,
    };
    const writeRes = await toolsSvc.executeToolCall(scratchToolCtx, "write", {
      path: "hello.txt",
      content: "hello from scratch",
    });
    assert.ok(!writeRes.isError);
    assert.equal(
      mem.files.get(`${scratchThread.scratchDir}/hello.txt`),
      "hello from scratch",
    );

    const bashRes = await toolsSvc.executeToolCall(scratchToolCtx, "bash", {
      command: "pwd",
    });
    assert.ok(!bashRes.isError);
    assert.equal(shellCalls.at(-1)?.cwd, scratchThread.scratchDir);

    // Cross-namespace read works effortlessly without changing workspace!
    const crossRead = await toolsSvc.executeToolCall(scratchToolCtx, "read", {
      path: "/open/hs_other/note.txt",
    });
    assert.ok(!crossRead.isError);
    assert.ok(crossRead.content[0].text.includes("cross-namespace readable"));

    // 2. Named multi-folder workspace: scoped AGENTS.md + primary default cwd + out-of-workspace write guard
    const multiWs = await wsSvc.createWorkspace({
      name: "Full-stack",
      folders: [
        {
          kind: "space",
          id: "f_front",
          label: "Frontend",
          handleId: "hs_frontend",
          spaceHex: "aaaa",
          mountPoint: "/open/hs_frontend",
          writable: true,
        },
        {
          kind: "space",
          id: "f_back",
          label: "Backend",
          handleId: "hs_backend",
          spaceHex: "bbbb",
          mountPoint: "/open/hs_backend",
          writable: true,
        },
      ],
      primaryFolderId: "f_front",
    });

    const multiThread = await thrSvc.create({
      title: "Build feature",
      workspaceId: multiWs.id,
      policy: { runtimeMode: "auto", interactionMode: "default", maxDelegationDepth: 2 },
    });

    const resolvedCtx = await ctxSvc.resolveSections({
      threadId: multiThread.id,
      origin: multiThread.origin,
      policy: multiThread.policy,
      activePlan: null,
      workspaceId: multiThread.workspaceId,
      scratchDir: multiThread.scratchDir,
    });

    // Both workspace folders' AGENTS.md are injected in order; unrelated /open/hs_other is NOT!
    assert.ok(resolvedCtx.instruction["workspace.instructions"]?.includes("Use SolidJS in frontend."));
    assert.ok(resolvedCtx.instruction["workspace.instructions"]?.includes("Use Rust in backend."));
    assert.ok(!resolvedCtx.instruction["workspace.instructions"]?.includes("Other space instructions."));
    // Runtime facts show primary cwd, workspace folders, AND other mounted namespace folders
    assert.ok(resolvedCtx.runtime_fact["workspace.mounts"]?.includes("Primary Working Directory (default cwd): /open/hs_frontend"));
    assert.ok(resolvedCtx.runtime_fact["workspace.mounts"]?.includes("Other granted /open/* folders in process namespace:"));
    assert.ok(resolvedCtx.runtime_fact["workspace.mounts"]?.includes("/open/hs_other"));

    // Writing inside workspace runs automatically in `auto` mode
    const multiToolCtx = {
      threadId: multiThread.id,
      originKind: "root",
      policy: multiThread.policy,
      workspaceId: multiThread.workspaceId,
      scratchDir: multiThread.scratchDir,
    };
    const inWsWrite = await toolsSvc.executeToolCall(multiToolCtx, "write", {
      path: "src/app.ts",
      content: "export const ok = true;",
    });
    assert.ok(!inWsWrite.isError);
    assert.equal(mem.files.get("/open/hs_frontend/src/app.ts"), "export const ok = true;");

    // Writing OUTSIDE workspace (to /open/hs_other) in `auto` mode triggers explicit approval!
    const pendingWrite = toolsSvc.executeToolCall(multiToolCtx, "write", {
      path: "/open/hs_other/outside.txt",
      content: "should require confirmation",
    });
    await new Promise((r) => setTimeout(r, 20));
    const pendingReqs = permSvc.listPendingRequests(multiThread.id);
    assert.equal(pendingReqs.length, 1);
    assert.equal(pendingReqs[0].kind, "approval");
    assert.equal(pendingReqs[0].payload.toolName, "write");
    await permSvc.resolveRequest(pendingReqs[0].requestId, {
      decision: "decline",
      feedback: "keep edits inside Full-stack workspace",
    });
    const declined = await pendingWrite;
    assert.equal(declined.isError, true);
    assert.equal(mem.files.has("/open/hs_other/outside.txt"), false);

    // Path policy still rejects traversal and /data/config secrets
    assert.throws(() => normalizeReadablePath(`${TEST_HOME_ROOT}/config/providers.json`));
    assert.throws(() => normalizeWritablePath("../etc/passwd", `${TEST_HOME_ROOT}/scratch/2026-11-28-abc`));
  } finally {
    await kernel.dispose();
  }
});

test("createBashTool always scopes shell.exec allowedRoots away from config secrets and sessions", async () => {
  const rootsWithHome = buildAgentShellAllowedRoots(TEST_HOME_ROOT);
  assert.ok(rootsWithHome.includes("/open"));
  assert.ok(rootsWithHome.includes("/var/scratch"));
  assert.ok(rootsWithHome.includes(`${TEST_HOME_ROOT}/scratch`));
  assert.ok(rootsWithHome.includes(`${TEST_HOME_ROOT}/skills`));
  assert.ok(rootsWithHome.includes(`${TEST_HOME_ROOT}/extensions`));
  for (const forbidden of [
    "/",
    "/var",
    "/var/config",
    "/var/sessions",
    TEST_HOME_ROOT,
    `${TEST_HOME_ROOT}/config`,
    `${TEST_HOME_ROOT}/sessions`,
  ]) {
    assert.ok(
      !rootsWithHome.includes(forbidden),
      `allowedRoots must never include ${forbidden}`,
    );
  }

  let captured = null;
  const tool = createBashTool(
    {
      async exec(cwd, command, opts) {
        captured = { cwd, command, opts };
        return { stdout: "ok", stderr: "", exitCode: 0, cwd: cwd ?? "/open" };
      },
    },
    {
      defaultCwd: `${TEST_HOME_ROOT}/scratch/2026-12-01-test`,
      homeRoot: TEST_HOME_ROOT,
      readOnly: false,
    },
  );
  const res = await tool.execute("call-1", { command: "ls" });
  assert.equal(res.isError, false);
  assert.ok(Array.isArray(captured?.opts?.allowedRoots));
  assert.deepEqual(captured.opts.allowedRoots, rootsWithHome);
});

test("space-app-dev SKILL.md teaches valid /spaces/<hex>/data paths instead of broken /data or /space paths", async () => {
  const fsMod = await import("node:fs");
  const skillPath = new URL(
    "../public/.agents/skills/space-app-dev/SKILL.md",
    import.meta.url,
  );
  const content = fsMod.readFileSync(skillPath, "utf8");
  assert.equal(
    content.includes('const DATA_PATH = "/data/tasks.json"'),
    false,
    "SKILL.md must not hardcode invalid root /data/tasks.json path",
  );
  assert.equal(
    content.includes("/space/apps/"),
    false,
    "SKILL.md must not reference nonexistent /space/apps/ path",
  );
  assert.equal(
    content.includes("api.fs.mounts()"),
    true,
    "SKILL.md should resolve Space mount path dynamically via api.fs.mounts()",
  );
  assert.equal(
    content.includes("/spaces/<spaceHex>/data/apps/"),
    true,
    "SKILL.md should instruct publishing to /spaces/<spaceHex>/data/apps/<app-id>",
  );
});
