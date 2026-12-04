import assert from "node:assert/strict";
import { test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceViaFiles,
  getBaseUrl,
  getWorkbenchAndFilesFrames,
  getWorkbenchFrame,
  launchApp,
  sleep,
  waitForWorkbenchReady,
} from "../helpers.mjs";

// Valid 1x1 opaque blue PNG bytes for backdrop /srv handle-transfer test.
const TINY_PNG_BYTES = [
  137, 80, 78, 71, 13, 10, 26, 10, 0, 0, 0, 13, 73, 72, 68, 82, 0, 0, 0, 1, 0,
  0, 0, 1, 8, 2, 0, 0, 0, 144, 119, 83, 222, 0, 0, 0, 12, 73, 68, 65, 84, 8,
  215, 99, 96, 96, 248, 15, 0, 1, 4, 1, 2, 160, 105, 194, 49, 0, 0, 0, 0, 73,
  69, 78, 68, 174, 66, 96, 130,
];

const TEST_APP_ICON_SVG =
  '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="8" fill="#4f46e5"/><circle cx="16" cy="16" r="6" fill="#ffffff"/></svg>';

function makeEchoProviderWorkerJs(providerName) {
  return `
const api = globalThis.spacekernel;
const providerName = ${JSON.stringify(providerName)};
let lastAborted = false;

api.srv.serve("org.e2e.echo@1", {
  async *onCall(req) {
    if (req.method === "meta.describe") {
      return {
        data: {
          contract: "org.e2e.echo@1",
          provider: providerName,
          methods: ["ping", "inspectHandle", "readRawPath", "streamTicks", "hang", "wasAborted"],
        },
      };
    }
    if (req.method === "ping") {
      return {
        data: {
          provider: providerName,
          callerAppId: req.caller.appId,
          nonce: req.params.nonce || null,
        },
      };
    }
    if (req.method === "inspectHandle") {
      const h = req.handles && req.handles[0];
      if (!h) {
        return { data: { error: "missing handle" } };
      }
      const content = await api.fs.readText(h.path);
      let writeBlocked = false;
      try {
        await api.fs.writeText(h.path, "mutated-by-provider");
      } catch {
        writeBlocked = true;
      }
      return {
        data: {
          provider: providerName,
          handlePath: h.path,
          content,
          writeBlocked,
        },
      };
    }
    if (req.method === "readRawPath") {
      try {
        const text = await api.fs.readText(String(req.params.path || ""));
        return { data: { readable: true, text } };
      } catch (err) {
        return { data: { readable: false, code: String(err && err.code || "Error") } };
      }
    }
    if (req.method === "streamTicks") {
      const count = Number(req.params.count || 3);
      for (let i = 1; i <= count; i++) {
        if (req.signal.aborted) {
          lastAborted = true;
          return { data: { provider: providerName, cancelled: true, sent: i - 1 } };
        }
        yield { data: { provider: providerName, tick: i } };
      }
      return { data: { provider: providerName, done: true, sent: count } };
    }
    if (req.method === "hang") {
      lastAborted = false;
      await new Promise((resolve) => {
        if (req.signal.aborted) {
          lastAborted = true;
          resolve();
          return;
        }
        req.signal.addEventListener("abort", () => {
          lastAborted = true;
          resolve();
        });
      });
      return { data: { aborted: true } };
    }
    if (req.method === "wasAborted") {
      return { data: { lastAborted } };
    }
    return { data: { unknown: req.method } };
  },
});
`;
}

function makeProviderManifest(appId, displayName) {
  return JSON.stringify(
    {
      name: appId,
      version: "1.0.0",
      spaceApp: {
        schemaVersion: 1,
        displayName: { en: displayName, zh: displayName },
        description: { en: `${displayName} service`, zh: `${displayName} 服务` },
        icon: "assets/icon.svg",
        units: [
          {
            id: "svc",
            kind: "service",
            entry: "worker.js",
            exported: true,
            provides: ["org.e2e.echo@1"],
            capabilities: [],
          },
        ],
      },
    },
    null,
    2,
  );
}

function makeCallerManifest() {
  return JSON.stringify(
    {
      name: "org.e2e.caller",
      version: "1.0.0",
      spaceApp: {
        schemaVersion: 1,
        displayName: { en: "Echo Caller", zh: "服务调用测试" },
        description: { en: "Space-scoped caller surface", zh: "空间调用方测试应用" },
        icon: "assets/icon.svg",
        units: [
          {
            id: "main",
            kind: "surface",
            entry: "index.html",
            uiKit: false,
            launchType: "singleton",
            capabilities: [
              {
                id: "fs:mount",
                arguments: { path: "/data", mode: "rw" },
                reason: { en: "Read and write files to share over /srv", zh: "读写文件并通过 /srv 共享句柄" },
              },
              {
                id: "srv:connect",
                arguments: { contracts: ["*"] },
                reason: { en: "Connect to user-approved Space services", zh: "连接用户授权的空间服务" },
              },
            ],
          },
        ],
      },
    },
    null,
    2,
  );
}

const CALLER_INDEX_HTML = `<!doctype html>
<html>
<head><meta charset="utf-8" /></head>
<body>
  <div id="callerRoot" data-testid="caller-ready">Echo Caller Ready</div>
  <script>
    window.__callerReady = false;
    (async () => {
      if (globalThis.spacekernel && typeof globalThis.spacekernel.ready === "function") {
        await globalThis.spacekernel.ready();
      }
      window.__callerReady = true;
    })();
  </script>
</body>
</html>`;

test("userland /srv bus E2E: headless directory worker, backdrop handle passing, competing providers, streaming cancel, and Settings hot-revoke", async ({
  page,
}) => {
  test.setTimeout(150000);
  const baseUrl = getBaseUrl();
  await bootApp(page, `${baseUrl}/?profile=pw-userland-srv`);
  await createIdentity(page);
  await createSpaceViaFiles(page, "PriorSpace");

  const { workbenchFrame } = await getWorkbenchFrame(page);

  // 1. Set default profile display name in Settings -> stays scoped to Personal Space
  //    (never overwrites existing Spaces) and seeds newly created Spaces on creation.
  const { appFrame: settingsFrame } = await launchApp(page, workbenchFrame, "sys.settings");
  await settingsFrame.locator('[data-testid="settings-nav-account"]').click();
  const nameInput = settingsFrame.locator('[data-testid="settings-display-name-input"]');
  await nameInput.waitFor({ state: "visible", timeout: 15000 });
  await nameInput.fill("Alice Primary");
  await settingsFrame.locator('[data-testid="settings-save-profile-name-btn"]').click();
  await settingsFrame
    .locator('[data-testid="settings-profile-saved"]')
    .waitFor({ state: "visible", timeout: 15000 });

  await createSpaceViaFiles(page, "SrvSpace");

  // 2. Open Members -> confirm SrvSpace received founder profile while PriorSpace stayed independent,
  //    and write a private alias into /data/.config/members/aliases.json.
  const { appFrame: membersFrame } = await launchApp(page, workbenchFrame, "sys.members");
  const srvSpacePill = membersFrame.locator('button[data-space-name="SrvSpace"]');
  await srvSpacePill.waitFor({ state: "visible", timeout: 15000 });
  await srvSpacePill.click();
  await membersFrame
    .locator("#membersTitle")
    .getByText("SrvSpace", { exact: true })
    .waitFor({ state: "visible", timeout: 15000 });
  await membersFrame.getByText("Alice Primary").first().waitFor({ state: "visible", timeout: 15000 });

  // Verify PriorSpace was NOT retroactively overwritten by editing Personal Space default profile.
  const priorSpacePill = membersFrame.locator('button[data-space-name="PriorSpace"]');
  await priorSpacePill.click();
  await membersFrame
    .locator("#membersTitle")
    .getByText("PriorSpace", { exact: true })
    .waitFor({ state: "visible", timeout: 15000 });
  assert.equal(
    await membersFrame.getByText("Alice Primary").count(),
    0,
    "Updating Personal Space default profile MUST NOT overwrite existing Spaces",
  );
  await srvSpacePill.click();
  await membersFrame
    .locator("#membersTitle")
    .getByText("SrvSpace", { exact: true })
    .waitFor({ state: "visible", timeout: 15000 });

  const peerHex = "bb".repeat(32);
  const srvSpaceHex = await membersFrame.locator("body").evaluate(async (_el, peer) => {
    const spaces = await globalThis.spacekernel.spaces.list();
    const shared = spaces.find((s) => !s.isPersonal && s.name === "SrvSpace");
    const personal = spaces.find((s) => s.isPersonal);
    if (!shared) throw new Error("SrvSpace not found in spaces.list");
    if (!personal) throw new Error("Personal Space not found in spaces.list");
    await globalThis.spacekernel.fs.writeText(
      `/spaces/${personal.spaceHex}/data/.config/members/aliases.json`,
      JSON.stringify({ schema_version: 1, aliases: { [peer]: { alias: "Peer Private Alias", updatedAtMs: 1 } } }),
    );
    return shared.spaceHex;
  }, peerHex);

  // 3. Open Chat -> connect to std.members.directory@1 (cold-starts sys.members::directory headless worker!).
  const { appFrame: chatFrame } = await launchApp(page, workbenchFrame, "sys.chat");
  await chatFrame.locator("body").waitFor({ state: "visible", timeout: 15000 });
  const dirCheck = await chatFrame.locator("body").evaluate(
    async (_el, { spaceHex, peer }) => {
      await globalThis.spacekernel.ready();
      const mounts = await globalThis.spacekernel.fs.mounts();
      const hasLegacyAliasMount = mounts.some((m) =>
        String(m.mountPoint || "").includes("member_aliases"),
      );
      const conn = await globalThis.spacekernel.srv.connect({
        kind: "contract",
        contract: "std.members.directory@1",
      });
      try {
        const desc = await conn.call("meta.describe", {});
        const membersReply = await conn.call("listMembers", { spaceHex });
        const aliasesReply = await conn.call("listAliases", {});
        const stream = conn.callStream("streamMembers", { spaceHex, chunkSize: 1 });
        const chunks = [];
        for await (const ch of stream) {
          chunks.push(ch.data);
        }
        const streamRes = await stream.result;
        return {
          hasLegacyAliasMount,
          desc: desc.data,
          members: membersReply.data?.members ?? [],
          peerAlias: aliasesReply.data?.aliases?.[peer] ?? null,
          chunkCount: chunks.length,
          streamRes: streamRes.data,
        };
      } finally {
        await conn.close();
      }
    },
    { spaceHex: srvSpaceHex, peer: peerHex },
  );
  assert.equal(dirCheck.hasLegacyAliasMount, false, "Chat must never mount legacy /home/etc/member_aliases.json");
  assert.equal(dirCheck.desc.contract, "std.members.directory@1");
  assert.equal(dirCheck.desc.readOnly, true);
  assert.equal(dirCheck.members[0]?.displayName, "Alice Primary");
  assert.equal(dirCheck.peerAlias, "Peer Private Alias");
  assert.ok(dirCheck.chunkCount >= 1);
  assert.equal(dirCheck.streamRes.cancelled, false);

  // 4. Backdrop /srv handle passing (sys.files -> std.host.backdrop@1 -> sys.workbench).
  const { filesFrame } = await getWorkbenchAndFilesFrames(page, "SrvSpace");
  const backdropResult = await filesFrame.locator("body").evaluate(
    async (_el, { spaceHex, pngBytes }) => {
      const targetPath = `/spaces/${spaceHex}/data/backdrop.png`;
      await globalThis.spacekernel.fs.writeBytes(targetPath, new Uint8Array(pngBytes));
      const conn = await globalThis.spacekernel.srv.connect({
        kind: "contract",
        contract: "std.host.backdrop@1",
      });
      try {
        const reply = await conn.call(
          "setBackdrop",
          { slot: "workbench.backdrop" },
          { handles: [{ path: targetPath, writable: false, scope: "call" }] },
        );
        return reply.data;
      } finally {
        await conn.close();
      }
    },
    { spaceHex: srvSpaceHex, pngBytes: TINY_PNG_BYTES },
  );
  assert.equal(backdropResult.status, "applied");
  await workbenchFrame
    .locator('[data-testid="workbench-root"][data-has-wallpaper="true"]')
    .waitFor({ state: "visible", timeout: 15000 });
  const wbOpenMounts = await workbenchFrame.locator("body").evaluate(async () => {
    const mounts = await globalThis.spacekernel.fs.mounts();
    return mounts.filter((m) => String(m.mountPoint || "").startsWith("/open/"));
  });
  assert.deepEqual(
    wbOpenMounts,
    [],
    "Call-scoped backdrop /open/<handle> must be unmounted from workbench after setBackdrop returns",
  );

  // 5. Publish two competing Space service providers (org.e2e.alpha & org.e2e.beta) + org.e2e.caller.
  await filesFrame.locator("body").evaluate(
    async (_el, { spaceHex, alphaPkg, alphaWorker, betaPkg, betaWorker, callerPkg, callerHtml, iconSvg }) => {
      const writeApp = async (dir, files) => {
        await globalThis.spacekernel.fs.mkdir(dir).catch(() => {});
        await globalThis.spacekernel.fs.mkdir(`${dir}/assets`).catch(() => {});
        for (const [rel, text] of Object.entries(files)) {
          await globalThis.spacekernel.fs.writeText(`${dir}/${rel}`, text);
        }
      };
      const base = `/spaces/${spaceHex}/data/apps`;
      await globalThis.spacekernel.fs.mkdir(base, { writePolicy: "managers_only" }).catch(() => {});
      await writeApp(`${base}/org.e2e.alpha`, {
        "package.json": alphaPkg,
        "worker.js": alphaWorker,
        "assets/icon.svg": iconSvg,
      });
      await writeApp(`${base}/org.e2e.beta`, {
        "package.json": betaPkg,
        "worker.js": betaWorker,
        "assets/icon.svg": iconSvg,
      });
      await writeApp(`${base}/org.e2e.caller`, {
        "package.json": callerPkg,
        "index.html": callerHtml,
        "assets/icon.svg": iconSvg,
      });
    },
    {
      spaceHex: srvSpaceHex,
      alphaPkg: makeProviderManifest("org.e2e.alpha", "Alpha Echo"),
      alphaWorker: makeEchoProviderWorkerJs("alpha"),
      betaPkg: makeProviderManifest("org.e2e.beta", "Beta Echo"),
      betaWorker: makeEchoProviderWorkerJs("beta"),
      callerPkg: makeCallerManifest(),
      callerHtml: CALLER_INDEX_HTML,
      iconSvg: TEST_APP_ICON_SVG,
    },
  );

  // Install all 3 packages via sys.app-store + Trusted Host Install confirmation modal.
  const { appFrame: storeFrame } = await launchApp(page, workbenchFrame, "sys.app-store");
  await storeFrame.locator("body").waitFor({ state: "visible", timeout: 15000 });

  for (const pkgId of ["org.e2e.alpha", "org.e2e.beta", "org.e2e.caller"]) {
    const installPromise = storeFrame.locator("body").evaluate(
      async (_el, { spaceHex, id }) => {
        await globalThis.spacekernel.ready();
        return globalThis.spacekernel.pkg.installFromSource(`/data/apps/${id}`, {
          sourceSpaceHex: spaceHex,
        });
      },
      { spaceHex: srvSpaceHex, id: pkgId },
    );
    const installBtn = page.getByRole("button", { name: "Install", exact: true }).first();
    await installBtn.waitFor({ state: "visible", timeout: 15000 });
    if (pkgId === "org.e2e.caller") {
      // High-risk wildcard `srv:connect:*` must start unchecked by default and require explicit opt-in.
      const wildcardCapCheckbox = page
        .locator('label', { hasText: "srv:connect:*" })
        .locator('input[type="checkbox"]')
        .first();
      await wildcardCapCheckbox.waitFor({ state: "visible", timeout: 10000 });
      assert.equal(
        await wildcardCapCheckbox.isChecked(),
        false,
        "High-risk srv:connect:* capability must default to unchecked in PackageApprovalDialog",
      );
      await wildcardCapCheckbox.check();
    }
    await installBtn.click();
    const res = await installPromise;
    assert.equal(res.status, "installed");
    assert.equal(res.summary.appId, pkgId);
    await sleep(120);
  }

  // 6. Launch org.e2e.caller -> test unified Grant Sheet, Alpha provider,
  //    handle isolation & auto-unmount, streaming chunks, and AbortSignal cancellation.
  const { appFrame: callerFrame } = await launchApp(page, workbenchFrame, "org.e2e.caller");
  await callerFrame.locator('[data-testid="caller-ready"]').waitFor({ state: "visible", timeout: 15000 });
  await callerFrame.locator("body").evaluate(async () => {
    const deadline = Date.now() + 10000;
    while (!window.__callerReady && Date.now() < deadline) {
      await new Promise((r) => setTimeout(r, 30));
    }
  });

  const initialPerm = await callerFrame.locator("body").evaluate(() =>
    globalThis.spacekernel.permissions.query({
      kind: "capability",
      key: "srv:connect:org.e2e.echo@1",
    }),
  );
  assert.equal(initialPerm.state, "prompt");

  const grantAlphaPromise = callerFrame.locator("body").evaluate(() =>
    globalThis.spacekernel.permissions.request({
      kind: "capability",
      key: "srv:connect:org.e2e.echo@1",
    }),
  );
  const alwaysAllowBtn = page.getByRole("button", { name: "Always allow", exact: true }).first();
  await alwaysAllowBtn.waitFor({ state: "visible", timeout: 15000 });
  await alwaysAllowBtn.click();
  const grantAlpha = await grantAlphaPromise;
  assert.equal(grantAlpha.state, "granted");

  const alphaRun = await callerFrame.locator("body").evaluate(async (_el, spaceHex) => {
    const secretPath = `/spaces/${spaceHex}/data/secret.txt`;
    await globalThis.spacekernel.fs.writeText(secretPath, "zero-copy-secret");
    const conn = await globalThis.spacekernel.srv.connect({
      kind: "contract",
      contract: "org.e2e.echo@1",
    });
    try {
      const ping = await conn.call("ping", { nonce: "n1" });
      const inspected = await conn.call(
        "inspectHandle",
        {},
        { handles: [{ path: secretPath, writable: false, scope: "call" }] },
      );
      const afterUnmount = await conn.call("readRawPath", {
        path: inspected.data.handlePath,
      });

      const ticks = [];
      const stream = conn.callStream("streamTicks", { count: 3 });
      for await (const ch of stream) {
        ticks.push(ch.data.tick);
      }
      const streamDone = await stream.result;

      const ac = new AbortController();
      const hangStream = conn.callStream("hang", {}, { signal: ac.signal });
      await hangStream.callId;
      ac.abort();
      let cancelCode = null;
      try {
        await hangStream.result;
      } catch (err) {
        cancelCode = err && err.code ? String(err.code) : "Error";
      }
      await new Promise((r) => setTimeout(r, 80));
      const abortedCheck = await conn.call("wasAborted", {});

      return {
        ping: ping.data,
        inspected: inspected.data,
        afterUnmount: afterUnmount.data,
        ticks,
        streamDone: streamDone.data,
        cancelCode,
        serverSawAbort: abortedCheck.data?.lastAborted === true,
      };
    } finally {
      await conn.close();
    }
  }, srvSpaceHex);

  assert.equal(alphaRun.ping.provider, "alpha");
  assert.equal(alphaRun.ping.callerAppId, "org.e2e.caller");
  assert.equal(alphaRun.inspected.content, "zero-copy-secret");
  assert.equal(alphaRun.inspected.writeBlocked, true, "RO handle must reject writes");
  assert.equal(alphaRun.afterUnmount.readable, false, "Call-scoped handle must auto-unmount after reply");
  assert.deepEqual(alphaRun.ticks, [1, 2, 3]);
  assert.equal(alphaRun.streamDone.done, true);
  assert.equal(alphaRun.cancelCode, "Cancelled");
  assert.equal(alphaRun.serverSawAbort, true, "AbortSignal must propagate srv.cancel into worker");

  // 7. Hot-revoke org.e2e.echo@1 in Settings -> Permissions, verify immediate denial without restart!
  await launchApp(page, workbenchFrame, "sys.settings");
  await settingsFrame.locator('[data-testid="settings-nav-permissions"]').click();
  const callerCard = settingsFrame.locator('[data-testid="permissions-subject-org.e2e.caller"]').first();
  await callerCard.waitFor({ state: "visible", timeout: 15000 });
  const echoRow = callerCard.locator('[data-permission-row="srv:connect:org.e2e.echo@1"]').first();
  await echoRow.waitFor({ state: "visible", timeout: 15000 });
  await echoRow.getByRole("button", { name: "Deny", exact: true }).click();
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await sleep(150);

  await launchApp(page, workbenchFrame, "org.e2e.caller");
  const revokedErr = await callerFrame.locator("body").evaluate(async () => {
    try {
      await globalThis.spacekernel.srv.connect({
        kind: "contract",
        contract: "org.e2e.echo@1",
      });
      return null;
    } catch (err) {
      return String(err && err.code ? err.code : err);
    }
  });
  assert.equal(revokedErr, "PermissionDenied", "Hot-revoke must immediately block /srv connect");

  // 8. Reset back to Ask in Settings, re-request via Grant Sheet selecting Beta Echo provider,
  //    and verify live binding switch routes calls to org.e2e.beta!
  await launchApp(page, workbenchFrame, "sys.settings");
  await settingsFrame.locator('[data-testid="settings-nav-permissions"]').click();
  await callerCard.waitFor({ state: "visible", timeout: 15000 });
  await echoRow.getByRole("button", { name: "Ask", exact: true }).click();
  await page.getByRole("button", { name: "Apply", exact: true }).click();
  await sleep(150);

  await launchApp(page, workbenchFrame, "org.e2e.caller");
  const grantBetaPromise = callerFrame.locator("body").evaluate(() =>
    globalThis.spacekernel.permissions.request({
      kind: "capability",
      key: "srv:connect:org.e2e.echo@1",
    }),
  );
  await page.getByRole("button", { name: "Always allow", exact: true }).first().waitFor({
    state: "visible",
    timeout: 15000,
  });
  // Headless service-only packages must not clutter the Dock.
  assert.equal(await workbenchFrame.locator('[data-testid="dock-app-org.e2e.alpha"]').count(), 0);
  assert.equal(await workbenchFrame.locator('[data-testid="dock-app-org.e2e.beta"]').count(), 0);

  // Open the provider dropdown in the Unified Capability Grant Sheet and choose Beta Echo.
  await page.getByText(/Alpha Echo/).first().click();
  await sleep(150);
  await page.getByRole("menuitem", { name: /Beta Echo/ }).first().click();
  await sleep(100);
  await page.getByRole("button", { name: "Always allow", exact: true }).first().click();
  const grantBeta = await grantBetaPromise;
  assert.equal(grantBeta.state, "granted");

  const betaPing = await callerFrame.locator("body").evaluate(async () => {
    const conn = await globalThis.spacekernel.srv.connect({
      kind: "contract",
      contract: "org.e2e.echo@1",
    });
    try {
      return (await conn.call("ping", { nonce: "n2" })).data;
    } finally {
      await conn.close();
    }
  });
  assert.equal(betaPing.provider, "beta", "Binding switch must route subsequent connects to Beta Echo");
});

test("durable /open/<handle> directory picker survives folder rename and full browser reload", async ({
  page,
}) => {
  test.setTimeout(120000);
  const baseUrl = getBaseUrl();
  const profileUrl = `${baseUrl}/?profile=pw-durable-handle`;
  await bootApp(page, profileUrl);
  await createIdentity(page);
  await createSpaceViaFiles(page, "HandleSpace");

  const { workbenchFrame, filesFrame } = await getWorkbenchAndFilesFrames(page, "HandleSpace");
  const spaceHex = await filesFrame.locator("body").evaluate(async () => {
    const spaces = await globalThis.spacekernel.spaces.list();
    const shared = spaces.find((s) => !s.isPersonal && s.name === "HandleSpace");
    if (!shared) throw new Error("HandleSpace not found");
    const dir = `/spaces/${shared.spaceHex}/data/notes-v1`;
    await globalThis.spacekernel.fs.mkdir(dir);
    await globalThis.spacekernel.fs.writeText(`${dir}/keep.txt`, "persisted-across-reload");
    return shared.spaceHex;
  });

  // Launch Agent and call portal.pick for a persistent writable directory handle.
  const { appFrame: agentFrame } = await launchApp(page, workbenchFrame, "sys.agent");
  await agentFrame.locator('[data-testid="agent-root"]').waitFor({ state: "visible", timeout: 20000 });

  const pickPromise = agentFrame.locator("body").evaluate(
    (_el, spHex) =>
      globalThis.spacekernel.portal.pick({
        kind: "directory",
        writable: true,
        persistent: true,
        source: "space",
        initialSpaceHex: spHex,
      }),
    spaceHex,
  );

  // Navigate into notes-v1 in the Trusted Host Space Picker modal and confirm.
  const folderItem = page.getByText("notes-v1", { exact: true }).first();
  await folderItem.waitFor({ state: "visible", timeout: 15000 });
  await folderItem.click();
  await sleep(150);
  const selectFolderBtn = page.getByRole("button", { name: "Select this folder", exact: true }).first();
  await selectFolderBtn.waitFor({ state: "visible", timeout: 15000 });
  await selectFolderBtn.click();

  const picked = await pickPromise;
  assert.equal(picked.length, 1);
  const handlePath = picked[0].path;
  assert.ok(handlePath.startsWith("/open/"), `Expected /open/<handle>, got ${handlePath}`);
  assert.equal(picked[0].persistent, true);

  const beforeRename = await agentFrame
    .locator("body")
    .evaluate((_el, p) => globalThis.spacekernel.fs.readText(`${p}/keep.txt`), handlePath);
  assert.equal(beforeRename, "persisted-across-reload");

  // Rename the folder in Files -> durable handle MUST keep resolving by immutable object identity!
  await launchApp(page, workbenchFrame, "sys.files");
  await filesFrame.locator("body").evaluate(async (_el, spHex) => {
    await globalThis.spacekernel.fs.rename(
      `/spaces/${spHex}/data/notes-v1`,
      `/spaces/${spHex}/data/notes-renamed`,
    );
  }, spaceHex);

  await launchApp(page, workbenchFrame, "sys.agent");
  const afterRename = await agentFrame
    .locator("body")
    .evaluate((_el, p) => globalThis.spacekernel.fs.readText(`${p}/keep.txt`), handlePath);
  assert.equal(afterRename, "persisted-across-reload");

  // Reload browser completely and confirm the durable handle is auto-rehydrated in Agent!
  await bootApp(page, profileUrl);
  const wbAfterReload = await waitForWorkbenchReady(page, 25000);
  const { appFrame: agentAfterReload } = await launchApp(page, wbAfterReload, "sys.agent");
  await agentAfterReload
    .locator('[data-testid="agent-root"]')
    .waitFor({ state: "visible", timeout: 20000 });
  const afterReload = await agentAfterReload
    .locator("body")
    .evaluate(async (_el, p) => {
      await globalThis.spacekernel.ready();
      return globalThis.spacekernel.fs.readText(`${p}/keep.txt`);
    }, handlePath);
  assert.equal(afterReload, "persisted-across-reload");
});
