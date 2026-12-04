import assert from "node:assert/strict";
import { test } from "node:test";
import { dispatchKernelRpc } from "./rpcDispatcher.ts";

test("cancelling members.revokeGrant preserves the cached invite bundle so showInviteCode still works", async () => {
  const spaceHex = "a".repeat(64);
  const grantIdHex = "b".repeat(64);
  const shownInvites = [];
  let confirmRevoke = false;

  const ctx = {
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        if (cmd === "srv_connect_target") {
          return { result: { connectionId: "conn-1" }, binary: null };
        }
        if (cmd === "srv_disconnect") {
          return { result: null, binary: null };
        }
        if (cmd === "srv_call" && args.method === "createInvitation" && !args.hostApprovalId) {
          return {
            result: {
              pendingApproval: { approvalId: "ap-create", detailsJson: "{}" },
              resultJson: "{}",
            },
            binary: null,
          };
        }
        if (cmd === "srv_call" && args.method === "createInvitation" && args.hostApprovalId) {
          return {
            result: {
              resultJson: JSON.stringify({
                invitationHex: grantIdHex,
                domainHex: spaceHex,
                bundleHex: "cafe0123456789",
              }),
            },
            binary: null,
          };
        }
        if (cmd === "srv_call" && args.method === "revokeGrant" && !args.hostApprovalId) {
          return {
            result: {
              pendingApproval: { approvalId: "ap-revoke", detailsJson: "{}" },
              resultJson: "{}",
            },
            binary: null,
          };
        }
        if (cmd === "srv_call" && args.method === "revokeGrant" && args.hostApprovalId) {
          return {
            result: { resultJson: JSON.stringify({ revoked: true }) },
            binary: null,
          };
        }
        if (cmd === "srv_call" && args.method === "listGrants") {
          return {
            result: {
              resultJson: JSON.stringify([
                { grantIdHex, lifecycle: "active", role: "Editor" },
              ]),
            },
            binary: null,
          };
        }
        throw new Error(`unexpected bridge call: ${cmd} ${JSON.stringify(args)}`);
      },
    },
    nodeId: 42,
    rootDir: "/tmp",
    getWorkbenchPid: () => 1,
    getWorkspace: () => null,
    getPreferences: () => ({
      locale: "zhCn",
      theme: "system",
      uiScale: 1,
      network: { relays: [], localDiscovery: true },
    }),
    getTokens: () => ({}),
    getIsDark: () => false,
    getAppEnv: () => ({}),
    getEffectiveUiScale: () => 1,
    updatePreferences: async (p) => p,
    getSpaces: () => [
      {
        spaceHex,
        domainHex: spaceHex,
        name: "Team Space",
        isPersonal: false,
        role: "Owner",
        memberCount: 2,
      },
    ],
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.members",
      name: { en: "Members", zh: "成员" },
      capabilities: [
        "srv:connect:kernel.domains.governance@1",
        "srv:connect:kernel.domains.all.read@1",
      ],
      personalSpaceHex: spaceHex,
    }),
    buildSessionMetaForPid: () => null,
    pushEventToPid: () => {},
    onSpacesDirty: async () => [],
    onProcessMountsUpdated: () => {},
    onProcessesKilled: async () => {},
    onChildOpened: async () => {},
    uiModals: {
      showTrustedInvite: async (req) => {
        if (req.existingInvitation) {
          shownInvites.push(req.existingInvitation);
          return null;
        }
        const created = await req.onConfirm(
          req.requestedRole,
          req.audience,
          req.expiresAtUnixSecs,
        );
        shownInvites.push(created);
        return {
          ...created,
          role: req.requestedRole,
          restricted: req.audience.kind === "targeted",
        };
      },
      confirmGovernanceAction: async () => confirmRevoke,
    },
    webShell: {},
    webHttpProxy: {},
    webAudio: {},
    webHostFiles: {},
  };

  await dispatchKernelRpc(ctx, 10, "members.createInvite", {
    spaceHex,
    role: "Editor",
  });
  assert.equal(shownInvites.length, 1);

  // User clicks Revoke and then clicks Cancel in the host confirmation dialog
  const revokeRes = await dispatchKernelRpc(ctx, 10, "members.revokeGrant", {
    spaceHex,
    grantIdHex,
  });
  assert.deepEqual(revokeRes, { status: "cancelled" });

  // The active invite code must STILL be available to re-display!
  const listed = await dispatchKernelRpc(ctx, 10, "members.listGrants", { spaceHex });
  assert.equal(listed[0].canShowCode, true);

  const reshow = await dispatchKernelRpc(ctx, 10, "members.showInviteCode", {
    spaceHex,
    grantIdHex,
  });
  assert.deepEqual(reshow, { status: "shown" });
  assert.equal(shownInvites.length, 2);

  // Once the user actually confirms Revoke, the cached invite bundle IS evicted
  confirmRevoke = true;
  await dispatchKernelRpc(ctx, 10, "members.revokeGrant", {
    spaceHex,
    grantIdHex,
  });
  const afterConfirmedRevoke = await dispatchKernelRpc(ctx, 10, "members.showInviteCode", {
    spaceHex,
    grantIdHex,
  });
  assert.deepEqual(afterConfirmedRevoke, { status: "unavailable" });
});

test("sys.open external URL confirmation resolves localized app display name for zh locale", async () => {
  let capturedAppName = "";
  const ctx = {
    bridge: { kind: "web", async invoke() { throw new Error("unused"); } },
    nodeId: 1,
    rootDir: "/tmp",
    getWorkbenchPid: () => 1,
    getWorkspace: () => null,
    getPreferences: () => ({
      locale: "zhCn",
      theme: "system",
      uiScale: 1,
      network: { relays: [], localDiscovery: true },
    }),
    getTokens: () => ({}),
    getIsDark: () => false,
    getAppEnv: () => ({}),
    getEffectiveUiScale: () => 1,
    updatePreferences: async (p) => p,
    getSpaces: () => [],
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.chat",
      name: { en: "Chat", zh: "聊天" },
      capabilities: [],
      personalSpaceHex: null,
    }),
    buildSessionMetaForPid: () => null,
    pushEventToPid: () => {},
    onSpacesDirty: async () => [],
    onProcessMountsUpdated: () => {},
    onProcessesKilled: async () => {},
    onChildOpened: async () => {},
    uiModals: {
      confirmExternalUrl: async (req) => {
        capturedAppName = req.appName;
        return false;
      },
    },
    webShell: {},
    webHttpProxy: {},
    webAudio: {},
    webHostFiles: {},
  };

  const res = await dispatchKernelRpc(ctx, 7, "sys.open", { url: "https://example.com" });
  assert.deepEqual(res, { status: "cancelled" });
  assert.equal(capturedAppName, "聊天");
});

test("fs.read /dev/mounts appends webHostFiles mounts to the kernel mount table", async () => {
  const kernelDoc = JSON.stringify({
    schemaVersion: 1,
    mounts: [{ mountPoint: "/dev", writable: false, readonly: true, source: "dev" }],
  });
  const ctx = {
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        assert.equal(cmd, "fs_read");
        assert.equal(args.path, "/dev/mounts");
        return { result: null, binary: new TextEncoder().encode(kernelDoc) };
      },
    },
    nodeId: 1,
    rootDir: "/tmp",
    getWorkbenchPid: () => 1,
    getWorkspace: () => null,
    getPreferences: () => ({
      locale: "enUs",
      themeMode: "system",
      uiScaleMode: "auto",
      uiScalePct: 100,
      surfacePrefs: {},
      network: {
        useOfficialRelays: true,
        customRelayUrls: [],
        enableLanDiscovery: true,
        assistOfflineSync: false,
        offlineSyncCacheMb: 128,
      },
    }),
    getTokens: () => ({}),
    getIsDark: () => false,
    getAppEnv: () => ({}),
    getEffectiveUiScale: () => 1,
    updatePreferences: async (p) => p,
    getSpaces: () => [],
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.files",
      name: { en: "Files" },
      capabilities: [],
      personalSpaceHex: "0".repeat(64),
    }),
    buildSessionMetaForPid: () => null,
    pushEventToPid: () => {},
    onSpacesDirty: async () => [],
    onProcessMountsUpdated: () => {},
    onProcessesKilled: async () => {},
    onChildOpened: async () => {},
    uiModals: {},
    webShell: {},
    webHttpProxy: {},
    webAudio: {},
    webHostFiles: {
      isWebPath: () => false,
      listMountsForPid: (pid) =>
        pid === 9
          ? [{ mountPoint: "/open/web-h1", readonly: true, source: "web-file:report.pdf" }]
          : [],
    },
  };

  const res = await dispatchKernelRpc(ctx, 9, "fs.read", { path: "/dev/mounts", encoding: "utf8" });
  const parsed = JSON.parse(res.text);
  assert.equal(parsed.schemaVersion, 1);
  assert.equal(parsed.mounts.length, 2);
  assert.equal(parsed.mounts[0].mountPoint, "/dev");
  assert.equal(parsed.mounts[1].mountPoint, "/open/web-h1");
  assert.equal(parsed.mounts[1].writable, false);
  assert.equal(parsed.mounts[1].readonly, true);
  assert.equal(parsed.mounts[1].source, "web-file:report.pdf");
});
