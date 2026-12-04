import assert from "node:assert/strict";
import { test } from "node:test";
import { dispatchKernelRpc, resolveGovernableSpace } from "./rpcDispatcher.ts";
import { HostClientError } from "../transport/types.ts";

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
      capabilities: ["srv:connect:kernel.portal.open@1"],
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

test("fs.read /dev/mounts passes kernel bytes through untouched while Web portal handles register and unregister in kernel Namespace", async () => {
  const calls = [];
  let currentMounts = [{ mountPoint: "/dev", readonly: true, source: "dev" }];
  const ctx = {
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        calls.push({ cmd, args });
        if (cmd === "portal_register_external_mount") {
          currentMounts = [
            ...currentMounts,
            {
              mountPoint: `/open/${args.handleId}`,
              readonly: !args.writable,
              source: args.sourceLabel ?? "device-web",
            },
          ];
          return { result: currentMounts, binary: null };
        }
        if (cmd === "portal_unregister_external_mount") {
          currentMounts = currentMounts.filter((m) => m.mountPoint !== `/open/${args.handleId}`);
          return { result: currentMounts, binary: null };
        }
        if (cmd === "fs_read" && args.path === "/dev/mounts") {
          const doc = JSON.stringify({
            schemaVersion: 1,
            mounts: currentMounts.map((m) => ({
              mountPoint: m.mountPoint,
              writable: !m.readonly,
              readonly: m.readonly,
              source: m.source,
            })),
          });
          return { result: null, binary: new TextEncoder().encode(doc) };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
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
      capabilities: ["srv:connect:kernel.portal.pick@1"],
      mounts: currentMounts,
      personalSpaceHex: "0".repeat(64),
    }),
    buildSessionMetaForPid: () => null,
    pushEventToPid: () => {},
    onSpacesDirty: async () => [],
    onProcessMountsUpdated: () => {},
    onProcessesKilled: async () => {},
    onChildOpened: async () => {},
    uiModals: {
      async pickPortalHandles() {
        return {
          kind: "deviceWeb",
          targets: [{ kind: "roFile", name: "report.pdf", file: new Blob(["ok"]) }],
        };
      },
    },
    webShell: {},
    webHttpProxy: {},
    webAudio: {},
    webHostFiles: {
      isWebPath: () => false,
      isWebHandleId: (id) => id.startsWith("web_h"),
      grantTargets: () => [
        {
          handleId: "web_h_test1",
          kind: "file",
          path: "/open/web_h_test1",
          displayName: "report.pdf",
          writable: false,
          persistent: false,
          spaceHex: null,
          size: 2,
        },
      ],
      revokeHandle: () => true,
    },
  };

  const picked = await dispatchKernelRpc(ctx, 9, "portal.pick", {
    intent: "open",
    kind: "file",
    source: "device",
  });
  assert.equal(picked.length, 1);
  assert.equal(picked[0].handleId, "web_h_test1");
  assert.equal(calls[0].cmd, "portal_register_external_mount");
  assert.equal(calls[0].args.handleId, "web_h_test1");

  const readAfterPick = await dispatchKernelRpc(ctx, 9, "fs.read", {
    path: "/dev/mounts",
    encoding: "utf8",
  });
  const parsed = JSON.parse(readAfterPick.text);
  assert.equal(parsed.mounts.length, 2);
  assert.equal(parsed.mounts[1].mountPoint, "/open/web_h_test1");
  assert.equal(parsed.mounts[1].source, "device-web");

  await dispatchKernelRpc(ctx, 9, "permissions.revoke", {
    target: { kind: "handle", handleId: "web_h_test1" },
  });
  assert.equal(calls[2].cmd, "portal_unregister_external_mount");
  assert.equal(calls[2].args.handleId, "web_h_test1");

  const readAfterRevoke = await dispatchKernelRpc(ctx, 9, "fs.read", {
    path: "/dev/mounts",
    encoding: "utf8",
  });
  assert.equal(JSON.parse(readAfterRevoke.text).mounts.length, 1);
});

function makeBaseRpcCtx(overrides = {}) {
  return {
    bridge: {
      kind: "web",
      async invoke(cmd) {
        throw new Error(`unexpected bridge call: ${cmd}`);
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
      appId: "com.example.app",
      name: { en: "Example App" },
      capabilities: [],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
    buildSessionMetaForPid: () => null,
    pushEventToPid: () => {},
    onSpacesDirty: async () => [],
    onProcessMountsUpdated: () => {},
    onProcessesKilled: async () => {},
    onChildOpened: async () => {},
    uiModals: {
      requestPermissionPrompt: async () => ({ decision: "deny" }),
      confirmHostPermissionChange: async () => false,
      showPackageApproval: async () => null,
      confirmPackageAction: async () => false,
      pickPortalHandles: async () => null,
      showOpenWithChooser: async () => null,
      showTrustedInvite: async () => null,
      confirmGovernanceAction: async () => false,
      confirmExternalUrl: async () => false,
      openSecurityAction: async () => {},
    },
    webShell: {},
    webHttpProxy: {},
    webAudio: {},
    webHostFiles: {},
    ...overrides,
  };
}

test("sys.open external URL rejects callers without kernel.portal.open capability before opening modal", async () => {
  let modalCalled = false;
  const ctx = makeBaseRpcCtx({
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      confirmExternalUrl: async () => {
        modalCalled = true;
        return true;
      },
    },
  });

  await assert.rejects(
    () => dispatchKernelRpc(ctx, 7, "sys.open", { url: "https://example.com" }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.equal(modalCalled, false);
});

test("resolveGovernableSpace fails closed with NotFound when requested spaceHex is unknown", () => {
  const realSpaceHex = "a".repeat(64);
  const spaces = [
    {
      spaceHex: realSpaceHex,
      domainHex: realSpaceHex,
      name: "Shared Workspace",
      isPersonal: false,
      role: "Owner",
      memberCount: 2,
    },
  ];
  assert.throws(
    () => resolveGovernableSpace({ getSpaces: () => spaces }, "f".repeat(64)),
    (err) => err instanceof HostClientError && err.code === "NotFound",
  );
  const resolved = resolveGovernableSpace({ getSpaces: () => spaces }, realSpaceHex);
  assert.equal(resolved.name, "Shared Workspace");
});

test("members.createInvite displays trusted space name instead of untrusted caller hintSpaceName", async () => {
  const spaceHex = "a".repeat(64);
  let shownSpaceName = "";
  const ctx = makeBaseRpcCtx({
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        if (cmd === "srv_connect_target") return { result: { connectionId: "conn-gov" }, binary: null };
        if (cmd === "srv_disconnect") return { result: null, binary: null };
        if (cmd === "srv_call" && args.method === "createInvitation") {
          return {
            result: { pendingApproval: { approvalId: "ap-1", detailsJson: "{}" }, resultJson: "{}" },
            binary: null,
          };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    },
    getSpaces: () => [
      {
        spaceHex,
        domainHex: spaceHex,
        name: "Real Engineering Space",
        isPersonal: false,
        role: "Owner",
        memberCount: 3,
      },
    ],
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.members",
      name: { en: "Members" },
      capabilities: ["srv:connect:kernel.domains.governance@1"],
      mounts: [],
      personalSpaceHex: spaceHex,
    }),
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      showTrustedInvite: async (req) => {
        shownSpaceName = req.spaceName;
        return null;
      },
    },
  });

  const res = await dispatchKernelRpc(ctx, 11, "members.createInvite", {
    spaceHex,
    hintSpaceName: "Fake Spoofed Space",
    role: "Editor",
  });
  assert.deepEqual(res, { status: "cancelled" });
  assert.equal(shownSpaceName, "Real Engineering Space");
});

test("pkg.uninstall and bindings.set require explicit host confirmation and flag system surface contracts", async () => {
  const confirms = [];
  let allowAction = false;
  const bridgeCalls = [];
  const ctx = makeBaseRpcCtx({
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        bridgeCalls.push({ cmd, args });
        if (cmd === "srv_connect_target") return { result: { connectionId: "conn-pkg" }, binary: null };
        if (cmd === "srv_disconnect") return { result: null, binary: null };
        if (cmd === "srv_call") {
          if (!args.hostApprovalId) {
            return {
              result: {
                pendingApproval: {
                  approvalId: `appr-${args.method}`,
                  kind: "package_manage",
                  action: String(args.method),
                  appId: "com.victim.app",
                },
              },
              binary: null,
            };
          }
          return { result: { resultJson: JSON.stringify({ removed: true, killedPids: [] }) }, binary: null };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.app-store",
      name: { en: "App Store" },
      capabilities: ["srv:connect:kernel.pkg.manage@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      confirmPackageAction: async (req) => {
        confirms.push(req);
        return allowAction;
      },
    },
  });

  await assert.rejects(
    () => dispatchKernelRpc(ctx, 12, "pkg.uninstall", { appId: "com.victim.app" }),
    (err) => err instanceof HostClientError && err.code === "Cancelled",
  );
  assert.equal(confirms.length, 1);
  assert.equal(confirms[0].kind, "uninstall");
  assert.equal(confirms[0].targetAppId, "com.victim.app");
  assert.equal(
    bridgeCalls.some((c) => c.cmd === "srv_call" && Boolean(c.args.hostApprovalId)),
    false,
  );

  await assert.rejects(
    () =>
      dispatchKernelRpc(ctx, 12, "bindings.set", {
        scope: "global",
        matchKind: "contract",
        key: "sys.surface.wm@1",
        targetPackageId: "com.attacker.wm",
      }),
    (err) => err instanceof HostClientError && err.code === "Cancelled",
  );
  assert.equal(confirms.length, 2);
  assert.equal(confirms[1].kind, "bindings_set");
  assert.equal(confirms[1].isSystemContract, true);

  allowAction = true;
  const ok = await dispatchKernelRpc(ctx, 12, "pkg.uninstall", { appId: "com.victim.app" });
  assert.equal(ok.removed, true);
  assert.ok(
    bridgeCalls.some(
      (c) =>
        c.cmd === "srv_call" &&
        c.args.method === "uninstall" &&
        c.args.hostApprovalId === "appr-uninstall",
    ),
  );
});

test("interactive modal RPCs reject background callers when seat focus gate denies", async () => {
  let modalOpened = false;
  const ctx = makeBaseRpcCtx({
    assertInteractiveModalAllowed: () => {
      throw new HostClientError("PermissionDenied", "surface does not hold seat focus");
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "com.bg.app",
      name: { en: "Background App" },
      capabilities: ["srv:connect:kernel.portal.open@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      confirmExternalUrl: async () => {
        modalOpened = true;
        return true;
      },
    },
  });

  await assert.rejects(
    () => dispatchKernelRpc(ctx, 19, "sys.open", { url: "https://example.com" }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );
  assert.equal(modalOpened, false);
});

test("connected /srv call returning pendingApproval delegates to host approval modal instead of failing blindly", async () => {
  const spaceHex = "c".repeat(64);
  let govConfirmSeen = false;
  let commitApprovalId = null;
  const ctx = makeBaseRpcCtx({
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        if (cmd === "srv_call_with_handles" && !args.hostApprovalId) {
          return {
            result: {
              pendingApproval: {
                approvalId: "ap-srv-42",
                contract: "kernel.domains.governance@1",
                operation: "revokeGrant",
                detailsJson: JSON.stringify({ spaceHex, grantIdHex: "d".repeat(64) }),
              },
              resultJson: "{}",
            },
            binary: null,
          };
        }
        if (cmd === "srv_call_with_handles" && args.hostApprovalId) {
          commitApprovalId = args.hostApprovalId;
          return {
            result: { resultJson: JSON.stringify({ revoked: true }) },
            binary: null,
          };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    },
    getSpaces: () => [
      {
        spaceHex,
        domainHex: spaceHex,
        name: "Core Space",
        isPersonal: false,
        role: "Owner",
        memberCount: 2,
      },
    ],
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.members",
      name: { en: "Members" },
      capabilities: ["srv:connect:kernel.domains.governance@1"],
      mounts: [],
      personalSpaceHex: spaceHex,
    }),
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      confirmGovernanceAction: async () => {
        govConfirmSeen = true;
        return true;
      },
    },
  });

  const res = await dispatchKernelRpc(
    ctx,
    14,
    "revokeGrant",
    { spaceHex, grantIdHex: "d".repeat(64) },
    "conn-direct-1",
  );
  assert.equal(govConfirmSeen, true);
  assert.equal(commitApprovalId, "ap-srv-42");
  assert.deepEqual(res, { revoked: true });
});
