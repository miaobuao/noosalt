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
        offlineSyncCacheMb: 512,
        offlineSyncPerMailboxMb: 16,
        blindFileCacheMb: 2048,
        perSourceFileCacheMb: 64,
        blindCustodianWhitelistOnly: false,
        autoBlindFileMaxMb: 64,
        blindDedicatedOnly: false,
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
        offlineSyncCacheMb: 512,
        offlineSyncPerMailboxMb: 16,
        blindFileCacheMb: 2048,
        perSourceFileCacheMb: 64,
        blindCustodianWhitelistOnly: false,
        autoBlindFileMaxMb: 64,
        blindDedicatedOnly: false,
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

test("host.updatePreferences forwards and merges all 11 NetworkPreferences fields without stale 8192 MiB cap", async () => {
  let storedPrefs = makeBaseRpcCtx().getPreferences();
  const ctx = makeBaseRpcCtx({
    getPreferences: () => storedPrefs,
    updatePreferences: async (next) => {
      storedPrefs = next;
      return next;
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.settings",
      name: { en: "Settings" },
      capabilities: ["srv:connect:kernel.host.prefs.write@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  // Update all 11 fields including capacities well above the former 8192 MiB ceiling.
  const first = await dispatchKernelRpc(ctx, 21, "host.updatePreferences", {
    network: {
      useOfficialRelays: false,
      customRelayUrls: ["https://relay.example.com"],
      enableLanDiscovery: false,
      assistOfflineSync: true,
      offlineSyncCacheMb: 32768,
      offlineSyncPerMailboxMb: 128,
      blindFileCacheMb: 65536,
      perSourceFileCacheMb: 256,
      blindCustodianWhitelistOnly: true,
      autoBlindFileMaxMb: 128,
      blindDedicatedOnly: true,
    },
  });

  assert.deepEqual(first.network, {
    useOfficialRelays: false,
    customRelayUrls: ["https://relay.example.com"],
    enableLanDiscovery: false,
    assistOfflineSync: true,
    offlineSyncCacheMb: 32768,
    offlineSyncPerMailboxMb: 128,
    blindFileCacheMb: 65536,
    perSourceFileCacheMb: 256,
    blindCustodianWhitelistOnly: true,
    autoBlindFileMaxMb: 128,
    blindDedicatedOnly: true,
  });

  // Partial update: switch to message-only mode (blindFileCacheMb: 0) while preserving all other fields.
  const second = await dispatchKernelRpc(ctx, 21, "host.updatePreferences", {
    network: {
      blindFileCacheMb: 0,
      autoBlindFileMaxMb: 0,
    },
  });

  assert.deepEqual(second.network, {
    useOfficialRelays: false,
    customRelayUrls: ["https://relay.example.com"],
    enableLanDiscovery: false,
    assistOfflineSync: true,
    offlineSyncCacheMb: 32768,
    offlineSyncPerMailboxMb: 128,
    blindFileCacheMb: 0,
    perSourceFileCacheMb: 256,
    blindCustodianWhitelistOnly: true,
    autoBlindFileMaxMb: 0,
    blindDedicatedOnly: true,
  });
});

test("host.updatePreferences rejects non-integer, out-of-range, and cross-field invalid NetworkPreferences with InvalidInput", async () => {
  let updateCalls = 0;
  const ctx = makeBaseRpcCtx({
    updatePreferences: async (next) => {
      updateCalls += 1;
      return next;
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.settings",
      name: { en: "Settings" },
      capabilities: ["srv:connect:kernel.host.prefs.write@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  const invalidPayloads = [
    { offlineSyncCacheMb: Number.NaN },
    { blindFileCacheMb: Number.POSITIVE_INFINITY },
    { offlineSyncCacheMb: Number.NEGATIVE_INFINITY },
    { autoBlindFileMaxMb: null },
    { perSourceFileCacheMb: "64" },
    { blindFileCacheMb: -1 },
    { autoBlindFileMaxMb: -5 },
    { offlineSyncCacheMb: 512.5 },
    { offlineSyncCacheMb: 63 },
    { offlineSyncPerMailboxMb: 0 },
    { perSourceFileCacheMb: 7 },
    { offlineSyncCacheMb: 8_589_934_592 },
    { blindFileCacheMb: 8_589_934_592 },
    { perSourceFileCacheMb: 4_294_967_296 },
    { autoBlindFileMaxMb: 4_294_967_296 },
    { offlineSyncCacheMb: 128, offlineSyncPerMailboxMb: 256 },
    { offlineSyncPerMailboxMb: 1024 },
  ];

  for (const network of invalidPayloads) {
    await assert.rejects(
      () => dispatchKernelRpc(ctx, 22, "host.updatePreferences", { network }),
      (err) => err instanceof HostClientError && err.code === "InvalidInput",
      `expected InvalidInput for ${JSON.stringify(network)}`,
    );
  }
  assert.equal(updateCalls, 0);
});

test("spaces.touchHot enforces kernel.spaces.read@1 and forwards touch_space_hot with callerPid", async () => {
  const spaceHex = "e".repeat(64);
  const bridgeCalls = [];

  const deniedCtx = makeBaseRpcCtx({
    getProcessSummary: (pid) => ({
      pid,
      appId: "com.untrusted.app",
      name: { en: "Untrusted" },
      capabilities: [],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });
  await assert.rejects(
    () => dispatchKernelRpc(deniedCtx, 31, "spaces.touchHot", { spaceHex }),
    (err) => err instanceof HostClientError && err.code === "PermissionDenied",
  );

  const allowedCtx = makeBaseRpcCtx({
    nodeId: 77,
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        bridgeCalls.push({ cmd, args });
        if (cmd === "touch_space_hot") {
          return { result: null, binary: null };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.chat",
      name: { en: "Chat" },
      capabilities: ["srv:connect:kernel.spaces.read@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  await assert.rejects(
    () => dispatchKernelRpc(allowedCtx, 32, "spaces.touchHot", { spaceHex: "   " }),
    (err) => err instanceof HostClientError && err.code === "InvalidInput",
  );
  for (const badHex of ["not-a-hex", "e".repeat(63), "e".repeat(65), "g".repeat(64)]) {
    await assert.rejects(
      () => dispatchKernelRpc(allowedCtx, 32, "spaces.touchHot", { spaceHex: badHex }),
      (err) => err instanceof HostClientError && err.code === "InvalidInput",
    );
  }

  const res = await dispatchKernelRpc(allowedCtx, 32, "spaces.touchHot", {
    spaceHex: ` ${spaceHex.toUpperCase()} `,
  });
  assert.equal(res, null);
  assert.deepEqual(bridgeCalls, [
    {
      cmd: "touch_space_hot",
      args: { nodeId: 77, callerPid: 32, spaceHex },
    },
  ]);
});

test("host.openSecurityAction authorizes blind_dedicated_nodes and blind_access_tokens under kernel.portal.security.account@1", async () => {
  const checkedContracts = [];
  const srvCalls = [];
  const openedActions = [];

  const deniedCtx = makeBaseRpcCtx({
    getProcessSummary: (pid) => ({
      pid,
      appId: "com.untrusted.app",
      name: { en: "Untrusted" },
      capabilities: ["srv:connect:kernel.portal.security.space@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  for (const action of ["blind_dedicated_nodes", "blind_access_tokens"]) {
    await assert.rejects(
      () => dispatchKernelRpc(deniedCtx, 41, "host.openSecurityAction", { action }),
      (err) => err instanceof HostClientError && err.code === "PermissionDenied",
    );
  }

  const allowedCtx = makeBaseRpcCtx({
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        if (cmd === "srv_connect_target") {
          checkedContracts.push(args.target.contract);
          return { result: { connectionId: "conn-sec" }, binary: null };
        }
        if (cmd === "srv_call") {
          srvCalls.push({ method: args.method, params: JSON.parse(args.paramsJson) });
          return { result: { resultJson: "{}" }, binary: null };
        }
        if (cmd === "srv_disconnect") {
          return { result: null, binary: null };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.settings",
      name: { en: "Settings" },
      capabilities: ["srv:connect:kernel.portal.security.account@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      openSecurityAction: async (action) => {
        openedActions.push(action);
      },
    },
  });

  await dispatchKernelRpc(allowedCtx, 42, "host.openSecurityAction", {
    action: "blind_dedicated_nodes",
  });
  await dispatchKernelRpc(allowedCtx, 42, "host.openSecurityAction", {
    action: "blind_access_tokens",
  });

  assert.deepEqual(checkedContracts, [
    "kernel.portal.security.account@1",
    "kernel.portal.security.account@1",
  ]);
  assert.deepEqual(srvCalls, [
    { method: "check", params: { action: "blind_dedicated_nodes" } },
    { method: "check", params: { action: "blind_access_tokens" } },
  ]);
  assert.deepEqual(openedActions, ["blind_dedicated_nodes", "blind_access_tokens"]);

  // Background callers without seat focus must be rejected before opening either modal.
  const backgroundOpened = [];
  const bgCtx = makeBaseRpcCtx({
    assertInteractiveModalAllowed: () => {
      throw new HostClientError("PermissionDenied", "surface does not hold seat focus");
    },
    bridge: allowedCtx.bridge,
    getProcessSummary: allowedCtx.getProcessSummary,
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      openSecurityAction: async (action) => {
        backgroundOpened.push(action);
      },
    },
  });

  for (const action of ["blind_dedicated_nodes", "blind_access_tokens"]) {
    await assert.rejects(
      () => dispatchKernelRpc(bgCtx, 43, "host.openSecurityAction", { action }),
      (err) => err instanceof HostClientError && err.code === "PermissionDenied",
    );
  }
  assert.deepEqual(backgroundOpened, []);
});

test("host.openSecurityAction authorizes push_custom_agent and push_issue_invite under kernel.portal.security.account@1", async () => {
  const checkedContracts = [];
  const srvCalls = [];
  const openedActions = [];

  const deniedCtx = makeBaseRpcCtx({
    getProcessSummary: (pid) => ({
      pid,
      appId: "com.untrusted.app",
      name: { en: "Untrusted" },
      capabilities: ["srv:connect:kernel.portal.security.space@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  for (const action of ["push_custom_agent", "push_issue_invite"]) {
    await assert.rejects(
      () => dispatchKernelRpc(deniedCtx, 51, "host.openSecurityAction", { action }),
      (err) => err instanceof HostClientError && err.code === "PermissionDenied",
    );
  }

  const allowedCtx = makeBaseRpcCtx({
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        if (cmd === "srv_connect_target") {
          checkedContracts.push(args.target.contract);
          return { result: { connectionId: "conn-push-sec" }, binary: null };
        }
        if (cmd === "srv_call") {
          srvCalls.push({ method: args.method, params: JSON.parse(args.paramsJson) });
          return { result: { resultJson: "{}" }, binary: null };
        }
        if (cmd === "srv_disconnect") {
          return { result: null, binary: null };
        }
        throw new Error(`unexpected cmd: ${cmd}`);
      },
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.settings",
      name: { en: "Settings" },
      capabilities: ["srv:connect:kernel.portal.security.account@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
    uiModals: {
      ...makeBaseRpcCtx().uiModals,
      openSecurityAction: async (action) => {
        openedActions.push(action);
      },
    },
  });

  await dispatchKernelRpc(allowedCtx, 52, "host.openSecurityAction", {
    action: "push_custom_agent",
  });
  await dispatchKernelRpc(allowedCtx, 52, "host.openSecurityAction", {
    action: "push_issue_invite",
  });

  assert.deepEqual(checkedContracts, [
    "kernel.portal.security.account@1",
    "kernel.portal.security.account@1",
  ]);
  assert.deepEqual(srvCalls, [
    { method: "check", params: { action: "push_custom_agent" } },
    { method: "check", params: { action: "push_issue_invite" } },
  ]);
  assert.deepEqual(openedActions, ["push_custom_agent", "push_issue_invite"]);
});

test("host push RPCs enforce capabilities, validate domainId, and merge pushAgent network preferences", async () => {
  let storedPrefs = makeBaseRpcCtx().getPreferences();
  const bridgeCalls = [];

  const readOnlyCtx = makeBaseRpcCtx({
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.readonly",
      name: { en: "ReadOnly" },
      capabilities: ["srv:connect:kernel.host.prefs.read@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  for (const [method, params] of [
    ["host.setPushPreferences", { enabled: true }],
    ["host.setPushMutedDomain", { domainId: "a".repeat(64), muted: true }],
    ["host.triggerPushSync", {}],
    ["host.getPushAgentStatus", {}],
  ]) {
    await assert.rejects(
      () => dispatchKernelRpc(readOnlyCtx, 61, method, params),
      (err) => err instanceof HostClientError && err.code === "PermissionDenied",
    );
  }

  const settingsCtx = makeBaseRpcCtx({
    getPreferences: () => storedPrefs,
    updatePreferences: async (next) => {
      storedPrefs = next;
      return next;
    },
    bridge: {
      kind: "web",
      async invoke(cmd, args) {
        bridgeCalls.push({ cmd, args });
        if (cmd === "push_agent_public_status") {
          return { result: { mode: "private", platformSupported: true }, binary: null };
        }
        return {
          result: { enabled: true, previewEnabled: false, mutedDomainIds: [] },
          binary: null,
        };
      },
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.settings",
      name: { en: "Settings" },
      capabilities: [
        "srv:connect:kernel.host.prefs.read@1",
        "srv:connect:kernel.host.prefs.write@1",
        "srv:connect:kernel.host.node@1",
      ],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });

  // Invalid domainId fails closed.
  await assert.rejects(
    () =>
      dispatchKernelRpc(settingsCtx, 62, "host.setPushMutedDomain", {
        domainId: "not-hex",
        muted: true,
      }),
    (err) => err instanceof HostClientError && err.code === "InvalidInput",
  );

  // Clearing a custom relay MUST NOT be exposed as an unconfirmed prefs.write RPC.
  await assert.rejects(
    () => dispatchKernelRpc(settingsCtx, 62, "host.clearCustomPushAgent", {}),
    (err) => err instanceof HostClientError && err.code === "NotFound",
  );

  // Valid push RPCs dispatch cleanly.
  const statusSnap = await dispatchKernelRpc(settingsCtx, 62, "host.getPushStatus", {});
  assert.equal(statusSnap.client.enabled, true);
  await dispatchKernelRpc(settingsCtx, 62, "host.setPushPreferences", {
    enabled: true,
    previewEnabled: true,
  });
  await dispatchKernelRpc(settingsCtx, 62, "host.setPushMutedDomain", {
    domainId: "A".repeat(64),
    muted: true,
  });
  await dispatchKernelRpc(settingsCtx, 62, "host.triggerPushSync", {});
  const agentStatus = await dispatchKernelRpc(settingsCtx, 62, "host.getPushAgentStatus", {});
  assert.equal(agentStatus.mode, "private");

  assert.deepEqual(
    bridgeCalls.map((c) => c.cmd),
    [
      "push_get_client_status",
      "push_set_preferences",
      "push_set_muted_domain",
      "push_trigger_sync",
      "push_agent_public_status",
    ],
  );
  assert.equal(bridgeCalls[2].args.domainId, "a".repeat(64));

  // Verify pushControl.setPreferences receives caller owner + interactive modal gate callback.
  let modalGateCalls = 0;
  let capturedOwner = null;
  const modalGatedCtx = makeBaseRpcCtx({
    assertInteractiveModalAllowed: () => {
      modalGateCalls += 1;
    },
    pushControl: {
      getStatus: async () => ({ client: { enabled: false }, env: { runtimeKind: "web" } }),
      setPreferences: async (_patch, owner, assertModalAllowed) => {
        capturedOwner = owner;
        assertModalAllowed?.();
        return { client: { enabled: true }, env: { runtimeKind: "web" } };
      },
      setMutedDomain: async () => ({ client: { enabled: false }, env: { runtimeKind: "web" } }),
      triggerSync: async () => ({ client: { enabled: false }, env: { runtimeKind: "web" } }),
    },
    getProcessSummary: (pid) => ({
      pid,
      appId: "sys.settings",
      name: { en: "Settings" },
      capabilities: ["srv:connect:kernel.host.prefs.write@1"],
      mounts: [],
      personalSpaceHex: "0".repeat(64),
    }),
  });
  await dispatchKernelRpc(modalGatedCtx, 77, "host.setPushPreferences", { enabled: true });
  assert.deepEqual(capturedOwner, { nodeId: 1, pid: 77 });
  assert.equal(modalGateCalls, 1);

  // NetworkPreferences update merges pushAgent* fields and validates bounds.
  const updated = await dispatchKernelRpc(settingsCtx, 62, "host.updatePreferences", {
    network: {
      pushAgentMode: "private",
      pushAgentAllowedRules: ["ntfy.example.com/up*"],
      pushAgentMaxMailboxesPerClient: 128,
      pushAgentAllowPreviewForwarding: false,
      pushAgentAllowPrivateLanTargets: true,
      pushAgentVapidSubject: "mailto:ops@example.com",
    },
  });
  assert.equal(updated.network.pushAgentMode, "private");
  assert.deepEqual(updated.network.pushAgentAllowedRules, ["ntfy.example.com/up*"]);
  assert.equal(updated.network.pushAgentMaxMailboxesPerClient, 128);
  assert.equal(updated.network.pushAgentAllowPreviewForwarding, false);
  assert.equal(updated.network.pushAgentAllowPrivateLanTargets, true);
  assert.equal(updated.network.pushAgentVapidSubject, "mailto:ops@example.com");

  await assert.rejects(
    () =>
      dispatchKernelRpc(settingsCtx, 62, "host.updatePreferences", {
        network: { pushAgentMode: "invalid" },
      }),
    (err) => err instanceof HostClientError && err.code === "InvalidInput",
  );
  await assert.rejects(
    () =>
      dispatchKernelRpc(settingsCtx, 62, "host.updatePreferences", {
        network: { pushAgentMaxMailboxesPerClient: 2048 },
      }),
    (err) => err instanceof HostClientError && err.code === "InvalidInput",
  );
});
