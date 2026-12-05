import { resolveLocale } from "../i18n/index.ts";
import type { HostOperationOwner } from "../modals/hostOperationController.ts";
import type {
  CreatedInvitation,
  HostUiModalsDelegate,
  InviteAudience,
} from "../modals/modalTypes.ts";
import {
  type AccountsWorkspace,
  type ClientErrorCode,
  type ClientLocale,
  type ClientPreferences,
  type CommittedOpenInfo,
  type GrantableRoleKind,
  type HostAssetInfo,
  type HostBridge,
  HostClientError,
  type LaunchedProcessSummary,
  type NativeCommittedOpenResult,
  type NetworkPreferences,
  type OpenResolutionInfo,
  type PackageSummary,
  type PermissionCommitInfo,
  type PermissionDecisionKind,
  type PermissionRequestOutcomeInfo,
  type PermissionTargetInput,
  type PickedHandleInfo,
  type PushAgentModeKind,
  type PushAgentPublicStatusInfo,
  type PushClientStatusInfo,
  type PushStatusSnapshot,
  type ServiceProviderCandidateInfo,
  type SpaceBindingInfo,
  type SpaceInfo,
  type StorageOverview,
  type FsMountInfo,
} from "../transport/types.ts";
import { validateExternalUrl } from "./externalUrl.ts";
import { isUpdateInstallStatus, parsePackageSummary } from "./packageSummary.ts";
import type { WebAudioCaptureController } from "./webAudioCapture.ts";
import type { WebPickedFileStore } from "./webHostFiles.ts";
import { effectiveHttpPort, parseSafeHttpRequest, type WebHostHttpProxy } from "./webHttpProxy.ts";
import type { WebShellService, WebShellFsBridge } from "./webShellService.ts";

export interface RpcHostContext {
  bridge: HostBridge;
  nodeId: number;
  rootDir: string;
  getWorkbenchPid: () => number | null;
  getWorkspace: () => AccountsWorkspace | null;
  getPreferences: () => ClientPreferences;
  getTokens: () => Record<string, string>;
  getIsDark: () => boolean;
  getAppEnv: () => Record<string, unknown>;
  getEffectiveUiScale: () => number;
  updatePreferences: (next: ClientPreferences) => Promise<ClientPreferences>;
  getSpaces: () => SpaceInfo[];
  getProcessSummary: (pid: number) => LaunchedProcessSummary | null;
  buildSessionMetaForPid: (pid: number) => Record<string, unknown> | null;
  pushEventToPid: (pid: number, eventName: string, payload: Record<string, unknown>) => void;
  onSpacesDirty: () => Promise<SpaceInfo[]>;
  onProcessMountsUpdated: (
    pid: number,
    mounts: FsMountInfo[],
    capabilities: string[],
    httpRevoked: boolean,
  ) => void;
  onProcessesKilled: (pids: number[]) => Promise<void>;
  onChildOpened: (
    args:
      | {
          kind: "web";
          callerPid: number;
          committed: CommittedOpenInfo;
        }
      | {
          kind: "native";
          callerPid: number;
          committed: NativeCommittedOpenResult;
        },
  ) => Promise<void>;
  onHostAssetUpdated?: (slot: string, asset: HostAssetInfo | null) => void;
  onWorkerReady?: (pid: number) => void;
  onWorkerCallEnded?: (pid: number) => void;
  assertInteractiveModalAllowed?: (pid: number) => void;
  pushControl?: {
    getStatus: () => Promise<PushStatusSnapshot>;
    setPreferences: (
      patch: {
        enabled?: boolean;
        previewEnabled?: boolean;
        includePersonalOnThirdParty?: boolean;
      },
      owner?: HostOperationOwner,
      assertModalAllowed?: () => void,
    ) => Promise<PushStatusSnapshot>;
    setMutedDomain: (domainId: string, muted: boolean) => Promise<PushStatusSnapshot>;
    triggerSync: () => Promise<PushStatusSnapshot>;
  };
  uiModals: HostUiModalsDelegate;
  webShell: WebShellService;
  webHttpProxy: WebHostHttpProxy;
  webAudio: WebAudioCaptureController;
  webHostFiles: WebPickedFileStore;
}

const SRV_CONTROL_METHODS = new Set([
  "sys.connect",
  "sys.disconnect",
  "srv.connect",
  "srv.disconnect",
  "srv.ready",
  "srv.unready",
  "srv.listInstances",
  "srv.callChunk",
  "srv.callReply",
  "srv.callError",
  "srv.callCancel",
  "srv.emit",
  "srv.ack",
]);

/**
 * Trusted Host-side session cache of recently created Space invitation bundles,
 * keyed by `${nodeId}:${invitationHex}`. Secrets remain strictly inside the Host shell
 * so Members can trigger a trusted re-display modal without ever receiving `bundleHex`.
 */
const hostInviteBundleCache = new Map<string, CreatedInvitation>();
const connectedSrvContracts = new Map<string, string>();

export function clearCachedInviteBundlesForNode(nodeId?: number): void {
  if (nodeId === undefined) {
    hostInviteBundleCache.clear();
    connectedSrvContracts.clear();
    return;
  }
  const prefix = `${nodeId}:`;
  for (const key of Array.from(hostInviteBundleCache.keys())) {
    if (key.startsWith(prefix)) hostInviteBundleCache.delete(key);
  }
  for (const key of Array.from(connectedSrvContracts.keys())) {
    if (key.startsWith(prefix)) connectedSrvContracts.delete(key);
  }
}

function srvConnectionKey(nodeId: number, pid: number, connectionId: string): string {
  return `${nodeId}:${pid}:${connectionId}`;
}

function clearConnectedSrvContractsForPids(nodeId: number, pids: readonly number[]): void {
  for (const pid of pids) {
    const prefix = `${nodeId}:${pid}:`;
    for (const key of Array.from(connectedSrvContracts.keys())) {
      if (key.startsWith(prefix)) connectedSrvContracts.delete(key);
    }
  }
}

function requireInteractiveModalGate(ctx: RpcHostContext, pid: number): HostOperationOwner {
  ctx.assertInteractiveModalAllowed?.(pid);
  return { nodeId: ctx.nodeId, pid };
}

function isSystemSurfaceContractKey(key: string): boolean {
  const clean = key.trim();
  return (
    clean === "sys.surface.wm@1" ||
    clean === "sys.surface.files@1" ||
    clean.startsWith("sys.surface.")
  );
}

function bytesToBase64(bytes: Uint8Array): string {
  let out = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    out += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(out);
}

function base64ToBytes(b64: string): Uint8Array {
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) {
    out[i] = raw.charCodeAt(i);
  }
  return out;
}

function coerceBytes(val: unknown): Uint8Array | null {
  if (val instanceof Uint8Array) return val;
  if (val instanceof ArrayBuffer) return new Uint8Array(val);
  if (ArrayBuffer.isView(val)) {
    return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
  }
  return null;
}

function extractBinaryBytes(params: Record<string, unknown>, allowBase64 = true): Uint8Array {
  for (const key of ["bytes", "data", "input", "payload"]) {
    const coerced = coerceBytes(params[key]);
    if (coerced) return coerced;
  }
  if (allowBase64 && typeof params.base64 === "string") {
    return base64ToBytes(params.base64);
  }
  if (typeof params.text === "string") {
    return new TextEncoder().encode(params.text);
  }
  if (typeof params.content === "string") {
    return new TextEncoder().encode(params.content);
  }
  return new Uint8Array(0);
}

function extractStreamingChunkBytes(params: Record<string, unknown>): Uint8Array {
  if ("base64" in params && params.base64 !== undefined && params.base64 !== null) {
    throw new HostClientError("InvalidInput", "base64 is not allowed for streaming chunk writes");
  }
  const raw = coerceBytes(params.data) ?? coerceBytes(params.bytes);
  if (!raw) {
    throw new HostClientError("InvalidInput", "binary data/bytes chunk is required");
  }
  return raw;
}

function extractOptionalBinaryAttachment(params: Record<string, unknown>): Uint8Array | null {
  for (const key of ["bytes", "payload", "data", "input"]) {
    const coerced = coerceBytes(params[key]);
    if (coerced) {
      delete params[key];
      return coerced;
    }
  }
  return null;
}

function requireString(params: Record<string, unknown>, key: string): string {
  const val = params[key];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new HostClientError("InvalidInput", `${key} is required`);
  }
  return val;
}

const MAX_BLIND_CACHE_MB = 8_589_934_591;
const MAX_U32_PREF = 4_294_967_295;

function parseOptionalBoundedInt(
  rawNet: Record<string, unknown> | null,
  field: string,
  fallback: number,
  min: number,
  max: number,
): number {
  if (!rawNet || rawNet[field] === undefined) {
    return fallback;
  }
  const raw = rawNet[field];
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < min || raw > max) {
    throw new HostClientError(
      "InvalidInput",
      `${field} must be an integer between ${min} and ${max}`,
    );
  }
  return raw;
}

function optionalTrimmedString(val: unknown): string | null {
  if (typeof val !== "string") return null;
  const t = val.trim();
  return t.length > 0 ? t : null;
}

function fsKindWire(raw: unknown): "File" | "Directory" | "AppendLog" {
  const s = String(raw ?? "").toLowerCase();
  if (s === "directory") return "Directory";
  if (s === "appendlog" || s === "append_log") return "AppendLog";
  return "File";
}

function encodeFsWritePolicy(raw: unknown): unknown {
  if (raw === null || raw === undefined) return null;
  if (typeof raw !== "string") return raw;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (trimmed === "managers_only" || trimmed === "author_only" || trimmed === "domain_editors") {
    return trimmed;
  }
  if (trimmed.startsWith("group:")) {
    const hex = trimmed.slice("group:".length).trim().toLowerCase();
    if (/^[0-9a-f]{64}$/.test(hex)) {
      const bytes: number[] = [];
      for (let i = 0; i < 64; i += 2) {
        bytes.push(Number.parseInt(hex.slice(i, i + 2), 16));
      }
      return { group: bytes };
    }
  }
  throw new HostClientError("InvalidInput", `invalid writePolicy '${trimmed}'`);
}

function decodeFsWritePolicy(raw: unknown): string | null {
  if (raw === null || raw === undefined) return null;
  if (typeof raw === "string") return raw;
  if (typeof raw === "object" && "group" in (raw as Record<string, unknown>)) {
    const arr = (raw as { group: unknown }).group;
    if (Array.isArray(arr) && arr.length === 32) {
      return `group:${arr.map((b) => Number(b).toString(16).padStart(2, "0")).join("")}`;
    }
  }
  return null;
}

function isPresent(v: unknown): boolean {
  return v !== null && v !== undefined;
}

function normalizeFsStat(raw: Record<string, unknown>): Record<string, unknown> {
  return {
    path: String(raw.path ?? "/"),
    kind: fsKindWire(raw.kind),
    size: Number(raw.size ?? 0),
    readonly: Boolean(raw.readonly),
    ...(isPresent(raw.versionHex) ? { versionHex: raw.versionHex } : {}),
    ...(isPresent(raw.resourceHex) ? { resourceHex: raw.resourceHex } : {}),
    ...(isPresent(raw.entryHex) ? { entryHex: raw.entryHex } : {}),
    ...(isPresent(raw.writePolicy) ? { writePolicy: decodeFsWritePolicy(raw.writePolicy) } : {}),
    ...(isPresent(raw.creatorUserHex) ? { creatorUserHex: raw.creatorUserHex } : {}),
  };
}

function normalizeFsDirEntry(raw: Record<string, unknown>): Record<string, unknown> {
  return {
    name: String(raw.name ?? ""),
    kind: fsKindWire(raw.kind),
    size: Number(raw.size ?? 0),
    readonly: Boolean(raw.readonly),
    ...(isPresent(raw.resourceHex) ? { resourceHex: raw.resourceHex } : {}),
    ...(isPresent(raw.entryHex) ? { entryHex: raw.entryHex } : {}),
    ...(isPresent(raw.writePolicy) ? { writePolicy: decodeFsWritePolicy(raw.writePolicy) } : {}),
    ...(isPresent(raw.creatorUserHex) ? { creatorUserHex: raw.creatorUserHex } : {}),
  };
}

function normalizeLogEvent(raw: Record<string, unknown>): Record<string, unknown> {
  const content = (raw.content && typeof raw.content === "object"
    ? raw.content
    : {}) as Record<string, unknown>;
  const isRedacted = content.kind === "redacted" || Boolean(raw.redacted);
  const activeHexes = Array.isArray(raw.activeRecordHexes)
    ? raw.activeRecordHexes.map(String)
    : [];
  let body: Uint8Array | undefined;
  if (!isRedacted) {
    if (content.body instanceof Uint8Array) {
      body = content.body;
    } else if (Array.isArray(content.body)) {
      body = new Uint8Array(content.body.map(Number));
    } else if (raw.body instanceof Uint8Array) {
      body = raw.body;
    } else if (Array.isArray(raw.body)) {
      body = new Uint8Array(raw.body.map(Number));
    }
  }
  return {
    subkeyOwnerHex: String(raw.subkeyOwnerHex ?? ""),
    subkeyNonceHex: String(raw.subkeyNonceHex ?? ""),
    subkeyIdHex: String(raw.subkeyIdHex ?? ""),
    authorUserHex: String(raw.authorUserHex ?? ""),
    latestCausalHeight: Number(raw.latestCausalHeight ?? 0),
    latestRecordHex: String(raw.latestRecordHex ?? ""),
    activeRecordHexes: activeHexes,
    redacted: isRedacted,
    ...(body !== undefined ? { body } : {}),
    hasConflict: !isRedacted && activeHexes.length > 1,
  };
}

export function mountsToWire(mounts: FsMountInfo[]): Array<Record<string, unknown>> {
  return mounts.map((m) => ({
    mountPoint: m.mountPoint,
    writable: !m.readonly,
    readonly: m.readonly,
    source: m.source,
  }));
}

function localeToWire(locale: ClientLocale): "system" | "en_US" | "zh_CN" {
  if (locale === "enUs") return "en_US";
  if (locale === "zhCn") return "zh_CN";
  return "system";
}

function localeFromWire(raw: unknown): ClientLocale | null {
  if (raw === "system") return "system";
  if (raw === "en_US" || raw === "enUs") return "enUs";
  if (raw === "zh_CN" || raw === "zhCn") return "zhCn";
  return null;
}

function parsePermissionTarget(raw: unknown): PermissionTargetInput {
  if (!raw || typeof raw !== "object") {
    throw new HostClientError("InvalidInput", "permission target is required");
  }
  const rec = raw as Record<string, unknown>;
  const kind = String(rec.kind ?? "");
  if (kind === "capability") {
    return { kind: "capability", key: requireString(rec, "key") };
  }
  if (kind === "httpEndpoint") {
    const scheme = rec.scheme === "http" ? "http" : "https";
    const host = requireString(rec, "host");
    const port = Number(rec.port || (scheme === "http" ? 80 : 443));
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new HostClientError("InvalidInput", "invalid httpEndpoint port");
    }
    return { kind: "httpEndpoint", scheme, host, port };
  }
  if (kind === "handle") {
    return { kind: "handle", handleId: requireString(rec, "handleId") };
  }
  throw new HostClientError("InvalidInput", `unsupported permission target kind '${kind}'`);
}

function parseDecisionKind(raw: unknown): PermissionDecisionKind {
  const s = String(raw ?? "").trim();
  if (s === "grant_persistent" || s === "grantPersistent" || s === "granted") {
    return "grantPersistent";
  }
  if (s === "grant_session" || s === "grantSession") {
    return "grantSession";
  }
  if (s === "prompt") return "prompt";
  if (s === "deny" || s === "denied") return "deny";
  throw new HostClientError("InvalidInput", `invalid permission decision '${s}'`);
}

function parseSpaceBinding(raw: unknown): SpaceBindingInfo | null {
  if (!raw || typeof raw !== "object") return null;
  const rec = raw as Record<string, unknown>;
  if (rec.kind === "all") return { kind: "all" };
  if (rec.kind === "selected" && Array.isArray(rec.spaceHexes)) {
    return { kind: "selected", spaceHexes: rec.spaceHexes.map(String) };
  }
  return null;
}

function parseSrvTargetInput(params: Record<string, unknown>): Record<string, unknown> {
  const hasExplicitTarget = Boolean(params.target && typeof params.target === "object");
  const targetObj = hasExplicitTarget ? (params.target as Record<string, unknown>) : params;
  const kind = String(targetObj.kind ?? "").trim().toLowerCase();
  const contract =
    optionalTrimmedString(targetObj.contract) ??
    optionalTrimmedString(targetObj.serviceId) ??
    (!hasExplicitTarget
      ? (optionalTrimmedString(params.contract) ?? optionalTrimmedString(params.serviceId))
      : null);
  if (!contract) {
    throw new HostClientError("InvalidInput", "contract or serviceId is required");
  }
  const instanceId = optionalTrimmedString(targetObj.instanceId);
  if (kind === "instance" || instanceId) {
    if (!instanceId) {
      throw new HostClientError("InvalidInput", "instanceId is required for instance target");
    }
    return { kind: "instance", instanceId, contract };
  }
  const spaceHex = optionalTrimmedString(targetObj.spaceHex);
  return {
    kind: "contract",
    contract,
    ...(spaceHex ? { spaceHex } : {}),
  };
}

function parseSrvHandleAttachments(raw: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(raw)) return [];
  const out: Array<Record<string, unknown>> = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const path = optionalTrimmedString(rec.path);
    if (!path) continue;
    out.push({
      path,
      writable: Boolean(rec.writable),
      scope: rec.scope === "connection" ? "connection" : "call",
    });
  }
  return out;
}

function parseInviteRole(raw: unknown): GrantableRoleKind {
  const s = String(raw ?? "Editor").trim();
  if (s === "Manager" || s === "Editor" || s === "Viewer") return s;
  throw new HostClientError("InvalidInput", `invalid role '${s}'`);
}

function parseInviteAudience(raw: unknown): InviteAudience {
  if (!raw || typeof raw !== "object") {
    return { kind: "open", maxUses: null };
  }
  const rec = raw as Record<string, unknown>;
  if (rec.kind === "targeted") {
    return { kind: "targeted", targetUserHex: requireString(rec, "targetUserHex") };
  }
  const maxUses =
    typeof rec.maxUses === "number" && Number.isFinite(rec.maxUses) ? Math.round(rec.maxUses) : null;
  return { kind: "open", maxUses };
}

function shortHex(hex: string): string {
  const clean = hex.trim();
  return clean.length <= 12 ? clean : `${clean.slice(0, 6)}…${clean.slice(-6)}`;
}

function requireCapability(proc: LaunchedProcessSummary | null, cap: string): void {
  if (!proc || !proc.capabilities.includes(cap)) {
    throw new HostClientError("PermissionDenied", `permission denied: ${cap} required`);
  }
}

function requireAnyCapability(proc: LaunchedProcessSummary | null, caps: string[]): void {
  if (!proc || !caps.some((c) => proc.capabilities.includes(c))) {
    throw new HostClientError(
      "PermissionDenied",
      `permission denied: one of [${caps.join(", ")}] required`,
    );
  }
}

function resolveAppDisplayName(
  proc: LaunchedProcessSummary | null,
  pid: number,
  locale?: string,
): string {
  if (!proc) return `Process ${pid}`;
  if (locale === "zh" && proc.name.zh) return proc.name.zh;
  return proc.name.en || proc.name.zh || Object.values(proc.name)[0] || proc.appId;
}

export async function callKernelServiceRaw(
  ctx: RpcHostContext,
  pid: number,
  contract: string,
  method: string,
  params: Record<string, unknown> = {},
  options?: {
    binary?: Uint8Array | null;
    hostApprovalId?: string | null;
  },
): Promise<{
  resultJson: string;
  binaryKey: string | null;
  binary: Uint8Array | null;
  pendingApproval: {
    approvalId: string;
    contract: string;
    operation: string;
    detailsJson: string;
  } | null;
}> {
  const connRes = await ctx.bridge.invoke<{ connectionId: string }>("srv_connect_target", {
    nodeId: ctx.nodeId,
    pid,
    target: { kind: "contract", contract },
  });
  const connectionId = connRes.result.connectionId;
  try {
    const callRes = await ctx.bridge.invoke<{
      resultJson: string;
      binaryKey?: string | null;
      pendingApproval?: {
        approvalId: string;
        contract: string;
        operation: string;
        detailsJson: string;
      } | null;
    }>(
      "srv_call",
      {
        nodeId: ctx.nodeId,
        pid,
        connectionId,
        method,
        paramsJson: JSON.stringify(params),
        ...(options?.hostApprovalId ? { hostApprovalId: options.hostApprovalId } : {}),
      },
      options?.binary ?? null,
    );
    return {
      resultJson: callRes.result.resultJson ?? "",
      binaryKey: callRes.result.binaryKey ?? null,
      binary: callRes.binary,
      pendingApproval: callRes.result.pendingApproval ?? null,
    };
  } finally {
    await ctx.bridge
      .invoke("srv_disconnect", {
        nodeId: ctx.nodeId,
        pid,
        connectionId,
      })
      .catch(() => {});
  }
}

export async function callKernelServiceJson(
  ctx: RpcHostContext,
  pid: number,
  contract: string,
  method: string,
  params: Record<string, unknown> = {},
  options?: {
    binary?: Uint8Array | null;
    hostApprovalId?: string | null;
  },
): Promise<unknown> {
  const res = await callKernelServiceRaw(ctx, pid, contract, method, params, options);
  if (res.pendingApproval) {
    throw new HostClientError("PermissionDenied", "host confirmation required");
  }
  const decoded: unknown = res.resultJson.trim() ? JSON.parse(res.resultJson) : null;
  if (res.binaryKey && res.binary) {
    const obj =
      decoded && typeof decoded === "object" && !Array.isArray(decoded)
        ? { ...(decoded as Record<string, unknown>) }
        : {};
    obj[res.binaryKey] = res.binary;
    return obj;
  }
  return decoded;
}

function applyPermissionUpdates(ctx: RpcHostContext, updates: PermissionCommitInfo["updates"]): void {
  const wbPid = ctx.getWorkbenchPid();
  for (const upd of updates) {
    const prev = ctx.getProcessSummary(upd.pid);
    const prevHttpCaps = (prev?.capabilities ?? []).filter((c) => c.startsWith("io:http:"));
    const nextHttpCaps = upd.capabilities.filter((c) => c.startsWith("io:http:"));
    const httpRevoked = prevHttpCaps.some((c) => !nextHttpCaps.includes(c));
    ctx.onProcessMountsUpdated(upd.pid, upd.mounts, upd.capabilities, httpRevoked);
    const meta = ctx.buildSessionMetaForPid(upd.pid);
    if (meta) {
      ctx.pushEventToPid(upd.pid, "host-update", { meta });
    }
    if (wbPid !== null && upd.pid !== wbPid) {
      ctx.pushEventToPid(wbPid, "wm-event", {
        payload: {
          kind: "mounts-updated",
          pid: upd.pid,
          mounts: mountsToWire(upd.mounts),
          capabilities: upd.capabilities,
        },
      });
    }
  }
}

function buildWebShellFsBridge(ctx: RpcHostContext, pid: number): WebShellFsBridge {
  const { bridge, nodeId } = ctx;
  return {
    async stat(path) {
      const raw = (await bridge.invoke<Record<string, unknown>>("fs_stat", { nodeId, pid, path }))
        .result;
      return normalizeFsStat(raw);
    },
    async readdir(path) {
      const list = (
        await bridge.invoke<Array<Record<string, unknown>>>("fs_readdir", { nodeId, pid, path })
      ).result;
      return list.map(normalizeFsDirEntry);
    },
    async read(path) {
      const res = await bridge.invoke("fs_read", { nodeId, pid, path });
      return res.binary ?? new Uint8Array(0);
    },
    async write(path, bytes) {
      await bridge.invoke("fs_write", { nodeId, pid, path }, bytes);
    },
    async writeWithPolicy(path, bytes, policy) {
      await bridge.invoke(
        "fs_write_with_policy",
        { nodeId, pid, path, writePolicy: encodeFsWritePolicy(policy) },
        bytes,
      );
    },
    async mkdir(path) {
      await bridge.invoke("fs_mkdir", { nodeId, pid, path });
    },
    async mkdirWithPolicy(path, policy) {
      await bridge.invoke("fs_mkdir", {
        nodeId,
        pid,
        path,
        writePolicy: encodeFsWritePolicy(policy),
      });
    },
    async remove(path) {
      await bridge.invoke("fs_remove", { nodeId, pid, path });
    },
    async rename(from, to) {
      await bridge.invoke("fs_rename", { nodeId, pid, from, to });
    },
  };
}

async function commitPackageApproval(args: {
  ctx: RpcHostContext;
  pid: number;
  sourcePath: string;
  sourceSpaceHex: string | null;
  summary: PackageSummary;
  isUpdate: boolean;
  approvalId: string;
}): Promise<Record<string, unknown>> {
  const owner = requireInteractiveModalGate(args.ctx, args.pid);
  const proc = args.ctx.getProcessSummary(args.pid);
  const approval = await args.ctx.uiModals.showPackageApproval(
    {
      summary: args.summary,
      isUpdate: args.isUpdate,
      personalSpaceHex: proc?.personalSpaceHex ?? null,
    },
    owner,
  );
  if (!approval) {
    return { status: "cancelled" };
  }
  const committed = (await callKernelServiceJson(
    args.ctx,
    args.pid,
    "kernel.pkg.manage@1",
    "installFromSource",
    {
      sourcePath: args.sourcePath,
      ...(args.sourceSpaceHex ? { sourceSpaceHex: args.sourceSpaceHex } : {}),
      approvedCapabilities: approval.capabilities,
      spaceBindings: approval.spaceBindings,
      installedAtMs: Date.now(),
      ...(args.summary.sourceHashHex ? { expectedSourceHashHex: args.summary.sourceHashHex } : {}),
    },
    { hostApprovalId: args.approvalId },
  )) as Record<string, unknown>;
  const killedPids = Array.isArray(committed.killedPids) ? committed.killedPids.map(Number) : [];
  if (killedPids.length > 0) {
    clearConnectedSrvContractsForPids(args.ctx.nodeId, killedPids);
    await args.ctx.onProcessesKilled(killedPids);
  }
  return {
    status: "installed",
    summary: committed.summary,
    killedPids,
  };
}

export function resolveGovernableSpace(
  ctx: Pick<RpcHostContext, "getSpaces">,
  requestedSpaceHex: string | null,
): SpaceInfo {
  const spaces = ctx.getSpaces();
  if (requestedSpaceHex) {
    const target = requestedSpaceHex.trim().toLowerCase();
    const found = spaces.find((s) => s.spaceHex.toLowerCase() === target);
    if (!found) {
      throw new HostClientError("NotFound", `target Space ${requestedSpaceHex} not found`);
    }
    return found;
  }
  const firstNonPersonal = spaces.find((s) => !s.isPersonal) ?? spaces[0];
  if (!firstNonPersonal) {
    throw new HostClientError("NotFound", "target Space not found");
  }
  return firstNonPersonal;
}

interface PendingApprovalPromptWire {
  approvalId: string;
  contract: string;
  operation: string;
  detailsJson: string;
}

function parsePendingApprovalWire(raw: unknown): PendingApprovalPromptWire | null {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const rec = raw as Record<string, unknown>;
  const approvalId = optionalTrimmedString(rec.approvalId);
  const contract = optionalTrimmedString(rec.contract);
  const operation = optionalTrimmedString(rec.operation);
  if (!approvalId || !contract || !operation) return null;
  return {
    approvalId,
    contract,
    operation,
    detailsJson: typeof rec.detailsJson === "string" ? rec.detailsJson : "{}",
  };
}

function decodeSrvCallResponse(
  resultJson: string,
  binaryKey: string | null | undefined,
  binary: Uint8Array | null,
): unknown {
  const decoded: unknown = resultJson.trim() ? JSON.parse(resultJson) : null;
  if (binaryKey && binary) {
    const obj =
      decoded && typeof decoded === "object" && !Array.isArray(decoded)
        ? { ...(decoded as Record<string, unknown>) }
        : {};
    obj[binaryKey] = binary;
    return obj;
  }
  return decoded;
}

async function confirmSensitivePackageAction(args: {
  ctx: RpcHostContext;
  pid: number;
  proc: LaunchedProcessSummary | null;
  kind: "uninstall" | "bindings_set" | "bindings_clear";
  targetAppId?: string;
  scope?: string;
  matchKind?: string;
  key?: string;
  targetPackageId?: string;
}): Promise<void> {
  const owner = requireInteractiveModalGate(args.ctx, args.pid);
  const callerAppName = resolveAppDisplayName(
    args.proc,
    args.pid,
    resolveLocale(args.ctx.getPreferences().locale),
  );
  const isSystemContract = args.key ? isSystemSurfaceContractKey(args.key) : false;
  const confirmed = await args.ctx.uiModals.confirmPackageAction(
    {
      kind: args.kind,
      callerAppName,
      targetAppId: args.targetAppId,
      scope: args.scope,
      matchKind: args.matchKind,
      key: args.key,
      targetPackageId: args.targetPackageId,
      isSystemContract,
    },
    owner,
  );
  if (!confirmed) {
    throw new HostClientError("Cancelled", `package ${args.kind} cancelled by user`);
  }
}

async function invokeConnectedSrvCall(args: {
  ctx: RpcHostContext;
  pid: number;
  proc: LaunchedProcessSummary | null;
  connectionId: string;
  method: string;
  params: Record<string, unknown>;
  handles: Array<Record<string, unknown>>;
  binary: Uint8Array | null;
}): Promise<unknown> {
  const { ctx, pid, proc, connectionId, method, params, handles, binary } = args;
  const { bridge, nodeId } = ctx;

  const res = await bridge.invoke<{
    resultJson: string;
    binaryKey?: string | null;
    pendingApproval?: unknown;
  }>(
    "srv_call_with_handles",
    {
      nodeId,
      pid,
      connectionId,
      method,
      paramsJson: JSON.stringify(params),
      handles,
    },
    binary,
  );

  const pending = parsePendingApprovalWire(res.result.pendingApproval);
  if (!pending) {
    return decodeSrvCallResponse(res.result.resultJson ?? "", res.result.binaryKey, res.binary);
  }

  const owner = requireInteractiveModalGate(ctx, pid);
  let details: Record<string, unknown> = {};
  try {
    const parsed: unknown = pending.detailsJson.trim() ? JSON.parse(pending.detailsJson) : {};
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      details = parsed as Record<string, unknown>;
    }
  } catch {
    details = {};
  }

  if (pending.contract === "kernel.pkg.manage@1" && pending.operation === "installFromSource") {
    const rawBody = res.result.resultJson?.trim()
      ? (JSON.parse(res.result.resultJson) as Record<string, unknown>)
      : {};
    const rawSummary =
      (details.summary as Record<string, unknown> | undefined) ??
      (rawBody.summary as Record<string, unknown> | undefined) ??
      {};
    const summary = parsePackageSummary(rawSummary);
    const approval = await ctx.uiModals.showPackageApproval(
      {
        summary,
        isUpdate: method === "updateIfNotExpanded" || isUpdateInstallStatus(summary.installStatus),
        personalSpaceHex: proc?.personalSpaceHex ?? null,
      },
      owner,
    );
    if (!approval) {
      return { status: "cancelled" };
    }
    const sourcePath = String(params.sourcePath ?? "");
    const sourceSpaceHex = optionalTrimmedString(params.sourceSpaceHex);
    const committed = await bridge.invoke<{
      resultJson: string;
      binaryKey?: string | null;
    }>(
      "srv_call_with_handles",
      {
        nodeId,
        pid,
        connectionId,
        method: "installFromSource",
        paramsJson: JSON.stringify({
          sourcePath,
          ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
          approvedCapabilities: approval.capabilities,
          spaceBindings: approval.spaceBindings,
          installedAtMs: Date.now(),
          ...(summary.sourceHashHex ? { expectedSourceHashHex: summary.sourceHashHex } : {}),
        }),
        handles,
        hostApprovalId: pending.approvalId,
      },
      null,
    );
    const decoded = decodeSrvCallResponse(
      committed.result.resultJson ?? "",
      committed.result.binaryKey,
      committed.binary,
    ) as Record<string, unknown> | null;
    const killedPids =
      decoded && Array.isArray(decoded.killedPids) ? decoded.killedPids.map(Number) : [];
    if (killedPids.length > 0) {
      clearConnectedSrvContractsForPids(nodeId, killedPids);
      await ctx.onProcessesKilled(killedPids);
    }
    return decoded;
  }

  if (
    pending.contract === "kernel.pkg.manage@1" &&
    (pending.operation === "uninstall" ||
      pending.operation === "bindingsSet" ||
      pending.operation === "bindingsClear")
  ) {
    if (pending.operation === "uninstall") {
      await confirmSensitivePackageAction({
        ctx,
        pid,
        proc,
        kind: "uninstall",
        targetAppId: String(details.appId ?? params.appId ?? ""),
      });
    } else if (pending.operation === "bindingsSet") {
      await confirmSensitivePackageAction({
        ctx,
        pid,
        proc,
        kind: "bindings_set",
        scope: String(details.scope ?? params.scope ?? ""),
        matchKind: String(details.matchKind ?? params.matchKind ?? ""),
        key: String(details.key ?? params.key ?? ""),
        targetPackageId: String(details.targetPackageId ?? params.targetPackageId ?? ""),
      });
    } else {
      await confirmSensitivePackageAction({
        ctx,
        pid,
        proc,
        kind: "bindings_clear",
        scope: String(details.scope ?? params.scope ?? ""),
        matchKind: String(details.matchKind ?? params.matchKind ?? ""),
        key: String(details.key ?? params.key ?? ""),
      });
    }
    const committed = await bridge.invoke<{
      resultJson: string;
      binaryKey?: string | null;
    }>(
      "srv_call_with_handles",
      {
        nodeId,
        pid,
        connectionId,
        method: pending.operation,
        paramsJson: JSON.stringify(params),
        handles,
        hostApprovalId: pending.approvalId,
      },
      null,
    );
    const decoded = decodeSrvCallResponse(
      committed.result.resultJson ?? "",
      committed.result.binaryKey,
      committed.binary,
    ) as Record<string, unknown> | null;
    if (pending.operation === "uninstall") {
      const killedPids =
        decoded && Array.isArray(decoded.killedPids) ? decoded.killedPids.map(Number) : [];
      if (killedPids.length > 0) {
        clearConnectedSrvContractsForPids(nodeId, killedPids);
        await ctx.onProcessesKilled(killedPids);
      }
    }
    return decoded;
  }

  if (pending.contract === "kernel.domains.governance@1") {
    const requestedSpaceHex =
      optionalTrimmedString(details.spaceHex) ?? optionalTrimmedString(params.spaceHex);
    const space = resolveGovernableSpace(ctx, requestedSpaceHex);

    if (pending.operation === "createInvitation") {
      const requestedRole = parseInviteRole(params.role ?? "Editor");
      const audience = parseInviteAudience(params.audience);
      const expiresAtUnixSecs =
        typeof params.expiresAtUnixSecs === "number" && params.expiresAtUnixSecs > 0
          ? Math.floor(params.expiresAtUnixSecs)
          : null;
      const result = await ctx.uiModals.showTrustedInvite(
        {
          spaceName: space.name,
          requestedRole,
          audience,
          expiresAtUnixSecs,
          onConfirm: async (role, aud, expAt) => {
            const finalParams: Record<string, unknown> = {
              role,
              audience:
                aud.kind === "targeted"
                  ? { kind: "targeted", targetUserHex: aud.targetUserHex }
                  : {
                      kind: "open",
                      ...(isPresent(aud.maxUses) ? { maxUses: aud.maxUses } : {}),
                    },
              ...(isPresent(expAt) ? { expiresAtUnixSecs: expAt } : {}),
              ...(requestedSpaceHex ? { spaceHex: requestedSpaceHex } : {}),
              hintSpaceName: space.name,
            };
            const finalParamsJson = JSON.stringify(finalParams);
            const finalPrep = await bridge.invoke<{
              resultJson: string;
              pendingApproval?: unknown;
            }>("srv_call_with_handles", {
              nodeId,
              pid,
              connectionId,
              method: "createInvitation",
              paramsJson: finalParamsJson,
              handles,
            });
            const finalPending = parsePendingApprovalWire(finalPrep.result.pendingApproval);
            if (!finalPending) {
              throw new HostClientError(
                "PermissionDenied",
                "kernel did not issue invitation approval challenge",
              );
            }
            const committed = await bridge.invoke<{ resultJson: string }>("srv_call_with_handles", {
              nodeId,
              pid,
              connectionId,
              method: "createInvitation",
              paramsJson: finalParamsJson,
              handles,
              hostApprovalId: finalPending.approvalId,
            });
            const body = (
              committed.result.resultJson?.trim() ? JSON.parse(committed.result.resultJson) : {}
            ) as Record<string, unknown>;
            const created: CreatedInvitation = {
              invitationHex: String(body.invitationHex ?? ""),
              domainHex: String(body.domainHex ?? ""),
              bundleHex: String(body.bundleHex ?? ""),
            };
            if (created.invitationHex && created.bundleHex) {
              hostInviteBundleCache.set(
                `${nodeId}:${created.invitationHex.toLowerCase()}`,
                created,
              );
            }
            return created;
          },
        },
        owner,
      );
      if (!result) return { status: "cancelled" };
      return {
        status: "created",
        invitationHex: result.invitationHex,
        domainHex: result.domainHex,
        role: result.role,
        restricted: result.restricted,
      };
    }

    let confirmReq: Parameters<HostUiModalsDelegate["confirmGovernanceAction"]>[0] | null = null;
    let revokeCacheKey: string | null = null;
    let notifySpace = true;
    if (pending.operation === "revokeGrant") {
      const grantIdHex = requireString(params, "grantIdHex");
      revokeCacheKey = `${nodeId}:${grantIdHex.trim().toLowerCase()}`;
      confirmReq = { kind: "revoke_grant", spaceName: space.name, grantIdHex };
      notifySpace = false;
    } else if (pending.operation === "setRole") {
      const userHex = requireString(params, "userHex");
      const role = parseInviteRole(params.role);
      confirmReq = {
        kind: "set_role",
        spaceName: space.name,
        memberLabel: shortHex(userHex),
        role,
      };
    } else if (pending.operation === "removeMember") {
      const userHex = requireString(params, "userHex");
      confirmReq = {
        kind: "remove_member",
        spaceName: space.name,
        memberLabel: shortHex(userHex),
      };
    } else if (pending.operation === "transferOwnership") {
      const newOwnerHex = requireString(params, "newOwnerHex");
      confirmReq = {
        kind: "transfer_ownership",
        spaceName: space.name,
        memberLabel: shortHex(newOwnerHex),
      };
    }
    if (confirmReq) {
      const confirmed = await ctx.uiModals.confirmGovernanceAction(confirmReq, owner);
      if (!confirmed) return { status: "cancelled" };
      const committed = await bridge.invoke<{
        resultJson: string;
        binaryKey?: string | null;
      }>("srv_call_with_handles", {
        nodeId,
        pid,
        connectionId,
        method: pending.operation,
        paramsJson: JSON.stringify(params),
        handles,
        hostApprovalId: pending.approvalId,
      });
      if (revokeCacheKey) {
        hostInviteBundleCache.delete(revokeCacheKey);
      }
      if (notifySpace) {
        await ctx.onSpacesDirty();
      }
      return decodeSrvCallResponse(
        committed.result.resultJson ?? "",
        committed.result.binaryKey,
        committed.binary,
      );
    }
  }

  throw new HostClientError(
    "PermissionDenied",
    `unsupported host confirmation operation ${pending.contract}/${pending.operation}`,
  );
}

export async function dispatchKernelRpc(
  ctx: RpcHostContext,
  pid: number,
  method: string,
  params: Record<string, unknown>,
  connectionId?: string | null,
): Promise<unknown> {
  const { bridge, nodeId } = ctx;
  const proc = ctx.getProcessSummary(pid);

  // Connected /srv fast-path: any non-control method with connectionId invokes srv_call_with_handles.
  if (connectionId && connectionId.trim().length > 0 && !SRV_CONTROL_METHODS.has(method)) {
    const forwarded = { ...params };
    const handles = parseSrvHandleAttachments(forwarded.__srvHandles);
    delete forwarded.__srvHandles;
    const binary = extractOptionalBinaryAttachment(forwarded);
    return invokeConnectedSrvCall({
      ctx,
      pid,
      proc,
      connectionId: connectionId.trim(),
      method,
      params: forwarded,
      handles,
      binary,
    });
  }

  // --- FS ---
  if (method === "fs.stat") {
    const path = String(params.path ?? "/");
    if (ctx.webHostFiles.isWebPath(path)) {
      return normalizeFsStat(await ctx.webHostFiles.stat(pid, path));
    }
    const raw = (
      await bridge.invoke<Record<string, unknown>>("fs_stat", {
        nodeId,
        pid,
        path,
      })
    ).result;
    return normalizeFsStat(raw);
  }
  if (method === "fs.readdir") {
    const path = String(params.path ?? "/");
    if (ctx.webHostFiles.isWebPath(path)) {
      return (await ctx.webHostFiles.readdir(pid, path)).map(normalizeFsDirEntry);
    }
    const raw = (
      await bridge.invoke<Array<Record<string, unknown>>>("fs_readdir", {
        nodeId,
        pid,
        path,
      })
    ).result;
    return raw.map(normalizeFsDirEntry);
  }
  if (method === "fs.read") {
    const path = String(params.path ?? "/");
    const bytes =
      typeof ctx.webHostFiles.isWebPath === "function" && ctx.webHostFiles.isWebPath(path)
        ? await ctx.webHostFiles.read(pid, path)
        : ((
            await bridge.invoke("fs_read", {
              nodeId,
              pid,
              path,
            })
          ).binary ?? new Uint8Array(0));
    const enc = String(params.encoding ?? "utf8");
    if (enc === "bytes") return { bytes };
    if (enc === "base64") return { base64: bytesToBase64(bytes) };
    return { text: new TextDecoder("utf-8").decode(bytes) };
  }
  if (method === "fs.write") {
    const path = requireString(params, "path");
    const data = extractBinaryBytes(params);
    if (ctx.webHostFiles.isWebPath(path)) {
      await ctx.webHostFiles.write(pid, path, data);
      return null;
    }
    if (params.writePolicy !== undefined && params.writePolicy !== null) {
      await bridge.invoke(
        "fs_write_with_policy",
        { nodeId, pid, path, writePolicy: encodeFsWritePolicy(params.writePolicy) },
        data,
      );
    } else {
      await bridge.invoke("fs_write", { nodeId, pid, path }, data);
    }
    return null;
  }
  if (method === "fs.open") {
    const path = String(params.path ?? "/");
    const writable = Boolean(params.writable);
    if (ctx.webHostFiles.isWebPath(path)) {
      return ctx.webHostFiles.open(pid, path, writable);
    }
    return (
      await bridge.invoke("fs_open", {
        nodeId,
        pid,
        path,
        writable,
      })
    ).result;
  }
  if (method === "fs.readRange") {
    const handleId = Number(params.handleId);
    const offset = Number(params.offset ?? 0);
    const len = Number(params.len ?? 0);
    if (ctx.webHostFiles.isWebReadHandle(handleId)) {
      return ctx.webHostFiles.readRange(pid, handleId, offset, len);
    }
    const res = await bridge.invoke<{ totalSize: number; eof: boolean }>("fs_read_range", {
      nodeId,
      pid,
      handleId,
      offset,
      len,
    });
    return {
      data: res.binary ?? new Uint8Array(0),
      totalSize: res.result.totalSize,
      eof: res.result.eof,
    };
  }
  if (method === "fs.getReadUrl") {
    return null;
  }
  if (method === "fs.close") {
    const handleId = Number(params.handleId);
    if (ctx.webHostFiles.isWebReadHandle(handleId)) {
      ctx.webHostFiles.close(pid, handleId);
      return null;
    }
    await bridge.invoke("fs_close", { nodeId, pid, handleId });
    return null;
  }
  if (method === "fs.writeCas") {
    const path = requireString(params, "path");
    const data = extractBinaryBytes(params);
    if (ctx.webHostFiles.isWebPath(path)) {
      await ctx.webHostFiles.write(pid, path, data);
      return null;
    }
    return (
      await bridge.invoke(
        "fs_write_cas",
        {
          nodeId,
          pid,
          path,
          expectedVersionHex:
            typeof params.expectedVersionHex === "string" ? params.expectedVersionHex : null,
        },
        data,
      )
    ).result;
  }
  if (method === "fs.beginWrite") {
    const path = requireString(params, "path");
    const totalSize = typeof params.totalSize === "number" ? params.totalSize : null;
    if (ctx.webHostFiles.isWebPath(path)) {
      return ctx.webHostFiles.beginWrite(pid, path, totalSize);
    }
    return (
      await bridge.invoke("fs_begin_write", {
        nodeId,
        pid,
        path,
        expectedVersionHex:
          typeof params.expectedVersionHex === "string" ? params.expectedVersionHex : null,
        totalSize,
      })
    ).result;
  }
  if (method === "fs.writeChunk") {
    const sessionId = requireString(params, "sessionId");
    const offset = Number(params.offset ?? 0);
    const data = extractStreamingChunkBytes(params);
    if (ctx.webHostFiles.isWebWriteSession(sessionId)) {
      return ctx.webHostFiles.writeChunk(pid, sessionId, offset, data);
    }
    return (
      await bridge.invoke(
        "fs_write_chunk",
        {
          nodeId,
          pid,
          sessionId,
          offset,
        },
        data,
      )
    ).result;
  }
  if (method === "fs.commitWrite") {
    const sessionId = requireString(params, "sessionId");
    if (ctx.webHostFiles.isWebWriteSession(sessionId)) {
      return ctx.webHostFiles.commitWrite(pid, sessionId);
    }
    return (
      await bridge.invoke("fs_commit_write", {
        nodeId,
        pid,
        sessionId,
      })
    ).result;
  }
  if (method === "fs.abortWrite") {
    const sessionId = requireString(params, "sessionId");
    if (ctx.webHostFiles.isWebWriteSession(sessionId)) {
      await ctx.webHostFiles.abortWrite(pid, sessionId);
      return null;
    }
    await bridge.invoke("fs_abort_write", {
      nodeId,
      pid,
      sessionId,
    });
    return null;
  }
  if (method === "fs.readTips") {
    return (
      await bridge.invoke("fs_read_tips", { nodeId, pid, path: String(params.path ?? "/") })
    ).result;
  }
  if (method === "fs.readVersion") {
    const res = await bridge.invoke("fs_read_version", {
      nodeId,
      pid,
      path: requireString(params, "path"),
      versionHex: requireString(params, "versionHex"),
    });
    const bytes = res.binary ?? new Uint8Array(0);
    const enc = String(params.encoding ?? "utf8");
    if (enc === "bytes") return { bytes };
    if (enc === "base64") return { base64: bytesToBase64(bytes) };
    return { text: new TextDecoder("utf-8").decode(bytes) };
  }
  if (method === "fs.mergeWrite") {
    const data = extractBinaryBytes(params);
    const parents = Array.isArray(params.parentVersionHexes)
      ? params.parentVersionHexes.map(String)
      : [];
    return (
      await bridge.invoke(
        "fs_merge_write",
        { nodeId, pid, path: requireString(params, "path"), parentVersionHexes: parents },
        data,
      )
    ).result;
  }
  if (method === "fs.mkdir") {
    const path = requireString(params, "path");
    if (ctx.webHostFiles.isWebPath(path)) {
      await ctx.webHostFiles.mkdir(pid, path);
      return null;
    }
    await bridge.invoke("fs_mkdir", {
      nodeId,
      pid,
      path,
      writePolicy: encodeFsWritePolicy(params.writePolicy),
    });
    return null;
  }
  if (method === "fs.remove") {
    await bridge.invoke("fs_remove", { nodeId, pid, path: requireString(params, "path") });
    return null;
  }
  if (method === "fs.rename") {
    await bridge.invoke("fs_rename", {
      nodeId,
      pid,
      from: requireString(params, "from"),
      to: requireString(params, "to"),
    });
    return null;
  }
  if (method === "fs.watch") {
    return (
      await bridge.invoke("fs_watch", {
        nodeId,
        pid,
        path: requireString(params, "path"),
        recursive: Boolean(params.recursive),
      })
    ).result;
  }
  if (method === "fs.unwatch") {
    return (
      await bridge.invoke("fs_unwatch", {
        nodeId,
        pid,
        watchId: requireString(params, "watchId"),
      })
    ).result;
  }
  if (method === "fs.history") {
    return (
      await bridge.invoke("fs_file_history", { nodeId, pid, path: String(params.path ?? "/") })
    ).result;
  }
  if (method === "fs.createLog") {
    const wp = encodeFsWritePolicy(params.writePolicy);
    await bridge.invoke("fs_create_log", {
      nodeId,
      pid,
      path: requireString(params, "path"),
      flags: Number(params.flags ?? 0),
      ...(isPresent(wp) ? { writePolicy: wp } : {}),
    });
    return null;
  }
  if (method === "fs.appendLog") {
    const data = extractBinaryBytes(params);
    const raw = (
      await bridge.invoke<Record<string, unknown>>(
        "fs_append_log",
        { nodeId, pid, path: requireString(params, "path") },
        data,
      )
    ).result;
    return normalizeLogEvent(raw);
  }
  if (method === "fs.mutateLog") {
    const opKind = String(params.kind ?? "Redact").toLowerCase();
    const op =
      opKind === "edit"
        ? { kind: "edit", body: Array.from(extractBinaryBytes(params)) }
        : { kind: "redact" };
    return (
      await bridge.invoke("fs_mutate_log", {
        nodeId,
        pid,
        path: requireString(params, "path"),
        ownerHex: requireString(params, "ownerHex"),
        nonceHex: requireString(params, "nonceHex"),
        parentRecordHexes: Array.isArray(params.parentRecordHexes)
          ? params.parentRecordHexes.map(String)
          : [],
        op,
      })
    ).result;
  }
  if (method === "fs.readLog") {
    const dirRaw = String(params.direction ?? "Forward").toLowerCase();
    const page = (
      await bridge.invoke<{
        events: Array<Record<string, unknown>>;
        nextCursor?: string | null;
      }>("fs_read_log", {
        nodeId,
        pid,
        path: requireString(params, "path"),
        cursor: optionalTrimmedString(params.cursor),
        limit: Number(params.limit ?? 50),
        direction: dirRaw === "backward" ? "backward" : "forward",
      })
    ).result;
    return {
      events: (page.events ?? []).map(normalizeLogEvent),
      ...(isPresent(page.nextCursor) ? { nextCursor: page.nextCursor } : {}),
    };
  }

  // --- Service Bus ---
  if (method === "srv.listInstances") {
    return (
      await bridge.invoke("srv_list_instances", {
        nodeId,
        pid,
        contract: requireString(params, "contract"),
      })
    ).result;
  }
  if (method === "srv.connect" || method === "sys.connect") {
    const target = parseSrvTargetInput(params);
    const connected = (
      await bridge.invoke<Record<string, unknown>>("srv_connect_target", {
        nodeId,
        pid,
        target,
        versionRange: optionalTrimmedString(params.versionRange),
      })
    ).result;
    const cid = typeof connected?.connectionId === "string" ? connected.connectionId : null;
    const contract = typeof target.contract === "string" ? target.contract : null;
    if (cid && contract) {
      connectedSrvContracts.set(srvConnectionKey(nodeId, pid, cid), contract);
    }
    return connected;
  }
  if (method === "srv.disconnect" || method === "sys.disconnect") {
    const cid = requireString(params, "connectionId");
    connectedSrvContracts.delete(srvConnectionKey(nodeId, pid, cid));
    await bridge.invoke("srv_disconnect", {
      nodeId,
      pid,
      connectionId: cid,
    });
    return null;
  }
  if (method === "srv.ready") {
    const contracts = Array.isArray(params.contracts)
      ? params.contracts.map((c) => String(c).trim()).filter(Boolean)
      : [];
    await bridge.invoke("srv_ready", { nodeId, pid, contracts });
    ctx.onWorkerReady?.(pid);
    return null;
  }
  if (method === "srv.unready") {
    const contracts = Array.isArray(params.contracts)
      ? params.contracts.map((c) => String(c).trim()).filter(Boolean)
      : [];
    await bridge.invoke("srv_unready", { nodeId, pid, contracts });
    return null;
  }
  if (method === "srv.call") {
    const callConnId = requireString(params, "connectionId");
    const callMethod = requireString(params, "method");
    const callParams =
      params.params && typeof params.params === "object"
        ? { ...(params.params as Record<string, unknown>) }
        : {};
    const outerCopy = { ...params };
    delete outerCopy.params;
    const binary =
      extractOptionalBinaryAttachment(outerCopy) ?? extractOptionalBinaryAttachment(callParams);
    const handles = parseSrvHandleAttachments(params.handles);
    return invokeConnectedSrvCall({
      ctx,
      pid,
      proc,
      connectionId: callConnId,
      method: callMethod,
      params: callParams,
      handles,
      binary,
    });
  }
  if (method === "srv.callChunk") {
    const copy = { ...params };
    const binary = extractOptionalBinaryAttachment(copy);
    await bridge.invoke(
      "srv_send_frame",
      {
        nodeId,
        pid,
        connectionId: requireString(params, "connectionId"),
        frame: {
          kind: "callChunk",
          callId: requireString(params, "callId"),
          dataJson: JSON.stringify(copy.data ?? null),
        },
      },
      binary,
    );
    return null;
  }
  if (method === "srv.callReply") {
    const copy = { ...params };
    const binary = extractOptionalBinaryAttachment(copy);
    const handles = parseSrvHandleAttachments(copy.handles);
    await bridge.invoke(
      "srv_send_frame",
      {
        nodeId,
        pid,
        connectionId: requireString(params, "connectionId"),
        frame: {
          kind: "callReply",
          callId: requireString(params, "callId"),
          dataJson: JSON.stringify(copy.data ?? null),
          handles,
        },
      },
      binary,
    );
    ctx.onWorkerCallEnded?.(pid);
    return null;
  }
  if (method === "srv.callError") {
    const rawCode = String(params.errorCode ?? params.code ?? "Internal");
    await bridge.invoke("srv_send_frame", {
      nodeId,
      pid,
      connectionId: requireString(params, "connectionId"),
      frame: {
        kind: "callError",
        callId: requireString(params, "callId"),
        errorCode: rawCode,
        message: optionalTrimmedString(params.message) ?? "service error",
      },
    });
    ctx.onWorkerCallEnded?.(pid);
    return null;
  }
  if (method === "srv.callCancel") {
    await bridge.invoke("srv_send_frame", {
      nodeId,
      pid,
      connectionId: requireString(params, "connectionId"),
      frame: {
        kind: "callCancel",
        callId: requireString(params, "callId"),
      },
    });
    return null;
  }
  if (method === "srv.emit") {
    const copy = { ...params };
    const binary = extractOptionalBinaryAttachment(copy);
    await bridge.invoke(
      "srv_send_frame",
      {
        nodeId,
        pid,
        connectionId: requireString(params, "connectionId"),
        frame: {
          kind: "emit",
          eventName: requireString(params, "event"),
          dataJson: JSON.stringify(copy.data ?? null),
        },
      },
      binary,
    );
    return null;
  }
  if (method === "srv.ack") {
    await bridge.invoke("srv_send_frame", {
      nodeId,
      pid,
      connectionId: requireString(params, "connectionId"),
      frame: {
        kind: "ack",
        frameCount: Math.max(0, Number(params.frameCount ?? 1)),
        byteCount: Math.max(0, Number(params.byteCount ?? 0)),
      },
    });
    return null;
  }

  // --- Packages & Bindings ---
  if (method === "pkg.inspectSource") {
    requireAnyCapability(proc, [
      "srv:connect:kernel.pkg.read@1",
      "srv:connect:kernel.pkg.manage@1",
    ]);
    const sourcePath = String(params.sourcePath ?? "");
    const sourceSpaceHex = optionalTrimmedString(params.sourceSpaceHex);
    return callKernelServiceJson(ctx, pid, "kernel.pkg.read@1", "inspectSource", {
      sourcePath,
      ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
    });
  }
  if (method === "pkg.installFromSource") {
    requireCapability(proc, "srv:connect:kernel.pkg.manage@1");
    const sourcePath = String(params.sourcePath ?? "");
    const sourceSpaceHex = optionalTrimmedString(params.sourceSpaceHex);
    const prep = await callKernelServiceRaw(ctx, pid, "kernel.pkg.manage@1", "installFromSource", {
      sourcePath,
      ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
    });
    if (!prep.pendingApproval) {
      throw new HostClientError(
        "PermissionDenied",
        "kernel did not issue install approval challenge",
      );
    }
    const details = JSON.parse(prep.pendingApproval.detailsJson || "{}") as Record<string, unknown>;
    const summary = parsePackageSummary((details.summary as Record<string, unknown>) ?? {});
    return commitPackageApproval({
      ctx,
      pid,
      sourcePath,
      sourceSpaceHex,
      summary,
      isUpdate: isUpdateInstallStatus(summary.installStatus),
      approvalId: prep.pendingApproval.approvalId,
    });
  }
  if (method === "pkg.updateIfNotExpanded") {
    requireCapability(proc, "srv:connect:kernel.pkg.manage@1");
    const sourcePath = String(params.sourcePath ?? "");
    const sourceSpaceHex = optionalTrimmedString(params.sourceSpaceHex);
    const resp = await callKernelServiceRaw(
      ctx,
      pid,
      "kernel.pkg.manage@1",
      "updateIfNotExpanded",
      {
        sourcePath,
        ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
        installedAtMs: Date.now(),
      },
    );
    const body = JSON.parse(resp.resultJson || "{}") as Record<string, unknown>;
    if (body.reapprovalRequired !== true) {
      const killedPids = Array.isArray(body.killedPids) ? body.killedPids.map(Number) : [];
      if (killedPids.length > 0) await ctx.onProcessesKilled(killedPids);
      return { status: "updated", summary: body.summary, killedPids };
    }
    if (!resp.pendingApproval) {
      throw new HostClientError(
        "PermissionDenied",
        "kernel did not issue reapproval challenge",
      );
    }
    const summary = parsePackageSummary((body.summary as Record<string, unknown>) ?? {});
    return commitPackageApproval({
      ctx,
      pid,
      sourcePath,
      sourceSpaceHex,
      summary,
      isUpdate: true,
      approvalId: resp.pendingApproval.approvalId,
    });
  }
  if (method === "pkg.uninstall") {
    requireCapability(proc, "srv:connect:kernel.pkg.manage@1");
    const appId = requireString(params, "appId");
    const sourceSpaceHex = optionalTrimmedString(params.sourceSpaceHex);
    const uninstallPayload = {
      appId,
      ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
    };
    const prep = await callKernelServiceRaw(
      ctx,
      pid,
      "kernel.pkg.manage@1",
      "uninstall",
      uninstallPayload,
    );
    if (!prep.pendingApproval) {
      throw new HostClientError(
        "PermissionDenied",
        "kernel did not issue uninstall approval challenge",
      );
    }
    await confirmSensitivePackageAction({
      ctx,
      pid,
      proc,
      kind: "uninstall",
      targetAppId: appId,
    });
    const body = (await callKernelServiceJson(
      ctx,
      pid,
      "kernel.pkg.manage@1",
      "uninstall",
      uninstallPayload,
      { hostApprovalId: prep.pendingApproval.approvalId },
    )) as Record<string, unknown>;
    const killedPids = Array.isArray(body.killedPids) ? body.killedPids.map(Number) : [];
    if (killedPids.length > 0) {
      clearConnectedSrvContractsForPids(nodeId, killedPids);
      await ctx.onProcessesKilled(killedPids);
    }
    return { removed: body.removed === true, killedPids };
  }
  if (method === "bindings.list") {
    requireAnyCapability(proc, [
      "srv:connect:kernel.pkg.read@1",
      "srv:connect:kernel.pkg.manage@1",
    ]);
    return callKernelServiceJson(ctx, pid, "kernel.pkg.read@1", "bindingsList", {});
  }
  if (method === "bindings.set") {
    requireCapability(proc, "srv:connect:kernel.pkg.manage@1");
    const scope = String(params.scope ?? "");
    const matchKind = String(params.matchKind ?? "");
    const key = String(params.key ?? "");
    const targetPackageId = String(params.targetPackageId ?? "");
    const targetSourceSpaceHex = optionalTrimmedString(params.targetSourceSpaceHex);
    const targetUnitId = optionalTrimmedString(params.targetUnitId);
    const bindPayload = {
      scope,
      matchKind,
      key,
      targetPackageId,
      ...(targetSourceSpaceHex ? { targetSourceSpaceHex } : {}),
      ...(targetUnitId ? { targetUnitId } : {}),
    };
    const prep = await callKernelServiceRaw(
      ctx,
      pid,
      "kernel.pkg.manage@1",
      "bindingsSet",
      bindPayload,
    );
    if (!prep.pendingApproval) {
      throw new HostClientError(
        "PermissionDenied",
        "kernel did not issue binding update approval challenge",
      );
    }
    await confirmSensitivePackageAction({
      ctx,
      pid,
      proc,
      kind: "bindings_set",
      scope,
      matchKind,
      key,
      targetPackageId,
    });
    await callKernelServiceJson(ctx, pid, "kernel.pkg.manage@1", "bindingsSet", bindPayload, {
      hostApprovalId: prep.pendingApproval.approvalId,
    });
    return null;
  }
  if (method === "bindings.clear") {
    requireCapability(proc, "srv:connect:kernel.pkg.manage@1");
    const scope = String(params.scope ?? "");
    const matchKind = String(params.matchKind ?? "");
    const key = String(params.key ?? "");
    const clearPayload = { scope, matchKind, key };
    const prep = await callKernelServiceRaw(
      ctx,
      pid,
      "kernel.pkg.manage@1",
      "bindingsClear",
      clearPayload,
    );
    if (!prep.pendingApproval) {
      throw new HostClientError(
        "PermissionDenied",
        "kernel did not issue binding clear approval challenge",
      );
    }
    await confirmSensitivePackageAction({
      ctx,
      pid,
      proc,
      kind: "bindings_clear",
      scope,
      matchKind,
      key,
    });
    await callKernelServiceJson(ctx, pid, "kernel.pkg.manage@1", "bindingsClear", clearPayload, {
      hostApprovalId: prep.pendingApproval.approvalId,
    });
    return null;
  }

  // --- Members & Governance ---
  if (method === "members.createInvite") {
    requireCapability(proc, "srv:connect:kernel.domains.governance@1");
    const requestedSpaceHex = optionalTrimmedString(params.spaceHex);
    const space = resolveGovernableSpace(ctx, requestedSpaceHex);
    const requestedRole = parseInviteRole(params.role ?? "Editor");
    const audience = parseInviteAudience(params.audience);
    const expiresAtUnixSecs =
      typeof params.expiresAtUnixSecs === "number" && params.expiresAtUnixSecs > 0
        ? Math.floor(params.expiresAtUnixSecs)
        : null;
    const trustedSpaceName = space.name;
    const owner = requireInteractiveModalGate(ctx, pid);
    const result = await ctx.uiModals.showTrustedInvite(
      {
        spaceName: trustedSpaceName,
        requestedRole,
        audience,
        expiresAtUnixSecs,
        onConfirm: async (role, aud, expAt) => {
          const invitePayload = {
            role,
            audience:
              aud.kind === "targeted"
                ? { kind: "targeted", targetUserHex: aud.targetUserHex }
                : { kind: "open", ...(isPresent(aud.maxUses) ? { maxUses: aud.maxUses } : {}) },
            ...(isPresent(expAt) ? { expiresAtUnixSecs: expAt } : {}),
            ...(requestedSpaceHex ? { spaceHex: requestedSpaceHex } : {}),
            ...(trustedSpaceName ? { hintSpaceName: trustedSpaceName } : {}),
          };
          const prep = await callKernelServiceRaw(
            ctx,
            pid,
            "kernel.domains.governance@1",
            "createInvitation",
            invitePayload,
          );
          if (!prep.pendingApproval) {
            throw new HostClientError(
              "PermissionDenied",
              "kernel did not issue invitation approval challenge",
            );
          }
          const body = (await callKernelServiceJson(
            ctx,
            pid,
            "kernel.domains.governance@1",
            "createInvitation",
            invitePayload,
            { hostApprovalId: prep.pendingApproval.approvalId },
          )) as Record<string, unknown>;
          const created: CreatedInvitation = {
            invitationHex: String(body.invitationHex ?? ""),
            domainHex: String(body.domainHex ?? ""),
            bundleHex: String(body.bundleHex ?? ""),
          };
          if (created.invitationHex && created.bundleHex) {
            hostInviteBundleCache.set(`${nodeId}:${created.invitationHex.toLowerCase()}`, created);
          }
          return created;
        },
      },
      owner,
    );
    if (!result) return { status: "cancelled" };
    return {
      status: "created",
      invitationHex: result.invitationHex,
      domainHex: result.domainHex,
      role: result.role,
      restricted: result.restricted,
    };
  }
  if (method === "members.listGrants") {
    requireCapability(proc, "srv:connect:kernel.domains.governance@1");
    const spaceHex = optionalTrimmedString(params.spaceHex);
    const raw = (await callKernelServiceJson(
      ctx,
      pid,
      "kernel.domains.governance@1",
      "listGrants",
      spaceHex ? { spaceHex } : {},
    )) as Array<Record<string, unknown>>;
    if (!Array.isArray(raw)) return raw;
    return raw.map((g) => {
      const grantIdHex = String(g.grantIdHex ?? "").toLowerCase();
      const isActive = g.lifecycle === "active";
      const key = `${nodeId}:${grantIdHex}`;
      if (!isActive && hostInviteBundleCache.has(key)) {
        hostInviteBundleCache.delete(key);
      }
      return {
        ...g,
        canShowCode: isActive && hostInviteBundleCache.has(key),
      };
    });
  }
  if (method === "members.showInviteCode") {
    requireCapability(proc, "srv:connect:kernel.domains.governance@1");
    const grantIdHex = requireString(params, "grantIdHex").trim().toLowerCase();
    const requestedSpaceHex = optionalTrimmedString(params.spaceHex);
    const space = resolveGovernableSpace(ctx, requestedSpaceHex);
    const cached = hostInviteBundleCache.get(`${nodeId}:${grantIdHex}`);
    if (!cached) {
      return { status: "unavailable" };
    }
    const grants = (await callKernelServiceJson(
      ctx,
      pid,
      "kernel.domains.governance@1",
      "listGrants",
      requestedSpaceHex ? { spaceHex: requestedSpaceHex } : {},
    )) as Array<Record<string, unknown>>;
    const match = Array.isArray(grants)
      ? grants.find((g) => String(g.grantIdHex ?? "").toLowerCase() === grantIdHex)
      : null;
    if (!match || match.lifecycle !== "active") {
      hostInviteBundleCache.delete(`${nodeId}:${grantIdHex}`);
      return { status: "unavailable" };
    }
    const owner = requireInteractiveModalGate(ctx, pid);
    await ctx.uiModals.showTrustedInvite(
      {
        spaceName: space.name,
        requestedRole: parseInviteRole(match.role ?? "Editor"),
        audience: parseInviteAudience(match.audience),
        expiresAtUnixSecs:
          typeof match.expiresAtUnixSecs === "number" ? match.expiresAtUnixSecs : null,
        existingInvitation: cached,
        onConfirm: async () => cached,
      },
      owner,
    );
    return { status: "shown" };
  }
  if (
    method === "members.revokeGrant" ||
    method === "members.setRole" ||
    method === "members.removeMember" ||
    method === "members.transferOwnership"
  ) {
    requireCapability(proc, "srv:connect:kernel.domains.governance@1");
    const requestedSpaceHex = optionalTrimmedString(params.spaceHex);
    const space = resolveGovernableSpace(ctx, requestedSpaceHex);
    let kernelMethod = "";
    let payload: Record<string, unknown> = {};
    let confirmReq: Parameters<HostUiModalsDelegate["confirmGovernanceAction"]>[0];
    let notifySpace = true;

    let revokeCacheKey: string | null = null;
    if (method === "members.revokeGrant") {
      const grantIdHex = requireString(params, "grantIdHex");
      revokeCacheKey = `${nodeId}:${grantIdHex.trim().toLowerCase()}`;
      kernelMethod = "revokeGrant";
      payload = { grantIdHex };
      confirmReq = { kind: "revoke_grant", spaceName: space.name, grantIdHex };
      notifySpace = false;
    } else if (method === "members.setRole") {
      const userHex = requireString(params, "userHex");
      const role = parseInviteRole(params.role);
      kernelMethod = "setRole";
      payload = { userHex, role };
      confirmReq = {
        kind: "set_role",
        spaceName: space.name,
        memberLabel: shortHex(userHex),
        role,
      };
    } else if (method === "members.removeMember") {
      const userHex = requireString(params, "userHex");
      kernelMethod = "removeMember";
      payload = { userHex };
      confirmReq = {
        kind: "remove_member",
        spaceName: space.name,
        memberLabel: shortHex(userHex),
      };
    } else {
      const newOwnerHex = requireString(params, "newOwnerHex");
      kernelMethod = "transferOwnership";
      payload = { newOwnerHex };
      confirmReq = {
        kind: "transfer_ownership",
        spaceName: space.name,
        memberLabel: shortHex(newOwnerHex),
      };
    }
    const callParams = {
      ...payload,
      ...(requestedSpaceHex ? { spaceHex: requestedSpaceHex } : {}),
    };
    const owner = requireInteractiveModalGate(ctx, pid);
    const prep = await callKernelServiceRaw(
      ctx,
      pid,
      "kernel.domains.governance@1",
      kernelMethod,
      callParams,
    );
    if (!prep.pendingApproval) {
      throw new HostClientError("PermissionDenied", "kernel did not issue approval challenge");
    }
    const confirmed = await ctx.uiModals.confirmGovernanceAction(confirmReq, owner);
    if (!confirmed) return { status: "cancelled" };
    const committed = await callKernelServiceJson(
      ctx,
      pid,
      "kernel.domains.governance@1",
      kernelMethod,
      callParams,
      { hostApprovalId: prep.pendingApproval.approvalId },
    );
    if (revokeCacheKey) {
      hostInviteBundleCache.delete(revokeCacheKey);
    }
    if (notifySpace) {
      await ctx.onSpacesDirty();
    }
    return committed;
  }

  // --- Permissions ---
  if (method === "permissions.query") {
    const target = parsePermissionTarget(params.target ?? params);
    return (await bridge.invoke("permissions_query", { nodeId, pid, target })).result;
  }
  if (method === "permissions.request") {
    const target = parsePermissionTarget(params.target ?? params);
    const prep = (
      await bridge.invoke<PermissionRequestOutcomeInfo>("permissions_prepare_request", {
        nodeId,
        pid,
        target,
      })
    ).result;
    if (prep.state !== "prompt" || !prep.approvalId) {
      return {
        state: prep.state,
        persistence: prep.persistence,
        handle: prep.handle,
      };
    }

    let providers: ServiceProviderCandidateInfo[] | undefined;
    let contract: string | undefined;
    if (target.kind === "capability" && target.key.startsWith("srv:connect:")) {
      const c = target.key.slice("srv:connect:".length);
      if (c && !c.startsWith("kernel.")) {
        contract = c;
        try {
          providers = (
            await bridge.invoke<ServiceProviderCandidateInfo[]>("srv_list_contract_providers", {
              nodeId,
              pid,
              contract: c,
            })
          ).result;
        } catch {
          providers = undefined;
        }
      }
    }

    const owner = requireInteractiveModalGate(ctx, pid);
    const promptResult = await ctx.uiModals.requestPermissionPrompt(
      {
        pid,
        appName: resolveAppDisplayName(proc, pid, resolveLocale(ctx.getPreferences().locale)),
        target,
        reason: optionalTrimmedString(params.reason) ?? prep.reason,
        approvalId: prep.approvalId,
        providers,
        contract,
      },
      owner,
    );

    if (
      contract &&
      promptResult.selectedProvider &&
      (promptResult.decision === "grantSession" || promptResult.decision === "grantPersistent")
    ) {
      await bridge
        .invoke("srv_set_contract_binding_by_host", {
          nodeId,
          pid,
          scope: "global",
          contract,
          targetPackageId: promptResult.selectedProvider.appId,
          targetSourceSpaceHex: promptResult.selectedProvider.sourceSpaceHex,
          targetUnitId: promptResult.selectedProvider.unitId,
        })
        .catch(() => {});
    }

    const committed = (
      await bridge.invoke<PermissionCommitInfo>("permissions_commit_approval", {
        nodeId,
        pid,
        approvalId: prep.approvalId,
        decision: promptResult.decision,
        ...(promptResult.spaceBinding ? { spaceBinding: promptResult.spaceBinding } : {}),
      })
    ).result;
    applyPermissionUpdates(ctx, committed.updates);
    return {
      state: committed.state,
      persistence: committed.persistence,
      handle: committed.handle,
    };
  }
  if (method === "permissions.revoke") {
    const target = parsePermissionTarget(params.target ?? params);
    if (target.kind === "handle" && ctx.webHostFiles.isWebHandleId(target.handleId)) {
      ctx.webHostFiles.revokeHandle(pid, target.handleId);
      const nextMounts = (
        await bridge.invoke<FsMountInfo[]>("portal_unregister_external_mount", {
          nodeId,
          pid,
          handleId: target.handleId,
        })
      ).result;
      if (proc) {
        ctx.onProcessMountsUpdated(pid, nextMounts, proc.capabilities, false);
        const meta = ctx.buildSessionMetaForPid(pid);
        if (meta) ctx.pushEventToPid(pid, "host-update", { meta });
      }
      return { state: "prompt", persistence: null, handle: null };
    }
    const out = (
      await bridge.invoke<PermissionCommitInfo>("permissions_revoke_self", { nodeId, pid, target })
    ).result;
    applyPermissionUpdates(ctx, out.updates);
    return {
      state: out.state,
      persistence: out.persistence,
      handle: out.handle,
    };
  }
  if (method === "permissions.listForActor") {
    requireAnyCapability(proc, [
      "srv:connect:kernel.permissions.read@1",
      "srv:connect:kernel.permissions.manage@1",
    ]);
    return (await bridge.invoke("permissions_list_for_actor", { nodeId, callerPid: pid })).result;
  }
  if (method === "permissions.setByHost") {
    requireCapability(proc, "srv:connect:kernel.permissions.manage@1");
    const packageRefKey = requireString(params, "packageRefKey");
    const unitId = requireString(params, "unitId");
    const target = parsePermissionTarget(params.target);
    const decision = parseDecisionKind(params.decision);
    const spaceBinding = parseSpaceBinding(params.spaceBinding);
    const prepared = (
      await bridge.invoke<{ approvalId: string }>("permissions_prepare_host_mutation", {
        nodeId,
        callerPid: pid,
        packageRefKey,
        unitId,
        target,
        decision,
        ...(spaceBinding ? { spaceBinding } : {}),
      })
    ).result;
    const owner = requireInteractiveModalGate(ctx, pid);
    const confirmed = await ctx.uiModals.confirmHostPermissionChange(
      {
        appName: packageRefKey,
        target,
        decision,
        spaceBinding,
      },
      owner,
    );
    if (!confirmed) {
      throw new HostClientError("Cancelled", "permission update cancelled by user");
    }
    const committed = (
      await bridge.invoke<PermissionCommitInfo>("permissions_set_by_host", {
        nodeId,
        callerPid: pid,
        approvalId: prepared.approvalId,
        packageRefKey,
        unitId,
        target,
        decision,
        ...(spaceBinding ? { spaceBinding } : {}),
      })
    ).result;
    applyPermissionUpdates(ctx, committed.updates);
    return {
      state: committed.state,
      persistence: committed.persistence,
      handle: committed.handle,
    };
  }

  // --- Portals: portal.pick(open | save), sys.open ---
  if (method === "portal.pick") {
    requireCapability(proc, "srv:connect:kernel.portal.pick@1");
    const rawIntent = optionalTrimmedString(params.intent) ?? "open";
    if (rawIntent !== "open" && rawIntent !== "save") {
      throw new HostClientError("InvalidInput", 'intent must be "open" or "save"');
    }
    const rawKind = optionalTrimmedString(params.kind) ?? "file";
    if (rawKind !== "file" && rawKind !== "directory") {
      throw new HostClientError("InvalidInput", 'kind must be "file" or "directory"');
    }
    const writable = rawIntent === "save" ? true : params.writable === true;
    const persistent =
      rawIntent === "save"
        ? false
        : "persistent" in params
          ? params.persistent === true
          : rawKind === "directory";
    const multiple = rawIntent === "save" ? false : params.multiple === true;
    const rawSource = optionalTrimmedString(params.source);
    const source = rawSource === "space" || rawSource === "device" ? rawSource : null;
    const initialSpaceHex = optionalTrimmedString(params.initialSpaceHex);
    const suggestedName = optionalTrimmedString(params.suggestedName);

    const owner = requireInteractiveModalGate(ctx, pid);
    const picked = await ctx.uiModals.pickPortalHandles(
      {
        pid,
        appName: resolveAppDisplayName(proc, pid, resolveLocale(ctx.getPreferences().locale)),
        intent: rawIntent,
        kind: rawKind,
        writable,
        persistent,
        multiple,
        source,
        initialSpaceHex,
        suggestedName,
      },
      owner,
    );
    if (!picked) return [];

    const handles: PickedHandleInfo[] = [];
    let latestMounts: FsMountInfo[] | null = null;
    if (picked.kind === "space") {
      const granted = (
        await bridge.invoke<{ handle: PickedHandleInfo; mounts: FsMountInfo[] }>(
          "portal_grant_picked_space_handle",
          {
            nodeId,
            pid,
            spaceHex: picked.spaceHex,
            subpath: picked.subpath,
            kind: picked.resourceKind,
            writable: picked.writable,
            persistent: picked.persistent,
          },
        )
      ).result;
      handles.push(granted.handle);
      latestMounts = granted.mounts;
    } else if (picked.kind === "spaceSave") {
      const granted = (
        await bridge.invoke<{ handle: PickedHandleInfo; mounts: FsMountInfo[] }>(
          "portal_grant_picked_space_save_file",
          {
            nodeId,
            pid,
            spaceHex: picked.spaceHex,
            dirSubpath: picked.dirSubpath,
            fileName: picked.fileName,
          },
        )
      ).result;
      handles.push(granted.handle);
      latestMounts = granted.mounts;
    } else if (picked.kind === "deviceNative") {
      handles.push(...picked.handles);
      latestMounts = picked.mounts;
    } else {
      const granted = ctx.webHostFiles.grantTargets(pid, picked.targets);
      const registered: PickedHandleInfo[] = [];
      try {
        for (const handle of granted) {
          latestMounts = (
            await bridge.invoke<FsMountInfo[]>("portal_register_external_mount", {
              nodeId,
              pid,
              handleId: handle.handleId,
              writable: handle.writable,
              sourceLabel: "device-web",
            })
          ).result;
          registered.push(handle);
        }
      } catch (err) {
        for (const handle of granted) {
          ctx.webHostFiles.revokeHandle(pid, handle.handleId);
        }
        for (const handle of registered) {
          await bridge
            .invoke("portal_unregister_external_mount", {
              nodeId,
              pid,
              handleId: handle.handleId,
            })
            .catch(() => {});
        }
        throw err;
      }
      handles.push(...registered);
    }

    if (latestMounts && proc) {
      ctx.onProcessMountsUpdated(pid, latestMounts, proc.capabilities, false);
      const meta = ctx.buildSessionMetaForPid(pid);
      if (meta) ctx.pushEventToPid(pid, "host-update", { meta });
      const wbPid = ctx.getWorkbenchPid();
      if (wbPid !== null && pid !== wbPid) {
        ctx.pushEventToPid(wbPid, "wm-event", {
          payload: {
            kind: "mounts-updated",
            pid,
            mounts: mountsToWire(latestMounts),
            capabilities: proc.capabilities,
          },
        });
      }
    }
    return handles;
  }

  if (method === "sys.open") {
    requireCapability(proc, "srv:connect:kernel.portal.open@1");
    if (typeof params.url === "string") {
      const validated = validateExternalUrl(params.url);
      const owner = requireInteractiveModalGate(ctx, pid);
      const confirmed = await ctx.uiModals.confirmExternalUrl(
        {
          appName: resolveAppDisplayName(proc, pid, resolveLocale(ctx.getPreferences().locale)),
          url: validated.url,
          displayHost: validated.displayHost,
          protocol: validated.protocol,
        },
        owner,
      );
      if (!confirmed) {
        return { status: "cancelled" };
      }
      if (bridge.kind === "tauri" && bridge.openExternalUrl) {
        await bridge.openExternalUrl(validated.url);
      } else if (typeof window !== "undefined") {
        window.open(validated.url, "_blank", "noopener,noreferrer");
      }
      return {
        status: "opened",
        mime: "text/uri-list",
        targetName: validated.url,
        url: validated.url,
      };
    }

    const wbPid = ctx.getWorkbenchPid();
    if (wbPid === null) {
      throw new HostClientError("Unavailable", "workbench is not active");
    }
    const path = String(params.path ?? "");
    const action = params.action === "view" ? "view" : "edit";
    const forceChooser = params.forceChooser === true;
    const resolution = (
      await bridge.invoke<OpenResolutionInfo>("sys_resolve_open", {
        nodeId,
        callerPid: pid,
        path,
        action,
        forceChooser,
      })
    ).result;
    if (resolution.decision.kind === "noHandler") {
      return { status: "no_handler", mime: resolution.mime, targetName: resolution.fileName };
    }
    let targetAppId: string;
    let targetSourceSpaceHex: string | null;
    let saveBinding: Record<string, unknown> | null = null;
    if (resolution.decision.kind === "autoLaunch") {
      targetAppId = resolution.decision.appId;
      targetSourceSpaceHex = resolution.decision.sourceSpaceHex;
    } else {
      const owner = requireInteractiveModalGate(ctx, pid);
      const choice = await ctx.uiModals.showOpenWithChooser(resolution, owner);
      if (!choice) return { status: "cancelled" };
      targetAppId = choice.appId;
      targetSourceSpaceHex = choice.sourceSpaceHex;
      saveBinding = choice.saveBinding ?? null;
    }
    if (bridge.kind === "tauri" && bridge.commitNativeOpen) {
      const committed = await bridge.commitNativeOpen({
        nodeId,
        callerPid: pid,
        desktopPid: wbPid,
        path: resolution.path,
        action: resolution.action,
        targetAppId,
        targetSourceSpaceHex,
        saveBinding,
        tokens: ctx.getTokens(),
        isDark: ctx.getIsDark(),
        env: ctx.getAppEnv(),
      });
      await ctx.onChildOpened({ kind: "native", callerPid: pid, committed });
      return {
        status: "opened",
        mime: resolution.mime,
        targetName: committed.target.name,
      };
    }

    const committed = (
      await bridge.invoke<CommittedOpenInfo>("sys_commit_open", {
        nodeId,
        callerPid: pid,
        desktopPid: wbPid,
        path: resolution.path,
        action: resolution.action,
        targetAppId,
        targetSourceSpaceHex,
        ...(saveBinding ? { saveBinding } : {}),
      })
    ).result;

    await ctx.onChildOpened({ kind: "web", callerPid: pid, committed });
    return {
      status: "opened",
      mime: resolution.mime,
      targetName: committed.target.name,
    };
  }

  // --- HTTP Egress Streaming ---
  if (method === "http.streamStart") {
    if (!proc || !proc.capabilities.some((c) => c.startsWith("io:http:"))) {
      throw new HostClientError("PermissionDenied", "permission denied: io:http:* required");
    }
    const streamId = requireString(params, "streamId");
    const rawHeaders =
      params.headers && typeof params.headers === "object"
        ? (params.headers as Record<string, string>)
        : {};
    const safeReq = parseSafeHttpRequest({
      url: requireString(params, "url"),
      method: typeof params.method === "string" ? params.method : "GET",
      headers: rawHeaders,
    });

    const targetPolicy = async (url: URL, isRedirect: boolean) => {
      const scheme = url.protocol === "http:" ? "http" : "https";
      const port = effectiveHttpPort(url);
      const decision = (
        await bridge.invoke<
          | { kind: "allowed"; isExplicitLoopback: boolean }
          | { kind: "requiresApproval"; host: string; port: number; scheme: "http" | "https" }
          | { kind: "denied"; reason: string }
        >("proc_check_http_target", {
          nodeId,
          pid,
          scheme,
          host: url.hostname,
          port,
        })
      ).result;

      if (decision.kind === "allowed") {
        return { allowed: true, allowExplicitLoopback: decision.isExplicitLoopback };
      }
      if (decision.kind === "denied") {
        return { allowed: false, denyReason: decision.reason };
      }
      if (isRedirect) {
        return { allowed: false, denyReason: "Redirect target requires interactive approval" };
      }
      const target: PermissionTargetInput = {
        kind: "httpEndpoint",
        scheme: decision.scheme,
        host: decision.host,
        port: decision.port,
      };
      const prep = (
        await bridge.invoke<PermissionRequestOutcomeInfo>("permissions_prepare_request", {
          nodeId,
          pid,
          target,
        })
      ).result;
      if (prep.state === "granted") {
        const recheck = (
          await bridge.invoke<
            | { kind: "allowed"; isExplicitLoopback: boolean }
            | { kind: "denied"; reason: string }
            | { kind: "requiresApproval" }
          >("proc_check_http_target", { nodeId, pid, scheme, host: url.hostname, port })
        ).result;
        return recheck.kind === "allowed"
          ? { allowed: true, allowExplicitLoopback: recheck.isExplicitLoopback }
          : { allowed: false, denyReason: "HTTP target denied" };
      }
      if (prep.state !== "prompt" || !prep.approvalId) {
        return { allowed: false, denyReason: "HTTP target denied by user" };
      }
      let owner: HostOperationOwner;
      try {
        owner = requireInteractiveModalGate(ctx, pid);
      } catch (err) {
        return {
          allowed: false,
          denyReason: err instanceof Error ? err.message : "interactive approval denied",
        };
      }
      const promptRes = await ctx.uiModals.requestPermissionPrompt(
        {
          pid,
          appName: resolveAppDisplayName(proc, pid, resolveLocale(ctx.getPreferences().locale)),
          target,
          reason: prep.reason,
          approvalId: prep.approvalId,
        },
        owner,
      );
      const committed = (
        await bridge.invoke<PermissionCommitInfo>("permissions_commit_approval", {
          nodeId,
          pid,
          approvalId: prep.approvalId,
          decision: promptRes.decision,
        })
      ).result;
      applyPermissionUpdates(ctx, committed.updates);
      if (committed.state !== "granted") {
        return { allowed: false, denyReason: "HTTP target denied by user" };
      }
      const after = (
        await bridge.invoke<
          | { kind: "allowed"; isExplicitLoopback: boolean }
          | { kind: "denied"; reason: string }
          | { kind: "requiresApproval" }
        >("proc_check_http_target", { nodeId, pid, scheme, host: url.hostname, port })
      ).result;
      return after.kind === "allowed"
        ? { allowed: true, allowExplicitLoopback: after.isExplicitLoopback }
        : { allowed: false, denyReason: "HTTP target denied" };
    };

    ctx.webHttpProxy.startStream({
      pid,
      streamId,
      request: safeReq,
      body: params.body,
      targetPolicy,
      onMeta: (status, contentType) => {
        ctx.pushEventToPid(pid, "http-stream", {
          streamId,
          kind: "meta",
          status,
          contentType,
        });
      },
      onChunk: (chunk) => {
        ctx.pushEventToPid(pid, "http-stream", {
          streamId,
          kind: "chunk",
          bytes: chunk,
        });
      },
      onDone: () => {
        ctx.pushEventToPid(pid, "http-stream", {
          streamId,
          kind: "done",
        });
      },
      onError: (errorCode, errorMessage) => {
        ctx.pushEventToPid(pid, "http-stream", {
          streamId,
          kind: "error",
          errorCode,
          errorMessage,
        });
      },
    });
    return { started: true };
  }
  if (method === "http.streamAbort") {
    const streamId = requireString(params, "streamId");
    ctx.webHttpProxy.abortStream(pid, streamId);
    return null;
  }

  // --- Media & Audio Capture ---
  if (method === "media.startAudioCapture") {
    requireCapability(proc, "io:media:microphone");
    return ctx.webAudio.start(pid);
  }
  if (method === "media.stopAudioCapture") {
    requireCapability(proc, "io:media:microphone");
    return ctx.webAudio.stop(pid);
  }
  if (method === "media.cancelAudioCapture") {
    requireCapability(proc, "io:media:microphone");
    ctx.webAudio.cancel(pid);
    return null;
  }
  if (method === "media.sanitizeRaster") {
    const data = extractBinaryBytes(params);
    const bounds =
      params.bounds && typeof params.bounds === "object"
        ? (params.bounds as Record<string, unknown>)
        : undefined;
    const raw = await callKernelServiceRaw(
      ctx,
      pid,
      "kernel.media@1",
      "sanitizeRaster",
      bounds ? { bounds } : {},
      { binary: data },
    );
    const meta = (raw.resultJson.trim() ? JSON.parse(raw.resultJson) : {}) as Record<
      string,
      unknown
    >;
    meta.bytes = raw.binary ?? new Uint8Array(0);
    return meta;
  }
  if (method === "media.readSafeImage") {
    const path = requireString(params, "path");
    const bounds =
      params.bounds && typeof params.bounds === "object"
        ? (params.bounds as Record<string, unknown>)
        : undefined;
    const raw = await callKernelServiceRaw(ctx, pid, "kernel.media@1", "readSafeImage", {
      path,
      ...(bounds ? { bounds } : {}),
    });
    const meta = (raw.resultJson.trim() ? JSON.parse(raw.resultJson) : {}) as Record<
      string,
      unknown
    >;
    meta.bytes = raw.binary ?? new Uint8Array(0);
    return meta;
  }

  // --- Host Services ---
  if (method === "host.getPreferences") {
    requireCapability(proc, "srv:connect:kernel.host.prefs.read@1");
    const prefs = ctx.getPreferences();
    return {
      themeMode: prefs.themeMode,
      locale: localeToWire(prefs.locale),
      uiScaleMode: prefs.uiScaleMode,
      uiScalePct: prefs.uiScalePct,
      surfacePrefs: prefs.surfacePrefs,
      network: prefs.network,
      effectiveUiScale: ctx.getEffectiveUiScale(),
      viewportWidth: Math.round(window.innerWidth || 1280),
      viewportHeight: Math.round(window.innerHeight || 800),
    };
  }
  if (method === "host.updatePreferences") {
    requireCapability(proc, "srv:connect:kernel.host.prefs.write@1");
    const cur = ctx.getPreferences();
    const nextSurfacePrefs: Record<string, string> = { ...cur.surfacePrefs };
    if (params.surfacePrefs && typeof params.surfacePrefs === "object") {
      for (const [k, v] of Object.entries(params.surfacePrefs as Record<string, unknown>)) {
        if (v === null || v === undefined) {
          delete nextSurfacePrefs[k];
        } else {
          nextSurfacePrefs[k] = String(v);
        }
      }
    }
    const rawNet =
      params.network && typeof params.network === "object"
        ? (params.network as Record<string, unknown>)
        : null;
    const nextNetwork: NetworkPreferences = {
      useOfficialRelays:
        rawNet && typeof rawNet.useOfficialRelays === "boolean"
          ? rawNet.useOfficialRelays
          : cur.network.useOfficialRelays,
      customRelayUrls:
        rawNet && Array.isArray(rawNet.customRelayUrls)
          ? rawNet.customRelayUrls.map((u) => String(u))
          : cur.network.customRelayUrls,
      enableLanDiscovery:
        rawNet && typeof rawNet.enableLanDiscovery === "boolean"
          ? rawNet.enableLanDiscovery
          : cur.network.enableLanDiscovery,
      assistOfflineSync:
        rawNet && typeof rawNet.assistOfflineSync === "boolean"
          ? rawNet.assistOfflineSync
          : cur.network.assistOfflineSync,
      offlineSyncCacheMb: parseOptionalBoundedInt(
        rawNet,
        "offlineSyncCacheMb",
        cur.network.offlineSyncCacheMb ?? 512,
        64,
        MAX_BLIND_CACHE_MB,
      ),
      offlineSyncPerMailboxMb: parseOptionalBoundedInt(
        rawNet,
        "offlineSyncPerMailboxMb",
        cur.network.offlineSyncPerMailboxMb ?? 16,
        1,
        MAX_U32_PREF,
      ),
      blindFileCacheMb: parseOptionalBoundedInt(
        rawNet,
        "blindFileCacheMb",
        cur.network.blindFileCacheMb ?? 2048,
        0,
        MAX_BLIND_CACHE_MB,
      ),
      perSourceFileCacheMb: parseOptionalBoundedInt(
        rawNet,
        "perSourceFileCacheMb",
        cur.network.perSourceFileCacheMb ?? 64,
        8,
        MAX_U32_PREF,
      ),
      blindCustodianWhitelistOnly:
        rawNet && typeof rawNet.blindCustodianWhitelistOnly === "boolean"
          ? rawNet.blindCustodianWhitelistOnly
          : (cur.network.blindCustodianWhitelistOnly ?? false),
      autoBlindFileMaxMb: parseOptionalBoundedInt(
        rawNet,
        "autoBlindFileMaxMb",
        cur.network.autoBlindFileMaxMb ?? 64,
        0,
        MAX_U32_PREF,
      ),
      blindDedicatedOnly:
        rawNet && typeof rawNet.blindDedicatedOnly === "boolean"
          ? rawNet.blindDedicatedOnly
          : (cur.network.blindDedicatedOnly ?? false),
    };
    const nextPushAgentMode = (() => {
      if (rawNet && rawNet.pushAgentMode !== undefined) {
        if (
          rawNet.pushAgentMode === "off" ||
          rawNet.pushAgentMode === "private" ||
          rawNet.pushAgentMode === "public"
        ) {
          return rawNet.pushAgentMode as PushAgentModeKind;
        }
        throw new HostClientError(
          "InvalidInput",
          "pushAgentMode must be 'off', 'private', or 'public'",
        );
      }
      return cur.network.pushAgentMode;
    })();
    if (nextPushAgentMode !== undefined) {
      nextNetwork.pushAgentMode = nextPushAgentMode;
    }
    if (rawNet && rawNet.pushAgentAllowedRules !== undefined) {
      if (!Array.isArray(rawNet.pushAgentAllowedRules)) {
        throw new HostClientError("InvalidInput", "pushAgentAllowedRules must be an array");
      }
      nextNetwork.pushAgentAllowedRules = rawNet.pushAgentAllowedRules.map((r) => String(r));
    } else if (cur.network.pushAgentAllowedRules !== undefined) {
      nextNetwork.pushAgentAllowedRules = cur.network.pushAgentAllowedRules;
    }
    if (rawNet && rawNet.pushAgentMaxMailboxesPerClient !== undefined) {
      nextNetwork.pushAgentMaxMailboxesPerClient = parseOptionalBoundedInt(
        rawNet,
        "pushAgentMaxMailboxesPerClient",
        cur.network.pushAgentMaxMailboxesPerClient ?? 64,
        1,
        1024,
      );
    } else if (cur.network.pushAgentMaxMailboxesPerClient !== undefined) {
      nextNetwork.pushAgentMaxMailboxesPerClient = cur.network.pushAgentMaxMailboxesPerClient;
    }
    if (rawNet && typeof rawNet.pushAgentAllowPreviewForwarding === "boolean") {
      nextNetwork.pushAgentAllowPreviewForwarding = rawNet.pushAgentAllowPreviewForwarding;
    } else if (cur.network.pushAgentAllowPreviewForwarding !== undefined) {
      nextNetwork.pushAgentAllowPreviewForwarding = cur.network.pushAgentAllowPreviewForwarding;
    }
    if (rawNet && typeof rawNet.pushAgentAllowPrivateLanTargets === "boolean") {
      nextNetwork.pushAgentAllowPrivateLanTargets = rawNet.pushAgentAllowPrivateLanTargets;
    } else if (cur.network.pushAgentAllowPrivateLanTargets !== undefined) {
      nextNetwork.pushAgentAllowPrivateLanTargets = cur.network.pushAgentAllowPrivateLanTargets;
    }
    if (rawNet && rawNet.pushAgentVapidSubject !== undefined) {
      if (typeof rawNet.pushAgentVapidSubject !== "string") {
        throw new HostClientError("InvalidInput", "pushAgentVapidSubject must be a string");
      }
      nextNetwork.pushAgentVapidSubject = rawNet.pushAgentVapidSubject;
    } else if (cur.network.pushAgentVapidSubject !== undefined) {
      nextNetwork.pushAgentVapidSubject = cur.network.pushAgentVapidSubject;
    }
    if (rawNet && typeof rawNet.androidForegroundSyncEnabled === "boolean") {
      nextNetwork.androidForegroundSyncEnabled = rawNet.androidForegroundSyncEnabled;
    } else if (cur.network.androidForegroundSyncEnabled !== undefined) {
      nextNetwork.androidForegroundSyncEnabled = cur.network.androidForegroundSyncEnabled;
    }
    if (
      rawNet &&
      (rawNet.offlineSyncCacheMb !== undefined ||
        rawNet.offlineSyncPerMailboxMb !== undefined) &&
      nextNetwork.offlineSyncPerMailboxMb > nextNetwork.offlineSyncCacheMb
    ) {
      throw new HostClientError(
        "InvalidInput",
        "offlineSyncPerMailboxMb cannot exceed offlineSyncCacheMb",
      );
    }
    const nextLocale = localeFromWire(params.locale) ?? cur.locale;
    const next: ClientPreferences = {
      themeMode:
        params.themeMode === "light" || params.themeMode === "dark" || params.themeMode === "system"
          ? params.themeMode
          : cur.themeMode,
      locale: nextLocale,
      uiScaleMode:
        params.uiScaleMode === "auto" || params.uiScaleMode === "manual"
          ? params.uiScaleMode
          : cur.uiScaleMode,
      uiScalePct:
        typeof params.uiScalePct === "number" ? Math.round(params.uiScalePct) : cur.uiScalePct,
      surfacePrefs: nextSurfacePrefs,
      network: nextNetwork,
    };
    const saved = await ctx.updatePreferences(next);
    return {
      themeMode: saved.themeMode,
      locale: localeToWire(saved.locale),
      uiScaleMode: saved.uiScaleMode,
      uiScalePct: saved.uiScalePct,
      surfacePrefs: saved.surfacePrefs,
      network: saved.network,
    };
  }
  if (method === "host.setStorageQuota") {
    requireCapability(proc, "srv:connect:kernel.host.storage@1");
    return (
      await bridge.invoke<StorageOverview>("set_storage_quota", {
        nodeId,
        callerPid: pid,
        quotaBytes: typeof params.quotaBytes === "number" ? params.quotaBytes : null,
      })
    ).result;
  }
  if (method === "host.reclaimStorage") {
    requireCapability(proc, "srv:connect:kernel.host.storage@1");
    return (await bridge.invoke("reclaim_storage", { nodeId, callerPid: pid })).result;
  }
  if (method === "host.getAssetMeta") {
    requireAnyCapability(proc, [
      "srv:connect:kernel.host.assets.read@1",
      "srv:connect:kernel.host.assets.write@1",
    ]);
    const slot = requireString(params, "slot");
    const body = (await callKernelServiceJson(ctx, pid, "kernel.host.assets.read@1", "getMeta", {
      slot,
    })) as { asset?: HostAssetInfo | null };
    const asset = body?.asset ?? null;
    ctx.onHostAssetUpdated?.(slot, asset);
    return {
      asset,
      mediaUrl:
        bridge.kind === "tauri" && asset
          ? `/_spacekernel/host-asset/${encodeURIComponent(asset.slot)}/${asset.revision}`
          : null,
    };
  }
  if (method === "host.readAssetRange") {
    requireAnyCapability(proc, [
      "srv:connect:kernel.host.assets.read@1",
      "srv:connect:kernel.host.assets.write@1",
    ]);
    const raw = await callKernelServiceRaw(ctx, pid, "kernel.host.assets.read@1", "readRange", {
      slot: requireString(params, "slot"),
      offset: Number(params.offset ?? 0),
      len: Number(params.len ?? 1024 * 1024),
    });
    const body = (raw.resultJson.trim() ? JSON.parse(raw.resultJson) : {}) as Record<
      string,
      unknown
    >;
    return {
      data: raw.binary ?? new Uint8Array(0),
      totalSize: Number(body.totalSize ?? 0),
      eof: Boolean(body.eof),
    };
  }
  if (method === "host.setAssetBytes") {
    requireCapability(proc, "srv:connect:kernel.host.assets.write@1");
    const slot = requireString(params, "slot");
    const fileName = requireString(params, "fileName");
    const bytes = extractBinaryBytes(params);
    const body = (await callKernelServiceJson(
      ctx,
      pid,
      "kernel.host.assets.write@1",
      "setBytes",
      { slot, fileName },
      { binary: bytes },
    )) as { asset?: HostAssetInfo | null };
    const asset = body?.asset ?? null;
    if (asset) ctx.onHostAssetUpdated?.(slot, asset);
    return {
      asset,
      mediaUrl:
        bridge.kind === "tauri" && asset
          ? `/_spacekernel/host-asset/${encodeURIComponent(asset.slot)}/${asset.revision}`
          : null,
    };
  }
  if (method === "host.commitAssetFromFs") {
    requireCapability(proc, "srv:connect:kernel.host.assets.write@1");
    const slot = requireString(params, "slot");
    const path = requireString(params, "path");
    const body = (await callKernelServiceJson(
      ctx,
      pid,
      "kernel.host.assets.write@1",
      "commitFromFs",
      { slot, path },
    )) as { asset?: HostAssetInfo | null };
    const asset = body?.asset ?? null;
    if (asset) ctx.onHostAssetUpdated?.(slot, asset);
    return {
      asset,
      mediaUrl:
        bridge.kind === "tauri" && asset
          ? `/_spacekernel/host-asset/${encodeURIComponent(asset.slot)}/${asset.revision}`
          : null,
    };
  }
  if (method === "host.clearAsset") {
    requireCapability(proc, "srv:connect:kernel.host.assets.write@1");
    const slot = requireString(params, "slot");
    await callKernelServiceJson(ctx, pid, "kernel.host.assets.write@1", "clear", { slot });
    ctx.onHostAssetUpdated?.(slot, null);
    return null;
  }
  if (method === "host.getPushStatus") {
    requireAnyCapability(proc, [
      "srv:connect:kernel.host.prefs.read@1",
      "srv:connect:kernel.host.prefs.write@1",
      "srv:connect:kernel.host.node@1",
    ]);
    if (ctx.pushControl) {
      return ctx.pushControl.getStatus();
    }
    const client = (
      await bridge.invoke<PushClientStatusInfo>("push_get_client_status", { nodeId })
    ).result;
    return {
      client,
      env: {
        runtimeKind: bridge.kind,
        webPushSupported: false,
        iosBrowserNotInstalledPwa: false,
        notificationPermission: "unsupported",
      },
    } satisfies PushStatusSnapshot;
  }
  if (method === "host.getPushAgentStatus") {
    requireCapability(proc, "srv:connect:kernel.host.node@1");
    return (
      await bridge.invoke<PushAgentPublicStatusInfo>("push_agent_public_status", { nodeId })
    ).result;
  }
  if (method === "host.setPushPreferences") {
    requireCapability(proc, "srv:connect:kernel.host.prefs.write@1");
    const patch: {
      enabled?: boolean;
      previewEnabled?: boolean;
      includePersonalOnThirdParty?: boolean;
    } = {};
    if (params.enabled !== undefined) {
      if (typeof params.enabled !== "boolean") {
        throw new HostClientError("InvalidInput", "enabled must be a boolean");
      }
      patch.enabled = params.enabled;
    }
    if (params.previewEnabled !== undefined) {
      if (typeof params.previewEnabled !== "boolean") {
        throw new HostClientError("InvalidInput", "previewEnabled must be a boolean");
      }
      patch.previewEnabled = params.previewEnabled;
    }
    if (params.includePersonalOnThirdParty !== undefined) {
      if (typeof params.includePersonalOnThirdParty !== "boolean") {
        throw new HostClientError(
          "InvalidInput",
          "includePersonalOnThirdParty must be a boolean",
        );
      }
      patch.includePersonalOnThirdParty = params.includePersonalOnThirdParty;
    }
    if (ctx.pushControl) {
      return ctx.pushControl.setPreferences(patch, { nodeId, pid }, () => {
        requireInteractiveModalGate(ctx, pid);
      });
    }
    const client = (
      await bridge.invoke<PushClientStatusInfo>("push_set_preferences", {
        nodeId,
        ...patch,
      })
    ).result;
    return {
      client,
      env: {
        runtimeKind: bridge.kind,
        webPushSupported: false,
        iosBrowserNotInstalledPwa: false,
        notificationPermission: "unsupported",
      },
    } satisfies PushStatusSnapshot;
  }
  if (method === "host.setPushMutedDomain") {
    requireCapability(proc, "srv:connect:kernel.host.prefs.write@1");
    const domainId = requireString(params, "domainId").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(domainId)) {
      throw new HostClientError("InvalidInput", "domainId must be a 64-character hex string");
    }
    if (typeof params.muted !== "boolean") {
      throw new HostClientError("InvalidInput", "muted must be a boolean");
    }
    if (ctx.pushControl) {
      return ctx.pushControl.setMutedDomain(domainId, params.muted);
    }
    const client = (
      await bridge.invoke<PushClientStatusInfo>("push_set_muted_domain", {
        nodeId,
        domainId,
        muted: params.muted,
      })
    ).result;
    return {
      client,
      env: {
        runtimeKind: bridge.kind,
        webPushSupported: false,
        iosBrowserNotInstalledPwa: false,
        notificationPermission: "unsupported",
      },
    } satisfies PushStatusSnapshot;
  }
  if (method === "host.triggerPushSync") {
    requireCapability(proc, "srv:connect:kernel.host.prefs.write@1");
    if (ctx.pushControl) {
      return ctx.pushControl.triggerSync();
    }
    const client = (
      await bridge.invoke<PushClientStatusInfo>("push_trigger_sync", { nodeId })
    ).result;
    return {
      client,
      env: {
        runtimeKind: bridge.kind,
        webPushSupported: false,
        iosBrowserNotInstalledPwa: false,
        notificationPermission: "unsupported",
      },
    } satisfies PushStatusSnapshot;
  }
  if (method === "host.openSecurityAction") {
    const action = requireString(params, "action").trim();
    const spaceActions = new Set(["create_space", "join_space", "remove_space"]);
    const accountActions = new Set([
      "accounts",
      "devices_pairing",
      "export_recovery",
      "rename_account",
      "remove_account",
      "safe_mode",
      "blind_dedicated_nodes",
      "blind_access_tokens",
      "push_custom_agent",
      "push_issue_invite",
    ]);
    let secContract: string;
    let reqCap: string;
    if (spaceActions.has(action)) {
      secContract = "kernel.portal.security.space@1";
      reqCap = "srv:connect:kernel.portal.security.space@1";
    } else if (accountActions.has(action)) {
      secContract = "kernel.portal.security.account@1";
      reqCap = "srv:connect:kernel.portal.security.account@1";
    } else {
      throw new HostClientError("InvalidInput", `unsupported security action: ${action}`);
    }
    requireCapability(proc, reqCap);
    // Kernel portal security check authorizes the caller and issues a host approval prompt token.
    await callKernelServiceRaw(ctx, pid, secContract, "check", { action });
    const spaceHex = optionalTrimmedString(params.spaceHex)?.toLowerCase();
    if (action === "remove_space" && !spaceHex) {
      throw new HostClientError("InvalidInput", "spaceHex is required for remove_space");
    }
    const owner = requireInteractiveModalGate(ctx, pid);
    await ctx.uiModals.openSecurityAction(action, spaceHex, owner);
    return null;
  }

  // --- Spaces ---
  if (method === "spaces.touchHot") {
    requireCapability(proc, "srv:connect:kernel.spaces.read@1");
    const spaceHex = requireString(params, "spaceHex").trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(spaceHex)) {
      throw new HostClientError("InvalidInput", "spaceHex must be a 64-character hex string");
    }
    await bridge.invoke("touch_space_hot", { nodeId, callerPid: pid, spaceHex });
    return null;
  }

  // --- Process ---
  if (method === "proc.kill") {
    requireCapability(proc, "srv:connect:kernel.wm@1");
    const targetPid = Number(params.pid ?? 0);
    if (!targetPid || targetPid === ctx.getWorkbenchPid()) return [];
    const killed = (
      await bridge.invoke<number[]>("proc_kill", { nodeId, callerPid: pid, pid: targetPid })
    ).result;
    if (killed.length > 0) await ctx.onProcessesKilled(killed);
    return killed;
  }

  // --- Shell (Web lazy space_shell_wasm OR Native kernel shell) ---
  if (method === "shell.exec") {
    requireCapability(proc, "io:shell");
    const command = optionalTrimmedString(params.command) ?? optionalTrimmedString(params.script);
    if (!command) throw new HostClientError("InvalidInput", "command is required");
    const cwd = optionalTrimmedString(params.cwd) ?? undefined;
    const readOnly = params.readOnly === true;
    const allowedRoots = Array.isArray(params.allowedRoots)
      ? params.allowedRoots.map(String)
      : undefined;
    if (bridge.kind === "web") {
      return ctx.webShell.exec(pid, buildWebShellFsBridge(ctx, pid), {
        cwd,
        command,
        readOnly,
        allowedRoots,
      });
    }
    return (
      await bridge.invoke("shell_exec", {
        nodeId,
        pid,
        cwd: cwd ?? null,
        command,
        readOnly,
        allowedRoots: allowedRoots ?? null,
      })
    ).result;
  }
  if (method === "shell.ptyOpen") {
    requireCapability(proc, "io:shell");
    const initialCwd = optionalTrimmedString(params.initialCwd) ?? undefined;
    const rows = Math.max(1, Number(params.rows ?? 24));
    const cols = Math.max(1, Number(params.cols ?? 80));
    if (bridge.kind === "web") {
      return ctx.webShell.ptyOpen(pid, buildWebShellFsBridge(ctx, pid), {
        initialCwd,
        rows,
        cols,
      });
    }
    const raw = (
      await bridge.invoke<{
        ptyId: number;
        status: { kind: string; exitCode?: number };
        output: number[];
      }>("shell_pty_open", { nodeId, pid, initialCwd: initialCwd ?? null, rows, cols })
    ).result;
    return {
      ptyId: raw.ptyId,
      status: raw.status.kind === "exited" ? "Exited" : "Idle",
      ...(raw.status.exitCode !== undefined ? { exitCode: raw.status.exitCode } : {}),
      output: new Uint8Array(raw.output ?? []),
    };
  }
  if (method === "shell.ptyWrite") {
    requireCapability(proc, "io:shell");
    const ptyId = Number(params.ptyId);
    const input = extractBinaryBytes(params);
    if (bridge.kind === "web") {
      return ctx.webShell.ptyWrite(pid, ptyId, input);
    }
    const raw = (
      await bridge.invoke<{
        status: { kind: string; exitCode?: number };
        output: number[];
      }>("shell_pty_write", { nodeId, pid, ptyId }, input)
    ).result;
    return {
      status: raw.status.kind === "exited" ? "Exited" : "Idle",
      ...(raw.status.exitCode !== undefined ? { exitCode: raw.status.exitCode } : {}),
      output: new Uint8Array(raw.output ?? []),
    };
  }
  if (method === "shell.ptyResize") {
    requireCapability(proc, "io:shell");
    const ptyId = Number(params.ptyId);
    const rows = Math.max(1, Number(params.rows ?? 24));
    const cols = Math.max(1, Number(params.cols ?? 80));
    if (bridge.kind === "web") {
      ctx.webShell.ptyResize(pid, ptyId, rows, cols);
      return null;
    }
    await bridge.invoke("shell_pty_resize", { nodeId, pid, ptyId, rows, cols });
    return null;
  }
  if (method === "shell.ptyTranscript") {
    requireCapability(proc, "io:shell");
    const ptyId = Number(params.ptyId);
    if (bridge.kind === "web") {
      return ctx.webShell.ptyTranscript(pid, ptyId);
    }
    return (await bridge.invoke("shell_pty_transcript", { nodeId, pid, ptyId })).result;
  }
  if (method === "shell.ptyClose") {
    requireCapability(proc, "io:shell");
    const ptyId = Number(params.ptyId);
    if (bridge.kind === "web") {
      ctx.webShell.ptyClose(pid, ptyId);
      return null;
    }
    await bridge.invoke("shell_pty_close", { nodeId, pid, ptyId });
    return null;
  }
  if (method === "shell.reset") {
    requireCapability(proc, "io:shell");
    if (bridge.kind === "web") {
      ctx.webShell.invalidatePid(pid);
      return null;
    }
    await bridge.invoke("shell_reset", { nodeId, pid });
    return null;
  }

  throw new HostClientError("NotFound", `unsupported host RPC '${method}'`);
}

export function normalizeRpcError(err: unknown): { code: ClientErrorCode; message: string } {
  if (err instanceof HostClientError) {
    return { code: err.code, message: err.message };
  }
  if (err instanceof Error) {
    return { code: "Internal", message: err.message };
  }
  return { code: "Internal", message: String(err) };
}
