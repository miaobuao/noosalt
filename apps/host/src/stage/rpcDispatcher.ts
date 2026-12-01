import {
  type ClientErrorCode,
  type ClientPreferences,
  type HostBridge,
  HostClientError,
  type LaunchedProcessSummary,
  type NodeStatus,
  type PermissionDecisionKind,
  type PermissionRequestOutcomeInfo,
  type PermissionTargetInput,
  type SpaceInfo,
  type StorageOverview,
} from "../transport/types.ts";

export interface PermissionPromptRequest {
  pid: number;
  appName: string;
  target: PermissionTargetInput;
  reason: string | null;
  approvalId: string;
}

export interface PermissionPromptResult {
  decision: PermissionDecisionKind;
}

export interface RpcHostContext {
  bridge: HostBridge;
  nodeId: number;
  rootDir: string;
  getPreferences: () => ClientPreferences;
  updatePreferences: (next: ClientPreferences) => Promise<ClientPreferences>;
  getSpaces: () => SpaceInfo[];
  getNodeStatus: () => NodeStatus | null;
  getProcessSummary: (pid: number) => LaunchedProcessSummary | null;
  pushEventToPid: (pid: number, eventName: string, payload: Record<string, unknown>) => void;
  requestPermissionPrompt: (req: PermissionPromptRequest) => Promise<PermissionPromptResult>;
  openSecurityAction: (action: string, spaceHex?: string) => Promise<void>;
  onProcessMountsUpdated?: (
    pid: number,
    mounts: LaunchedProcessSummary["mounts"],
    capabilities: string[],
  ) => void;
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

function extractBinaryBytes(params: Record<string, unknown>): Uint8Array {
  for (const key of ["bytes", "data", "input", "payload"]) {
    const val = params[key];
    if (val instanceof Uint8Array) return val;
    if (val instanceof ArrayBuffer) return new Uint8Array(val);
    if (ArrayBuffer.isView(val)) {
      return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
    }
  }
  if (typeof params.base64 === "string") {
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

function requireString(params: Record<string, unknown>, key: string): string {
  const val = params[key];
  if (typeof val !== "string" || val.trim().length === 0) {
    throw new HostClientError("InvalidInput", `${key} is required`);
  }
  return val;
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

function parseSrvTargetInput(params: Record<string, unknown>): Record<string, unknown> {
  const contract = typeof params.contract === "string" ? params.contract.trim() : "";
  const serviceId = typeof params.serviceId === "string" ? params.serviceId.trim() : "";
  const effectiveContract = contract || serviceId;
  if (!effectiveContract) {
    throw new HostClientError("InvalidInput", "contract or serviceId is required");
  }
  const instanceId = typeof params.instanceId === "string" ? params.instanceId.trim() : "";
  if (instanceId) {
    return {
      kind: "instance",
      contract: effectiveContract,
      instanceId,
    };
  }
  const providerAppId = typeof params.providerAppId === "string" ? params.providerAppId.trim() : "";
  if (providerAppId) {
    return {
      kind: "provider",
      contract: effectiveContract,
      appId: providerAppId,
      sourceSpaceHex:
        typeof params.providerSourceSpaceHex === "string" && params.providerSourceSpaceHex.trim()
          ? params.providerSourceSpaceHex.trim()
          : null,
      unitId:
        typeof params.providerUnitId === "string" && params.providerUnitId.trim()
          ? params.providerUnitId.trim()
          : null,
    };
  }
  return {
    kind: "contract",
    contract: effectiveContract,
  };
}

export async function callKernelServiceJson(
  ctx: RpcHostContext,
  pid: number,
  contract: string,
  method: string,
  params: Record<string, unknown> = {},
): Promise<unknown> {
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
    }>("srv_call", {
      nodeId: ctx.nodeId,
      pid,
      connectionId,
      method,
      paramsJson: JSON.stringify(params),
    });
    const decoded: unknown = callRes.result.resultJson.trim()
      ? JSON.parse(callRes.result.resultJson)
      : null;
    if (callRes.result.binaryKey && callRes.binary) {
      const obj =
        decoded && typeof decoded === "object" && !Array.isArray(decoded)
          ? { ...(decoded as Record<string, unknown>) }
          : {};
      obj[callRes.result.binaryKey] = callRes.binary;
      return obj;
    }
    return decoded;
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

export async function dispatchKernelRpc(
  ctx: RpcHostContext,
  pid: number,
  method: string,
  params: Record<string, unknown>,
): Promise<unknown> {
  const { bridge, nodeId } = ctx;

  // --- VFS ---
  if (method === "vfs.stat") {
    return (await bridge.invoke("vfs_stat", { nodeId, pid, path: String(params.path ?? "/") }))
      .result;
  }
  if (method === "vfs.readdir") {
    return (await bridge.invoke("vfs_readdir", { nodeId, pid, path: String(params.path ?? "/") }))
      .result;
  }
  if (method === "vfs.read") {
    const res = await bridge.invoke("vfs_read", {
      nodeId,
      pid,
      path: String(params.path ?? "/"),
    });
    const bytes = res.binary ?? new Uint8Array(0);
    const enc = String(params.encoding ?? "utf8");
    if (enc === "bytes") return { bytes };
    if (enc === "base64") return { base64: bytesToBase64(bytes) };
    return { text: new TextDecoder("utf-8").decode(bytes) };
  }
  if (method === "vfs.write") {
    const path = requireString(params, "path");
    const data = extractBinaryBytes(params);
    if (typeof params.writePolicy === "string" && params.writePolicy.trim()) {
      await bridge.invoke(
        "vfs_write_with_policy",
        { nodeId, pid, path, writePolicy: params.writePolicy.trim() },
        data,
      );
    } else {
      await bridge.invoke("vfs_write", { nodeId, pid, path }, data);
    }
    return null;
  }
  if (method === "vfs.open") {
    return (
      await bridge.invoke("vfs_open", {
        nodeId,
        pid,
        path: String(params.path ?? "/"),
        writable: Boolean(params.writable),
      })
    ).result;
  }
  if (method === "vfs.readRange") {
    const res = await bridge.invoke<{ totalSize: number; eof: boolean }>("vfs_read_range", {
      nodeId,
      pid,
      handleId: Number(params.handleId),
      offset: Number(params.offset ?? 0),
      len: Number(params.len ?? 0),
    });
    return {
      data: res.binary ?? new Uint8Array(0),
      totalSize: res.result.totalSize,
      eof: res.result.eof,
    };
  }
  if (method === "vfs.close") {
    await bridge.invoke("vfs_close", { nodeId, pid, handleId: Number(params.handleId) });
    return null;
  }
  if (method === "vfs.writeCas") {
    const path = requireString(params, "path");
    const data = extractBinaryBytes(params);
    return (
      await bridge.invoke(
        "vfs_write_cas",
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
  if (method === "vfs.beginWrite") {
    return (
      await bridge.invoke("vfs_begin_write", {
        nodeId,
        pid,
        path: requireString(params, "path"),
        expectedVersionHex:
          typeof params.expectedVersionHex === "string" ? params.expectedVersionHex : null,
        totalSize: typeof params.totalSize === "number" ? params.totalSize : null,
      })
    ).result;
  }
  if (method === "vfs.writeChunk") {
    const data = extractBinaryBytes(params);
    return (
      await bridge.invoke(
        "vfs_write_chunk",
        {
          nodeId,
          pid,
          sessionId: requireString(params, "sessionId"),
          offset: Number(params.offset ?? 0),
        },
        data,
      )
    ).result;
  }
  if (method === "vfs.commitWrite") {
    return (
      await bridge.invoke("vfs_commit_write", {
        nodeId,
        pid,
        sessionId: requireString(params, "sessionId"),
      })
    ).result;
  }
  if (method === "vfs.abortWrite") {
    await bridge.invoke("vfs_abort_write", {
      nodeId,
      pid,
      sessionId: requireString(params, "sessionId"),
    });
    return null;
  }
  if (method === "vfs.readTips") {
    return (
      await bridge.invoke("vfs_read_tips", { nodeId, pid, path: String(params.path ?? "/") })
    ).result;
  }
  if (method === "vfs.readVersion") {
    const res = await bridge.invoke("vfs_read_version", {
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
  if (method === "vfs.mergeWrite") {
    const data = extractBinaryBytes(params);
    const parents = Array.isArray(params.parentVersionHexes)
      ? params.parentVersionHexes.map(String)
      : [];
    return (
      await bridge.invoke(
        "vfs_merge_write",
        { nodeId, pid, path: requireString(params, "path"), parentVersionHexes: parents },
        data,
      )
    ).result;
  }
  if (method === "vfs.mkdir") {
    await bridge.invoke("vfs_mkdir", {
      nodeId,
      pid,
      path: requireString(params, "path"),
      writePolicy: typeof params.writePolicy === "string" ? params.writePolicy : null,
    });
    return null;
  }
  if (method === "vfs.remove") {
    await bridge.invoke("vfs_remove", { nodeId, pid, path: requireString(params, "path") });
    return null;
  }
  if (method === "vfs.rename") {
    await bridge.invoke("vfs_rename", {
      nodeId,
      pid,
      from: requireString(params, "from"),
      to: requireString(params, "to"),
    });
    return null;
  }
  if (method === "vfs.mounts") {
    return (await bridge.invoke("vfs_list_mounts", { nodeId, pid })).result;
  }
  if (method === "vfs.history") {
    return (
      await bridge.invoke("vfs_file_history", { nodeId, pid, path: String(params.path ?? "/") })
    ).result;
  }
  if (method === "vfs.createLog") {
    await bridge.invoke("vfs_create_log", {
      nodeId,
      pid,
      path: requireString(params, "path"),
      flags: Number(params.flags ?? 0),
    });
    return null;
  }
  if (method === "vfs.appendLog") {
    const data = extractBinaryBytes(params);
    return (
      await bridge.invoke("vfs_append_log", { nodeId, pid, path: requireString(params, "path") }, data)
    ).result;
  }
  if (method === "vfs.mutateLog") {
    return (
      await bridge.invoke("vfs_mutate_log", {
        nodeId,
        pid,
        path: requireString(params, "path"),
        targetEventId: requireString(params, "targetEventId"),
        op: requireString(params, "kind"),
        body: params.body !== undefined ? Array.from(extractBinaryBytes({ text: String(params.body) })) : null,
      })
    ).result;
  }
  if (method === "vfs.readLog") {
    return (
      await bridge.invoke("vfs_read_log", {
        nodeId,
        pid,
        path: requireString(params, "path"),
        cursor: typeof params.cursor === "string" ? params.cursor : null,
        limit: Number(params.limit ?? 50),
        direction: params.direction === "backward" ? "backward" : "forward",
      })
    ).result;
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
    return (
      await bridge.invoke("srv_connect_target", {
        nodeId,
        pid,
        target: parseSrvTargetInput(params),
        versionRange: typeof params.versionRange === "string" ? params.versionRange : null,
      })
    ).result;
  }
  if (method === "srv.disconnect" || method === "sys.disconnect") {
    await bridge.invoke("srv_disconnect", {
      nodeId,
      pid,
      connectionId: requireString(params, "connectionId"),
    });
    return null;
  }
  if (method === "srv.ready") {
    const contracts = Array.isArray(params.contracts) ? params.contracts.map(String) : [];
    await bridge.invoke("srv_ready", { nodeId, pid, contracts });
    return null;
  }
  if (method === "srv.unready") {
    const contracts = Array.isArray(params.contracts) ? params.contracts.map(String) : [];
    await bridge.invoke("srv_unready", { nodeId, pid, contracts });
    return null;
  }
  if (method === "srv.call") {
    const callConnId = requireString(params, "connectionId");
    const callMethod = requireString(params, "method");
    const callParams =
      params.params && typeof params.params === "object" ? params.params : {};
    const binary =
      params.bytes instanceof Uint8Array
        ? params.bytes
        : params.data instanceof Uint8Array
          ? params.data
          : params.payload instanceof Uint8Array
            ? params.payload
            : null;
    const res = await bridge.invoke<{
      resultJson: string;
      binaryKey?: string | null;
      pendingApproval?: unknown;
    }>(
      "srv_call",
      {
        nodeId,
        pid,
        connectionId: callConnId,
        method: callMethod,
        paramsJson: JSON.stringify(callParams),
      },
      binary,
    );
    if (res.result.pendingApproval) {
      throw new HostClientError("PermissionDenied", "host confirmation required");
    }
    const decoded: unknown = res.result.resultJson.trim()
      ? JSON.parse(res.result.resultJson)
      : null;
    if (res.result.binaryKey && res.binary) {
      const obj =
        decoded && typeof decoded === "object" && !Array.isArray(decoded)
          ? { ...(decoded as Record<string, unknown>) }
          : {};
      obj[res.result.binaryKey] = res.binary;
      return obj;
    }
    return decoded;
  }
  if (method === "srv.callChunk") {
    const binary = params.data instanceof Uint8Array ? params.data : null;
    await bridge.invoke(
      "srv_send_frame",
      {
        nodeId,
        pid,
        connectionId: requireString(params, "connectionId"),
        frame: {
          kind: "callChunk",
          callId: requireString(params, "callId"),
          dataJson: JSON.stringify(params.data ?? null),
        },
      },
      binary,
    );
    return null;
  }
  if (method === "srv.callReply") {
    const binary = params.data instanceof Uint8Array ? params.data : null;
    await bridge.invoke(
      "srv_send_frame",
      {
        nodeId,
        pid,
        connectionId: requireString(params, "connectionId"),
        frame: {
          kind: "callReply",
          callId: requireString(params, "callId"),
          dataJson: JSON.stringify(params.data ?? null),
        },
      },
      binary,
    );
    return null;
  }
  if (method === "srv.callError") {
    await bridge.invoke("srv_send_frame", {
      nodeId,
      pid,
      connectionId: requireString(params, "connectionId"),
      frame: {
        kind: "callError",
        callId: requireString(params, "callId"),
        code: String(params.code ?? "Internal"),
        message: String(params.message ?? "provider error"),
      },
    });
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
    const binary = params.data instanceof Uint8Array ? params.data : null;
    await bridge.invoke(
      "srv_send_frame",
      {
        nodeId,
        pid,
        connectionId: requireString(params, "connectionId"),
        frame: {
          kind: "emit",
          eventName: requireString(params, "event"),
          dataJson: JSON.stringify(params.data ?? null),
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
        eventId: Number(params.eventId ?? 0),
      },
    });
    return null;
  }

  // --- Spaces & Packages via kernel /srv ---
  if (method === "spaces.list") {
    return callKernelServiceJson(ctx, pid, "kernel.spaces.read@1", "list", {});
  }
  if (method === "pkg.listInstalled") {
    const spaceHex = typeof params.spaceHex === "string" ? params.spaceHex : undefined;
    return callKernelServiceJson(
      ctx,
      pid,
      "kernel.pkg.read@1",
      "listInstalled",
      spaceHex ? { spaceHex } : {},
    );
  }
  if (method === "pkg.inspectSource") {
    return callKernelServiceJson(ctx, pid, "kernel.pkg.read@1", "inspectSource", params);
  }
  if (method === "bindings.list") {
    return callKernelServiceJson(ctx, pid, "kernel.bindings@1", "list", params);
  }

  // --- Permissions ---
  if (method === "permissions.query") {
    const target = parsePermissionTarget(params.target);
    return (await bridge.invoke("permissions_query", { nodeId, pid, target })).result;
  }
  if (method === "permissions.request") {
    const target = parsePermissionTarget(params.target);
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
    const proc = ctx.getProcessSummary(pid);
    const appName =
      proc?.name.en || Object.values(proc?.name ?? {})[0] || proc?.appId || `Process ${pid}`;
    const promptResult = await ctx.requestPermissionPrompt({
      pid,
      appName,
      target,
      reason: typeof params.reason === "string" ? params.reason : prep.reason,
      approvalId: prep.approvalId,
    });
    const committed = (
      await bridge.invoke<{
        state: string;
        persistence: string | null;
        handle: unknown;
        updates: Array<{
          pid: number;
          mounts: LaunchedProcessSummary["mounts"];
          capabilities: string[];
        }>;
      }>("permissions_commit_approval", {
        nodeId,
        pid,
        approvalId: prep.approvalId,
        decision: promptResult.decision,
      })
    ).result;
    for (const upd of committed.updates) {
      ctx.onProcessMountsUpdated?.(upd.pid, upd.mounts, upd.capabilities);
      ctx.pushEventToPid(upd.pid, "mounts-updated", {
        mounts: upd.mounts,
        capabilities: upd.capabilities,
      });
    }
    return {
      state: committed.state,
      persistence: committed.persistence,
      handle: committed.handle,
    };
  }
  if (method === "permissions.revoke") {
    const target = parsePermissionTarget(params.target);
    const out = (
      await bridge.invoke<{
        updates: Array<{
          pid: number;
          mounts: LaunchedProcessSummary["mounts"];
          capabilities: string[];
        }>;
      }>("permissions_revoke_self", { nodeId, pid, target })
    ).result;
    for (const upd of out.updates) {
      ctx.onProcessMountsUpdated?.(upd.pid, upd.mounts, upd.capabilities);
      ctx.pushEventToPid(upd.pid, "mounts-updated", {
        mounts: upd.mounts,
        capabilities: upd.capabilities,
      });
    }
    return out;
  }
  if (method === "permissions.listForActor") {
    return (await bridge.invoke("permissions_list_for_actor", { nodeId })).result;
  }

  // --- Host services ---
  if (method === "host.getPreferences") {
    return ctx.getPreferences();
  }
  if (method === "host.updatePreferences") {
    const cur = ctx.getPreferences();
    const next: ClientPreferences = {
      themeMode:
        params.themeMode === "light" || params.themeMode === "dark" || params.themeMode === "system"
          ? params.themeMode
          : cur.themeMode,
      locale:
        params.locale === "enUs" || params.locale === "zhCn" || params.locale === "system"
          ? params.locale
          : cur.locale,
      uiScaleMode:
        params.uiScaleMode === "auto" || params.uiScaleMode === "manual"
          ? params.uiScaleMode
          : cur.uiScaleMode,
      uiScalePct:
        typeof params.uiScalePct === "number" ? Math.round(params.uiScalePct) : cur.uiScalePct,
      surfacePrefs:
        params.surfacePrefs && typeof params.surfacePrefs === "object"
          ? { ...cur.surfacePrefs, ...(params.surfacePrefs as Record<string, string>) }
          : cur.surfacePrefs,
    };
    return ctx.updatePreferences(next);
  }
  if (method === "host.getNodeStatus") {
    return ctx.getNodeStatus();
  }
  if (method === "host.getStorageOverview") {
    return (await bridge.invoke<StorageOverview>("storage_overview", { nodeId })).result;
  }
  if (method === "host.setStorageQuota") {
    return (
      await bridge.invoke<StorageOverview>("set_storage_quota", {
        nodeId,
        quotaBytes: typeof params.quotaBytes === "number" ? params.quotaBytes : null,
      })
    ).result;
  }
  if (method === "host.reclaimStorage") {
    return (await bridge.invoke("reclaim_storage", { nodeId })).result;
  }
  if (method === "host.getAssetMeta") {
    return callKernelServiceJson(ctx, pid, "kernel.host.assets.read@1", "getMeta", params);
  }
  if (method === "host.readAssetRange") {
    return callKernelServiceJson(ctx, pid, "kernel.host.assets.read@1", "readRange", params);
  }
  if (method === "host.openSecurityAction") {
    const action = requireString(params, "action");
    const spaceHex = typeof params.spaceHex === "string" ? params.spaceHex : undefined;
    await ctx.openSecurityAction(action, spaceHex);
    return null;
  }

  // --- Process ---
  if (method === "proc.kill") {
    const targetPid = Number(params.pid ?? pid);
    return (await bridge.invoke("proc_kill", { nodeId, pid: targetPid })).result;
  }

  // --- Media ---
  if (method === "media.sanitizeRaster") {
    const data = extractBinaryBytes(params);
    return callKernelServiceJson(ctx, pid, "kernel.media@1", "sanitizeRaster", {
      ...params,
      bytesBase64: bytesToBase64(data),
    });
  }
  if (method === "media.readSafeImage") {
    return callKernelServiceJson(ctx, pid, "kernel.media@1", "readSafeImage", params);
  }

  // --- Shell (Native) ---
  if (method === "shell.exec") {
    return (
      await bridge.invoke("shell_exec", {
        nodeId,
        pid,
        script: requireString(params, "script"),
        cwd: typeof params.cwd === "string" ? params.cwd : null,
        timeoutMs: typeof params.timeoutMs === "number" ? params.timeoutMs : null,
      })
    ).result;
  }

  throw new HostClientError("Unsupported", `unsupported RPC method '${method}'`);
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
