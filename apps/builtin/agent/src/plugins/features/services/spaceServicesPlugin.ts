import { arr, bool, obj, oneOf, opt, str } from "@earendil-works/pi-schema";
import {
  compareCodeUnits,
  resolveLocalizedText,
  type PackageSummary,
  type PermissionState,
  type SpaceKernelApi,
  type SrvHandleInput,
  type SrvInstanceInfo,
} from "@spacekernel/sdk";
import type { Plugin } from "../../../kernel/kernel.ts";
import { TOKENS } from "../../../kernel/tokens.ts";
import { formatSize, truncateHead } from "../../../utils/truncate.ts";

const SRV_CONTEXT_MAX_BYTES = 4 * 1024;
const MAX_STREAM_CHUNKS_COLLECTED = 256;

export interface DiscoveredServiceProvider {
  appId: string;
  appName: string;
  sourceSpaceHex: string | null;
  unitId: string;
  unitKind: "Surface" | "Service" | "Oneshot";
}

export interface DiscoveredServiceContract {
  contract: string;
  providers: DiscoveredServiceProvider[];
}

export interface SpaceServicesApiSubset {
  pkg?: Pick<SpaceKernelApi["pkg"], "listInstalled">;
  permissions?: Pick<SpaceKernelApi["permissions"], "query" | "request">;
  srv?: Pick<SpaceKernelApi["srv"], "listInstances" | "connect">;
  onPackagesChange?: SpaceKernelApi["onPackagesChange"];
}

export interface SpaceServicesService {
  discoverContracts(signal?: AbortSignal): Promise<DiscoveredServiceContract[]>;
  getCachedContracts(): DiscoveredServiceContract[];
  getCachedDescription(contract: string): unknown | undefined;
}

export interface SpaceServicesDiscoveryOptions {
  /**
   * Optional explicit allowlist of `sys.*` control-surface contracts to expose.
   * By default, all `sys.*` and `kernel.*` contracts are excluded from automatic
   * discovery and invocation.
   */
  allowedSysContracts?: ReadonlyArray<string>;
}

function buildAllowedSysSet(
  raw: ReadonlyArray<string> | undefined,
): ReadonlySet<string> | undefined {
  if (!raw || raw.length === 0) return undefined;
  const set = new Set<string>();
  for (const entry of raw) {
    const trimmed = entry.trim();
    if (trimmed && (trimmed === "sys" || trimmed.startsWith("sys."))) {
      set.add(trimmed);
    }
  }
  return set.size > 0 ? set : undefined;
}

function isUserlandContract(
  raw: string,
  allowedSysContracts?: ReadonlySet<string>,
): boolean {
  const c = raw.trim();
  if (!c || c === "*" || c === "kernel" || c.startsWith("kernel.")) {
    return false;
  }
  if (c === "sys" || c.startsWith("sys.")) {
    return Boolean(allowedSysContracts?.has(c));
  }
  return true;
}

export function extractExportedUserlandContracts(
  packages: ReadonlyArray<PackageSummary>,
  options?: SpaceServicesDiscoveryOptions,
): DiscoveredServiceContract[] {
  const allowedSysContracts = buildAllowedSysSet(options?.allowedSysContracts);
  const byContract = new Map<string, DiscoveredServiceProvider[]>();
  for (const pkg of packages) {
    const appName = resolveLocalizedText(pkg.name, "en") || pkg.appId;
    const units = Array.isArray(pkg.units) ? pkg.units : [];
    const seenFromUnits = new Set<string>();
    for (const unit of units) {
      if (unit.exported === false) continue;
      for (const rawContract of unit.provides ?? []) {
        if (!isUserlandContract(rawContract, allowedSysContracts)) continue;
        seenFromUnits.add(rawContract);
        const list = byContract.get(rawContract) ?? [];
        list.push({
          appId: pkg.appId,
          appName,
          sourceSpaceHex: pkg.sourceSpaceHex ?? null,
          unitId: unit.id,
          unitKind: unit.kind,
        });
        byContract.set(rawContract, list);
      }
    }
    // Fallback for summary records without populated per-unit entries.
    if (units.length === 0) {
      for (const rawContract of pkg.provides ?? []) {
        if (!isUserlandContract(rawContract, allowedSysContracts) || seenFromUnits.has(rawContract)) continue;
        const list = byContract.get(rawContract) ?? [];
        list.push({
          appId: pkg.appId,
          appName,
          sourceSpaceHex: pkg.sourceSpaceHex ?? null,
          unitId: "main",
          unitKind: "Surface",
        });
        byContract.set(rawContract, list);
      }
    }
  }
  return Array.from(byContract.entries())
    .sort(([a], [b]) => compareCodeUnits(a, b))
    .map(([contract, providers]) => ({
      contract,
      providers: providers
        .slice()
        .sort((a, b) =>
          compareCodeUnits(`${a.appId}:${a.unitId}`, `${b.appId}:${b.unitId}`),
        ),
    }));
}

export function formatSpaceServicesSection(
  contracts: ReadonlyArray<DiscoveredServiceContract>,
): string | null {
  if (contracts.length === 0) return null;
  const lines = [
    "<space_services>",
    "Installed Space apps export the following userland `/srv` contracts. Use `srv_discover` to check permissions/live instances, `srv_describe` to inspect a contract's `meta.describe` schema (prompts user if not yet granted), and `srv_call` to invoke methods or pass `/open/<handle>` files:",
  ];
  for (const item of contracts) {
    const providerList = item.providers
      .map((p) => `${p.appId}/${p.unitId} (${p.unitKind.toLowerCase()})`)
      .join(", ");
    lines.push(`- ${item.contract} -> ${providerList}`);
  }
  lines.push("</space_services>");
  const raw = lines.join("\n");
  const clipped = truncateHead(raw, {
    maxLines: 100,
    maxBytes: SRV_CONTEXT_MAX_BYTES,
  });
  return clipped.truncated
    ? `${clipped.content}\n\n[Truncated Space service index to ${formatSize(SRV_CONTEXT_MAX_BYTES)} — call srv_discover for full list]`
    : clipped.content;
}

async function ensureUserlandContractPermission(
  api: SpaceServicesApiSubset,
  contract: string,
  reason: string | undefined,
  signal: AbortSignal | undefined,
  allowedSysContracts?: ReadonlySet<string>,
): Promise<{ granted: true } | { granted: false; state: PermissionState; message: string }> {
  if (!isUserlandContract(contract, allowedSysContracts)) {
    return {
      granted: false,
      state: "denied",
      message: `Contract "${contract}" is not a callable userland /srv contract.`,
    };
  }
  if (!api.permissions) {
    return {
      granted: false,
      state: "denied",
      message: `Permission API is unavailable; refusing to connect to "${contract}" without explicit authorization.`,
    };
  }
  const key = `srv:connect:${contract}`;
  const queried = await api.permissions.query(
    { kind: "capability", key },
    { signal },
  );
  if (queried.state === "granted") {
    return { granted: true };
  }
  if (queried.state === "denied") {
    return {
      granted: false,
      state: "denied",
      message: `Permission to connect to "${contract}" is currently denied. The user can re-enable it in Settings -> Permissions.`,
    };
  }
  const requested = await api.permissions.request(
    { kind: "capability", key },
    {
      reason: reason?.trim() || `Connect to Space service ${contract}`,
      signal,
    },
  );
  if (requested.state === "granted") {
    return { granted: true };
  }
  return {
    granted: false,
    state: requested.state,
    message: `User did not grant permission to connect to "${contract}" (state: ${requested.state}).`,
  };
}

function parseHandleInputs(raw: unknown): SrvHandleInput[] | undefined {
  if (!Array.isArray(raw) || raw.length === 0) return undefined;
  const out: SrvHandleInput[] = [];
  for (const item of raw) {
    if (!item || typeof item !== "object") continue;
    const rec = item as Record<string, unknown>;
    const path = typeof rec.path === "string" ? rec.path.trim() : "";
    if (!path) continue;
    out.push({
      path,
      writable: rec.writable === true,
      scope: rec.scope === "connection" ? "connection" : "call",
    });
  }
  return out.length > 0 ? out : undefined;
}

export function createSpaceServicesPlugin(
  api: SpaceServicesApiSubset,
  options?: SpaceServicesDiscoveryOptions,
): Plugin {
  const allowedSysContracts = buildAllowedSysSet(options?.allowedSysContracts);
  return {
    id: "feature:space-services",
    name: "Userland /srv Dynamic Discovery & Orchestration Plugin",
    setup(kernel) {
      const contextRegistry = kernel.require(TOKENS.context);
      const tools = kernel.require(TOKENS.tools);

      let cachedContracts: DiscoveredServiceContract[] = [];
      const cachedDescriptions = new Map<string, unknown>();

      const discoverContracts = async (
        signal?: AbortSignal,
      ): Promise<DiscoveredServiceContract[]> => {
        if (!api.pkg) {
          cachedContracts = [];
          return [];
        }
        try {
          const packages = await api.pkg.listInstalled({ signal });
          cachedContracts = extractExportedUserlandContracts(
            Array.isArray(packages) ? packages : [],
            options,
          );
          contextRegistry.markDirty("space-services:refreshed", {
            layer: "instruction",
            sectionKey: "space.services",
          });
          return cachedContracts;
        } catch {
          return cachedContracts;
        }
      };

      kernel.provide(TOKENS.spaceServices, {
        discoverContracts,
        getCachedContracts: () => cachedContracts.slice(),
        getCachedDescription: (contract: string) => cachedDescriptions.get(contract),
      });

      const offSection = contextRegistry.registerSection({
        key: "space.services",
        layer: "instruction",
        ownerPluginId: "feature:space-services",
        priority: 32,
        maxBytes: SRV_CONTEXT_MAX_BYTES,
        render: () => formatSpaceServicesSection(cachedContracts),
      });

      const offPackagesChange =
        api.onPackagesChange?.(() => {
          void discoverContracts();
        }) ?? (() => {});

      const offDiscover = tools.registerTool({
        id: "feature:space-services:discover",
        name: "srv_discover",
        description:
          "Discover installed userland /srv service contracts, their providers, permission states, and running instances.",
        namespace: "srv",
        effect: "read",
        exposure: "direct",
        readOnlyHint: true,
        pluginId: "feature:space-services",
        create: () => {
          if (!api.pkg && !api.srv) return null;
          return {
            name: "srv_discover",
            label: "srv_discover",
            description:
              "List installed userland /srv contracts, provider units, current permission states, and optionally live running instances.",
            parameters: obj({
              contract: opt(str()),
              includeInstances: opt(bool()),
            }),
            async execute(_toolCallId, params: Record<string, unknown>, signal) {
              const filter =
                typeof params.contract === "string" ? params.contract.trim() : "";
              const includeInstances = params.includeInstances === true;
              const all = await discoverContracts(signal);
              const matched = filter
                ? all.filter((c) => c.contract === filter || c.contract.includes(filter))
                : all;

              const enriched = await Promise.all(
                matched.map(async (entry) => {
                  let permission: PermissionState = api.permissions ? "prompt" : "denied";
                  if (api.permissions) {
                    try {
                      const q = await api.permissions.query(
                        { kind: "capability", key: `srv:connect:${entry.contract}` },
                        { signal },
                      );
                      permission = q.state;
                    } catch {
                      permission = "denied";
                    }
                  }
                  let instances: SrvInstanceInfo[] | undefined;
                  if (includeInstances && api.srv && permission === "granted") {
                    try {
                      instances = await api.srv.listInstances(entry.contract, { signal });
                    } catch {
                      instances = [];
                    }
                  }
                  return {
                    contract: entry.contract,
                    permission,
                    providers: entry.providers,
                    ...(instances !== undefined ? { instances } : {}),
                  };
                }),
              );

              return {
                content: [
                  {
                    type: "text",
                    text:
                      enriched.length === 0
                        ? "No matching userland /srv contracts found."
                        : JSON.stringify(enriched, null, 2),
                  },
                ],
                details: { count: enriched.length, contracts: enriched },
              };
            },
          };
        },
      });

      const offDescribe = tools.registerTool({
        id: "feature:space-services:describe",
        name: "srv_describe",
        description:
          "Inspect a userland /srv contract by calling its `meta.describe` method (requesting user permission if needed).",
        namespace: "srv",
        effect: "external",
        exposure: "direct",
        readOnlyHint: true,
        pluginId: "feature:space-services",
        create: () => {
          if (!api.srv) return null;
          return {
            name: "srv_describe",
            label: "srv_describe",
            description:
              "Connect to a userland /srv contract (prompting the user if permission is needed) and query its `meta.describe` schema.",
            parameters: obj({
              contract: str(),
              instanceId: opt(str()),
              reason: opt(str()),
            }),
            async execute(_toolCallId, params: Record<string, unknown>, signal) {
              const contract = String(params.contract ?? "").trim();
              const instanceId =
                typeof params.instanceId === "string" && params.instanceId.trim()
                  ? params.instanceId.trim()
                  : undefined;
              const reason =
                typeof params.reason === "string" ? params.reason.trim() : undefined;

              const perm = await ensureUserlandContractPermission(
                api,
                contract,
                reason,
                signal,
                allowedSysContracts,
              );
              if (!perm.granted) {
                return {
                  content: [{ type: "text", text: perm.message }],
                  details: { contract, state: perm.state, granted: false },
                  isError: true,
                };
              }

              const target = instanceId
                ? ({ kind: "instance", instanceId, contract } as const)
                : ({ kind: "contract", contract } as const);
              const conn = await api.srv!.connect(target, { signal });
              try {
                const reply = await conn.call("meta.describe", {}, { signal });
                cachedDescriptions.set(contract, reply.data);
                return {
                  content: [
                    {
                      type: "text",
                      text: JSON.stringify(reply.data ?? null, null, 2),
                    },
                  ],
                  details: {
                    contract,
                    providerAppId: conn.providerAppId ?? null,
                    description: reply.data ?? null,
                  },
                };
              } finally {
                await conn.close().catch(() => {});
              }
            },
          };
        },
      });

      const offCall = tools.registerTool({
        id: "feature:space-services:call",
        name: "srv_call",
        description:
          "Invoke a method on a userland /srv service contract with optional streaming chunks and /open/<handle> file passing.",
        namespace: "srv",
        effect: "external",
        exposure: "direct",
        readOnlyHint: false,
        pluginId: "feature:space-services",
        create: () => {
          if (!api.srv) return null;
          return {
            name: "srv_call",
            label: "srv_call",
            description:
              "Call a method on a userland /srv contract. Prompts for permission if not yet granted, supports streaming progress (`stream: true`), cancellation, and read-only/writable FS handle passing.",
            parameters: obj({
              contract: str(),
              method: str(),
              params: opt(obj({}, { open: true })),
              instanceId: opt(str()),
              stream: opt(bool()),
              handles: opt(
                arr(
                  obj({
                    path: str(),
                    writable: opt(bool()),
                    scope: opt(oneOf(["call", "connection"])),
                  }),
                ),
              ),
              reason: opt(str()),
            }),
            async execute(_toolCallId, rawParams: Record<string, unknown>, signal, onUpdate) {
              const contract = String(rawParams.contract ?? "").trim();
              const method = String(rawParams.method ?? "").trim();
              if (!method) {
                return {
                  content: [{ type: "text", text: "method must be a non-empty string." }],
                  details: { contract },
                  isError: true,
                };
              }
              const instanceId =
                typeof rawParams.instanceId === "string" && rawParams.instanceId.trim()
                  ? rawParams.instanceId.trim()
                  : undefined;
              const reason =
                typeof rawParams.reason === "string" ? rawParams.reason.trim() : undefined;
              const callParams =
                rawParams.params && typeof rawParams.params === "object"
                  ? (rawParams.params as Record<string, unknown>)
                  : {};
              const handles = parseHandleInputs(rawParams.handles);
              const wantStream = rawParams.stream === true;

              const perm = await ensureUserlandContractPermission(
                api,
                contract,
                reason,
                signal,
                allowedSysContracts,
              );
              if (!perm.granted) {
                return {
                  content: [{ type: "text", text: perm.message }],
                  details: { contract, method, state: perm.state, granted: false },
                  isError: true,
                };
              }

              const target = instanceId
                ? ({ kind: "instance", instanceId, contract } as const)
                : ({ kind: "contract", contract } as const);
              const conn = await api.srv!.connect(target, { signal });
              try {
                if (wantStream) {
                  const stream = conn.callStream(method, callParams, {
                    handles,
                    signal,
                  });
                  const chunks: unknown[] = [];
                  let truncatedChunks = false;
                  for await (const chunk of stream) {
                    if (chunks.length < MAX_STREAM_CHUNKS_COLLECTED) {
                      chunks.push(chunk.data ?? null);
                    } else {
                      truncatedChunks = true;
                    }
                    onUpdate?.({
                      content: [
                        {
                          type: "text",
                          text: JSON.stringify(
                            {
                              streaming: true,
                              chunksReceived: chunks.length,
                              latestChunk: chunk.data ?? null,
                            },
                            null,
                            2,
                          ),
                        },
                      ],
                      details: { contract, method, chunksReceived: chunks.length },
                    });
                  }
                  const reply = await stream.result;
                  const payload = {
                    chunks,
                    ...(truncatedChunks ? { truncatedChunks: true } : {}),
                    data: reply.data ?? null,
                    handles: reply.handles,
                  };
                  return {
                    content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
                    details: {
                      contract,
                      method,
                      providerAppId: conn.providerAppId ?? null,
                      chunksCount: chunks.length,
                      handles: reply.handles,
                    },
                  };
                }

                const reply = await conn.call(method, callParams, {
                  handles,
                  signal,
                });
                const payload =
                  reply.handles.length > 0
                    ? { data: reply.data ?? null, handles: reply.handles }
                    : (reply.data ?? null);
                return {
                  content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
                  details: {
                    contract,
                    method,
                    providerAppId: conn.providerAppId ?? null,
                    handles: reply.handles,
                  },
                };
              } finally {
                await conn.close().catch(() => {});
              }
            },
          };
        },
      });

      // Kick off initial non-blocking catalog refresh.
      void discoverContracts();

      return () => {
        offPackagesChange();
        offSection();
        offDiscover();
        offDescribe();
        offCall();
      };
    },
  };
}
