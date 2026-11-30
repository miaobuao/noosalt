import {
  CONTRACT_MEMBERS_DIRECTORY,
  SpaceKernelError,
  normalizeUserHex,
  readMemberAliasesFile,
  readSelfProfileFromVfs,
  resolvePersonalSpaceHex,
  resolveSpaceMembersFromVfs,
  type ProcessMetaSnapshot,
  type ProfileVfsSubset,
  type SpaceKernelApi,
  type SrvCallRequest,
} from "@spacekernel/sdk";

interface WorkerSpaceKernelApi {
  meta: ProcessMetaSnapshot;
  vfs: ProfileVfsSubset;
  srv: SpaceKernelApi["srv"];
}

function getWorkerApi(): WorkerSpaceKernelApi {
  const api = (globalThis as unknown as { spacekernel?: WorkerSpaceKernelApi })
    .spacekernel;
  if (!api) {
    throw new Error("worker spacekernel runtime is not initialized");
  }
  return api;
}

const DESCRIBE_DOC = {
  contract: CONTRACT_MEMBERS_DIRECTORY,
  version: 1,
  readOnly: true,
  description:
    "Read-only Space member directory providing resolved member profiles, cryptographic roles, and private user aliases.",
  methods: {
    "meta.describe": {
      description: "Return machine-readable metadata for this service contract.",
      params: {},
    },
    listMembers: {
      description:
        "List members for a joined Space with resolved profile display names, avatars, and private aliases.",
      params: {
        spaceHex: "Optional 64-char hex Space identifier (defaults to caller space).",
      },
    },
    streamMembers: {
      description:
        "Stream Space members in bounded chunks for large Spaces, honoring caller cancellation.",
      params: {
        spaceHex: "Optional 64-char hex Space identifier.",
        chunkSize: "Optional integer chunk size (1..=100, default 25).",
      },
      streaming: true,
    },
    getSelfProfile: {
      description:
        "Read the authenticated user's default and optional Space-specific profile summary.",
      params: {
        spaceHex: "Optional 64-char hex Space identifier.",
      },
    },
    listAliases: {
      description: "Return the user's private member alias map (read-only).",
      params: {},
    },
    getAlias: {
      description: "Look up the user's private alias for a specific member public key.",
      params: {
        userHex: "64-char hex user identifier.",
      },
    },
  },
};

function optionalSpaceHex(raw: unknown): string | undefined {
  if (typeof raw !== "string") return undefined;
  const trimmed = raw.trim().toLowerCase();
  return trimmed.length > 0 ? trimmed : undefined;
}

async function boot(): Promise<void> {
  const api = getWorkerApi();

  await api.srv.serve(CONTRACT_MEMBERS_DIRECTORY, {
    async *onCall(req: SrvCallRequest) {
      switch (req.method) {
        case "meta.describe": {
          return { data: DESCRIBE_DOC };
        }
        case "listMembers": {
          const spaceHex = optionalSpaceHex(req.params.spaceHex);
          const pHex = resolvePersonalSpaceHex(api);
          const aliases = pHex
            ? await readMemberAliasesFile(api.vfs, pHex, {
                signal: req.signal,
              }).catch(() => ({} as Record<string, string>))
            : ({} as Record<string, string>);
          const members = await resolveSpaceMembersFromVfs(api, {
            spaceHex,
            aliases,
            signal: req.signal,
          });
          return { data: { members } };
        }
        case "streamMembers": {
          const spaceHex = optionalSpaceHex(req.params.spaceHex);
          const rawChunk = Number(req.params.chunkSize ?? 25);
          const chunkSize = Number.isFinite(rawChunk)
            ? Math.max(1, Math.min(100, Math.floor(rawChunk)))
            : 25;
          const pHex = resolvePersonalSpaceHex(api);
          const aliases = pHex
            ? await readMemberAliasesFile(api.vfs, pHex, {
                signal: req.signal,
              }).catch(() => ({} as Record<string, string>))
            : ({} as Record<string, string>);
          const members = await resolveSpaceMembersFromVfs(api, {
            spaceHex,
            aliases,
            signal: req.signal,
          });
          let sent = 0;
          for (let i = 0; i < members.length; i += chunkSize) {
            if (req.signal.aborted) {
              return { data: { total: members.length, sent, cancelled: true } };
            }
            const batch = members.slice(i, i + chunkSize);
            sent += batch.length;
            yield { data: { members: batch, offset: i, total: members.length } };
          }
          return { data: { total: members.length, sent, cancelled: false } };
        }
        case "getSelfProfile": {
          const spaceHex = optionalSpaceHex(req.params.spaceHex);
          const profile = await readSelfProfileFromVfs(api, {
            spaceHex,
            signal: req.signal,
          });
          return { data: profile };
        }
        case "listAliases": {
          const pHex = resolvePersonalSpaceHex(api);
          const aliases = pHex
            ? await readMemberAliasesFile(api.vfs, pHex, {
                signal: req.signal,
              })
            : ({} as Record<string, string>);
          return { data: { aliases } };
        }
        case "getAlias": {
          const rawUid = typeof req.params.userHex === "string" ? req.params.userHex : "";
          let uid: string;
          try {
            uid = normalizeUserHex(rawUid);
          } catch (err) {
            throw new SpaceKernelError(
              "InvalidInput",
              err instanceof Error ? err.message : "invalid userHex",
            );
          }
          const pHex = resolvePersonalSpaceHex(api);
          const aliases = pHex
            ? await readMemberAliasesFile(api.vfs, pHex, {
                signal: req.signal,
              })
            : ({} as Record<string, string>);
          return { data: { userHex: uid, alias: aliases[uid] ?? null } };
        }
        default:
          throw new SpaceKernelError(
            "NotFound",
            `unknown method '${req.method}' on ${CONTRACT_MEMBERS_DIRECTORY}`,
          );
      }
    },
  });
}

void boot();
