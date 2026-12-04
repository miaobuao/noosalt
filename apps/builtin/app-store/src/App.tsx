import {
  For,
  Show,
  createEffect,
  createMemo,
  createSignal,
  onCleanup,
  onMount,
} from "solid-js";
import {
  CONTRACT_SURFACE_WM,
  allLocalizedTextValues,
  localizeError,
  spacekernel,
  resolveLocalizedText,
  type BindingEntry,
  type PackageSummary,
  type SpaceStatusSummary,
  type FsDirEntry,
} from "@spacekernel/sdk";
import { useLocale, useSpaceKernelEnv } from "@spacekernel/sdk-solid";
import {
  DownloadIcon,
  EmptyState,
  NsButton,
  NsDialog,
  NsIconButton,
  NsTabs,
  NsTabsContent,
  NsTabsList,
  NsTabsTrigger,
  PackageIcon,
  RefreshCwIcon,
  SearchIcon,
  XIcon,
  cn,
  matchFuzzyFields,
} from "@spacekernel/ui";
import {
  AppDetailModal,
  type WritableSpaceOption,
} from "./components/AppDetailModal";
import { DefaultsList } from "./components/DefaultsList";
import { PackageCard } from "./components/PackageCard";
import { getStoreDict } from "./locales";
import {
  PublishPackageError,
  computeCrossDeviceReconciliation,
  isPrivilegedContractBinding,
  loadAndReconcileStoreSync,
  makeInstalledKey,
  mutateStoreSyncDocument,
  publishPackageBetweenSpaces,
  recordDefaultBindingInDoc,
  recordDefaultClearedInDoc,
  recordInstalledInDoc,
  recordUninstalledInDoc,
  wasPackageInstallCommitted,
} from "./storage/storeSync";

type StoreFilter = "all" | "updates" | "available" | "installed";

interface RankedPackage {
  pkg: PackageSummary;
  score: number;
  indices: number[];
}

function appIdLeaf(appId: string): string {
  const dot = appId.lastIndexOf(".");
  return dot >= 0 ? appId.slice(dot + 1) : appId;
}

function packageKey(pkg: PackageSummary): string {
  return `${pkg.sourceSpaceHex ?? ""}::${pkg.appId}`;
}

function rankPackage(
  pkg: PackageSummary,
  query: string,
  locale: string,
): RankedPackage | null {
  const primaryName = resolveLocalizedText(pkg.name, locale, pkg.appId);
  const allNames = allLocalizedTextValues(pkg.name).filter((v) => v !== primaryName);
  const allDescs = allLocalizedTextValues(pkg.description);
  const exts = (pkg.fileHandlers || [])
    .flatMap((h) => [...(h.extensions || []), ...(h.mimeTypes || [])])
    .join(" ");
  const res = matchFuzzyFields(query, [
    { text: primaryName, weight: 25 },
    ...allNames.map((text) => ({ text, weight: 20 })),
    { text: appIdLeaf(pkg.appId), weight: 6 },
    ...allDescs.map((text) => ({ text, weight: 4 })),
    { text: pkg.appId, weight: 2 },
    { text: exts, weight: 1 },
  ]);
  if (!res) return null;
  return { pkg, score: res.score, indices: res.primaryIndices };
}

export function App() {
  const locale = useLocale();
  const env = useSpaceKernelEnv();
  const dict = createMemo(() => getStoreDict(locale()));

  const [activeTab, setActiveTab] = createSignal<"packages" | "defaults">("packages");
  const [filter, setFilter] = createSignal<StoreFilter>("all");
  const [query, setQuery] = createSignal("");
  const [catalog, setCatalog] = createSignal<PackageSummary[]>([]);
  const [bindings, setBindings] = createSignal<BindingEntry[]>([]);
  const [spaces, setSpaces] = createSignal<SpaceStatusSummary[]>([]);
  const [writableMountHexes, setWritableMountHexes] = createSignal<string[]>([]);
  const [remoteOnlyKeys, setRemoteOnlyKeys] = createSignal<Set<string>>(new Set());
  const [busy, setBusy] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);
  const [noticeMsg, setNoticeMsg] = createSignal<string | null>(null);
  const [selectedPkgKey, setSelectedPkgKey] = createSignal<string | null>(null);
  const [pendingUninstall, setPendingUninstall] = createSignal<{
    appId: string;
    sourceSpaceHex: string | null;
    displayName: string;
  } | null>(null);
  const [pendingPublishOverwrite, setPendingPublishOverwrite] = createSignal<{
    pkg: PackageSummary;
    targetSpaceHex: string;
    targetSpaceName: string;
    displayName: string;
  } | null>(null);

  let searchInputEl: HTMLInputElement | undefined;
  let reconcilingBindings = false;
  let refreshGen = 0;

  const personalSpaceHex = createMemo(
    () =>
      String(env().personalSpaceHex || "").trim().toLowerCase() ||
      spaces().find((s) => s.isPersonal)?.spaceHex.trim().toLowerCase() ||
      "",
  );

  const spaceNames = createMemo(() => {
    const map = new Map<string, string>();
    for (const s of spaces()) {
      map.set(s.spaceHex.toLowerCase(), s.name);
    }
    return map;
  });

  const writableSpaces = createMemo<WritableSpaceOption[]>(() =>
    writableMountHexes().map((hex) => ({
      spaceHex: hex,
      name: spaceNames().get(hex.toLowerCase()) ?? `${hex.slice(0, 8)}…`,
    })),
  );

  function formatStoreError(err: unknown): string {
    const d = dict();
    if (err instanceof PublishPackageError) {
      switch (err.code) {
        case "invalid_space_id":
          return d.publishInvalidSpace;
        case "same_space":
          return d.publishSameSpace;
        case "invalid_dir_name":
          return d.publishInvalidDirName;
        case "already_exists":
          return d.publishAlreadyExists(err.dirName ?? "");
        case "size_limit_exceeded":
          return d.publishSizeLimit;
        case "depth_limit_exceeded":
          return d.publishDepthLimit;
        case "dir_limit_exceeded":
          return d.publishDirLimit;
        case "file_limit_exceeded":
          return d.publishFileLimit;
      }
    }
    return localizeError(err, locale(), d.opError);
  }

  function reportError(err: unknown) {
    const detail = formatStoreError(err);
    setErrorMsg(
      detail && detail !== dict().opError
        ? `${dict().opError}: ${detail}`
        : dict().opError,
    );
  }

  const updatePkgs = createMemo(() =>
    catalog().filter((p) => p.installStatus === "UpdateAvailable"),
  );
  const availablePkgs = createMemo(() =>
    catalog().filter((p) => p.installStatus === "NotInstalled"),
  );
  const installedPkgs = createMemo(() =>
    catalog().filter(
      (p) =>
        p.installStatus === "Installed" ||
        p.installStatus === "UpdateAvailable",
    ),
  );
  const discoverPkgs = createMemo(() => {
    const priority: Record<string, number> = {
      UpdateAvailable: 0,
      NotInstalled: 1,
    };
    return catalog()
      .filter(
        (p) =>
          p.installStatus === "UpdateAvailable" ||
          p.installStatus === "NotInstalled",
      )
      .sort(
        (a, b) =>
          (priority[a.installStatus] ?? 9) - (priority[b.installStatus] ?? 9),
      );
  });
  const featuredDiscoverPkgs = createMemo(() => discoverPkgs().slice(0, 2));
  const moreDiscoverPkgs = createMemo(() => {
    const featuredIds = new Set(featuredDiscoverPkgs().map((p) => packageKey(p)));
    return discoverPkgs().filter((p) => !featuredIds.has(packageKey(p)));
  });

  const trimmedQuery = createMemo(() => query().trim());
  const isSearching = createMemo(() => trimmedQuery().length > 0);

  const searchResults = createMemo<RankedPackage[]>(() => {
    const q = trimmedQuery();
    if (!q) return [];
    const out: RankedPackage[] = [];
    for (const pkg of catalog()) {
      const m = rankPackage(pkg, q, locale());
      if (m) out.push(m);
    }
    out.sort((a, b) => b.score - a.score);
    return out;
  });

  const filteredPkgs = createMemo(() => {
    const f = filter();
    const list = catalog();
    if (f === "updates") return updatePkgs();
    if (f === "available") return availablePkgs();
    if (f === "installed") return installedPkgs();
    return list;
  });

  const selectedPkg = createMemo(() => {
    const key = selectedPkgKey();
    if (!key) return null;
    return catalog().find((p) => packageKey(p) === key) ?? null;
  });

  const desktopBinding = createMemo(() => {
    const all = bindings().filter(
      (b) => b.matchKind === "Contract" && b.key === CONTRACT_SURFACE_WM,
    );
    return (
      all.find((b) => b.scope === "Global") ||
      all.find((b) => b.scope === "Space") ||
      null
    );
  });
  const activeDesktopPackageId = createMemo(() => {
    const bound = desktopBinding()?.targetPackageId;
    if (bound) return bound;
    const provider = installedPkgs().find(
      (p) =>
        (p.provides || []).includes(CONTRACT_SURFACE_WM) ||
        (p.units || []).some((u) => (u.provides || []).includes(CONTRACT_SURFACE_WM)),
    );
    return provider?.appId ?? null;
  });
  const activeDesktopSourceSpaceHex = createMemo(
    () => desktopBinding()?.targetSourceSpaceHex ?? null,
  );

  async function discoverSourcePackages(): Promise<{
    discovered: PackageSummary[];
    writableHexes: string[];
  }> {
    const mounts = await spacekernel.fs.mounts();
    const APP_MOUNT_RE = /^\/spaces\/([0-9a-fA-F]{64})\/data\/apps$/;
    const discovered: PackageSummary[] = [];
    const writableHexes: string[] = [];
    for (const mount of mounts || []) {
      const match = APP_MOUNT_RE.exec(mount.mountPoint);
      if (!match) continue;
      const sourceSpaceHex = match[1]!.toLowerCase();
      if (mount.writable) {
        writableHexes.push(sourceSpaceHex);
      }
      let entries: FsDirEntry[] = [];
      try {
        entries = await spacekernel.fs.readdir(mount.mountPoint);
      } catch {
        continue;
      }
      for (const entry of entries) {
        if (entry.kind !== "Directory") continue;
        try {
          const summary = await spacekernel.pkg.inspectSource(
            `/data/apps/${entry.name}`,
            { sourceSpaceHex },
          );
          discovered.push(summary);
        } catch {
          // Ignore non-package or invalid directories under /spaces/<spaceHex>/data/apps.
        }
      }
    }
    let bundledEntries: FsDirEntry[] = [];
    try {
      bundledEntries = await spacekernel.fs.readdir("/sys/apps");
    } catch {
      bundledEntries = [];
    }
    for (const entry of bundledEntries) {
      if (entry.kind !== "Directory") continue;
      try {
        const summary = await spacekernel.pkg.inspectSource(`/sys/apps/${entry.name}`);
        discovered.push(summary);
      } catch {
        // Ignore non-package entries under /sys/apps.
      }
    }
    return { discovered, writableHexes };
  }

  async function refreshAll() {
    const gen = ++refreshGen;
    try {
      const [installed, scan, bd, spaceList] = await Promise.all([
        spacekernel.pkg.listInstalled(),
        discoverSourcePackages(),
        spacekernel.bindings.list(),
        spacekernel.spaces.list().catch(() => [] as SpaceStatusSummary[]),
      ]);
      if (gen !== refreshGen) return;
      if (spaceList.length > 0) {
        setSpaces(spaceList);
      }
      setWritableMountHexes(scan.writableHexes);

      const byKey = new Map<string, PackageSummary>();
      for (const pkg of installed || []) {
        byKey.set(packageKey(pkg), pkg);
      }
      for (const pkg of scan.discovered) {
        byKey.set(packageKey(pkg), pkg);
      }
      const combined = Array.from(byKey.values());
      setCatalog(combined);
      setBindings(bd || []);

      // Reconcile self-hosted /spaces/<personalHex>/data/.config/app-store/store-sync.json across devices
      // without silent auto-installs and strictly excluding privileged surface contracts.
      const pHex =
        personalSpaceHex() ||
        spaceList.find((s) => s.isPersonal)?.spaceHex.trim().toLowerCase() ||
        "";
      if (pHex) try {
        const syncRes = await loadAndReconcileStoreSync(spacekernel.fs, pHex);
        if (gen !== refreshGen) return;
        const recon = computeCrossDeviceReconciliation({
          localInstalled: installed || [],
          localBindings: bd || [],
          syncDoc: syncRes.doc,
        });
        setRemoteOnlyKeys(recon.remoteOnlyKeys);
        if (recon.localBindingsToExport.length > 0) {
          await mutateStoreSyncDocument(spacekernel.fs, pHex, (doc) => {
            let next = doc;
            for (const b of recon.localBindingsToExport) {
              next = recordDefaultBindingInDoc(next, {
                matchKind: b.matchKind,
                matchKey: b.key,
                targetPackageId: b.targetPackageId,
                targetSourceSpaceHex: b.targetSourceSpaceHex ?? null,
                targetUnitId: b.targetUnitId ?? null,
              });
            }
            return next;
          }).catch(() => {});
        }
        if (
          !reconcilingBindings &&
          (recon.bindingsToApply.length > 0 || recon.bindingsToClear.length > 0)
        ) {
          reconcilingBindings = true;
          try {
            let changed = false;
            for (const b of recon.bindingsToApply) {
              try {
                await spacekernel.bindings.set({
                  scope: "Global",
                  matchKind: b.matchKind,
                  key: b.matchKey,
                  targetPackageId: b.targetPackageId,
                  targetSourceSpaceHex: b.targetSourceSpaceHex,
                  targetUnitId: b.targetUnitId,
                });
                changed = true;
              } catch {
                // Skip incompatible bindings without disrupting store view.
              }
            }
            for (const b of recon.bindingsToClear) {
              try {
                await spacekernel.bindings.clear("Global", b.matchKind, b.key);
                changed = true;
              } catch {
                // Ignore already-cleared bindings.
              }
            }
            if (changed && gen === refreshGen) {
              const updatedBindings = await spacekernel.bindings.list();
              if (gen === refreshGen) {
                setBindings(updatedBindings || []);
              }
            }
          } finally {
            reconcilingBindings = false;
          }
        }
      } catch {
        // Keep store usable offline or before personal volume sync finishes.
      }
    } catch (err) {
      if (gen === refreshGen) {
        reportError(err);
      }
    }
  }

  async function runAction(fn: () => Promise<unknown>) {
    if (busy()) return;
    setBusy(true);
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      await fn();
      await refreshAll();
    } catch (err) {
      reportError(err);
    } finally {
      setBusy(false);
    }
  }

  function packageSourceLocator(
    appId: string,
    sourceSpaceHex: string | null,
    sourcePath?: string | null,
  ): string {
    if (!sourceSpaceHex) return `/sys/apps/${appId}`;
    const trimmed = sourcePath?.trim();
    if (trimmed && trimmed.startsWith("/")) return trimmed;
    return `/data/apps/${appId}`;
  }

  async function handleUpdateAll() {
    const pending = updatePkgs();
    if (pending.length === 0 || busy()) return;
    await runAction(async () => {
      let lastError: unknown = null;
      for (const pkg of pending) {
        try {
          await spacekernel.pkg.updateIfNotExpanded(
            packageSourceLocator(pkg.appId, pkg.sourceSpaceHex ?? null, pkg.sourcePath),
            pkg.sourceSpaceHex ? { sourceSpaceHex: pkg.sourceSpaceHex } : undefined,
          );
        } catch (err) {
          lastError = err;
        }
      }
      if (lastError !== null) {
        throw lastError;
      }
    });
  }

  onMount(() => {
    const watchAbort = new AbortController();
    const offSpaces = spacekernel.spaces.subscribe((next) => {
      setSpaces(next);
      refreshAll().catch(() => {});
    });
    const offPkg = spacekernel.onPackagesChange(() => {
      refreshAll().catch(() => {});
    });

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.isComposing || selectedPkgKey()) return;
      const target = e.target as HTMLElement | null;
      const isInput =
        target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.isContentEditable);
      if (e.key === "/" && !isInput && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        setActiveTab("packages");
        searchInputEl?.focus();
      } else if (e.key === "Escape" && query()) {
        setQuery("");
      }
    };
    window.addEventListener("keydown", onKeyDown);

    onCleanup(() => {
      watchAbort.abort();
      window.removeEventListener("keydown", onKeyDown);
      offSpaces();
      offPkg();
    });

    spacekernel.ready().then((readyMeta) => {
      refreshAll().catch(() => {});
      const personalHex = (readyMeta?.personalSpaceHex ?? spacekernel.info().personalSpaceHex ?? "").trim();
      if (personalHex) {
        void spacekernel.fs
          .watch(
            `/spaces/${personalHex}/data/.config/app-store`,
            () => {
              refreshAll().catch(() => {});
            },
            { recursive: true, signal: watchAbort.signal },
          )
          .catch(() => {});
      }
    });
  });

  createEffect(() => {
    const list = spaces();
    if (list.length === 0) return;
    const ac = new AbortController();
    for (const sp of list) {
      void spacekernel.fs
        .watch(
          `/spaces/${sp.spaceHex}/data/apps`,
          () => {
            refreshAll().catch(() => {});
          },
          { recursive: true, signal: ac.signal },
        )
        .catch(() => {});
    }
    onCleanup(() => ac.abort());
  });

  async function handlePublishToSpace(
    pkg: PackageSummary,
    targetSpaceHex: string,
    overwrite = false,
  ): Promise<void> {
    if (!pkg.sourceSpaceHex) return;
    const segments = (pkg.sourcePath || pkg.appId).split("/").filter(Boolean);
    const dirName = segments[segments.length - 1] || pkg.appId;
    const targetName =
      spaceNames().get(targetSpaceHex.toLowerCase()) ??
      `${targetSpaceHex.slice(0, 8)}…`;
    await runAction(async () => {
      setNoticeMsg(null);
      try {
        await publishPackageBetweenSpaces(spacekernel.fs, {
          sourceSpaceHex: pkg.sourceSpaceHex!,
          sourceDirName: dirName,
          targetSpaceHex,
          overwrite,
        });
        setPendingPublishOverwrite(null);
        setNoticeMsg(dict().publishedToSpace(targetName));
      } catch (err) {
        if (!overwrite && err instanceof PublishPackageError && err.code === "already_exists") {
          setPendingPublishOverwrite({
            pkg,
            targetSpaceHex,
            targetSpaceName: targetName,
            displayName: resolveLocalizedText(pkg.name, locale(), pkg.appId),
          });
          return;
        }
        throw err;
      }
    });
  }

  async function handleOpenApp(
    appId: string,
    sourceSpaceHex: string | null,
  ): Promise<void> {
    if (busy()) return;
    setErrorMsg(null);
    setNoticeMsg(null);
    try {
      const capability = `srv:connect:${CONTRACT_SURFACE_WM}`;
      const queryRes = await spacekernel.permissions.query({
        kind: "capability",
        key: capability,
      });
      if (queryRes.state === "prompt") {
        const reqRes = await spacekernel.permissions.request({
          kind: "capability",
          key: capability,
        });
        if (reqRes.state !== "granted") return;
      } else if (queryRes.state === "denied") {
        const err = new Error(`permission denied: ${capability}`) as Error & {
          code: string;
        };
        err.name = "SpaceKernelError";
        err.code = "PermissionDenied";
        throw err;
      }
      const conn = await spacekernel.srv.connect({
        kind: "contract",
        contract: CONTRACT_SURFACE_WM,
      });
      try {
        await conn.call("launchApp", {
          appId,
          ...(sourceSpaceHex ? { sourceSpaceHex } : {}),
        });
      } finally {
        await conn.close().catch(() => {});
      }
    } catch (err) {
      reportError(err);
    }
  }

  function requestUninstall(appId: string, sourceSpaceHex: string | null): void {
    const pkg = catalog().find(
      (p) => p.appId === appId && (p.sourceSpaceHex ?? null) === sourceSpaceHex,
    );
    const displayName = pkg
      ? resolveLocalizedText(pkg.name, locale(), pkg.appId)
      : appId;
    setPendingUninstall({ appId, sourceSpaceHex, displayName });
  }

  function confirmUninstallNow(): void {
    const target = pendingUninstall();
    setPendingUninstall(null);
    if (!target) return;
    const { appId: id, sourceSpaceHex } = target;
    void runAction(async () => {
      await spacekernel.pkg.uninstall(
        id,
        sourceSpaceHex ? { sourceSpaceHex } : undefined,
      );
      const pHex = personalSpaceHex();
      if (pHex) {
        await mutateStoreSyncDocument(spacekernel.fs, pHex, (doc) =>
          recordUninstalledInDoc(doc, id, sourceSpaceHex),
        ).catch(() => {});
      }
    });
  }

  const makeCardActions = () => ({
    busy: busy(),
    dict: dict(),
    spaceNames: spaceNames(),
    activeDesktopPackageId: activeDesktopPackageId(),
    activeDesktopSourceSpaceHex: activeDesktopSourceSpaceHex(),
    onSelect: (pkg: PackageSummary) => setSelectedPkgKey(packageKey(pkg)),
    onOpen: (id: string, sourceSpaceHex: string | null) => {
      void handleOpenApp(id, sourceSpaceHex);
    },
    onInstall: (id: string, sourceSpaceHex: string | null) => {
      void runAction(async () => {
        const pkg = catalog().find(
          (p) => p.appId === id && (p.sourceSpaceHex ?? null) === sourceSpaceHex,
        );
        const res = await spacekernel.pkg.installFromSource(
          packageSourceLocator(id, sourceSpaceHex, pkg?.sourcePath),
          sourceSpaceHex ? { sourceSpaceHex } : undefined,
        );
        if (!wasPackageInstallCommitted(res)) {
          return;
        }
        const pHex = personalSpaceHex();
        if (pHex) {
          await mutateStoreSyncDocument(spacekernel.fs, pHex, (doc) =>
            recordInstalledInDoc(doc, {
              appId: id,
              sourceSpaceHex,
              sourcePath: pkg?.sourcePath,
              displayName: pkg
                ? resolveLocalizedText(pkg.name, locale(), pkg.appId)
                : undefined,
            }),
          ).catch(() => {});
        }
      });
    },
    onUpdate: (id: string, sourceSpaceHex: string | null) => {
      void runAction(() => {
        const pkg = catalog().find(
          (p) => p.appId === id && (p.sourceSpaceHex ?? null) === sourceSpaceHex,
        );
        return spacekernel.pkg.updateIfNotExpanded(
          packageSourceLocator(id, sourceSpaceHex, pkg?.sourcePath),
          sourceSpaceHex ? { sourceSpaceHex } : undefined,
        );
      });
    },
    onUninstall: (id: string, sourceSpaceHex: string | null) => {
      requestUninstall(id, sourceSpaceHex);
    },
  });

  const renderShelfGrid = (
    items: Array<{ pkg: PackageSummary; highlightIndices?: number[] }>,
  ) => (
    <div class="grid grid-cols-1 gap-x-5 gap-y-1 md:grid-cols-2 xl:grid-cols-3">
      <For each={items}>
        {(entry) => (
          <PackageCard
            variant="row"
            pkg={entry.pkg}
            highlightIndices={entry.highlightIndices}
            installedOnAnotherDevice={remoteOnlyKeys().has(
              makeInstalledKey(entry.pkg.appId, entry.pkg.sourceSpaceHex ?? null),
            )}
            {...makeCardActions()}
          />
        )}
      </For>
    </div>
  );

  const filterChips = createMemo<Array<{ id: StoreFilter; label: string; count?: number }>>(
    () => [
      { id: "all", label: dict().filterAll },
      {
        id: "updates",
        label: dict().filterUpdates,
        count: updatePkgs().length,
      },
      { id: "available", label: dict().filterAvailable },
      { id: "installed", label: dict().filterInstalled },
    ],
  );

  return (
    <NsTabs
      class="min-h-0 flex-1"
      value={activeTab()}
      onChange={(next) => {
        if (next !== "packages" && next !== "defaults") return;
        setActiveTab(next);
        if (next === "defaults") {
          void refreshAll();
        }
      }}
    >
      {/* Sticky Store Toolbar aligned to shared --ui-bar-height */}
      <div class="ns-bar justify-between gap-3 bg-ui-surface/92 px-4 backdrop-blur-md sm:px-5 max-[560px]:gap-2 max-[560px]:px-3">
        {/* Fuzzy Search Bar */}
        <div class="flex min-w-0 flex-1 items-center">
          <div class="relative flex h-[34px] w-full max-w-[380px] items-center gap-2 rounded-full border border-ui-border bg-ui-surface-low px-3 transition duration-140 focus-within:border-ui-primary focus-within:bg-ui-surface focus-within:ring-2 focus-within:ring-ui-primary/15">
            <SearchIcon size={14} class="shrink-0 text-ui-muted" />
            <input
              ref={searchInputEl}
              id="storeSearchInput"
              type="text"
              value={query()}
              placeholder={dict().searchPlaceholder}
              aria-label={dict().searchPlaceholder}
              autocomplete="off"
              spellcheck={false}
              onInput={(e) => {
                setQuery(e.currentTarget.value);
                if (activeTab() !== "packages") setActiveTab("packages");
              }}
              class="min-w-0 flex-1 border-0 bg-transparent font-[inherit] text-[0.8125rem] text-ui-ink outline-none placeholder:text-ui-muted"
            />
            <Show when={query().length > 0}>
              <button
                type="button"
                id="storeSearchClearBtn"
                title={dict().clearSearch}
                aria-label={dict().clearSearch}
                onClick={() => {
                  setQuery("");
                  searchInputEl?.focus();
                }}
                class="inline-flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-full border-0 bg-ui-surface-container text-ui-muted transition-colors hover:bg-ui-surface-highest hover:text-ui-ink"
              >
                <XIcon size={12} strokeWidth={2.2} />
              </button>
            </Show>
          </div>
        </div>

        <div class="flex shrink-0 items-center gap-1.5">
          <NsTabsList class="gap-0.5 p-[3px]">
            <NsTabsTrigger
              id="tabPackagesBtn"
              value="packages"
              class="px-[11px] py-[3px] text-[0.7813rem]"
            >
              {dict().packagesTab}
            </NsTabsTrigger>
            <NsTabsTrigger
              id="tabDefaultsBtn"
              value="defaults"
              class="px-[11px] py-[3px] text-[0.7813rem]"
            >
              {dict().defaultsTab}
            </NsTabsTrigger>
          </NsTabsList>

          <NsIconButton
            size="sm"
            id="storeRefreshBtn"
            title={dict().refresh}
            aria-label={dict().refresh}
            onClick={() => void refreshAll()}
          >
            <RefreshCwIcon
              size={14}
              strokeWidth={2}
              class={busy() ? "animate-spin" : undefined}
            />
          </NsIconButton>
        </div>
      </div>

      <Show when={errorMsg()}>
        {(msg) => (
          <div class="ns-banner warn justify-between" id="storeErrorBanner" role="alert">
            <span>{msg()}</span>
            <button
              type="button"
              class="inline-flex h-6 w-6 shrink-0 cursor-pointer items-center justify-center rounded-md text-current opacity-75 transition hover:opacity-100"
              aria-label={dict().close}
              title={dict().close}
              onClick={() => setErrorMsg(null)}
            >
              <XIcon size={13} />
            </button>
          </div>
        )}
      </Show>
      <Show when={noticeMsg()}>
        {(msg) => (
          <div class="ns-banner" id="storeNoticeBanner" role="status">
            <span>{msg()}</span>
          </div>
        )}
      </Show>

      <NsTabsContent
        value="packages"
        id="packagesView"
        class="min-h-0 flex-1 flex-col overflow-y-auto px-5 py-5 sm:px-7 [&:not([hidden])]:flex"
      >
        <div class="mx-auto flex w-full max-w-[77.5rem] flex-col gap-6">
          <Show
            when={!isSearching()}
            fallback={
              <section class="ns-anim-view flex flex-col gap-3">
                <div class="flex items-center justify-between gap-3">
                  <div class="text-[0.8125rem] font-semibold text-ui-muted">
                    {dict().searchResults(searchResults().length, trimmedQuery())}
                  </div>
                  <NsButton
                    variant="text"
                    size="sm"
                    onClick={() => setQuery("")}
                  >
                    {dict().clearSearch}
                  </NsButton>
                </div>
                  <Show
                  when={searchResults().length > 0}
                  fallback={
                    <EmptyState
                      icon={<SearchIcon size={24} />}
                      title={dict().noSearchResults}
                      actions={
                        <NsButton
                          variant="tonal"
                          size="sm"
                          class="rounded-full px-4"
                          onClick={() => {
                            setQuery("");
                            searchInputEl?.focus();
                          }}
                        >
                          {dict().clearSearch}
                        </NsButton>
                      }
                    />
                  }
                >
                  {renderShelfGrid(
                    searchResults().map((r) => ({
                      pkg: r.pkg,
                      highlightIndices: r.indices,
                    })),
                  )}
                </Show>
              </section>
            }
          >
            {/* Google Play Filter Chips & Update All Bar */}
            <div class="flex flex-wrap items-center justify-between gap-2">
              <div class="flex flex-wrap items-center gap-1.5" role="group">
                <For each={filterChips()}>
                  {(chip) => {
                    const active = () => filter() === chip.id;
                    return (
                      <button
                        type="button"
                        data-store-filter={chip.id}
                        onClick={() => setFilter(chip.id)}
                        class={cn(
                          "inline-flex h-[30px] cursor-pointer items-center gap-1.5 rounded-full border px-3.5 font-[inherit] text-[0.7813rem] font-semibold transition-colors duration-120",
                          active()
                            ? "border-ui-primary/25 bg-ui-primary-container text-ui-on-primary-container"
                            : "border-ui-border bg-ui-surface text-ui-muted hover:bg-ui-surface-low hover:text-ui-ink",
                        )}
                      >
                        <span>{chip.label}</span>
                        <Show when={chip.count !== undefined && chip.count > 0}>
                          <span class="inline-flex h-4 min-w-4 items-center justify-center rounded-full bg-ui-primary px-1 text-[0.625rem] font-bold text-ui-on-primary">
                            {chip.count}
                          </span>
                        </Show>
                      </button>
                    );
                  }}
                </For>
              </div>

              <Show when={updatePkgs().length > 0}>
                <NsButton
                  variant="tonal"
                  size="sm"
                  id="updateAllBtn"
                  disabled={busy()}
                  class="min-h-[30px] rounded-full px-3.5 text-[0.75rem] font-semibold"
                  onClick={() => void handleUpdateAll()}
                >
                  <DownloadIcon size={13} strokeWidth={2.2} />
                  <span>
                    {dict().updateAll} ({updatePkgs().length})
                  </span>
                </NsButton>
              </Show>
            </div>

            <Show
              when={filter() === "all"}
              fallback={
                <section class="ns-anim-view flex flex-col gap-3">
                  <Show
                    when={filteredPkgs().length > 0}
                    fallback={
                      <EmptyState
                        icon={<PackageIcon size={24} />}
                        title={dict().filterEmptyTitle}
                        actions={
                          <NsButton
                            variant="tonal"
                            size="sm"
                            class="rounded-full px-4"
                            onClick={() => setFilter("all")}
                          >
                            {dict().filterAll}
                          </NsButton>
                        }
                      />
                    }
                  >
                    {renderShelfGrid(filteredPkgs().map((pkg) => ({ pkg })))}
                  </Show>
                </section>
              }
            >
              {/* Discoverable / Pending Updates Spotlight */}
              <section class="flex flex-col gap-3">
                <h2 class="m-0 text-[1.125rem] font-bold tracking-[-0.02em] text-ui-ink">
                  {dict().featuredTitle}
                </h2>

                <Show
                  when={featuredDiscoverPkgs().length > 0}
                  fallback={
                    <div class="flex items-center gap-3 rounded-[16px] border border-dashed border-ui-outline-variant bg-ui-surface-low/60 px-4 py-4">
                      <span class="inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-[10px] bg-ui-primary-container text-ui-primary">
                        <PackageIcon size={18} />
                      </span>
                      <div class="flex min-w-0 flex-wrap items-center gap-1.5 text-[0.8125rem] font-medium text-ui-ink">
                        <span>{dict().emptySpaceCtaTitle}</span>
                        <code class="ns-mono rounded bg-ui-surface-container px-2 py-0.5 text-[0.75rem] text-ui-muted">
                          /data/apps
                        </code>
                      </div>
                    </div>
                  }
                >
                  <div class="grid grid-cols-1 gap-4 md:grid-cols-2">
                    <For each={featuredDiscoverPkgs()}>
                      {(pkg) => (
                        <PackageCard
                          variant="hero"
                          pkg={pkg}
                          installedOnAnotherDevice={remoteOnlyKeys().has(
                            makeInstalledKey(pkg.appId, pkg.sourceSpaceHex ?? null),
                          )}
                          {...makeCardActions()}
                        />
                      )}
                    </For>
                  </div>
                </Show>
              </section>

              {/* More Available Apps when > 2 */}
              <Show when={moreDiscoverPkgs().length > 0}>
                <section class="flex flex-col gap-2.5">
                  <h2 class="m-0 text-[1rem] font-bold tracking-[-0.015em] text-ui-ink">
                    {dict().moreAvailableApps}
                  </h2>
                  {renderShelfGrid(moreDiscoverPkgs().map((pkg) => ({ pkg })))}
                </section>
              </Show>

              {/* Unified Installed Apps Shelf */}
              <section class="flex flex-col gap-2.5 border-t border-ui-border/80 pt-5">
                <h2 class="m-0 text-[1.0625rem] font-bold tracking-[-0.015em] text-ui-ink">
                  {dict().installedPackages}
                </h2>
                {renderShelfGrid(installedPkgs().map((pkg) => ({ pkg })))}
              </section>
            </Show>
          </Show>
        </div>
      </NsTabsContent>

      <NsTabsContent
        value="defaults"
        id="defaultsView"
        class="min-h-0 flex-1 flex-col overflow-y-auto px-5 py-5 sm:px-7 [&:not([hidden])]:flex"
      >
        <DefaultsList
          bindings={bindings()}
          catalog={catalog()}
          spaceNames={spaceNames()}
          busy={busy()}
          dict={dict()}
          onClear={(scope, matchKind, key) => {
            if (isPrivilegedContractBinding(matchKind, key)) return;
            void runAction(async () => {
              await spacekernel.bindings.clear(scope, matchKind, key);
              const pHex = personalSpaceHex();
              if (scope === "Global" && pHex) {
                await mutateStoreSyncDocument(spacekernel.fs, pHex, (doc) =>
                  recordDefaultClearedInDoc(doc, matchKind, key),
                ).catch(() => {});
              }
            });
          }}
        />
      </NsTabsContent>

      <AppDetailModal
        pkg={selectedPkg()}
        busy={busy()}
        dict={dict()}
        spaceNames={spaceNames()}
        installedOnAnotherDevice={(() => {
          const p = selectedPkg();
          return p
            ? remoteOnlyKeys().has(
                makeInstalledKey(p.appId, p.sourceSpaceHex ?? null),
              )
            : false;
        })()}
        writableSpaces={writableSpaces()}
        publishNotice={noticeMsg()}
        activeDesktopPackageId={activeDesktopPackageId()}
        activeDesktopSourceSpaceHex={activeDesktopSourceSpaceHex()}
        onClose={() => {
          setSelectedPkgKey(null);
          setNoticeMsg(null);
        }}
        onOpen={(id, src) => void handleOpenApp(id, src)}
        onInstall={(id, src) => makeCardActions().onInstall(id, src)}
        onUpdate={(id, src) => makeCardActions().onUpdate(id, src)}
        onUninstall={(id, src) => makeCardActions().onUninstall(id, src)}
        onPublishToSpace={(pkg, targetHex) =>
          void handlePublishToSpace(pkg, targetHex)
        }
      />

      <NsDialog
        open={pendingPublishOverwrite() !== null}
        onOpenChange={(open) => {
          if (!open) setPendingPublishOverwrite(null);
        }}
        title={dict().publishOverwriteTitle}
        size="sm"
        closeLabel={dict().close}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => setPendingPublishOverwrite(null)}
            >
              {dict().cancel}
            </NsButton>
            <NsButton
              variant="primary"
              size="sm"
              data-testid="store-confirm-publish-overwrite-btn"
              disabled={busy()}
              onClick={() => {
                const target = pendingPublishOverwrite();
                if (!target) return;
                setPendingPublishOverwrite(null);
                void handlePublishToSpace(target.pkg, target.targetSpaceHex, true);
              }}
            >
              {dict().publishOverwriteAction}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {pendingPublishOverwrite()
            ? dict().publishOverwriteBody(
                pendingPublishOverwrite()!.displayName,
                pendingPublishOverwrite()!.targetSpaceName,
              )
            : ""}
        </p>
      </NsDialog>

      <NsDialog
        open={pendingUninstall() !== null}
        onOpenChange={(open) => {
          if (!open) setPendingUninstall(null);
        }}
        title={dict().uninstallConfirmTitle}
        size="sm"
        closeLabel={dict().close}
        footer={
          <>
            <NsButton
              variant="outlined"
              size="sm"
              onClick={() => setPendingUninstall(null)}
            >
              {dict().cancel}
            </NsButton>
            <NsButton
              variant="danger"
              size="sm"
              data-testid="store-confirm-uninstall-btn"
              disabled={busy()}
              onClick={() => confirmUninstallNow()}
            >
              {dict().uninstall}
            </NsButton>
          </>
        }
      >
        <p class="m-0 text-[0.8438rem] leading-relaxed text-ui-muted">
          {pendingUninstall()
            ? dict().uninstallConfirmBody(pendingUninstall()!.displayName)
            : ""}
        </p>
      </NsDialog>
    </NsTabs>
  );
}
