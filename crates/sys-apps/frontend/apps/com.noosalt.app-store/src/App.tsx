import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import {
  CONTRACT_SURFACE_DESKTOP,
  PKG_DESKTOP,
  noosalt,
  type BindingEntry,
  type PackageSummary,
} from "@noosalt/sdk";
import { useLocale } from "@noosalt/sdk-solid";
import { SegmentedControl } from "@noosalt/ui";
import { DefaultsList } from "./components/DefaultsList";
import { PackageCard } from "./components/PackageCard";
import { getStoreDict } from "./locales";

export function App() {
  const locale = useLocale();
  const dict = createMemo(() => getStoreDict(locale()));

  const [activeTab, setActiveTab] = createSignal<"packages" | "defaults">("packages");
  const [catalog, setCatalog] = createSignal<PackageSummary[]>([]);
  const [bindings, setBindings] = createSignal<BindingEntry[]>([]);
  const [currentSpaceHex, setCurrentSpaceHex] = createSignal<string>("");
  const [busy, setBusy] = createSignal(false);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);

  function reportError(err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    setErrorMsg(detail ? `${dict().opError}: ${detail}` : dict().opError);
  }

  const spacePkgs = createMemo(() =>
    catalog().filter((p) => String(p.sourcePath || "").startsWith("/space")),
  );
  const sysPkgs = createMemo(() =>
    catalog().filter((p) => !String(p.sourcePath || "").startsWith("/space")),
  );
  const desktopBinding = createMemo(() => {
    const all = bindings().filter(
      (b) => b.matchKind === "Contract" && b.key === CONTRACT_SURFACE_DESKTOP,
    );
    return (
      all.find((b) => b.scope === "Space") ||
      all.find((b) => b.scope === "Global") ||
      null
    );
  });
  const activeDesktopPackageId = createMemo(
    () => desktopBinding()?.targetPackageId || PKG_DESKTOP,
  );
  const activeDesktopSourceSpaceHex = createMemo(
    () => desktopBinding()?.targetSourceSpaceHex ?? null,
  );
  const hasExplicitSpaceDesktopBinding = createMemo(() =>
    bindings().some(
      (b) =>
        b.scope === "Space" &&
        b.matchKind === "Contract" &&
        b.key === CONTRACT_SURFACE_DESKTOP,
    ),
  );

  async function refreshAll() {
    try {
      const [cat, bd] = await Promise.all([
        noosalt.pkg.listCatalog(),
        noosalt.bindings.list(),
      ]);
      setCatalog(cat || []);
      setBindings(bd || []);
    } catch (err) {
      reportError(err);
    }
  }

  async function runAction(fn: () => Promise<unknown>) {
    if (busy()) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await fn();
      await refreshAll();
    } catch (err) {
      reportError(err);
    } finally {
      setBusy(false);
    }
  }

  onMount(() => {
    const offSpace = noosalt.onSpaceChange(() => {
      setCurrentSpaceHex(noosalt.env().spaceHex || "");
      refreshAll().catch(() => {});
    });
    const offPkg = noosalt.onPackagesChange(() => {
      refreshAll().catch(() => {});
    });
    onCleanup(() => {
      offSpace();
      offPkg();
    });
    noosalt.ready().then(() => {
      setCurrentSpaceHex(noosalt.env().spaceHex || "");
      refreshAll().catch(() => {});
    });
  });

  return (
    <>
      <div class="ns-bar">
        <span class="bar-title" id="storeTitle">
          {dict().title}
        </span>
        <SegmentedControl
          value={activeTab()}
          onChange={(next) => {
            setActiveTab(next);
            if (next === "defaults") {
              void refreshAll();
            }
          }}
          options={[
            {
              id: "tabPackagesBtn",
              value: "packages",
              label: dict().packagesTab,
            },
            {
              id: "tabDefaultsBtn",
              value: "defaults",
              label: dict().defaultsTab,
            },
          ]}
        />
      </div>

      <Show when={errorMsg()}>
        {(msg) => (
          <div class="ns-banner warn" id="storeErrorBanner" role="alert">
            <span>{msg()}</span>
          </div>
        )}
      </Show>

      <div
        class={`scroll-body${activeTab() === "packages" ? "" : " hidden"}`}
        id="packagesView"
      >
        <section class="section-group">
          <div class="group-label">{dict().spacePackages}</div>
          <Show
            when={spacePkgs().length > 0}
            fallback={
              <div class="ns-muted">{dict().noSpacePackages}</div>
            }
          >
            <div class="card-grid">
              <For each={spacePkgs()}>
                {(pkg) => (
                  <PackageCard
                    pkg={pkg}
                    busy={busy()}
                    dict={dict()}
                    currentSpaceHex={currentSpaceHex()}
                    activeDesktopPackageId={activeDesktopPackageId()}
                    activeDesktopSourceSpaceHex={activeDesktopSourceSpaceHex()}
                    hasExplicitDesktopBinding={hasExplicitSpaceDesktopBinding()}
                    onInstall={(id, sourceSpaceHex) => {
                      void runAction(() =>
                        noosalt.pkg.install(
                          id,
                          sourceSpaceHex ? { sourceSpaceHex } : undefined,
                        ),
                      );
                    }}
                    onUpdate={(id, sourceSpaceHex) => {
                      void runAction(() =>
                        noosalt.pkg.update(
                          id,
                          sourceSpaceHex ? { sourceSpaceHex } : undefined,
                        ),
                      );
                    }}
                    onUninstall={(id, sourceSpaceHex) => {
                      void runAction(() =>
                        noosalt.pkg.uninstall(
                          id,
                          sourceSpaceHex ? { sourceSpaceHex } : undefined,
                        ),
                      );
                    }}
                    onSetDesktop={(
                      targetPackageId,
                      targetSourceSpaceHex,
                      targetUnitId,
                    ) => {
                      void runAction(() =>
                        noosalt.bindings.set({
                          scope: "Space",
                          matchKind: "Contract",
                          key: CONTRACT_SURFACE_DESKTOP,
                          targetPackageId,
                          targetSourceSpaceHex,
                          targetUnitId,
                        }),
                      );
                    }}
                    onResetDesktop={() => {
                      void runAction(() =>
                        noosalt.bindings.clear(
                          "Space",
                          "Contract",
                          CONTRACT_SURFACE_DESKTOP,
                        ),
                      );
                    }}
                  />
                )}
              </For>
            </div>
          </Show>
        </section>

        <section class="section-group">
          <div class="group-label">{dict().systemPackages}</div>
          <div class="card-grid">
            <For each={sysPkgs()}>
              {(pkg) => (
                <PackageCard
                  pkg={pkg}
                  busy={busy()}
                  dict={dict()}
                  currentSpaceHex={currentSpaceHex()}
                  activeDesktopPackageId={activeDesktopPackageId()}
                  activeDesktopSourceSpaceHex={activeDesktopSourceSpaceHex()}
                  hasExplicitDesktopBinding={hasExplicitSpaceDesktopBinding()}
                  onInstall={(id, sourceSpaceHex) => {
                    void runAction(() =>
                      noosalt.pkg.install(
                        id,
                        sourceSpaceHex ? { sourceSpaceHex } : undefined,
                      ),
                    );
                  }}
                  onUpdate={(id, sourceSpaceHex) => {
                    void runAction(() =>
                      noosalt.pkg.update(
                        id,
                        sourceSpaceHex ? { sourceSpaceHex } : undefined,
                      ),
                    );
                  }}
                  onUninstall={(id, sourceSpaceHex) => {
                    void runAction(() =>
                      noosalt.pkg.uninstall(
                        id,
                        sourceSpaceHex ? { sourceSpaceHex } : undefined,
                      ),
                    );
                  }}
                  onSetDesktop={(
                    targetPackageId,
                    targetSourceSpaceHex,
                    targetUnitId,
                  ) => {
                    void runAction(() =>
                      noosalt.bindings.set({
                        scope: "Space",
                        matchKind: "Contract",
                        key: CONTRACT_SURFACE_DESKTOP,
                        targetPackageId,
                        targetSourceSpaceHex,
                        targetUnitId,
                      }),
                    );
                  }}
                  onResetDesktop={() => {
                    void runAction(() =>
                      noosalt.bindings.clear(
                        "Space",
                        "Contract",
                        CONTRACT_SURFACE_DESKTOP,
                      ),
                    );
                  }}
                />
              )}
            </For>
          </div>
        </section>
      </div>

      <DefaultsList
        bindings={bindings()}
        busy={busy()}
        dict={dict()}
        visible={activeTab() === "defaults"}
        onClear={(scope, matchKind, key) => {
          void runAction(() =>
            noosalt.bindings.clear(scope, matchKind, key),
          );
        }}
      />
    </>
  );
}
