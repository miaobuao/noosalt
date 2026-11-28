import { For, Show, createMemo } from "solid-js";
import {
  resolveLocalizedText,
  type BindingEntry,
  type BindingMatchKind,
  type BindingScope,
  type PackageSummary,
} from "@spacekernel/sdk";
import { useLocale } from "@spacekernel/sdk-solid";
import { AppIcon, EmptyState, NsButton } from "@spacekernel/ui";
import type { StoreDict } from "../locales";
import {
  isPrivilegedContractBinding,
  makeInstalledKey,
} from "../storage/storeSync";

export interface DefaultsListProps {
  bindings: BindingEntry[];
  catalog?: PackageSummary[];
  spaceNames?: Map<string, string>;
  busy: boolean;
  dict: StoreDict;
  onClear: (
    scope: BindingScope,
    matchKind: BindingMatchKind,
    key: string,
  ) => void;
}

function matchKindLabel(dict: StoreDict, kind: BindingMatchKind): string {
  if (kind === "Contract") return dict.contractMatch;
  if (kind === "Extension") return dict.extMatch;
  if (kind === "MimeFamily") return dict.mimeFamilyMatch;
  return dict.mimeMatch;
}

export function DefaultsList(props: DefaultsListProps) {
  const locale = useLocale();
  const pkgByKey = createMemo(() => {
    const map = new Map<string, PackageSummary>();
    for (const p of props.catalog || []) {
      map.set(makeInstalledKey(p.appId, p.sourceSpaceHex ?? null), p);
    }
    return map;
  });
  const pkgById = createMemo(() => {
    const map = new Map<string, PackageSummary>();
    for (const p of props.catalog || []) {
      if (!map.has(p.appId)) map.set(p.appId, p);
    }
    return map;
  });

  const spaceBindings = createMemo(() =>
    props.bindings.filter((b) => b.scope === "Space"),
  );
  const globalBindings = createMemo(() =>
    props.bindings.filter((b) => b.scope === "Global"),
  );

  const renderGroup = (title: () => string, items: () => BindingEntry[]) => (
    <Show when={items().length > 0}>
      <section class="flex flex-col gap-2.5">
        <div class="px-1 text-[0.75rem] font-bold tracking-[0.04em] text-ui-muted uppercase">
          {title()}
        </div>
        <div class="divide-y divide-ui-border overflow-hidden rounded-[16px] border border-ui-border bg-ui-surface-low">
          <For each={items()}>
            {(b) => {
              const targetPkg = () =>
                pkgByKey().get(
                  makeInstalledKey(
                    b.targetPackageId,
                    b.targetSourceSpaceHex ?? null,
                  ),
                ) ?? pkgById().get(b.targetPackageId);
              const appDisplay = () => {
                const pkg = targetPkg();
                return pkg
                  ? resolveLocalizedText(pkg.name, locale(), b.targetPackageId)
                  : b.targetPackageId;
              };
              return (
                <div class="flex items-center justify-between gap-3 px-4 py-3">
                  <div class="flex min-w-0 items-center gap-3">
                    <AppIcon
                      appId={b.targetPackageId}
                      iconDataUrl={targetPkg()?.iconDataUrl}
                      size={36}
                      radius={10}
                      class="shrink-0"
                    />
                    <div class="flex min-w-0 flex-col gap-0.5">
                      <div class="flex items-center gap-2">
                        <strong class="ns-mono text-[0.8438rem] text-ui-ink">
                          {b.key}
                        </strong>
                        <span class="rounded-full bg-ui-surface-container px-2 py-0.5 text-[0.6563rem] font-semibold text-ui-muted">
                          {matchKindLabel(props.dict, b.matchKind)}
                        </span>
                      </div>
                      <div class="ns-truncate text-[0.75rem] text-ui-muted">
                        {[
                          b.targetUnitId
                            ? `${appDisplay()} · ${b.targetUnitId}`
                            : appDisplay(),
                          b.targetSourceSpaceHex
                            ? (() => {
                                const name = props.spaceNames?.get(
                                  b.targetSourceSpaceHex.toLowerCase(),
                                );
                                return name
                                  ? props.dict.fromSpaceName(name)
                                  : props.dict.crossSpaceOrigin(
                                      b.targetSourceSpaceHex,
                                    );
                              })()
                            : null,
                        ]
                          .filter(Boolean)
                          .join(" · ")}
                      </div>
                    </div>
                  </div>
                  <Show
                    when={!isPrivilegedContractBinding(b.matchKind, b.key)}
                    fallback={
                      <span class="inline-flex shrink-0 items-center rounded-md border border-ui-border/80 bg-ui-surface px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted">
                        {props.dict.hostManagedBinding}
                      </span>
                    }
                  >
                    <NsButton
                      variant="outlined"
                      size="sm"
                      class="rounded-full px-3.5 text-[0.75rem]"
                      data-clear-pref={`${b.scope}:${b.key}`}
                      data-clear-binding={`${b.scope}:${b.matchKind}:${b.key}`}
                      disabled={props.busy}
                      onClick={() => props.onClear(b.scope, b.matchKind, b.key)}
                    >
                      {props.dict.reset}
                    </NsButton>
                  </Show>
                </div>
              );
            }}
          </For>
        </div>
      </section>
    </Show>
  );

  return (
    <Show
      when={props.bindings.length > 0}
      fallback={<EmptyState title={props.dict.noDefaults} />}
    >
      <div class="mx-auto flex w-full max-w-[840px] flex-col gap-6">
        {renderGroup(() => props.dict.spaceScope, spaceBindings)}
        {renderGroup(() => props.dict.globalScope, globalBindings)}
      </div>
    </Show>
  );
}
