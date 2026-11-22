import { For, Show } from "solid-js";
import type { BindingEntry, BindingMatchKind, BindingScope } from "@noosalt/sdk";
import type { StoreDict } from "../locales";

export interface DefaultsListProps {
  bindings: BindingEntry[];
  busy: boolean;
  dict: StoreDict;
  visible: boolean;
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
  const spaceBindings = () => props.bindings.filter((b) => b.scope === "Space");
  const globalBindings = () => props.bindings.filter((b) => b.scope === "Global");

  const renderGroup = (title: string, items: BindingEntry[]) => (
    <Show when={items.length > 0}>
      <section class="section-group">
        <div class="group-label">{title}</div>
        <For each={items}>
          {(b) => (
            <div class="pref-row">
              <div class="pref-main">
                <div
                  style={{
                    display: "flex",
                    "align-items": "center",
                    gap: "8px",
                  }}
                >
                  <strong class="ns-mono">{b.key}</strong>
                  <span class="ns-pill">{matchKindLabel(props.dict, b.matchKind)}</span>
                </div>
                <div class="ns-muted" style={{ "font-size": "12.5px" }}>
                  {[
                    b.targetUnitId
                      ? `${b.targetPackageId} · ${b.targetUnitId}`
                      : b.targetPackageId,
                    b.targetSourceSpaceHex
                      ? props.dict.crossSpaceOrigin(b.targetSourceSpaceHex)
                      : null,
                  ]
                    .filter(Boolean)
                    .join(" · ")}
                </div>
              </div>
              <button
                type="button"
                class="ns-btn ns-btn-outlined"
                data-clear-pref={`${b.scope}:${b.key}`}
                data-clear-binding={`${b.scope}:${b.matchKind}:${b.key}`}
                disabled={props.busy}
                onClick={() => props.onClear(b.scope, b.matchKind, b.key)}
              >
                {props.dict.reset}
              </button>
            </div>
          )}
        </For>
      </section>
    </Show>
  );

  return (
    <div
      class={`scroll-body${props.visible ? "" : " hidden"}`}
      id="defaultsView"
    >
      <Show
        when={props.bindings.length > 0}
        fallback={<div class="ns-empty">{props.dict.noDefaults}</div>}
      >
        {renderGroup(props.dict.spaceScope, spaceBindings())}
        {renderGroup(props.dict.globalScope, globalBindings())}
      </Show>
    </div>
  );
}
