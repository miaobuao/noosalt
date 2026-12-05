import { For, Show } from "solid-js";
import { Download, ExternalLink, RefreshCw } from "lucide-solid";
import type { HostMessageDict } from "../i18n/en.ts";
import type {
  ChangelogSection,
  UpdateAvailability,
  UpdateInstallProgress,
} from "../update/appUpdater.ts";
import { TopLayerDialog } from "./TopLayerDialog.tsx";

export interface UpdateModalProps {
  open: boolean;
  update: UpdateAvailability | null;
  messages: HostMessageDict;
  installing: boolean;
  progress: UpdateInstallProgress | null;
  error: string | null;
  onApply: () => void;
  onOpenReleasePage?: (url: string) => void;
  onClose: () => void;
}

function formatMegabytes(bytes: number): string {
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function localizeSectionTitle(title: string, messages: HostMessageDict): string {
  const key = title.trim().toLowerCase();
  switch (key) {
    case "breaking changes":
      return messages.updateSectionBreaking;
    case "features":
      return messages.updateSectionFeatures;
    case "bug fixes":
      return messages.updateSectionFixes;
    case "performance":
      return messages.updateSectionPerformance;
    case "refactoring":
      return messages.updateSectionRefactoring;
    case "reverted changes":
      return messages.updateSectionReverted;
    case "documentation":
      return messages.updateSectionDocs;
    case "testing & verification":
    case "testing":
      return messages.updateSectionTesting;
    case "build & ci":
      return messages.updateSectionBuild;
    case "maintenance":
      return messages.updateSectionMaintenance;
    case "changes":
      return messages.updateSectionChanges;
    default:
      return title;
  }
}

function isBreakingSection(section: ChangelogSection): boolean {
  return section.title.trim().toLowerCase() === "breaking changes";
}

export function UpdateModal(props: UpdateModalProps) {
  const subtitle = () => {
    const upd = props.update;
    if (!upd) return undefined;
    if (upd.latestVersion && upd.latestVersion !== upd.currentVersion) {
      return props.messages.updateModalSubtitleRange
        .replace("{current}", upd.currentVersion)
        .replace("{latest}", upd.latestVersion);
    }
    return props.messages.updateModalSubtitleReady;
  };

  const progressPercent = () => {
    const prog = props.progress;
    if (!prog || prog.phase !== "downloading") return null;
    if (!prog.totalBytes || prog.totalBytes <= 0 || prog.downloadedBytes === undefined) {
      return null;
    }
    return Math.min(100, Math.round((prog.downloadedBytes / prog.totalBytes) * 100));
  };

  const progressStatusLabel = () => {
    const prog = props.progress;
    if (!prog) return props.messages.updateModalDownloading;
    if (prog.phase === "installing") {
      return props.messages.updateModalInstalling;
    }
    const pct = progressPercent();
    if (pct !== null) {
      return props.messages.updateModalDownloadingPct.replace("{percent}", String(pct));
    }
    return props.messages.updateModalDownloading;
  };

  const showSecondaryReleaseLink = () => {
    const upd = props.update;
    if (!upd?.releaseUrl || !props.onOpenReleasePage) return false;
    return !(upd.actionMode === "external-download" && upd.downloadUrl === upd.releaseUrl);
  };

  const primaryActionLabel = () => {
    const upd = props.update;
    if (!upd) return props.messages.updateModalRefreshAction;
    if (upd.actionMode === "desktop-auto") return props.messages.updateModalInstallAction;
    if (upd.actionMode === "external-download") return props.messages.updateModalDownloadAction;
    return props.messages.updateModalRefreshAction;
  };

  return (
    <TopLayerDialog
      open={props.open && props.update !== null}
      title={props.messages.updateModalTitle}
      subtitle={subtitle()}
      wide
      flushBody
      dismissible={!props.installing}
      onClose={props.onClose}
      closeLabel={props.messages.close}
      testId="app-update-modal"
      footer={
        <div class="w-full flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center">
            <Show when={showSecondaryReleaseLink() && props.update?.releaseUrl}>
              {(releaseUrl) => (
                <button
                  type="button"
                  disabled={props.installing}
                  class="inline-flex items-center gap-1.5 px-2.5 h-8 rounded-lg text-xs font-medium transition-colors cursor-pointer disabled:opacity-50 hover:bg-ui-surface-high"
                  style={{ color: "var(--ui-muted)" }}
                  onClick={() => props.onOpenReleasePage?.(releaseUrl())}
                >
                  <ExternalLink size={12} />
                  <span>{props.messages.updateModalReleasePage}</span>
                </button>
              )}
            </Show>
          </div>
          <div class="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              disabled={props.installing}
              class="inline-flex items-center justify-center px-3.5 h-8 rounded-lg border text-xs font-medium transition-colors cursor-pointer disabled:opacity-50"
              style={{
                background: "var(--ui-surface)",
                "border-color": "var(--ui-border)",
                color: "var(--ui-ink)",
              }}
              onClick={props.onClose}
            >
              {props.messages.updateModalLater}
            </button>
            <button
              type="button"
              data-testid="app-update-primary-action"
              disabled={props.installing}
              class="inline-flex items-center justify-center gap-1.5 px-3.5 h-8 rounded-lg text-xs font-semibold transition-opacity cursor-pointer disabled:opacity-60"
              style={{
                background: "var(--ui-primary)",
                color: "var(--ui-on-primary)",
              }}
              onClick={props.onApply}
            >
              <Show when={props.update?.actionMode === "web-reload"}>
                <RefreshCw size={13} class={props.installing ? "animate-spin" : ""} />
              </Show>
              <Show when={props.update?.actionMode === "desktop-auto"}>
                <Download size={13} />
              </Show>
              <Show when={props.update?.actionMode === "external-download"}>
                <ExternalLink size={13} />
              </Show>
              <span>{primaryActionLabel()}</span>
            </button>
          </div>
        </div>
      }
    >
      <Show when={props.update}>
        {(upd) => (
          <div class="overflow-y-auto px-5 py-3 flex-1 space-y-2.5">
            <Show when={props.installing}>
              <div
                data-testid="app-update-progress"
                class="rounded-lg border px-3 py-2 space-y-1.5"
                style={{
                  background: "var(--ui-surface-low)",
                  "border-color": "var(--ui-border)",
                }}
              >
                <div class="flex items-center justify-between gap-3 text-xs font-medium">
                  <span style={{ color: "var(--ui-ink)" }}>{progressStatusLabel()}</span>
                  <Show
                    when={
                      props.progress?.phase === "downloading" &&
                      typeof props.progress.downloadedBytes === "number" &&
                      typeof props.progress.totalBytes === "number" &&
                      props.progress.totalBytes > 0
                    }
                  >
                    <span class="tabular-nums" style={{ color: "var(--ui-muted)" }}>
                      {formatMegabytes(props.progress?.downloadedBytes ?? 0)} /{" "}
                      {formatMegabytes(props.progress?.totalBytes ?? 0)}
                    </span>
                  </Show>
                </div>
                <div
                  class="h-1.5 w-full overflow-hidden rounded-full"
                  style={{ background: "var(--ui-surface-recessed)" }}
                >
                  <div
                    class="h-full rounded-full transition-all duration-150"
                    style={{
                      background: "var(--ui-primary)",
                      width:
                        props.progress?.phase === "installing"
                          ? "100%"
                          : `${progressPercent() ?? 35}%`,
                    }}
                  />
                </div>
              </div>
            </Show>

            <Show when={props.error}>
              {(errMsg) => (
                <div
                  class="rounded-lg border px-3 py-2 text-xs leading-snug break-words"
                  style={{
                    background: "color-mix(in srgb, var(--ui-error) 10%, transparent)",
                    "border-color": "color-mix(in srgb, var(--ui-error) 30%, transparent)",
                    color: "var(--ui-error)",
                  }}
                >
                  {errMsg()}
                </div>
              )}
            </Show>

            <Show
              when={upd().releases.length > 0}
              fallback={
                <p class="text-[13px] leading-snug whitespace-pre-line" style={{ color: "var(--ui-ink)" }}>
                  {upd().notesFallback || props.messages.updateModalFallbackSummary}
                </p>
              }
            >
              <div
                class="divide-y"
                style={{ "border-color": "var(--ui-border)" }}
                data-testid="app-update-changelog-list"
              >
                <For each={upd().releases}>
                  {(release) => (
                    <section
                      class="py-2.5 first:pt-0.5 last:pb-0.5 space-y-1.5"
                      style={{ "border-color": "var(--ui-border)" }}
                    >
                      <div class="flex items-baseline justify-between gap-2">
                        <span
                          class="inline-flex items-center px-2 py-px rounded-md text-xs font-semibold host-mono"
                          style={{
                            background: "color-mix(in srgb, var(--ui-primary) 12%, transparent)",
                            color: "var(--ui-primary)",
                          }}
                        >
                          v{release.version}
                        </span>
                        <Show when={release.date}>
                          {(date) => (
                            <span
                              class="text-[11px] tabular-nums"
                              style={{ color: "var(--ui-muted)" }}
                            >
                              {date()}
                            </span>
                          )}
                        </Show>
                      </div>

                      <div class="space-y-1.5">
                        <For each={release.sections}>
                          {(section) => (
                            <div class="space-y-0.5">
                              <h3
                                class="text-[11px] font-semibold tracking-wide"
                                style={{
                                  color: isBreakingSection(section)
                                    ? "var(--ui-error)"
                                    : "var(--ui-muted)",
                                }}
                              >
                                {localizeSectionTitle(section.title, props.messages)}
                              </h3>
                              <ul class="space-y-0.5">
                                <For each={section.items}>
                                  {(item) => (
                                    <li class="flex items-start gap-1.5 text-[13px] leading-[1.4]">
                                      <span
                                        class="mt-[7px] h-1 w-1 shrink-0 rounded-full"
                                        style={{
                                          background: isBreakingSection(section)
                                            ? "var(--ui-error)"
                                            : "var(--ui-muted)",
                                        }}
                                      />
                                      <div class="min-w-0 flex-1">
                                        <div class="break-words" style={{ color: "var(--ui-ink)" }}>
                                          <Show when={item.scope}>
                                            {(scope) => (
                                              <span
                                                class="mr-1 inline-block rounded px-1 py-px text-[11px] font-medium leading-tight align-baseline host-mono"
                                                style={{
                                                  background: "var(--ui-surface-high)",
                                                  color: "var(--ui-muted)",
                                                }}
                                              >
                                                {scope()}
                                              </span>
                                            )}
                                          </Show>
                                          <span>{item.text}</span>
                                        </div>
                                        <Show when={item.details && item.details.length > 0}>
                                          <ul class="mt-0.5 space-y-px pl-1.5">
                                            <For each={item.details}>
                                              {(detail) => (
                                                <li
                                                  class="text-xs leading-snug break-words"
                                                  style={{ color: "var(--ui-muted)" }}
                                                >
                                                  {detail}
                                                </li>
                                              )}
                                            </For>
                                          </ul>
                                        </Show>
                                      </div>
                                    </li>
                                  )}
                                </For>
                              </ul>
                            </div>
                          )}
                        </For>
                      </div>
                    </section>
                  )}
                </For>
              </div>
            </Show>
          </div>
        )}
      </Show>
    </TopLayerDialog>
  );
}
