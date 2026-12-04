import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import {
  resolveSpaceDisplayName,
  type HostLargeFile,
  type HostNodeStatus,
  type HostSpaceStorage,
  type HostStorageOverview,
  type HostStorageReclaimResult,
} from "@spacekernel/sdk";
import {
  CheckIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  CopyIcon,
  EjectIcon,
  FileTextIcon,
  FileTypeIcon,
  HardDriveIcon,
  LockIcon,
  NsButton,
  NsSelect,
  PackageIcon,
  RefreshCwIcon,
  SparklesIcon,
  UsersIcon,
  cn,
  type NsSelectOption,
} from "@spacekernel/ui";
import type { SettingsDict } from "../locales/en";

export type StorageSubView =
  | { kind: "main" }
  | { kind: "space"; spaceHex: string }
  | { kind: "large-files" }
  | { kind: "node-details" };

export interface StorageSectionProps {
  dict: SettingsDict;
  overview: HostStorageOverview | null;
  spaceNames: ReadonlyMap<string, string>;
  loading: boolean;
  nodeStatus: HostNodeStatus | null;
  subView: StorageSubView;
  onSubViewChange: (next: StorageSubView) => void;
  onRefresh: () => Promise<void>;
  onSetQuota: (quotaBytes: number | null) => Promise<void>;
  onReclaimCache: () => Promise<HostStorageReclaimResult | null>;
  onRemoveSpace: (spaceHex: string) => Promise<void>;
  copiedKey: string | null;
  onCopy: (key: string, value: string) => void;
}

const GB = 1024 * 1024 * 1024;
const QUOTA_PRESETS: readonly number[] = [5 * GB, 10 * GB, 25 * GB, 50 * GB, 100 * GB];

const SPACE_ACCENT_STYLES: readonly string[] = [
  "bg-blue-500/12 text-blue-700 dark:bg-blue-400/16 dark:text-blue-300",
  "bg-emerald-500/12 text-emerald-700 dark:bg-emerald-400/16 dark:text-emerald-300",
  "bg-violet-500/12 text-violet-700 dark:bg-violet-400/16 dark:text-violet-300",
  "bg-amber-500/14 text-amber-800 dark:bg-amber-400/16 dark:text-amber-300",
  "bg-rose-500/12 text-rose-700 dark:bg-rose-400/16 dark:text-rose-300",
  "bg-cyan-500/12 text-cyan-700 dark:bg-cyan-400/16 dark:text-cyan-300",
];

export function formatStorageBytes(rawBytes: number): string {
  const bytes = Number.isFinite(rawBytes) && rawBytes > 0 ? rawBytes : 0;
  if (bytes < 1024) return `${Math.round(bytes)} B`;
  const units = ["KB", "MB", "GB", "TB", "PB"] as const;
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  const unit = units[idx];
  if (val >= 100) return `${Math.round(val)} ${unit}`;
  const fixed = val >= 10 || unit === "KB" ? val.toFixed(1) : val.toFixed(2);
  const clean = fixed.replace(/\.0+$/, "").replace(/(\.\d*?[1-9])0+$/, "$1");
  return `${clean} ${unit}`;
}

function shortHex(hex: string): string {
  if (hex.length <= 16) return hex;
  return `${hex.slice(0, 8)}…${hex.slice(-6)}`;
}

function spaceAccentClass(spaceHex: string): string {
  let hash = 0;
  for (let i = 0; i < Math.min(spaceHex.length, 16); i++) {
    hash = (hash * 31 + spaceHex.charCodeAt(i)) >>> 0;
  }
  return SPACE_ACCENT_STYLES[hash % SPACE_ACCENT_STYLES.length]!;
}

function spaceMonogram(name: string): string {
  const trimmed = name.trim();
  if (!trimmed) return "S";
  return Array.from(trimmed)[0]!.toUpperCase();
}

interface BarSegment {
  key: string;
  label: string;
  bytes: number;
  colorClass: string;
}

function CapacityBar(props: {
  segments: BarSegment[];
  denominator: number;
  heightClass?: string;
}) {
  const visible = createMemo(() => props.segments.filter((s) => s.bytes > 0));
  const denom = createMemo(() => {
    const sum = visible().reduce((acc, s) => acc + s.bytes, 0);
    return Math.max(props.denominator, sum, 1);
  });

  return (
    <div
      class={cn(
        "flex w-full overflow-hidden rounded-full bg-ui-surface-container/95 gap-[2px]",
        props.heightClass ?? "h-[10px]",
      )}
    >
      <For each={visible()}>
        {(seg, idx) => {
          const pct = () => Math.max((seg.bytes / denom()) * 100, 0.8);
          return (
            <div
              class={cn(
                "h-full min-w-[6px] transition-[width] duration-300 ease-out",
                seg.colorClass,
                idx() === 0 && "rounded-l-full",
                idx() === visible().length - 1 && "rounded-r-full",
                idx() > 0 && idx() < visible().length - 1 && "rounded-[2px]",
              )}
              style={{ width: `${pct()}%` }}
              title={`${seg.label}: ${formatStorageBytes(seg.bytes)}`}
            />
          );
        }}
      </For>
    </div>
  );
}

function CapacityLegend(props: { segments: BarSegment[] }) {
  return (
    <div class="flex flex-wrap items-center gap-x-5 gap-y-2 text-[0.7813rem]">
      <For each={props.segments}>
        {(seg) => (
          <div class="inline-flex items-center gap-1.5">
            <span
              aria-hidden="true"
              class={cn("h-2 w-2 shrink-0 rounded-full", seg.colorClass)}
            />
            <span class="text-ui-muted">{seg.label}</span>
            <span class="font-semibold text-ui-ink tabular-nums">
              {formatStorageBytes(seg.bytes)}
            </span>
          </div>
        )}
      </For>
    </div>
  );
}

function SpaceAvatar(props: { space: HostSpaceStorage; name: string; size?: "sm" | "md" }) {
  const boxClass = () =>
    props.size === "md"
      ? "h-9 w-9 rounded-[10px] text-[0.875rem]"
      : "h-8 w-8 rounded-[9px] text-[0.8125rem]";

  return (
    <div
      class={cn(
        "flex shrink-0 items-center justify-center font-semibold",
        boxClass(),
        props.space.isPersonal
          ? "bg-ui-primary-container/80 text-ui-on-primary-container"
          : spaceAccentClass(props.space.spaceHex),
      )}
    >
      <Show
        when={!props.space.isPersonal}
        fallback={<LockIcon size={props.size === "md" ? 16 : 14} />}
      >
        <span>{spaceMonogram(props.name)}</span>
      </Show>
    </div>
  );
}

function LargeItemRow(props: {
  item: HostLargeFile;
  spaceName?: string;
  showSpaceBadge?: boolean;
  copiedKey: string | null;
  copyLabel: string;
  copiedLabel: string;
  onCopy: (key: string, value: string) => void;
}) {
  const isAppData = () => props.item.category === "app_data";
  const copyKey = () => `large-file:${props.item.spaceHex}:${props.item.path}`;
  const isCopied = () => props.copiedKey === copyKey();
  return (
    <div class="group flex items-center justify-between gap-3 px-4 py-3 transition-colors hover:bg-ui-surface-high/45">
      <div class="flex min-w-0 flex-1 items-center gap-3">
        <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] bg-ui-surface-container/85 text-ui-muted">
          <Show
            when={!isAppData()}
            fallback={<PackageIcon size={15} class="text-emerald-600 dark:text-emerald-400" />}
          >
            <FileTypeIcon name={props.item.fileName} isDir={false} size={18} />
          </Show>
        </div>
        <div class="min-w-0 flex-1">
          <div class="flex items-center gap-2">
            <span class="truncate text-[0.8438rem] font-semibold text-ui-ink">
              {props.item.fileName}
            </span>
            <Show when={props.showSpaceBadge && props.spaceName}>
              <span class="shrink-0 rounded-full bg-ui-surface-container px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted">
                {props.spaceName}
              </span>
            </Show>
          </div>
          <div class="mt-0.5 truncate font-mono text-[0.7188rem] text-ui-muted">
            {props.item.path}
          </div>
        </div>
      </div>
      <div class="flex shrink-0 items-center gap-2">
        <span class="text-[0.8125rem] font-semibold text-ui-ink tabular-nums">
          {formatStorageBytes(props.item.sizeBytes)}
        </span>
        <button
          type="button"
          class="inline-flex h-7 w-7 cursor-pointer items-center justify-center rounded-lg border border-transparent bg-transparent text-ui-muted transition hover:border-ui-border hover:bg-ui-surface hover:text-ui-ink"
          title={isCopied() ? props.copiedLabel : props.copyLabel}
          aria-label={isCopied() ? props.copiedLabel : props.copyLabel}
          onClick={() => props.onCopy(copyKey(), props.item.path)}
        >
          <Show when={isCopied()} fallback={<CopyIcon size={13} />}>
            <CheckIcon size={13} class="text-ui-success" />
          </Show>
        </button>
      </div>
    </div>
  );
}

export function StorageSection(props: StorageSectionProps) {
  const [clearing, setClearing] = createSignal(false);
  const [quotaSaving, setQuotaSaving] = createSignal(false);
  const [actionError, setActionError] = createSignal<string | null>(null);
  const [freedFeedback, setFreedFeedback] = createSignal<string | null>(null);
  let feedbackTimer: number | null = null;

  const resolveSpaceName = (spaceHex: string, isPersonal = false): string =>
    props.spaceNames.get(spaceHex.toLowerCase()) ??
    resolveSpaceDisplayName(spaceHex, isPersonal, null);

  const selectedSpace = createMemo<HostSpaceStorage | null>(() => {
    const view = props.subView;
    if (view.kind !== "space") return null;
    return props.overview?.spaces.find((s) => s.spaceHex === view.spaceHex) ?? null;
  });

  // If the currently inspected Space was removed, return cleanly to Level 1.
  createEffect(() => {
    if (props.subView.kind === "space" && props.overview && !selectedSpace()) {
      props.onSubViewChange({ kind: "main" });
    }
  });

  const quotaOptions = createMemo<NsSelectOption<string>[]>(() => {
    const opts: NsSelectOption<string>[] = [
      { value: "unlimited", label: props.dict.storageLimitUnlimited },
    ];
    const current = props.overview?.quotaBytes ?? null;
    const values = new Set<number>(QUOTA_PRESETS);
    if (current !== null && current > 0) {
      values.add(current);
    }
    const sorted = Array.from(values).sort((a, b) => a - b);
    for (const v of sorted) {
      opts.push({ value: String(v), label: formatStorageBytes(v) });
    }
    return opts;
  });

  const quotaValue = createMemo(() => {
    const q = props.overview?.quotaBytes;
    return q !== null && q !== undefined && q > 0 ? String(q) : "unlimited";
  });

  async function handleClearCache(): Promise<void> {
    if (clearing()) return;
    setActionError(null);
    setClearing(true);
    try {
      const res = await props.onReclaimCache();
      if (res) {
        const msg = res.abortedPendingDeps
          ? props.dict.storageClearPausedSync
          : res.freedBytes > 0
            ? props.dict.storageFreedBanner(formatStorageBytes(res.freedBytes))
            : props.dict.storageAlreadyClean;
        setFreedFeedback(msg);
        if (feedbackTimer !== null) window.clearTimeout(feedbackTimer);
        feedbackTimer = window.setTimeout(() => {
          setFreedFeedback(null);
          feedbackTimer = null;
        }, 3200);
      }
    } catch {
      setActionError(props.dict.storageActionFailed);
    } finally {
      setClearing(false);
    }
  }

  async function handleQuotaChange(nextValue: string): Promise<void> {
    if (quotaSaving()) return;
    setActionError(null);
    setQuotaSaving(true);
    try {
      const nextBytes = nextValue === "unlimited" ? null : Number(nextValue);
      await props.onSetQuota(
        nextBytes !== null && Number.isFinite(nextBytes) && nextBytes > 0
          ? nextBytes
          : null,
      );
    } catch {
      setActionError(props.dict.storageActionFailed);
    } finally {
      setQuotaSaving(false);
    }
  }

  const heroSegments = createMemo<BarSegment[]>(() => {
    const o = props.overview;
    if (!o) return [];
    const segs: BarSegment[] = [
      {
        key: "files",
        label: props.dict.storageCatFiles,
        bytes: o.filesBytes,
        colorClass: "bg-blue-500 dark:bg-blue-400",
      },
      {
        key: "app_data",
        label: props.dict.storageCatAppData,
        bytes: o.appDataBytes,
        colorClass: "bg-emerald-500 dark:bg-emerald-400",
      },
      {
        key: "history",
        label: props.dict.storageCatHistory,
        bytes: o.historyBytes,
        colorClass: "bg-violet-500 dark:bg-violet-400",
      },
      {
        key: "cache",
        label: props.dict.storageCatCache,
        bytes: o.reclaimableBytes,
        colorClass: "bg-slate-300 dark:bg-slate-500",
      },
    ];
    if (o.otherBytes > 0) {
      segs.push({
        key: "other",
        label: props.dict.storageCatOther,
        bytes: o.otherBytes,
        colorClass: "bg-slate-400/80 dark:bg-slate-400/60",
      });
    }
    return segs;
  });

  const overThresholdFiles = createMemo<HostLargeFile[]>(() => {
    const o = props.overview;
    if (!o) return [];
    return o.largestFiles.filter((f) => f.sizeBytes >= o.largeFileThresholdBytes);
  });

  const largeFilesDisplayList = createMemo<HostLargeFile[]>(() => {
    const over = overThresholdFiles();
    if (over.length > 0) return over;
    return props.overview?.largestFiles ?? [];
  });

  const largeFilesTotalBytes = createMemo(() =>
    largeFilesDisplayList().reduce((acc, f) => acc + f.sizeBytes, 0),
  );

  const heroSubtitle = createMemo(() => {
    const o = props.overview;
    if (!o) return "";
    const parts: string[] = [];
    if (o.availableDiskBytes !== null && o.availableDiskBytes !== undefined) {
      parts.push(props.dict.storageAvailableOnDisk(formatStorageBytes(o.availableDiskBytes)));
    }
    if (o.quotaBytes !== null && o.quotaBytes !== undefined) {
      parts.push(props.dict.storageQuotaSummary(formatStorageBytes(o.quotaBytes)));
    }
    return parts.join(" · ");
  });

  return (
    <Show
      when={props.overview}
      fallback={
        <div class="py-12 text-center text-xs text-ui-muted">
          {props.loading ? props.dict.storageCalculating : props.dict.loading}
        </div>
      }
    >
      {(o) => (
        <section data-testid="storage-management-root" class="ns-anim-view space-y-6">
          <Show when={actionError()}>
            {(err) => (
              <div class="rounded-xl border border-ui-error/30 bg-ui-error-container/50 px-3.5 py-2 text-xs text-ui-error">
                {err()}
              </div>
            )}
          </Show>

          {/* ── Level 1: Storage Main Overview ── */}
          <Show when={props.subView.kind === "main"}>
            {/* 1. Hero Capacity Card */}
            <div
              data-testid="storage-hero-card"
              class="rounded-2xl border border-ui-border bg-ui-surface-low/60 px-5 py-5 space-y-4"
            >
              <div
                class={cn(
                  "flex justify-between gap-3",
                  o().reclaimableBytes > 0 && !o().reclaimBlockedPendingSync
                    ? "flex-wrap items-center"
                    : "items-start",
                )}
              >
                <div class="min-w-0 flex-1">
                  <div class="flex flex-wrap items-baseline gap-2">
                    <span
                      data-testid="storage-total-used"
                      class="text-[1.75rem] leading-tight font-bold tracking-[-0.03em] text-ui-ink tabular-nums"
                    >
                      {formatStorageBytes(o().totalUsedBytes)}
                    </span>
                    <span class="text-[0.8438rem] font-medium text-ui-muted">
                      {props.dict.storageUsedOnDevice}
                    </span>
                  </div>
                  <Show when={heroSubtitle()}>
                    <div class="mt-1 text-[0.7813rem] text-ui-muted tabular-nums">
                      {heroSubtitle()}
                    </div>
                  </Show>
                </div>

                <div class="flex shrink-0 items-center gap-2">
                  <Show when={freedFeedback()}>
                    {(msg) => (
                      <span
                        data-testid="storage-reclaim-feedback"
                        class="inline-flex items-center gap-1 rounded-full bg-ui-primary-container/70 px-2.5 py-1 text-[0.75rem] font-medium text-ui-on-primary-container"
                      >
                        <CheckIcon size={12} />
                        <span>{msg()}</span>
                      </span>
                    )}
                  </Show>
                  <Show
                    when={o().reclaimableBytes > 0 && !o().reclaimBlockedPendingSync}
                    fallback={
                      <NsButton
                        size="sm"
                        variant="text"
                        data-testid="storage-refresh-btn"
                        aria-label={props.dict.refresh}
                        title={props.dict.refresh}
                        onClick={() => void props.onRefresh()}
                      >
                        <RefreshCwIcon
                          size={14}
                          class={cn(props.loading && "animate-spin")}
                        />
                      </NsButton>
                    }
                  >
                    <NsButton
                      size="sm"
                      variant="tonal"
                      data-testid="storage-clear-cache-btn"
                      disabled={clearing()}
                      onClick={() => void handleClearCache()}
                    >
                      <SparklesIcon size={14} />
                      <span>
                        {clearing()
                          ? props.dict.storageClearing
                          : props.dict.storageClearCacheAction(
                              formatStorageBytes(o().reclaimableBytes),
                            )}
                      </span>
                    </NsButton>
                  </Show>
                </div>
              </div>

              <CapacityBar
                segments={heroSegments()}
                denominator={
                  o().quotaBytes !== null &&
                  o().quotaBytes !== undefined &&
                  o().totalUsedBytes >= (o().quotaBytes ?? 0) * 0.15
                    ? Math.max(o().quotaBytes ?? 0, o().totalUsedBytes)
                    : o().totalUsedBytes
                }
              />

              <CapacityLegend segments={heroSegments()} />

              <Show when={o().reclaimBlockedPendingSync}>
                <div class="text-[0.75rem] text-ui-muted">
                  {props.dict.storageClearPausedSync}
                </div>
              </Show>
            </div>

            {/* 2. Spaces Breakdown */}
            <div class="space-y-2">
              <h2 class="px-0.5 text-[0.7188rem] font-semibold tracking-wider text-ui-muted uppercase">
                {props.dict.storageSpacesHeading}
              </h2>
              <Show
                when={o().spaces.length > 0}
                fallback={
                  <div class="rounded-2xl border border-ui-border bg-ui-surface-low/50 px-4 py-6 text-center text-xs text-ui-muted">
                    {props.dict.noSpaces}
                  </div>
                }
              >
                <div
                  data-testid="storage-spaces-list"
                  class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/60"
                >
                  <For each={o().spaces}>
                    {(sp) => (
                      <button
                        type="button"
                        data-testid={`storage-space-row-${sp.spaceHex.slice(0, 8)}`}
                        class="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-3 text-left transition-colors hover:bg-ui-surface-high/55 focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-ui-primary"
                        onClick={() =>
                          props.onSubViewChange({
                            kind: "space",
                            spaceHex: sp.spaceHex,
                          })
                        }
                      >
                        <div class="flex min-w-0 flex-1 items-center gap-3">
                          <SpaceAvatar
                            space={sp}
                            name={resolveSpaceName(sp.spaceHex, sp.isPersonal)}
                          />
                          <div class="min-w-0 flex-1">
                            <div class="truncate text-[0.8438rem] font-semibold text-ui-ink">
                              {resolveSpaceName(sp.spaceHex, sp.isPersonal)}
                            </div>
                            <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                              {sp.isPersonal
                                ? props.dict.personalBadge
                                : props.dict.sharedBadge}
                            </div>
                          </div>
                        </div>
                        <div class="flex shrink-0 items-center gap-2">
                          <span class="text-[0.8125rem] font-semibold text-ui-ink tabular-nums">
                            {formatStorageBytes(sp.totalBytes)}
                          </span>
                          <ChevronRightIcon size={15} class="text-ui-muted/70" />
                        </div>
                      </button>
                    )}
                  </For>
                </div>
              </Show>
            </div>

            {/* 3. Review Large Files */}
            <div class="overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/60">
              <button
                type="button"
                data-testid="storage-large-files-row"
                disabled={largeFilesDisplayList().length === 0}
                class="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-3.5 text-left transition-colors hover:bg-ui-surface-high/55 disabled:cursor-default disabled:hover:bg-transparent focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-ui-primary"
                onClick={() => props.onSubViewChange({ kind: "large-files" })}
              >
                <div class="flex min-w-0 flex-1 items-center gap-3">
                  <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] bg-ui-surface-container text-ui-muted">
                    <FileTextIcon size={15} />
                  </div>
                  <div class="min-w-0 flex-1">
                    <div class="text-[0.8438rem] font-semibold text-ui-ink">
                      {props.dict.storageReviewLargeFiles}
                    </div>
                    <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                      {overThresholdFiles().length > 0
                        ? props.dict.storageReviewLargeFilesDesc(
                            formatStorageBytes(o().largeFileThresholdBytes),
                          )
                        : largeFilesDisplayList().length > 0
                          ? props.dict.storageReviewLargestFilesFallbackDesc
                          : props.dict.storageNoFilesYet}
                    </div>
                  </div>
                </div>
                <Show when={largeFilesDisplayList().length > 0}>
                  <div class="flex shrink-0 items-center gap-2">
                    <span class="text-[0.8125rem] font-medium text-ui-muted tabular-nums">
                      {formatStorageBytes(largeFilesTotalBytes())}
                    </span>
                    <ChevronRightIcon size={15} class="text-ui-muted/70" />
                  </div>
                </Show>
              </button>
            </div>

            {/* 4. Preferences & Details */}
            <div class="space-y-2">
              <h2 class="px-0.5 text-[0.7188rem] font-semibold tracking-wider text-ui-muted uppercase">
                {props.dict.storagePrefsHeading}
              </h2>
              <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/60">
                <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                  <div class="min-w-0 flex-1">
                    <div class="text-[0.8438rem] font-semibold text-ui-ink">
                      {props.dict.storageLimitLabel}
                    </div>
                    <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                      {props.dict.storageLimitHint}
                    </div>
                  </div>
                  <div class="w-[8.75rem] shrink-0">
                    <NsSelect
                      data-testid="storage-quota-select"
                      aria-label={props.dict.storageLimitLabel}
                      options={quotaOptions()}
                      value={quotaValue()}
                      disabled={quotaSaving()}
                      onChange={(next) => void handleQuotaChange(next)}
                    />
                  </div>
                </div>

                <button
                  type="button"
                  data-testid="storage-node-details-row"
                  class="flex w-full cursor-pointer items-center justify-between gap-3 px-4 py-3.5 text-left transition-colors hover:bg-ui-surface-high/55 focus-visible:outline-2 focus-visible:outline-inset focus-visible:outline-ui-primary"
                  onClick={() => props.onSubViewChange({ kind: "node-details" })}
                >
                  <div class="min-w-0 flex-1">
                    <div class="text-[0.8438rem] font-semibold text-ui-ink">
                      {props.dict.storageNodeDetailsTitle}
                    </div>
                    <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                      {props.dict.storageNodeDetailsHint}
                    </div>
                  </div>
                  <ChevronRightIcon size={15} class="shrink-0 text-ui-muted/70" />
                </button>
              </div>
            </div>
          </Show>

          {/* ── Level 2a: Space Storage Detail ── */}
          <Show when={props.subView.kind === "space" && selectedSpace()}>
            {(_) => {
              const sp = () => selectedSpace()!;
              const spaceSegments = createMemo<BarSegment[]>(() => {
                const segs: BarSegment[] = [
                  {
                    key: "files",
                    label: props.dict.storageCatFiles,
                    bytes: sp().filesBytes,
                    colorClass: "bg-blue-500 dark:bg-blue-400",
                  },
                  {
                    key: "app_data",
                    label: props.dict.storageCatAppData,
                    bytes: sp().appDataBytes,
                    colorClass: "bg-emerald-500 dark:bg-emerald-400",
                  },
                ];
                if (sp().otherBytes > 0) {
                  segs.push({
                    key: "other",
                    label: props.dict.storageCatOther,
                    bytes: sp().otherBytes,
                    colorClass: "bg-slate-400/80 dark:bg-slate-400/60",
                  });
                }
                return segs;
              });

              return (
                <div data-testid="storage-space-detail" class="space-y-5">
                  <button
                    type="button"
                    data-testid="storage-back-btn"
                    class="inline-flex cursor-pointer items-center gap-1 text-[0.8125rem] font-medium text-ui-primary hover:underline"
                    onClick={() => props.onSubViewChange({ kind: "main" })}
                  >
                    <ChevronLeftIcon size={15} />
                    <span>{props.dict.navStorage}</span>
                  </button>

                  {/* Space Summary Card */}
                  <div class="rounded-2xl border border-ui-border bg-ui-surface-low/60 px-5 py-5 space-y-4">
                    <div class="flex flex-wrap items-center justify-between gap-3">
                      <div class="flex min-w-0 items-center gap-3">
                        <SpaceAvatar
                          space={sp()}
                          name={resolveSpaceName(sp().spaceHex, sp().isPersonal)}
                          size="md"
                        />
                        <div class="min-w-0">
                          <div class="flex flex-wrap items-center gap-2">
                            <h2 class="truncate text-[1.125rem] font-bold tracking-[-0.02em] text-ui-ink">
                              {resolveSpaceName(sp().spaceHex, sp().isPersonal)}
                            </h2>
                            <span class="inline-flex items-center gap-1 rounded-full bg-ui-surface-container px-2 py-0.5 text-[0.6875rem] font-medium text-ui-muted">
                              <Show
                                when={sp().isPersonal}
                                fallback={<UsersIcon size={10} />}
                              >
                                <LockIcon size={10} />
                              </Show>
                              <span>
                                {sp().isPersonal
                                  ? props.dict.personalBadge
                                  : props.dict.sharedBadge}
                              </span>
                            </span>
                          </div>
                        </div>
                      </div>
                      <span class="text-[1.25rem] font-bold tracking-[-0.02em] text-ui-ink tabular-nums">
                        {formatStorageBytes(sp().totalBytes)}
                      </span>
                    </div>

                    <CapacityBar
                      segments={spaceSegments()}
                      denominator={sp().totalBytes}
                      heightClass="h-[8px]"
                    />
                    <CapacityLegend segments={spaceSegments()} />
                  </div>

                  {/* Largest Items in Space */}
                  <div class="space-y-2">
                    <h3 class="px-0.5 text-[0.7188rem] font-semibold tracking-wider text-ui-muted uppercase">
                      {props.dict.storageLargestItemsHeading}
                    </h3>
                    <Show
                      when={sp().largestFiles.length > 0 || sp().appDataBytes > 0}
                      fallback={
                        <div class="rounded-2xl border border-ui-border bg-ui-surface-low/50 px-4 py-6 text-center text-xs text-ui-muted">
                          {props.dict.storageSpaceEmpty}
                        </div>
                      }
                    >
                      <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/60">
                        <For each={sp().largestFiles}>
                          {(item) => (
                            <LargeItemRow
                              item={item}
                              copiedKey={props.copiedKey}
                              copyLabel={props.dict.storageCopyPath}
                              copiedLabel={props.dict.copied}
                              onCopy={props.onCopy}
                            />
                          )}
                        </For>
                        <Show
                          when={
                            sp().appDataBytes > 0 &&
                            !sp().largestFiles.some((f) => f.category === "app_data")
                          }
                        >
                          <div class="flex items-center justify-between gap-3 px-4 py-3">
                            <div class="flex min-w-0 items-center gap-3">
                              <div class="flex h-8 w-8 shrink-0 items-center justify-center rounded-[9px] bg-ui-surface-container/85 text-emerald-600 dark:text-emerald-400">
                                <PackageIcon size={15} />
                              </div>
                              <div class="min-w-0">
                                <div class="text-[0.8438rem] font-semibold text-ui-ink">
                                  {props.dict.storageCatAppData}
                                </div>
                                <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                                  {props.dict.storageAppDataDesc}
                                </div>
                              </div>
                            </div>
                            <span class="shrink-0 text-[0.8125rem] font-semibold text-ui-ink tabular-nums">
                              {formatStorageBytes(sp().appDataBytes)}
                            </span>
                          </div>
                        </Show>
                      </div>
                    </Show>
                  </div>

                  {/* Local Cleanup Actions */}
                  <div class="space-y-2">
                    <h3 class="px-0.5 text-[0.7188rem] font-semibold tracking-wider text-ui-muted uppercase">
                      {props.dict.storageLocalCleanupHeading}
                    </h3>
                    <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/60">
                      <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                        <div class="min-w-0 flex-1">
                          <div class="text-[0.8438rem] font-semibold text-ui-ink">
                            {props.dict.storageClearLocalCacheTitle}
                          </div>
                          <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                            {props.dict.storageClearLocalCacheDesc}
                          </div>
                        </div>
                        <Show
                          when={o().reclaimableBytes > 0 && !o().reclaimBlockedPendingSync}
                          fallback={
                            <span class="shrink-0 text-[0.75rem] font-medium text-ui-muted">
                              {o().reclaimBlockedPendingSync
                                ? props.dict.syncingStatus
                                : props.dict.storageAlreadyClean}
                            </span>
                          }
                        >
                          <NsButton
                            size="sm"
                            variant="outlined"
                            disabled={clearing()}
                            onClick={() => void handleClearCache()}
                          >
                            {clearing()
                              ? props.dict.storageClearing
                              : props.dict.storageClearCacheAction(
                                  formatStorageBytes(o().reclaimableBytes),
                                )}
                          </NsButton>
                        </Show>
                      </div>

                      <Show when={sp().canRemove}>
                        <div class="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5">
                          <div class="min-w-0 flex-1">
                            <div class="text-[0.8438rem] font-semibold text-ui-ink">
                              {props.dict.storageRemoveSpaceTitle}
                            </div>
                            <div class="mt-0.5 text-[0.75rem] text-ui-muted">
                              {props.dict.storageRemoveSpaceDesc}
                            </div>
                          </div>
                          <NsButton
                            size="sm"
                            variant="outlined"
                            data-testid="storage-detail-remove-space-btn"
                            class="!border-ui-error/35 !text-ui-error hover:!bg-ui-error-container/50"
                            onClick={() => void props.onRemoveSpace(sp().spaceHex)}
                          >
                            <EjectIcon size={13} />
                            <span>{props.dict.removeSpace}</span>
                          </NsButton>
                        </div>
                      </Show>
                    </div>
                  </div>
                </div>
              );
            }}
          </Show>

          {/* ── Level 2b: Review Large Files ── */}
          <Show when={props.subView.kind === "large-files"}>
            <div data-testid="storage-large-files-view" class="space-y-5">
              <button
                type="button"
                data-testid="storage-back-btn"
                class="inline-flex cursor-pointer items-center gap-1 text-[0.8125rem] font-medium text-ui-primary hover:underline"
                onClick={() => props.onSubViewChange({ kind: "main" })}
              >
                <ChevronLeftIcon size={15} />
                <span>{props.dict.navStorage}</span>
              </button>

              <div class="flex flex-wrap items-baseline justify-between gap-2 px-0.5">
                <h2 class="text-[1.125rem] font-bold tracking-[-0.02em] text-ui-ink">
                  {props.dict.storageReviewLargeFiles}
                </h2>
                <span class="text-[0.8438rem] font-semibold text-ui-muted tabular-nums">
                  {formatStorageBytes(largeFilesTotalBytes())}
                </span>
              </div>

              <Show
                when={largeFilesDisplayList().length > 0}
                fallback={
                  <div class="rounded-2xl border border-ui-border bg-ui-surface-low/50 px-4 py-8 text-center text-xs text-ui-muted">
                    {props.dict.storageNoFilesYet}
                  </div>
                }
              >
                <div class="divide-y divide-ui-border/60 overflow-hidden rounded-2xl border border-ui-border bg-ui-surface-low/60">
                  <For each={largeFilesDisplayList()}>
                    {(item) => (
                      <LargeItemRow
                        item={item}
                        spaceName={resolveSpaceName(item.spaceHex)}
                        showSpaceBadge
                        copiedKey={props.copiedKey}
                        copyLabel={props.dict.storageCopyPath}
                        copiedLabel={props.dict.copied}
                        onCopy={props.onCopy}
                      />
                    )}
                  </For>
                </div>
              </Show>
            </div>
          </Show>

          {/* ── Level 2c: Node & Directory Details ── */}
          <Show when={props.subView.kind === "node-details"}>
            <div data-testid="storage-node-details-view" class="space-y-5">
              <button
                type="button"
                data-testid="storage-back-btn"
                class="inline-flex cursor-pointer items-center gap-1 text-[0.8125rem] font-medium text-ui-primary hover:underline"
                onClick={() => props.onSubViewChange({ kind: "main" })}
              >
                <ChevronLeftIcon size={15} />
                <span>{props.dict.navStorage}</span>
              </button>

              <h2 class="px-0.5 text-[1.125rem] font-bold tracking-[-0.02em] text-ui-ink">
                {props.dict.storageNodeDetailsTitle}
              </h2>

              <Show when={props.nodeStatus}>
                {(s) => (
                  <>
                    <div class="divide-y divide-ui-border/60 rounded-2xl border border-ui-border bg-ui-surface-low/60">
                      <div class="flex items-start justify-between gap-3 px-4 py-3">
                        <div class="min-w-0 flex-1">
                          <div class="text-[0.7188rem] font-semibold text-ui-muted">
                            {props.dict.workspaceStorageLabel}
                          </div>
                          <div class="mt-1 break-all font-mono text-[0.7813rem] text-ui-ink select-text">
                            {s().dataDir}
                          </div>
                        </div>
                        <NsButton
                          size="sm"
                          variant="text"
                          aria-label={props.dict.copy}
                          title={
                            props.copiedKey === "dataDir"
                              ? props.dict.copied
                              : props.dict.copy
                          }
                          onClick={() => props.onCopy("dataDir", s().dataDir)}
                        >
                          <Show
                            when={props.copiedKey === "dataDir"}
                            fallback={<CopyIcon size={13} />}
                          >
                            <CheckIcon size={13} />
                          </Show>
                        </NsButton>
                      </div>

                      <div class="px-4 py-3">
                        <div class="text-[0.7188rem] font-semibold text-ui-muted">
                          {props.dict.accountsLabel}
                        </div>
                        <div class="mt-1 text-[0.8125rem] text-ui-ink">
                          {props.dict.localAccountsCount(s().localAccountCount)}
                        </div>
                      </div>

                      <Show when={s().deviceHex}>
                        {(hex) => (
                          <div class="flex items-start justify-between gap-3 px-4 py-3">
                            <div class="min-w-0 flex-1">
                              <div class="text-[0.7188rem] font-semibold text-ui-muted">
                                {props.dict.deviceIdLabel}
                              </div>
                              <div class="mt-1 font-mono text-[0.7813rem] text-ui-ink select-text">
                                {shortHex(hex())}
                              </div>
                            </div>
                            <NsButton
                              size="sm"
                              variant="text"
                              aria-label={props.dict.copy}
                              title={
                                props.copiedKey === "deviceHex"
                                  ? props.dict.copied
                                  : props.dict.copy
                              }
                              onClick={() => props.onCopy("deviceHex", hex())}
                            >
                              <Show
                                when={props.copiedKey === "deviceHex"}
                                fallback={<CopyIcon size={13} />}
                              >
                                <CheckIcon size={13} />
                              </Show>
                            </NsButton>
                          </div>
                        )}
                      </Show>

                      <Show when={s().endpointHex}>
                        {(hex) => (
                          <div class="flex items-start justify-between gap-3 px-4 py-3">
                            <div class="min-w-0 flex-1">
                              <div class="text-[0.7188rem] font-semibold text-ui-muted">
                                {props.dict.nodeEndpointLabel}
                              </div>
                              <div class="mt-1 font-mono text-[0.7813rem] text-ui-ink select-text">
                                {shortHex(hex())}
                              </div>
                            </div>
                            <NsButton
                              size="sm"
                              variant="text"
                              aria-label={props.dict.copy}
                              title={
                                props.copiedKey === "endpointHex"
                                  ? props.dict.copied
                                  : props.dict.copy
                              }
                              onClick={() => props.onCopy("endpointHex", hex())}
                            >
                              <Show
                                when={props.copiedKey === "endpointHex"}
                                fallback={<CopyIcon size={13} />}
                              >
                                <CheckIcon size={13} />
                              </Show>
                            </NsButton>
                          </div>
                        )}
                      </Show>

                      <Show when={s().addrs.length > 0}>
                        <div class="px-4 py-3">
                          <div class="text-[0.7188rem] font-semibold text-ui-muted">
                            {props.dict.listeningAddressesLabel}
                          </div>
                          <div class="mt-1 whitespace-pre-wrap break-all font-mono text-[0.75rem] text-ui-ink select-text">
                            {s().addrs.join("\n")}
                          </div>
                        </div>
                      </Show>
                    </div>

                    <div class="flex items-center gap-3 px-1">
                      <div class="flex h-8 w-8 items-center justify-center rounded-xl bg-ui-primary-container text-ui-on-primary-container">
                        <HardDriveIcon size={16} />
                      </div>
                      <div>
                        <div class="text-[0.8438rem] font-semibold text-ui-ink">
                          {props.dict.aboutTitle}
                        </div>
                        <div class="text-xs text-ui-muted">{props.dict.aboutSummary}</div>
                      </div>
                    </div>
                  </>
                )}
              </Show>
            </div>
          </Show>
        </section>
      )}
    </Show>
  );
}
