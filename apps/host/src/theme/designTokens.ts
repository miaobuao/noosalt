import type {
  ClientUiScaleMode,
  HostAssetInfo,
  MemberRole,
  SpaceInfo,
} from "../transport/types.ts";

export const MIN_UI_SCALE_PCT = 75;
export const MAX_UI_SCALE_PCT = 160;
export const DEFAULT_UI_SCALE_PCT = 100;
const ADAPTIVE_BASE_WIDTH = 1600;
const ADAPTIVE_BASE_HEIGHT = 960;
const MAX_ADAPTIVE_UI_SCALE = 1.45;

export function computeAdaptiveUiScale(width: number, height: number): number {
  if (!Number.isFinite(width) || !Number.isFinite(height) || width <= 0 || height <= 0) {
    return 1;
  }
  const effectiveRatio = Math.min(width / ADAPTIVE_BASE_WIDTH, height / ADAPTIVE_BASE_HEIGHT);
  if (effectiveRatio <= 1) return 1;
  const raw = 1 + 0.34 * (effectiveRatio - 1) ** 0.78;
  const clamped = Math.min(MAX_ADAPTIVE_UI_SCALE, Math.max(1, raw));
  return Math.round(clamped * 100) / 100;
}

export function resolveEffectiveUiScale(
  mode: ClientUiScaleMode,
  manualPct: number,
  width: number,
  height: number,
): number {
  if (mode === "auto") {
    return computeAdaptiveUiScale(width, height);
  }
  const clampedPct = Math.min(MAX_UI_SCALE_PCT, Math.max(MIN_UI_SCALE_PCT, Math.round(manualPct)));
  return clampedPct / 100;
}

export function detectCoarsePointer(): boolean {
  try {
    return Boolean(window.matchMedia?.("(pointer: coarse)").matches);
  } catch {
    return false;
  }
}

export function buildDesignTokens(options: {
  isDark: boolean;
  uiScale?: number;
  coarsePointer?: boolean;
}): Record<string, string> {
  const { isDark } = options;
  const coarse = options.coarsePointer ?? detectCoarsePointer();
  const rawScale = options.uiScale ?? 1;
  const clampedScale = Number.isFinite(rawScale)
    ? Math.min(MAX_UI_SCALE_PCT / 100, Math.max(MIN_UI_SCALE_PCT / 100, rawScale))
    : 1;

  if (isDark) {
    return {
      "--ui-bg": "#0f1117",
      "--ui-bg-solid": "#0f1117",
      "--ui-surface": "#14161d",
      "--ui-surface-solid": "#14161d",
      "--ui-surface-low": "#181b24",
      "--ui-surface-low-solid": "#181b24",
      "--ui-surface-container": "#1d212d",
      "--ui-surface-high": "#242938",
      "--ui-surface-highest": "#2d3345",
      "--ui-surface-recessed": "#0d0f15",
      "--ui-surface-elevated": "#202432",
      "--ui-surface-floating": "#252a3a",
      "--ui-highlight-top": "inset 0 1px 0 rgba(255, 255, 255, 0.08)",
      "--ui-shadow-inset": "inset 0 1px 2px rgba(0, 0, 0, 0.45)",
      "--ui-shadow-xs": "0 1px 2px rgba(0, 0, 0, 0.38)",
      "--ui-shadow-sm":
        "0 1px 2px rgba(0, 0, 0, 0.45), 0 4px 12px -2px rgba(0, 0, 0, 0.42)",
      "--ui-shadow-md":
        "0 2px 6px rgba(0, 0, 0, 0.50), 0 10px 28px -6px rgba(0, 0, 0, 0.62)",
      "--ui-shadow-lg":
        "0 8px 22px -6px rgba(0, 0, 0, 0.65), 0 24px 60px -12px rgba(0, 0, 0, 0.78)",
      "--ui-ink": "#eceef4",
      "--ui-muted": "#959cb0",
      "--ui-primary": "#6c8cff",
      "--ui-on-primary": "#0b193d",
      "--ui-primary-container": "#1c294a",
      "--ui-on-primary-container": "#dce6ff",
      "--ui-secondary-container": "#222633",
      "--ui-on-secondary-container": "#e6e9f2",
      "--ui-tertiary-container": "#2b2540",
      "--ui-on-tertiary-container": "#e4dcff",
      "--ui-error": "#ffb4ab",
      "--ui-on-error": "#690005",
      "--ui-error-container": "#5c1519",
      "--ui-on-error-container": "#ffdad6",
      "--ui-warning": "#f59e0b",
      "--ui-warning-container": "#3a2a10",
      "--ui-on-warning-container": "#fde68a",
      "--ui-success": "#4ade80",
      "--ui-outline": "#6e768a",
      "--ui-outline-variant": "#2a2f3d",
      "--ui-border": "rgba(42, 47, 61, 0.75)",
      "--ui-scrim": "rgba(0, 0, 0, 0.56)",
      ...sharedMetricTokens(clampedScale, coarse),
    };
  }

  return {
    "--ui-bg": "#f2f4f7",
    "--ui-bg-solid": "#f2f4f7",
    "--ui-surface": "#ffffff",
    "--ui-surface-solid": "#ffffff",
    "--ui-surface-low": "#f7f8fa",
    "--ui-surface-low-solid": "#f7f8fa",
    "--ui-surface-container": "#f2f4f7",
    "--ui-surface-high": "#eaedf2",
    "--ui-surface-highest": "#e2e5ec",
    "--ui-surface-recessed": "#f1f2f7",
    "--ui-surface-elevated": "#ffffff",
    "--ui-surface-floating": "#ffffff",
    "--ui-highlight-top": "inset 0 1px 0 rgba(255, 255, 255, 0.92)",
    "--ui-shadow-inset": "inset 0 1px 2px rgba(15, 23, 42, 0.07)",
    "--ui-shadow-xs": "0 1px 2px rgba(15, 23, 42, 0.06)",
    "--ui-shadow-sm":
      "0 1px 2px rgba(15, 23, 42, 0.05), 0 4px 12px -2px rgba(15, 23, 42, 0.07)",
    "--ui-shadow-md":
      "0 2px 6px -1px rgba(15, 23, 42, 0.06), 0 10px 28px -6px rgba(15, 23, 42, 0.12)",
    "--ui-shadow-lg":
      "0 8px 20px -6px rgba(15, 23, 42, 0.10), 0 24px 60px -12px rgba(15, 23, 42, 0.22)",
    "--ui-ink": "#111318",
    "--ui-muted": "#606775",
    "--ui-primary": "#2563eb",
    "--ui-on-primary": "#ffffff",
    "--ui-primary-container": "#eff4ff",
    "--ui-on-primary-container": "#1d4ed8",
    "--ui-secondary-container": "#eef1f6",
    "--ui-on-secondary-container": "#181c26",
    "--ui-tertiary-container": "#f3e8ff",
    "--ui-on-tertiary-container": "#5b21b6",
    "--ui-error": "#dc2626",
    "--ui-on-error": "#ffffff",
    "--ui-error-container": "#fee2e2",
    "--ui-on-error-container": "#991b1b",
    "--ui-warning": "#d97706",
    "--ui-warning-container": "#fef3c7",
    "--ui-on-warning-container": "#92400e",
    "--ui-success": "#16a34a",
    "--ui-outline": "#8a91a0",
    "--ui-outline-variant": "#e4e7ee",
    "--ui-border": "rgba(228, 231, 238, 0.85)",
    "--ui-scrim": "rgba(12, 14, 24, 0.36)",
    ...sharedMetricTokens(clampedScale, coarse),
  };
}

function sharedMetricTokens(clampedScale: number, coarse: boolean): Record<string, string> {
  return {
    "--ui-font-sans":
      '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Hiragino Sans GB", "Microsoft YaHei", "Noto Sans CJK SC", system-ui, sans-serif',
    "--ui-font-mono": '"JetBrains Mono", "SF Mono", Menlo, Consolas, monospace',
    "--ui-scale": clampedScale.toFixed(2),
    "--ui-text-xs": "0.6875rem",
    "--ui-text-sm": "0.8125rem",
    "--ui-text-md": "0.875rem",
    "--ui-text-lg": "1rem",
    "--ui-text-xl": "1.125rem",
    "--ui-radius-xs": "0.375rem",
    "--ui-radius-sm": "0.5rem",
    "--ui-radius-md": "0.75rem",
    "--ui-radius-lg": "1rem",
    "--ui-radius-xl": "1.25rem",
    "--ui-radius-pill": "999px",
    "--ui-control-radius": coarse ? "999px" : "0.5rem",
    "--ui-space-1": "0.25rem",
    "--ui-space-2": "0.5rem",
    "--ui-space-3": "0.75rem",
    "--ui-space-4": "1rem",
    "--ui-space-5": "1.25rem",
    "--ui-space-6": "1.5rem",
    "--ui-bar-height": coarse ? "3rem" : "2.75rem",
    "--ui-touch-min": coarse ? "2.75rem" : "2rem",
    "--ui-stage-narrow": "45rem",
    "--ui-stage-medium": "57.5rem",
    "--ui-stage-wide": "80rem",
    "--ui-ease-standard": "cubic-bezier(0.2, 0.0, 0.0, 1.0)",
    "--ui-ease-emphasized": "cubic-bezier(0.05, 0.7, 0.1, 1.0)",
    "--ui-duration-fast": "140ms",
    "--ui-duration-medium": "240ms",
  };
}

const SAFE_TOKEN_KEY_RE = /^--ui-[a-z0-9-]+$/;
const UNSAFE_CSS_VALUE_RE = /[;{}<>]/;

export function renderDesignTokensCss(tokens: Record<string, string>, isDark: boolean): string {
  const lines: string[] = [
    ":root {",
    `  color-scheme: ${isDark ? "dark" : "light"};`,
    "  font-size: calc(16px * var(--ui-scale, 1));",
  ];
  for (const [key, value] of Object.entries(tokens)) {
    if (SAFE_TOKEN_KEY_RE.test(key) && value.length > 0 && !UNSAFE_CSS_VALUE_RE.test(value)) {
      lines.push(`  ${key}: ${value};`);
    }
  }
  lines.push("}");
  return lines.join("\n");
}

export function applyTokensToDocument(tokens: Record<string, string>, isDark: boolean): void {
  const root = document.documentElement;
  root.style.colorScheme = isDark ? "dark" : "light";
  root.dataset.theme = isDark ? "dark" : "light";
  for (const [key, value] of Object.entries(tokens)) {
    if (SAFE_TOKEN_KEY_RE.test(key) && value.length > 0 && !UNSAFE_CSS_VALUE_RE.test(value)) {
      root.style.setProperty(key, value);
    }
  }
}

function canWriteRole(role: MemberRole | null | undefined): boolean {
  return role === "Owner" || role === "Manager" || role === "Editor";
}

export interface HostAppEnvOptions {
  locale: string;
  isDark: boolean;
  uiScaleMode: ClientUiScaleMode;
  uiScalePct: number;
  effectiveUiScale: number;
  viewportWidth: number;
  viewportHeight: number;
  surfacePrefs: Record<string, string>;
  hostAssets: Record<string, HostAssetInfo>;
  userHex: string | null;
  activeSpace: SpaceInfo | null;
  availableSpaces: SpaceInfo[];
}

export function buildHostAppEnv(options: HostAppEnvOptions): Record<string, unknown> {
  const coarse = detectCoarsePointer();
  const compactHost = options.viewportWidth < 640;
  const personalSpace = options.availableSpaces.find((s) => s.isPersonal);
  const encodeSpace = (s: SpaceInfo) => ({
    spaceHex: s.spaceHex,
    name: s.name,
    role: s.role ?? "Viewer",
    canWrite: canWriteRole(s.role),
    isPersonal: s.isPersonal,
  });

  const encodedAssets: Record<string, unknown> = {};
  for (const [slot, info] of Object.entries(options.hostAssets)) {
    encodedAssets[slot] = {
      slot: info.slot,
      revision: info.revision,
      fileName: info.fileName,
      mime: info.mime,
      kind: info.kind,
      sizeBytes: info.sizeBytes,
    };
  }

  return {
    locale: options.locale,
    isDark: options.isDark,
    pointer: coarse ? "coarse" : "fine",
    compactHost,
    uiScale: options.effectiveUiScale,
    uiScaleMode: options.uiScaleMode,
    uiScalePct: Math.min(MAX_UI_SCALE_PCT, Math.max(MIN_UI_SCALE_PCT, options.uiScalePct)),
    surfacePrefs: { ...options.surfacePrefs },
    hostAssets: encodedAssets,
    viewportWidth: Math.round(options.viewportWidth),
    viewportHeight: Math.round(options.viewportHeight),
    personalSpaceHex: personalSpace?.spaceHex ?? "",
    spaceHex: options.activeSpace?.spaceHex ?? "",
    spaceName: options.activeSpace?.name ?? "",
    spaceRole: options.activeSpace?.role ?? "Viewer",
    canWriteSpace: canWriteRole(options.activeSpace?.role),
    isPersonalSpace: options.activeSpace?.isPersonal ?? false,
    userHex: options.userHex,
    activeSpace: options.activeSpace ? encodeSpace(options.activeSpace) : null,
    availableSpaces: options.availableSpaces
      .filter((s) => !s.isPersonal)
      .map(encodeSpace),
  };
}
