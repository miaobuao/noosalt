import { createJsonPrefsStore, spacekernel } from "@spacekernel/sdk";

const MARKDOWN_PREFS_PATH = "/var/markdown-prefs.json";

export type MarkdownViewMode = "live" | "source" | "reading";

export interface MarkdownPrefs {
  schema_version: 1;
  defaultMode: MarkdownViewMode;
  fontSize: number;
  readableWidth: boolean;
  showOutline: boolean;
  showFormatBar: boolean;
  showSourceLineNumbers: boolean;
}

export const MIN_MD_FONT_SIZE = 11;
export const MAX_MD_FONT_SIZE = 32;

export function defaultMarkdownPrefs(): MarkdownPrefs {
  return {
    schema_version: 1,
    defaultMode: "live",
    fontSize: 15,
    readableWidth: true,
    showOutline: true,
    showFormatBar: true,
    showSourceLineNumbers: true,
  };
}

export function clampMdFontSize(size: number): number {
  if (!Number.isFinite(size)) return 15;
  return Math.max(MIN_MD_FONT_SIZE, Math.min(MAX_MD_FONT_SIZE, Math.round(size)));
}

export function normalizeMarkdownPrefs(raw: unknown): MarkdownPrefs {
  const defaults = defaultMarkdownPrefs();
  if (!raw || typeof raw !== "object") return defaults;
  const obj = raw as Record<string, unknown>;
  if (obj.schema_version !== 1) return defaults;
  const mode = obj.defaultMode;
  const defaultMode: MarkdownViewMode =
    mode === "live" || mode === "source" || mode === "reading"
      ? mode
      : defaults.defaultMode;
  return {
    schema_version: 1,
    defaultMode,
    fontSize:
      typeof obj.fontSize === "number"
        ? clampMdFontSize(obj.fontSize)
        : defaults.fontSize,
    readableWidth:
      typeof obj.readableWidth === "boolean"
        ? obj.readableWidth
        : defaults.readableWidth,
    showOutline:
      typeof obj.showOutline === "boolean"
        ? obj.showOutline
        : defaults.showOutline,
    showFormatBar:
      typeof obj.showFormatBar === "boolean"
        ? obj.showFormatBar
        : defaults.showFormatBar,
    showSourceLineNumbers:
      typeof obj.showSourceLineNumbers === "boolean"
        ? obj.showSourceLineNumbers
        : defaults.showSourceLineNumbers,
  };
}

const markdownPrefsStore = createJsonPrefsStore<MarkdownPrefs>({
  path: MARKDOWN_PREFS_PATH,
  defaultValue: defaultMarkdownPrefs,
  normalize: normalizeMarkdownPrefs,
  delayMs: 160,
});

export async function loadMarkdownPrefs(): Promise<MarkdownPrefs> {
  return markdownPrefsStore.load(spacekernel);
}

export function createMarkdownPrefsSaver() {
  return {
    schedule(next: MarkdownPrefs) {
      markdownPrefsStore.scheduleSave(spacekernel, next);
    },
    dispose() {
      markdownPrefsStore.dispose();
    },
  };
}
