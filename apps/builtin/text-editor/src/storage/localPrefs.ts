import { createJsonPrefsStore, spacekernel } from "@spacekernel/sdk";

const TEXT_EDITOR_PREFS_PATH = "/var/text-editor-prefs.json";

export type TabSizeOption = 2 | 4;

export interface TextEditorPrefs {
  schema_version: 1;
  wordWrap: boolean;
  tabSize: TabSizeOption;
  indentWithTabs: boolean;
  fontSize: number;
  showLineNumbers: boolean;
  highlightActiveLine: boolean;
}

export const MIN_FONT_SIZE = 10;
export const MAX_FONT_SIZE = 32;

export function defaultTextEditorPrefs(): TextEditorPrefs {
  return {
    schema_version: 1,
    wordWrap: true,
    tabSize: 2,
    indentWithTabs: false,
    fontSize: 14,
    showLineNumbers: true,
    highlightActiveLine: true,
  };
}

export function clampFontSize(size: number): number {
  if (!Number.isFinite(size)) return 14;
  return Math.max(MIN_FONT_SIZE, Math.min(MAX_FONT_SIZE, Math.round(size)));
}

export function normalizeTextEditorPrefs(raw: unknown): TextEditorPrefs {
  const defaults = defaultTextEditorPrefs();
  if (!raw || typeof raw !== "object") return defaults;
  const obj = raw as Record<string, unknown>;
  if (obj.schema_version !== 1) return defaults;
  return {
    schema_version: 1,
    wordWrap:
      typeof obj.wordWrap === "boolean" ? obj.wordWrap : defaults.wordWrap,
    tabSize: obj.tabSize === 4 ? 4 : 2,
    indentWithTabs:
      typeof obj.indentWithTabs === "boolean"
        ? obj.indentWithTabs
        : defaults.indentWithTabs,
    fontSize:
      typeof obj.fontSize === "number"
        ? clampFontSize(obj.fontSize)
        : defaults.fontSize,
    showLineNumbers:
      typeof obj.showLineNumbers === "boolean"
        ? obj.showLineNumbers
        : defaults.showLineNumbers,
    highlightActiveLine:
      typeof obj.highlightActiveLine === "boolean"
        ? obj.highlightActiveLine
        : defaults.highlightActiveLine,
  };
}

const textEditorPrefsStore = createJsonPrefsStore<TextEditorPrefs>({
  path: TEXT_EDITOR_PREFS_PATH,
  defaultValue: defaultTextEditorPrefs,
  normalize: normalizeTextEditorPrefs,
  delayMs: 160,
});

export async function loadTextEditorPrefs(): Promise<TextEditorPrefs> {
  return textEditorPrefsStore.load(spacekernel);
}

export function createTextEditorPrefsSaver() {
  return {
    schedule(next: TextEditorPrefs) {
      textEditorPrefsStore.scheduleSave(spacekernel, next);
    },
    dispose() {
      textEditorPrefsStore.dispose();
    },
  };
}
