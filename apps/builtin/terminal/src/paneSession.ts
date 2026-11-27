import { createSignal, type Accessor } from "solid-js";
import { Terminal, type ITheme } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { isSpaceKernelError, spacekernel } from "@spacekernel/sdk";

export const TERMINAL_FONT_FAMILY =
  '"JetBrains Mono", "SF Mono", Menlo, Consolas, "Liberation Mono", monospace';
const TERMINAL_FONT_FAMILY_ALT =
  '"JetBrains Mono", "SF Mono", Menlo, Consolas, monospace';

export const DEFAULT_TERMINAL_FONT_SIZE = 13.5;

function cssVar(name: string, fallback: string): string {
  const raw = getComputedStyle(document.documentElement)
    .getPropertyValue(name)
    .trim();
  return raw || fallback;
}

export function readTerminalTheme(): ITheme {
  const isDark =
    document.documentElement.dataset.nsTheme === "dark" ||
    (document.documentElement.dataset.nsTheme !== "light" &&
      window.matchMedia?.("(prefers-color-scheme: dark)").matches);

  const background = cssVar("--ui-surface", isDark ? "#1b1c22" : "#fbfbfe");
  const foreground = cssVar("--ui-ink", isDark ? "#e4e2ea" : "#1a1b22");
  const cursor = cssVar("--ui-primary", isDark ? "#b9c4ff" : "#3145d2");
  const selectionBackground = cssVar(
    "--ui-primary-container",
    isDark ? "rgba(185, 196, 255, 0.25)" : "rgba(49, 69, 210, 0.16)",
  );

  if (isDark) {
    return {
      background,
      foreground,
      cursor,
      cursorAccent: background,
      selectionBackground,
      black: "#434656",
      red: "#f38ba8",
      green: "#a6e3a1",
      yellow: "#f9e2af",
      blue: "#89b4fa",
      magenta: "#cba6f7",
      cyan: "#94e2d5",
      white: "#bac2de",
      brightBlack: "#6c7086",
      brightRed: "#ff9eb6",
      brightGreen: "#b9f1b4",
      brightYellow: "#fcebc0",
      brightBlue: "#9ec5ff",
      brightMagenta: "#d8bdf9",
      brightCyan: "#a8ece1",
      brightWhite: "#e4e2ea",
    };
  }

  return {
    background,
    foreground,
    cursor,
    cursorAccent: background,
    selectionBackground,
    black: "#24292f",
    red: "#cf222e",
    green: "#1a7f37",
    yellow: "#9a6700",
    blue: "#0969da",
    magenta: "#8250df",
    cyan: "#1b7c83",
    white: "#57606a",
    brightBlack: "#6e7781",
    brightRed: "#a40e26",
    brightGreen: "#2da44e",
    brightYellow: "#bf8700",
    brightBlue: "#218bff",
    brightMagenta: "#a475f9",
    brightCyan: "#3192aa",
    brightWhite: "#8c959f",
  };
}

let fontWarmupPromise: Promise<void> | null = null;

function warmJetBrainsMono(): Promise<void> {
  if (fontWarmupPromise) return fontWarmupPromise;
  if (typeof document === "undefined" || !("fonts" in document)) {
    fontWarmupPromise = Promise.resolve();
    return fontWarmupPromise;
  }
  const loadFonts = Promise.all([
    document.fonts.load('400 13.5px "JetBrains Mono"').catch(() => []),
    document.fonts.load('700 13.5px "JetBrains Mono"').catch(() => []),
  ]).then(() => {});
  const timeout = new Promise<void>((resolve) => setTimeout(resolve, 350));
  fontWarmupPromise = Promise.race([loadFonts, timeout]);
  return fontWarmupPromise;
}

export type PaneSessionStatus =
  | { kind: "connecting" }
  | { kind: "ready"; ptyId: number; lastWriteError?: string }
  | { kind: "exited"; exitCode: number }
  | { kind: "error"; message: string };

export interface PaneSessionOptions {
  paneId: string;
  initialFontSize: number;
  initialCwd?: string;
  onFocus?: (paneId: string) => void;
  onTitleChange?: (paneId: string, title: string) => void;
  onKeyEvent?: (ev: KeyboardEvent, paneId: string) => boolean;
  getUnsupportedMessage: () => string;
  getOpenErrorMessage: () => string;
  formatError?: (err: unknown, fallback: string) => string;
}

export interface PaneSession {
  readonly paneId: string;
  readonly hostEl: HTMLDivElement;
  readonly status: Accessor<PaneSessionStatus>;
  readonly title: Accessor<string>;
  mount(slotEl: HTMLElement): void;
  fit(): void;
  focus(): void;
  setFontSize(px: number): void;
  applyTheme(): void;
  restart(): Promise<void>;
  copySelection(): boolean;
  pasteText(text: string): void;
  dispose(): void;
}

export function createPaneSession(options: PaneSessionOptions): PaneSession {
  const [status, setStatus] = createSignal<PaneSessionStatus>({
    kind: "connecting",
  });
  const [title, setTitle] = createSignal("");

  const hostEl = document.createElement("div");
  hostEl.className = "term-host h-full w-full min-h-0 min-w-0";

  const encoder = new TextEncoder();
  const term = new Terminal({
    cursorBlink: true,
    cursorStyle: "bar",
    cursorWidth: 2,
    fontFamily: TERMINAL_FONT_FAMILY,
    fontSize: options.initialFontSize,
    lineHeight: 1.38,
    letterSpacing: 0,
    fontWeight: "400",
    fontWeightBold: "700",
    scrollback: 5000,
    theme: readTerminalTheme(),
    convertEol: false,
  });
  const fitAddon = new FitAddon();
  term.loadAddon(fitAddon);

  let ptyId: number | null = null;
  let disposed = false;
  let initialized = false;
  let pendingChunks: Uint8Array[] = [];
  let flushing = false;
  let resizeTimer: ReturnType<typeof setTimeout> | null = null;

  function fitSafe() {
    if (disposed || !initialized) return;
    if (hostEl.clientWidth < 16 || hostEl.clientHeight < 16) return;
    try {
      fitAddon.fit();
    } catch {
      // Ignore transient zero-size layout frames.
    }
  }

  async function flushInputQueue() {
    if (flushing || ptyId === null || disposed) return;
    flushing = true;
    try {
      while (pendingChunks.length > 0 && ptyId !== null && !disposed) {
        const batch = pendingChunks;
        pendingChunks = [];
        let total = 0;
        for (const c of batch) total += c.byteLength;
        if (total === 0) continue;
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const c of batch) {
          merged.set(c, offset);
          offset += c.byteLength;
        }
        const activePty: number = ptyId;
        const res = await spacekernel.shell.ptyWrite(activePty, merged);
        if (disposed || ptyId !== activePty) return;
        if (res.output.byteLength > 0) {
          term.write(res.output);
        }
        if (res.status === "Exited") {
          setStatus({ kind: "exited", exitCode: res.exitCode });
          return;
        }
        setStatus((prev) =>
          prev.kind === "ready" && prev.lastWriteError !== undefined
            ? { kind: "ready", ptyId: activePty }
            : prev,
        );
      }
    } catch (err) {
      if (!disposed) {
        const message = options.formatError
          ? options.formatError(err, options.getOpenErrorMessage())
          : err instanceof Error
            ? err.message
            : String(err);
        setStatus((prev) =>
          prev.kind === "ready"
            ? { kind: "ready", ptyId: prev.ptyId, lastWriteError: message }
            : { kind: "error", message },
        );
      }
    } finally {
      flushing = false;
      if (pendingChunks.length > 0 && ptyId !== null && !disposed) {
        void flushInputQueue();
      }
    }
  }

  async function startSession() {
    if (disposed) return;
    if (ptyId !== null) {
      const oldId = ptyId;
      ptyId = null;
      await spacekernel.shell.ptyClose(oldId).catch(() => {});
    }
    pendingChunks = [];
    setStatus({ kind: "connecting" });

    try {
      await spacekernel.ready();
      if (disposed) return;
      fitSafe();
      const rows = Math.max(4, term.rows || 24);
      const cols = Math.max(20, term.cols || 80);
      const opened = await spacekernel.shell.ptyOpen({
        initialCwd: options.initialCwd ?? "/spaces",
        rows,
        cols,
      });
      if (disposed) {
        await spacekernel.shell.ptyClose(opened.ptyId).catch(() => {});
        return;
      }
      ptyId = opened.ptyId;
      term.reset();
      if (opened.output.byteLength > 0) {
        term.write(opened.output);
      }
      if (opened.status === "Exited") {
        setStatus({ kind: "exited", exitCode: opened.exitCode });
      } else {
        setStatus({ kind: "ready", ptyId: opened.ptyId });
      }
      term.focus();
    } catch (err) {
      if (disposed) return;
      const message = isSpaceKernelError(err, "Unsupported")
        ? options.getUnsupportedMessage()
        : options.formatError
          ? options.formatError(err, options.getOpenErrorMessage())
          : err instanceof Error && err.message
            ? err.message
            : options.getOpenErrorMessage();
      setStatus({ kind: "error", message });
    }
  }

  term.attachCustomKeyEventHandler((ev) => {
    if (ev.type !== "keydown" || ev.isComposing) return true;
    if (options.onKeyEvent?.(ev, options.paneId)) {
      ev.preventDefault();
      ev.stopPropagation();
      return false;
    }
    return true;
  });

  const dataSub = term.onData((data) => {
    if (ptyId === null || status().kind !== "ready") return;
    pendingChunks.push(encoder.encode(data));
    void flushInputQueue();
  });

  const resizeSub = term.onResize(({ rows, cols }) => {
    if (ptyId === null || disposed) return;
    spacekernel.shell.ptyResize(ptyId, rows, cols).catch(() => {});
  });

  const titleSub = term.onTitleChange((nextTitle) => {
    setTitle(nextTitle);
    options.onTitleChange?.(options.paneId, nextTitle);
  });

  const onHostPointerDown = () => {
    options.onFocus?.(options.paneId);
  };
  hostEl.addEventListener("pointerdown", onHostPointerDown);

  const ro = new ResizeObserver(() => {
    if (resizeTimer) clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      resizeTimer = null;
      fitSafe();
    }, 30);
  });
  ro.observe(hostEl);

  async function initTerminalOnce() {
    if (initialized || disposed) return;
    initialized = true;
    await warmJetBrainsMono();
    if (disposed) return;
    term.open(hostEl);
    term.textarea?.addEventListener("focus", () => {
      options.onFocus?.(options.paneId);
    });
    fitSafe();
    if ("fonts" in document) {
      void document.fonts.ready.then(() => {
        if (disposed) return;
        term.options.fontFamily = TERMINAL_FONT_FAMILY_ALT;
        term.options.fontFamily = TERMINAL_FONT_FAMILY;
        fitSafe();
      });
    }
    void startSession();
  }

  return {
    paneId: options.paneId,
    hostEl,
    status,
    title,
    mount(slotEl: HTMLElement) {
      if (disposed) return;
      if (hostEl.parentElement !== slotEl) {
        slotEl.replaceChildren(hostEl);
      }
      if (!initialized) {
        void initTerminalOnce();
      } else {
        requestAnimationFrame(() => fitSafe());
      }
    },
    fit() {
      fitSafe();
    },
    focus() {
      if (!disposed && initialized) {
        term.focus();
      }
    },
    setFontSize(px: number) {
      if (disposed) return;
      term.options.fontSize = px;
      fitSafe();
    },
    applyTheme() {
      if (disposed) return;
      term.options.theme = readTerminalTheme();
    },
    restart() {
      return startSession();
    },
    copySelection(): boolean {
      const sel = term.getSelection();
      if (!sel) return false;
      void navigator.clipboard?.writeText(sel).catch(() => {});
      return true;
    },
    pasteText(text: string) {
      if (!text || disposed) return;
      term.paste(text);
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      if (resizeTimer) clearTimeout(resizeTimer);
      ro.disconnect();
      hostEl.removeEventListener("pointerdown", onHostPointerDown);
      dataSub.dispose();
      resizeSub.dispose();
      titleSub.dispose();
      term.dispose();
      hostEl.remove();
      if (ptyId !== null) {
        const closingId = ptyId;
        ptyId = null;
        spacekernel.shell.ptyClose(closingId).catch(() => {});
      }
    },
  };
}
