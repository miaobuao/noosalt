import { Show, createMemo, createSignal, onCleanup, onMount } from "solid-js";
import { Terminal, type ITheme } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import { isNoosaltError, noosalt } from "@noosalt/sdk";
import { useLocale } from "@noosalt/sdk-solid";
import { getTerminalDict } from "./locales";

function cssVar(name: string, fallback: string): string {
  const raw = getComputedStyle(document.documentElement)
    .getPropertyValue(name)
    .trim();
  return raw || fallback;
}

function readTerminalTheme(): ITheme {
  const isDark = document.documentElement.dataset.nsTheme === "dark";
  const background = cssVar("--ns-surface", isDark ? "#0f172a" : "#ffffff");
  const foreground = cssVar("--ns-ink", isDark ? "#e2e8f0" : "#0f172a");
  const cursor = cssVar("--ns-primary", isDark ? "#60a5fa" : "#2563eb");
  const selectionBackground = cssVar(
    "--ns-primary-container",
    isDark ? "rgba(96, 165, 250, 0.28)" : "rgba(37, 99, 235, 0.2)",
  );
  return {
    background,
    foreground,
    cursor,
    selectionBackground,
  };
}

export function App() {
  const locale = useLocale();
  const dict = createMemo(() => getTerminalDict(locale()));

  const [sessionState, setSessionState] = createSignal<"connecting" | "ready" | "exited">("connecting");
  const [exitCode, setExitCode] = createSignal<number | null>(null);
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null);

  let stageEl: HTMLDivElement | undefined;
  let terminal: Terminal | null = null;
  let fitAddon: FitAddon | null = null;
  let ptyId: number | null = null;
  let disposed = false;
  let pendingChunks: Uint8Array[] = [];
  let flushing = false;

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
        const res = await noosalt.shell.ptyWrite(activePty, merged);
        if (disposed || ptyId !== activePty) return;
        if (res.output.byteLength > 0) {
          terminal?.write(res.output);
        }
        if (res.status === "Exited") {
          setExitCode(res.exitCode);
          setSessionState("exited");
          return;
        }
      }
    } catch (err) {
      if (!disposed) {
        setErrorMsg(err instanceof Error ? err.message : String(err));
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
      await noosalt.shell.ptyClose(oldId).catch(() => {});
    }
    pendingChunks = [];
    setErrorMsg(null);
    setExitCode(null);
    setSessionState("connecting");

    try {
      await noosalt.ready();
      if (disposed) return;
      try {
        fitAddon?.fit();
      } catch {
        // Ignore fit before layout settles.
      }
      const rows = Math.max(4, terminal?.rows || 24);
      const cols = Math.max(20, terminal?.cols || 80);
      const opened = await noosalt.shell.ptyOpen({
        initialCwd: "/space",
        rows,
        cols,
      });
      if (disposed) {
        await noosalt.shell.ptyClose(opened.ptyId).catch(() => {});
        return;
      }
      ptyId = opened.ptyId;
      terminal?.reset();
      if (opened.output.byteLength > 0) {
        terminal?.write(opened.output);
      }
      if (opened.status === "Exited") {
        setExitCode(opened.exitCode);
        setSessionState("exited");
      } else {
        setSessionState("ready");
      }
      terminal?.focus();
    } catch (err) {
      if (disposed) return;
      if (isNoosaltError(err, "Unsupported")) {
        setErrorMsg(dict().unsupportedError);
      } else {
        setErrorMsg(
          err instanceof Error && err.message ? err.message : dict().openError,
        );
      }
      setSessionState("exited");
    }
  }

  onMount(() => {
    const encoder = new TextEncoder();
    const term = new Terminal({
      cursorBlink: true,
      fontFamily: "var(--ns-font-mono, monospace)",
      fontSize: 13,
      theme: readTerminalTheme(),
      convertEol: false,
    });
    const fit = new FitAddon();
    term.loadAddon(fit);
    terminal = term;
    fitAddon = fit;

    if (stageEl) {
      term.open(stageEl);
      try {
        fit.fit();
      } catch {
        // Initial frame might still be measuring.
      }
    }

    const dataSub = term.onData((data) => {
      if (ptyId === null || sessionState() === "exited") return;
      pendingChunks.push(encoder.encode(data));
      void flushInputQueue();
    });

    const resizeSub = term.onResize(({ rows, cols }) => {
      if (ptyId === null || disposed) return;
      noosalt.shell.ptyResize(ptyId, rows, cols).catch(() => {});
    });

    let resizeTimer: ReturnType<typeof setTimeout> | null = null;
    const ro = new ResizeObserver(() => {
      if (resizeTimer) clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => {
        resizeTimer = null;
        if (disposed) return;
        try {
          fit.fit();
        } catch {
          // Ignore transient zero-size frames.
        }
      }, 40);
    });
    if (stageEl) {
      ro.observe(stageEl);
    }

    const offEnv = noosalt.onEnvChange(() => {
      term.options.theme = readTerminalTheme();
    });

    onCleanup(() => {
      disposed = true;
      if (resizeTimer) clearTimeout(resizeTimer);
      offEnv();
      ro.disconnect();
      dataSub.dispose();
      resizeSub.dispose();
      term.dispose();
      if (ptyId !== null) {
        const closingId = ptyId;
        ptyId = null;
        noosalt.shell.ptyClose(closingId).catch(() => {});
      }
    });

    void startSession();
  });

  return (
    <>
      <div class="ns-bar">
        <span class="term-bar-title" id="terminalTitle">
          {dict().title}
        </span>
        <Show when={sessionState() === "connecting"}>
          <span class="term-status" id="terminalStatus">
            {dict().connecting}
          </span>
        </Show>
        <Show when={sessionState() === "exited"}>
          <span class="term-status" id="terminalStatus">
            {dict().exited(exitCode())}
          </span>
          <button
            type="button"
            class="ns-btn ns-btn-tonal"
            id="restartSessionBtn"
            onClick={() => {
              void startSession();
            }}
          >
            {dict().restart}
          </button>
        </Show>
      </div>

      <Show when={errorMsg()}>
        {(msg) => (
          <div class="term-error" id="terminalError">
            {msg()}
          </div>
        )}
      </Show>

      <div class="term-stage">
        <div class="term-host" ref={stageEl} id="terminalStage" />
      </div>
    </>
  );
}
