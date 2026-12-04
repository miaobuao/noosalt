import { Show, createEffect, createSignal, onCleanup } from "solid-js";
import { copyTextToClipboard } from "@spacekernel/sdk";
import { CheckIcon, CodeIcon, CopyIcon, EyeIcon } from "./icons";
import { mountMermaidSvgInto, renderMermaidSvg } from "./mermaid";

export interface MermaidDiagramProps {
  code: string;
  copyLabel: string;
  copiedLabel: string;
  viewDiagramLabel: string;
  viewCodeLabel: string;
  onCopy?: (code: string) => Promise<boolean> | boolean;
  class?: string;
}

export function MermaidDiagram(props: MermaidDiagramProps) {
  const [viewMode, setViewMode] = createSignal<"diagram" | "code">("diagram");
  const [svgMarkup, setSvgMarkup] = createSignal<string | null>(null);
  const [copied, setCopied] = createSignal(false);
  let canvasRef: HTMLDivElement | undefined;
  let renderSeq = 0;
  let copyTimer: ReturnType<typeof setTimeout> | undefined;

  onCleanup(() => {
    if (copyTimer !== undefined) {
      clearTimeout(copyTimer);
      copyTimer = undefined;
    }
  });

  createEffect(() => {
    const source = props.code;
    const seq = ++renderSeq;
    void renderMermaidSvg(source).then((result) => {
      if (seq !== renderSeq) return;
      if (result.ok) {
        setSvgMarkup(result.svg);
      } else {
        setSvgMarkup(null);
      }
    });
  });

  createEffect(() => {
    const markup = svgMarkup();
    const mode = viewMode();
    if (mode !== "diagram" || !markup || !canvasRef) return;
    if (!mountMermaidSvgInto(canvasRef, markup)) {
      setSvgMarkup(null);
    }
  });

  const handleCopy = async () => {
    let ok = false;
    if (props.onCopy) {
      ok = await props.onCopy(props.code);
    } else {
      ok = await copyTextToClipboard(props.code);
    }
    if (!ok) return;
    setCopied(true);
    if (copyTimer !== undefined) {
      clearTimeout(copyTimer);
    }
    copyTimer = setTimeout(() => {
      copyTimer = undefined;
      setCopied(false);
    }, 1600);
  };

  const showingDiagram = () => viewMode() === "diagram" && svgMarkup() !== null;

  return (
    <div
      class={
        props.class ??
        "overflow-hidden rounded-[9px] border border-ui-border bg-ui-surface-low"
      }
      data-lang="mermaid"
      data-mermaid-rendered={showingDiagram() ? "true" : "false"}
    >
      <div class="flex min-h-7 items-center justify-between border-b border-ui-border/80 bg-transparent px-2.5 text-[0.6875rem] leading-[1.2] text-ui-muted">
        <span class="font-mono leading-none font-medium opacity-78">
          mermaid
        </span>
        <div class="inline-flex items-center gap-1">
          <Show when={svgMarkup() !== null}>
            <button
              type="button"
              class="inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border border-transparent bg-transparent text-ui-muted transition hover:bg-ui-surface-container hover:text-ui-ink"
              title={
                viewMode() === "diagram"
                  ? props.viewCodeLabel
                  : props.viewDiagramLabel
              }
              aria-label={
                viewMode() === "diagram"
                  ? props.viewCodeLabel
                  : props.viewDiagramLabel
              }
              onClick={() =>
                setViewMode((prev) => (prev === "diagram" ? "code" : "diagram"))
              }
            >
              <Show
                when={viewMode() === "diagram"}
                fallback={<EyeIcon size={12} />}
              >
                <CodeIcon size={12} />
              </Show>
            </button>
          </Show>
          <button
            type="button"
            class={`inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border border-transparent bg-transparent transition hover:bg-ui-surface-container hover:text-ui-ink ${
              copied() ? "text-ui-success" : "text-ui-muted"
            }`}
            title={copied() ? props.copiedLabel : props.copyLabel}
            aria-label={copied() ? props.copiedLabel : props.copyLabel}
            onClick={handleCopy}
          >
            <Show when={copied()} fallback={<CopyIcon size={12} />}>
              <CheckIcon size={12} />
            </Show>
          </button>
        </div>
      </div>

      <Show
        when={showingDiagram()}
        fallback={
          <pre class="m-0 overflow-x-auto px-3 py-2.5 font-mono text-[0.7188rem] leading-[1.55] sm:text-[0.75rem]">
            <code>{props.code}</code>
          </pre>
        }
      >
        <div
          ref={(el) => {
            canvasRef = el;
          }}
          class="ns-mermaid-canvas overflow-x-auto px-3 py-3"
        />
      </Show>
    </div>
  );
}
