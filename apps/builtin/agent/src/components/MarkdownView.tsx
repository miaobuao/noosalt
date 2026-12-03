import {
  createMemo,
  createSignal,
  For,
  Index,
  Match,
  Show,
  Switch,
  type Accessor,
  type JSX,
} from "solid-js";
import { Lexer, marked, type Token, type Tokens } from "marked";
import { spacekernel } from "@spacekernel/sdk";
import { CheckIcon, CopyIcon } from "@spacekernel/ui";
import { isMermaidLanguage } from "@spacekernel/ui/mermaid";
import { MermaidDiagram } from "@spacekernel/ui/mermaid/solid";
import { findSearchHighlightRanges } from "../plugins/core/threadStorePlugin";
import { copyTextToClipboard } from "../utils/clipboard";
import { highlightCodeToLines } from "./codeHighlight";

const INLINE_CODE_CLS =
  "md-inline-code rounded-[4px] bg-ui-ink/[0.055] px-1 py-px font-mono text-[0.9em] dark:bg-white/[0.08]";

export function renderHighlightedText(
  text: string,
  highlightQuery?: string,
): JSX.Element | JSX.Element[] {
  const q = highlightQuery?.trim();
  if (!q) return text;
  const ranges = findSearchHighlightRanges(text, q);
  if (ranges.length === 0) return text;
  const out: JSX.Element[] = [];
  let cursor = 0;
  for (const [start, end] of ranges) {
    if (start > cursor) out.push(text.slice(cursor, start));
    out.push(
      <mark class="rounded-[3px] bg-ui-primary/26 px-px text-inherit">
        {text.slice(start, end)}
      </mark>,
    );
    cursor = end;
  }
  if (cursor < text.length) out.push(text.slice(cursor));
  return out;
}

function renderInlineTokens(
  tokens: ReadonlyArray<Token>,
  highlightQuery?: string,
): JSX.Element[] {
  const out: JSX.Element[] = [];
  for (const tok of tokens) {
    switch (tok.type) {
      case "codespan":
        out.push(
          <code class={INLINE_CODE_CLS}>
            {renderHighlightedText((tok as Tokens.Codespan).text, highlightQuery)}
          </code>,
        );
        break;
      case "strong":
        out.push(
          <strong>
            {renderInlineTokens((tok as Tokens.Strong).tokens ?? [], highlightQuery)}
          </strong>,
        );
        break;
      case "em":
        out.push(
          <em>
            {renderInlineTokens((tok as Tokens.Em).tokens ?? [], highlightQuery)}
          </em>,
        );
        break;
      case "del":
        out.push(
          <del>
            {renderInlineTokens((tok as Tokens.Del).tokens ?? [], highlightQuery)}
          </del>,
        );
        break;
      case "link": {
        const link = tok as Tokens.Link;
        const href = (link.href ?? "").trim();
        const safeHref =
          href.startsWith("https://") ||
          href.startsWith("http://") ||
          href.startsWith("mailto:")
            ? href
            : undefined;
        const label =
          link.tokens && link.tokens.length > 0
            ? renderInlineTokens(link.tokens, highlightQuery)
            : renderHighlightedText(link.text, highlightQuery);
        if (safeHref) {
          out.push(
            <a
              class="text-ui-primary underline cursor-pointer"
              href={safeHref}
              rel="noopener noreferrer"
              onClick={(ev) => {
                ev.preventDefault();
                void spacekernel.sys.open({ url: safeHref }).catch(() => {});
              }}
            >
              {label}
            </a>,
          );
        } else {
          out.push(<span class={INLINE_CODE_CLS}>{label}</span>);
        }
        break;
      }
      case "br":
        out.push(<br />);
        break;
      case "image": {
        const img = tok as Tokens.Image;
        out.push(
          <span class={INLINE_CODE_CLS}>
            {renderHighlightedText(img.text || img.href, highlightQuery)}
          </span>,
        );
        break;
      }
      case "escape":
        out.push(renderHighlightedText((tok as Tokens.Escape).text, highlightQuery));
        break;
      case "text": {
        const txt = tok as Tokens.Text;
        if (txt.tokens && txt.tokens.length > 0) {
          out.push(...renderInlineTokens(txt.tokens, highlightQuery));
        } else {
          out.push(renderHighlightedText(txt.text, highlightQuery));
        }
        break;
      }
      default:
        out.push(renderHighlightedText(tok.raw, highlightQuery));
        break;
    }
  }
  return out;
}

export function renderInlineMarkdown(
  text: string,
  highlightQuery?: string,
): JSX.Element[] {
  const tokens = Lexer.lexInline(text, { gfm: true, breaks: false });
  return renderInlineTokens(tokens, highlightQuery);
}

function CodeBlock(props: {
  lang: string;
  code: string;
  isDark?: boolean;
  copyLabel: string;
  copiedLabel: string;
  viewDiagramLabel?: string;
  viewCodeLabel?: string;
}) {
  const isMermaid = () => isMermaidLanguage(props.lang);
  const [copied, setCopied] = createSignal(false);

  const highlightedLines = createMemo(() =>
    isMermaid() ? null : highlightCodeToLines(props.code, props.lang),
  );

  const onCopy = async () => {
    const ok = await copyTextToClipboard(props.code);
    if (!ok) return;
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  return (
    <Show
      when={!isMermaid()}
      fallback={
        <MermaidDiagram
          code={props.code}
          copyLabel={props.copyLabel}
          copiedLabel={props.copiedLabel}
          viewDiagramLabel={props.viewDiagramLabel ?? props.copyLabel}
          viewCodeLabel={props.viewCodeLabel ?? props.copyLabel}
          onCopy={copyTextToClipboard}
          class="overflow-hidden rounded-[9px] border border-ag-rim-strong/80 bg-ag-code"
        />
      }
    >
      <div
        class="overflow-hidden rounded-[9px] border border-ag-rim-strong/80 bg-ag-code"
        data-lang={props.lang || "text"}
      >
      <div class="flex min-h-7 items-center justify-between border-b border-ag-rim/80 bg-transparent px-2.5 text-[0.6875rem] leading-[1.2] text-ui-muted">
        <span class="font-mono leading-none font-medium opacity-78">
          {props.lang || "text"}
        </span>
        <div class="inline-flex items-center gap-1">
          <button
            type="button"
            class={`inline-flex h-[22px] w-[22px] cursor-pointer items-center justify-center rounded-md border border-transparent bg-transparent transition hover:bg-ag-well hover:text-ui-ink ${
              copied() ? "text-ui-success" : "text-ui-muted"
            }`}
            title={copied() ? props.copiedLabel : props.copyLabel}
            aria-label={copied() ? props.copiedLabel : props.copyLabel}
            onClick={onCopy}
          >
            <Show when={copied()} fallback={<CopyIcon size={12} />}>
              <CheckIcon size={12} />
            </Show>
          </button>
        </div>
      </div>

      <pre class="m-0 overflow-x-auto px-3 py-2.5 font-mono text-[0.7188rem] leading-[1.55] sm:text-[0.75rem]">
        <Show
          when={highlightedLines()}
          fallback={<code>{props.code}</code>}
        >
          {(lines) => (
            <code class="shiki-code">
              <Index each={lines()}>
                {(line, idx) => (
                  <>
                    {idx > 0 ? "\n" : null}
                    <For each={line()}>
                      {(tok) => (
                        <span
                          class="shiki-tok"
                          style={{
                            "--shiki-light": tok.lightColor ?? "inherit",
                            "--shiki-dark": tok.darkColor ?? "inherit",
                            "font-style": tok.italic ? "italic" : undefined,
                            "font-weight": tok.bold ? "600" : undefined,
                          }}
                        >
                          {tok.content}
                        </span>
                      )}
                    </For>
                  </>
                )}
              </Index>
            </code>
          )}
        </Show>
      </pre>
      </div>
    </Show>
  );
}

function renderBlockList(
  tokens: ReadonlyArray<Token>,
  opts: {
    isDark?: boolean;
    copyLabel: string;
    copiedLabel: string;
    viewDiagramLabel?: string;
    viewCodeLabel?: string;
    highlightQuery?: string;
  },
): JSX.Element {
  return (
    <For each={tokens.filter((t) => t.type !== "space")}>
      {(tok) => (
        <MarkdownBlockItem
          token={() => tok}
          isDark={opts.isDark}
          copyLabel={opts.copyLabel}
          copiedLabel={opts.copiedLabel}
          viewDiagramLabel={opts.viewDiagramLabel}
          viewCodeLabel={opts.viewCodeLabel}
          highlightQuery={opts.highlightQuery}
        />
      )}
    </For>
  );
}

function renderListItemContent(
  item: Tokens.ListItem,
  opts: {
    isDark?: boolean;
    copyLabel: string;
    copiedLabel: string;
    viewDiagramLabel?: string;
    viewCodeLabel?: string;
    highlightQuery?: string;
  },
): JSX.Element {
  const inlineParts: Token[] = [];
  const nestedBlocks: Token[] = [];
  for (const t of item.tokens) {
    if (t.type === "checkbox") continue;
    if (t.type === "text") {
      const txt = t as Tokens.Text;
      if (txt.tokens?.length) inlineParts.push(...txt.tokens);
      else inlineParts.push(txt);
    } else if (t.type === "paragraph" && nestedBlocks.length === 0 && inlineParts.length === 0) {
      inlineParts.push(...((t as Tokens.Paragraph).tokens ?? []));
    } else {
      nestedBlocks.push(t);
    }
  }
  return (
    <>
      <Show when={item.task}>
        <input
          type="checkbox"
          class="mr-1.5 align-middle accent-ui-primary"
          checked={Boolean(item.checked)}
          disabled
        />
      </Show>
      <Show when={inlineParts.length > 0}>
        {renderInlineTokens(inlineParts, opts.highlightQuery)}
      </Show>
      <Show when={nestedBlocks.length > 0}>
        {renderBlockList(nestedBlocks, opts)}
      </Show>
    </>
  );
}

/**
 * Renders one indexed `marked` block token. Combined with `<Index>` and raw-token
 * memoization, previously completed paragraphs/code blocks/tables are never
 * destroyed or recreated while streaming long outputs.
 */
function MarkdownBlockItem(props: {
  token: Accessor<Token>;
  isDark?: boolean;
  copyLabel: string;
  copiedLabel: string;
  viewDiagramLabel?: string;
  viewCodeLabel?: string;
  highlightQuery?: string;
}) {
  const stableToken = createMemo(props.token, undefined, {
    equals: (a, b) => a.type === b.type && a.raw === b.raw,
  });
  const kind = createMemo(() => stableToken().type);

  return (
    <Switch
      fallback={
        <p class="m-0 whitespace-pre-wrap">
          {renderHighlightedText(stableToken().raw, props.highlightQuery)}
        </p>
      }
    >
      <Match when={kind() === "heading"}>
        {(() => {
          const h = () => stableToken() as Tokens.Heading;
          const sizeCls = () => {
            const d = h().depth;
            if (d === 1) return "text-[1rem]";
            if (d === 2) return "text-[0.9063rem]";
            return "text-[0.8438rem]";
          };
          return (
            <div class={`mt-2 font-[650] tracking-[-0.015em] ${sizeCls()}`}>
              {renderInlineTokens(h().tokens ?? [], props.highlightQuery)}
            </div>
          );
        })()}
      </Match>
      <Match when={kind() === "code"}>
        <CodeBlock
          lang={(stableToken() as Tokens.Code).lang ?? ""}
          code={(stableToken() as Tokens.Code).text}
          isDark={props.isDark}
          copyLabel={props.copyLabel}
          copiedLabel={props.copiedLabel}
          viewDiagramLabel={props.viewDiagramLabel}
          viewCodeLabel={props.viewCodeLabel}
        />
      </Match>
      <Match when={kind() === "table"}>
        <div class="my-1.5 w-full overflow-x-auto rounded-[9px] border border-ag-rim-strong/80 bg-transparent">
          <table class="md-table w-full border-collapse text-[0.75rem] leading-[1.45]">
            <thead>
              <tr>
                <For each={(stableToken() as Tokens.Table).header}>
                  {(cell) => (
                    <th style={cell.align ? { "text-align": cell.align } : undefined}>
                      {renderInlineTokens(cell.tokens ?? [], props.highlightQuery)}
                    </th>
                  )}
                </For>
              </tr>
            </thead>
            <tbody>
              <For each={(stableToken() as Tokens.Table).rows}>
                {(row) => (
                  <tr>
                    <For each={row}>
                      {(cell) => (
                        <td style={cell.align ? { "text-align": cell.align } : undefined}>
                          {renderInlineTokens(cell.tokens ?? [], props.highlightQuery)}
                        </td>
                      )}
                    </For>
                  </tr>
                )}
              </For>
            </tbody>
          </table>
        </div>
      </Match>
      <Match when={kind() === "list"}>
        {(() => {
          const listTok = () => stableToken() as Tokens.List;
          const opts = () => ({
            isDark: props.isDark,
            copyLabel: props.copyLabel,
            copiedLabel: props.copiedLabel,
            viewDiagramLabel: props.viewDiagramLabel,
            viewCodeLabel: props.viewCodeLabel,
            highlightQuery: props.highlightQuery,
          });
          return listTok().ordered ? (
            <ol
              class="md-list m-0 flex flex-col gap-[5px] pl-[18px]"
              start={typeof listTok().start === "number" ? (listTok().start as number) : undefined}
            >
              <Index each={listTok().items}>
                {(it) => <li>{renderListItemContent(it(), opts())}</li>}
              </Index>
            </ol>
          ) : (
            <ul class="md-list m-0 flex flex-col gap-[5px] pl-[18px]">
              <Index each={listTok().items}>
                {(it) => <li>{renderListItemContent(it(), opts())}</li>}
              </Index>
            </ul>
          );
        })()}
      </Match>
      <Match when={kind() === "blockquote"}>
        <blockquote class="m-0 rounded-r-[7px] border-l-[3px] border-ui-primary bg-ui-surface-low px-[11px] py-[5px] text-ui-muted">
          {renderBlockList((stableToken() as Tokens.Blockquote).tokens ?? [], {
            isDark: props.isDark,
            copyLabel: props.copyLabel,
            copiedLabel: props.copiedLabel,
            viewDiagramLabel: props.viewDiagramLabel,
            viewCodeLabel: props.viewCodeLabel,
            highlightQuery: props.highlightQuery,
          })}
        </blockquote>
      </Match>
      <Match when={kind() === "hr"}>
        <hr class="my-1 border-0 border-t border-ui-border" />
      </Match>
      <Match when={kind() === "paragraph"}>
        <p class="m-0 whitespace-pre-wrap">
          {renderInlineTokens(
            (stableToken() as Tokens.Paragraph).tokens ?? [],
            props.highlightQuery,
          )}
        </p>
      </Match>
    </Switch>
  );
}

export function MarkdownView(props: {
  text: string;
  isDark?: boolean;
  copyLabel: string;
  copiedLabel: string;
  viewDiagramLabel?: string;
  viewCodeLabel?: string;
  highlightQuery?: string;
}) {
  const tokens = createMemo(() =>
    marked
      .lexer(props.text, { gfm: true, breaks: false })
      .filter((t) => t.type !== "space"),
  );

  return (
    <div class="flex flex-col gap-[9px] break-words">
      <Index each={tokens()}>
        {(token) => (
          <MarkdownBlockItem
            token={token}
            isDark={props.isDark}
            copyLabel={props.copyLabel}
            copiedLabel={props.copiedLabel}
            viewDiagramLabel={props.viewDiagramLabel}
            viewCodeLabel={props.viewCodeLabel}
            highlightQuery={props.highlightQuery}
          />
        )}
      </Index>
    </div>
  );
}
