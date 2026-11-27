/**
 * High-performance synchronous code syntax highlighter & Mermaid diagram renderer
 * for `com.noosalt.agent`.
 *
 * - Syntax highlighting: Shiki v4 (`@shikijs/core` + `@shikijs/engine-javascript`)
 *   with VS Code TextMate grammars, pure JS RegExp engine (zero WASM, zero async
 *   streaming flicker), dual Light/Dark themes (`github-light` + `github-dark`),
 *   and structured token arrays (zero `innerHTML`).
 * - Mermaid diagrams: `beautiful-mermaid` synchronous pure-SVG renderer with
 *   zero DOM dependencies, sanitized into `data:image/svg+xml` (100% compliant
 *   with strict `img-src data: blob:` CSP).
 */
import { createHighlighterCoreSync } from "@shikijs/core";
import { createJavaScriptRegexEngine } from "@shikijs/engine-javascript";
import githubDark from "@shikijs/themes/github-dark";
import githubLight from "@shikijs/themes/github-light";
import langBash from "@shikijs/langs/bash";
import langCss from "@shikijs/langs/css";
import langDart from "@shikijs/langs/dart";
import langDiff from "@shikijs/langs/diff";
import langGo from "@shikijs/langs/go";
import langHtml from "@shikijs/langs/html";
import langJavaScript from "@shikijs/langs/javascript";
import langJson from "@shikijs/langs/json";
import langJsx from "@shikijs/langs/jsx";
import langMarkdown from "@shikijs/langs/markdown";
import langPython from "@shikijs/langs/python";
import langRust from "@shikijs/langs/rust";
import langSql from "@shikijs/langs/sql";
import langTsx from "@shikijs/langs/tsx";
import langTypeScript from "@shikijs/langs/typescript";
import langYaml from "@shikijs/langs/yaml";
import { renderMermaidSVG } from "beautiful-mermaid";

export interface HighlightToken {
  content: string;
  lightColor?: string;
  darkColor?: string;
  italic?: boolean;
  bold?: boolean;
}

const LANG_ALIASES: Record<string, string> = {
  ts: "typescript",
  typescript: "typescript",
  tsx: "tsx",
  js: "javascript",
  mjs: "javascript",
  cjs: "javascript",
  javascript: "javascript",
  jsx: "jsx",
  json: "json",
  jsonc: "json",
  jsonl: "json",
  sh: "bash",
  bash: "bash",
  shell: "bash",
  zsh: "bash",
  md: "markdown",
  markdown: "markdown",
  py: "python",
  python: "python",
  rs: "rust",
  rust: "rust",
  css: "css",
  scss: "css",
  html: "html",
  xml: "html",
  svg: "html",
  yml: "yaml",
  yaml: "yaml",
  sql: "sql",
  diff: "diff",
  patch: "diff",
  dart: "dart",
  go: "go",
  golang: "go",
};

const highlighter = createHighlighterCoreSync({
  themes: [githubLight, githubDark],
  langs: [
    langTypeScript,
    langTsx,
    langJavaScript,
    langJsx,
    langJson,
    langBash,
    langMarkdown,
    langPython,
    langRust,
    langCss,
    langHtml,
    langYaml,
    langSql,
    langDiff,
    langDart,
    langGo,
  ],
  engine: createJavaScriptRegexEngine({ forgiving: true }),
});

export function normalizeHighlightLang(rawLang: string): string | null {
  const clean = rawLang.trim().toLowerCase();
  if (!clean) return null;
  return LANG_ALIASES[clean] ?? null;
}

/**
 * Synchronously tokenizes a code block into per-line dual-theme token arrays.
 * Returns `null` for unsupported/plain languages so callers render plain text
 * with zero overhead.
 */
export function highlightCodeToLines(
  code: string,
  rawLang: string,
): HighlightToken[][] | null {
  const lang = normalizeHighlightLang(rawLang);
  if (!lang || !code) return null;
  try {
    const rawLines = highlighter.codeToTokensWithThemes(code, {
      lang,
      themes: {
        light: "github-light",
        dark: "github-dark",
      },
    });
    return rawLines.map((line) =>
      line.map((tok) => {
        const light = tok.variants.light;
        const dark = tok.variants.dark;
        const fs = light?.fontStyle ?? dark?.fontStyle ?? 0;
        return {
          content: tok.content,
          lightColor: light?.color,
          darkColor: dark?.color,
          italic: (fs & 1) !== 0,
          bold: (fs & 2) !== 0,
        };
      }),
    );
  } catch {
    return null;
  }
}

export function isMermaidLang(rawLang: string): boolean {
  const clean = rawLang.trim().toLowerCase();
  return clean === "mermaid" || clean === "mmd";
}

function encodeMermaidSvgToDataUrl(rawSvg: string): string | null {
  const trimmed = rawSvg.trim();
  if (!trimmed || !/^<svg[\s>]/i.test(trimmed)) return null;
  if (
    /<(?:script|foreignObject|iframe|object|embed)\b/i.test(trimmed) ||
    /\bon[a-z]+\s*=/i.test(trimmed) ||
    /javascript\s*:/i.test(trimmed)
  ) {
    return null;
  }
  const withXmlns = /\bxmlns=/.test(trimmed)
    ? trimmed
    : trimmed.replace(/^<svg\b/i, '<svg xmlns="http://www.w3.org/2000/svg"');
  return `data:image/svg+xml;charset=utf-8,${encodeURIComponent(withXmlns)}`;
}

/**
 * Synchronously renders a Mermaid diagram to a CSP-safe `data:image/svg+xml` URI
 * themed for Noosalt Light or Dark mode. Returns `null` if the diagram syntax is
 * incomplete (e.g., mid-stream) or unsupported.
 */
export function renderMermaidToDataUrl(
  source: string,
  isDark: boolean,
): string | null {
  const clean = source.trim();
  if (!clean) return null;
  try {
    const svg = renderMermaidSVG(
      clean,
      isDark
        ? {
            bg: "#0d0e14",
            fg: "#e5e7f0",
            surface: "#1b1d28",
            border: "#34394d",
            line: "#7c85a6",
            muted: "#9aa2bd",
            accent: "#818cf8",
            transparent: true,
            padding: 20,
          }
        : {
            bg: "#f3f4f8",
            fg: "#181a24",
            surface: "#ffffff",
            border: "#cfd5e6",
            line: "#64748b",
            muted: "#64748b",
            accent: "#3145d2",
            transparent: true,
            padding: 20,
          },
    );
    return encodeMermaidSvgToDataUrl(svg);
  } catch {
    return null;
  }
}
