/**
 * High-performance synchronous code syntax highlighter for `sys.agent`.
 *
 * - Syntax highlighting: Shiki v4 (`@shikijs/core` + `@shikijs/engine-javascript`)
 *   with VS Code TextMate grammars, pure JS RegExp engine (zero WASM, zero async
 *   streaming flicker), dual Light/Dark themes (`github-light` + `github-dark`),
 *   and structured token arrays (zero `innerHTML`).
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
