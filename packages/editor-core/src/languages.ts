import {
  LanguageDescription,
  LanguageSupport,
  StreamLanguage,
} from "@codemirror/language";
import type { Extension } from "@codemirror/state";
import {
  LANGUAGE_OPTIONS,
  type LanguageId,
} from "./languageRegistry";

const languageCache = new Map<LanguageId, Promise<LanguageSupport | null>>();

async function resolveLanguageSupport(
  id: LanguageId,
): Promise<LanguageSupport | null> {
  switch (id) {
    case "plain":
      return null;
    case "json": {
      const { json } = await import("@codemirror/lang-json");
      return json();
    }
    case "javascript": {
      const { javascript } = await import("@codemirror/lang-javascript");
      return javascript();
    }
    case "jsx": {
      const { javascript } = await import("@codemirror/lang-javascript");
      return javascript({ jsx: true });
    }
    case "typescript": {
      const { javascript } = await import("@codemirror/lang-javascript");
      return javascript({ typescript: true });
    }
    case "tsx": {
      const { javascript } = await import("@codemirror/lang-javascript");
      return javascript({ jsx: true, typescript: true });
    }
    case "rust": {
      const { rust } = await import("@codemirror/lang-rust");
      return rust();
    }
    case "python": {
      const { python } = await import("@codemirror/lang-python");
      return python();
    }
    case "html": {
      const { html } = await import("@codemirror/lang-html");
      return html();
    }
    case "css":
    case "scss": {
      const { css } = await import("@codemirror/lang-css");
      return css();
    }
    case "xml": {
      const { xml } = await import("@codemirror/lang-xml");
      return xml();
    }
    case "yaml": {
      const { yaml } = await import("@codemirror/lang-yaml");
      return yaml();
    }
    case "sql": {
      const { sql } = await import("@codemirror/lang-sql");
      return sql();
    }
    case "markdown": {
      const { markdown } = await import("@codemirror/lang-markdown");
      return markdown();
    }
    case "shell": {
      const { shell } = await import("@codemirror/legacy-modes/mode/shell");
      return new LanguageSupport(StreamLanguage.define(shell));
    }
    case "toml": {
      const { toml } = await import("@codemirror/legacy-modes/mode/toml");
      return new LanguageSupport(StreamLanguage.define(toml));
    }
    case "ini": {
      const { properties } = await import(
        "@codemirror/legacy-modes/mode/properties"
      );
      return new LanguageSupport(StreamLanguage.define(properties));
    }
    case "dockerfile": {
      const { dockerFile } = await import(
        "@codemirror/legacy-modes/mode/dockerfile"
      );
      return new LanguageSupport(StreamLanguage.define(dockerFile));
    }
    case "go": {
      const { go } = await import("@codemirror/legacy-modes/mode/go");
      return new LanguageSupport(StreamLanguage.define(go));
    }
    case "ruby": {
      const { ruby } = await import("@codemirror/legacy-modes/mode/ruby");
      return new LanguageSupport(StreamLanguage.define(ruby));
    }
    case "lua": {
      const { lua } = await import("@codemirror/legacy-modes/mode/lua");
      return new LanguageSupport(StreamLanguage.define(lua));
    }
    case "swift": {
      const { swift } = await import("@codemirror/legacy-modes/mode/swift");
      return new LanguageSupport(StreamLanguage.define(swift));
    }
    case "c": {
      const { c } = await import("@codemirror/legacy-modes/mode/clike");
      return new LanguageSupport(StreamLanguage.define(c));
    }
    case "cpp": {
      const { cpp } = await import("@codemirror/legacy-modes/mode/clike");
      return new LanguageSupport(StreamLanguage.define(cpp));
    }
    case "java": {
      const { java } = await import("@codemirror/legacy-modes/mode/clike");
      return new LanguageSupport(StreamLanguage.define(java));
    }
    case "kotlin": {
      const { kotlin } = await import("@codemirror/legacy-modes/mode/clike");
      return new LanguageSupport(StreamLanguage.define(kotlin));
    }
    case "dart": {
      const { dart } = await import("@codemirror/legacy-modes/mode/clike");
      return new LanguageSupport(StreamLanguage.define(dart));
    }
  }
}

export function loadLanguageSupport(
  id: LanguageId,
): Promise<LanguageSupport | null> {
  if (id === "plain") return Promise.resolve(null);
  const existing = languageCache.get(id);
  if (existing) return existing;
  const loading = resolveLanguageSupport(id).catch(() => null);
  languageCache.set(id, loading);
  return loading;
}

export async function loadLanguageExtension(id: LanguageId): Promise<Extension> {
  const support = await loadLanguageSupport(id);
  return support ?? [];
}

const FENCE_ALIASES: Record<Exclude<LanguageId, "plain">, string[]> = {
  json: ["json", "jsonc"],
  javascript: ["js", "javascript", "mjs", "cjs"],
  jsx: ["jsx"],
  typescript: ["ts", "typescript", "mts"],
  tsx: ["tsx"],
  rust: ["rs", "rust"],
  python: ["py", "python"],
  html: ["html", "htm"],
  css: ["css"],
  scss: ["scss"],
  xml: ["xml", "svg"],
  yaml: ["yaml", "yml"],
  toml: ["toml"],
  sql: ["sql"],
  markdown: ["md", "markdown"],
  shell: ["sh", "bash", "zsh", "shell"],
  ini: ["ini", "conf", "env", "properties"],
  dockerfile: ["dockerfile", "docker"],
  go: ["go", "golang"],
  c: ["c", "h"],
  cpp: ["cpp", "c++", "cxx", "hpp"],
  java: ["java"],
  kotlin: ["kt", "kotlin"],
  dart: ["dart"],
  swift: ["swift"],
  ruby: ["rb", "ruby"],
  lua: ["lua"],
};

let cachedDescriptions: LanguageDescription[] | null = null;

/**
 * Lazy `LanguageDescription[]` for nested fenced code blocks inside Markdown.
 */
export function getMarkdownCodeLanguages(): LanguageDescription[] {
  if (cachedDescriptions) return cachedDescriptions;
  cachedDescriptions = LANGUAGE_OPTIONS.filter(
    (opt): opt is { id: Exclude<LanguageId, "plain">; label: string } =>
      opt.id !== "plain",
  ).map((opt) =>
    LanguageDescription.of({
      name: opt.label,
      alias: FENCE_ALIASES[opt.id],
      load: async () => {
        const support = await loadLanguageSupport(opt.id);
        if (!support) {
          throw new Error(`Language ${opt.id} unavailable`);
        }
        return support;
      },
    }),
  );
  return cachedDescriptions;
}
