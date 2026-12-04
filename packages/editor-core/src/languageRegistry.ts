export type LanguageId =
  | "plain"
  | "json"
  | "javascript"
  | "typescript"
  | "jsx"
  | "tsx"
  | "rust"
  | "python"
  | "html"
  | "css"
  | "scss"
  | "xml"
  | "yaml"
  | "toml"
  | "sql"
  | "markdown"
  | "shell"
  | "ini"
  | "dockerfile"
  | "go"
  | "c"
  | "cpp"
  | "java"
  | "kotlin"
  | "dart"
  | "swift"
  | "ruby"
  | "lua";

export interface LanguageOption {
  id: LanguageId;
  label: string;
}

export const LANGUAGE_OPTIONS: ReadonlyArray<LanguageOption> = [
  { id: "plain", label: "Plain Text" },
  { id: "markdown", label: "Markdown" },
  { id: "json", label: "JSON" },
  { id: "yaml", label: "YAML" },
  { id: "toml", label: "TOML" },
  { id: "ini", label: "INI / Config" },
  { id: "typescript", label: "TypeScript" },
  { id: "tsx", label: "TSX" },
  { id: "javascript", label: "JavaScript" },
  { id: "jsx", label: "JSX" },
  { id: "rust", label: "Rust" },
  { id: "python", label: "Python" },
  { id: "go", label: "Go" },
  { id: "dart", label: "Dart" },
  { id: "c", label: "C" },
  { id: "cpp", label: "C++" },
  { id: "java", label: "Java" },
  { id: "kotlin", label: "Kotlin" },
  { id: "swift", label: "Swift" },
  { id: "ruby", label: "Ruby" },
  { id: "lua", label: "Lua" },
  { id: "shell", label: "Shell" },
  { id: "sql", label: "SQL" },
  { id: "html", label: "HTML" },
  { id: "css", label: "CSS" },
  { id: "scss", label: "SCSS" },
  { id: "xml", label: "XML / SVG" },
  { id: "dockerfile", label: "Dockerfile" },
];

const EXT_TO_LANG: Record<string, LanguageId> = {
  ".txt": "plain",
  ".log": "plain",
  ".csv": "plain",
  ".tsv": "plain",
  ".md": "markdown",
  ".markdown": "markdown",
  ".mdown": "markdown",
  ".mkd": "markdown",
  ".json": "json",
  ".jsonc": "json",
  ".yaml": "yaml",
  ".yml": "yaml",
  ".toml": "toml",
  ".ini": "ini",
  ".cfg": "ini",
  ".conf": "ini",
  ".env": "ini",
  ".properties": "ini",
  ".gitignore": "ini",
  ".js": "javascript",
  ".mjs": "javascript",
  ".cjs": "javascript",
  ".jsx": "jsx",
  ".ts": "typescript",
  ".mts": "typescript",
  ".cts": "typescript",
  ".tsx": "tsx",
  ".rs": "rust",
  ".py": "python",
  ".go": "go",
  ".dart": "dart",
  ".c": "c",
  ".h": "c",
  ".cpp": "cpp",
  ".cc": "cpp",
  ".cxx": "cpp",
  ".hpp": "cpp",
  ".hh": "cpp",
  ".java": "java",
  ".kt": "kotlin",
  ".kts": "kotlin",
  ".swift": "swift",
  ".rb": "ruby",
  ".lua": "lua",
  ".sh": "shell",
  ".bash": "shell",
  ".zsh": "shell",
  ".sql": "sql",
  ".html": "html",
  ".htm": "html",
  ".css": "css",
  ".scss": "scss",
  ".xml": "xml",
  ".svg": "xml",
  ".dockerfile": "dockerfile",
};

export const LANGUAGE_ALIASES: Readonly<Record<LanguageId, readonly string[]>> = {
  plain: ["text", "txt", "plain"],
  markdown: ["md", "markdown"],
  json: ["json", "jsonc"],
  yaml: ["yaml", "yml"],
  toml: ["toml"],
  ini: ["ini", "conf", "env", "properties"],
  javascript: ["js", "javascript", "mjs", "cjs"],
  jsx: ["jsx"],
  typescript: ["ts", "typescript", "mts", "cts"],
  tsx: ["tsx"],
  rust: ["rs", "rust"],
  python: ["py", "python"],
  go: ["go", "golang"],
  dart: ["dart"],
  c: ["c", "h"],
  cpp: ["cpp", "c++", "cxx", "hpp"],
  java: ["java"],
  kotlin: ["kt", "kotlin"],
  swift: ["swift"],
  ruby: ["rb", "ruby"],
  lua: ["lua"],
  shell: ["sh", "bash", "zsh", "shell"],
  sql: ["sql"],
  html: ["html", "htm"],
  css: ["css"],
  scss: ["scss"],
  xml: ["xml", "svg"],
  dockerfile: ["dockerfile", "docker"],
};

const ALIAS_TO_LANG: Record<string, LanguageId> = (() => {
  const map: Record<string, LanguageId> = {};
  for (const [langId, aliases] of Object.entries(LANGUAGE_ALIASES) as Array<
    [LanguageId, readonly string[]]
  >) {
    for (const alias of aliases) {
      map[alias] = langId;
    }
  }
  return map;
})();

export function getLanguageAliases(id: LanguageId): readonly string[] {
  return LANGUAGE_ALIASES[id];
}

const BASENAME_TO_LANG: Record<string, LanguageId> = {
  dockerfile: "dockerfile",
  ".gitignore": "ini",
  ".env": "ini",
  ".editorconfig": "ini",
  ".bashrc": "shell",
  ".zshrc": "shell",
  ".profile": "shell",
};

const MIME_TO_LANG: Record<string, LanguageId> = {
  "application/json": "json",
  "text/markdown": "markdown",
  "text/x-markdown": "markdown",
  "text/javascript": "javascript",
  "application/javascript": "javascript",
  "text/typescript": "typescript",
  "text/html": "html",
  "text/css": "css",
  "application/xml": "xml",
  "text/xml": "xml",
  "image/svg+xml": "xml",
  "application/yaml": "yaml",
  "text/yaml": "yaml",
  "application/toml": "toml",
  "text/x-rust": "rust",
  "text/x-python": "python",
  "text/x-shellscript": "shell",
  "application/sql": "sql",
};

export function detectLanguageId(
  fileName: string | null | undefined,
  mime?: string | null,
): LanguageId {
  const raw = (fileName || "").trim();
  if (raw) {
    const slashIdx = Math.max(raw.lastIndexOf("/"), raw.lastIndexOf("\\"));
    const base = (slashIdx === -1 ? raw : raw.slice(slashIdx + 1)).toLowerCase();
    const byName = BASENAME_TO_LANG[base];
    if (byName) return byName;
    if (base.startsWith(".env.")) return "ini";
    if (base.startsWith("dockerfile.")) return "dockerfile";
    const dotIdx = base.lastIndexOf(".");
    if (dotIdx > 0) {
      const ext = base.slice(dotIdx);
      const byExt = EXT_TO_LANG[ext];
      if (byExt) return byExt;
    }
  }

  const normalizedMime = (mime || "").split(";")[0]?.trim().toLowerCase() || "";
  if (normalizedMime) {
    const byMime = MIME_TO_LANG[normalizedMime];
    if (byMime) return byMime;
  }

  return "plain";
}

export function resolveLanguageAlias(info: string): LanguageId | null {
  const token = info.trim().split(/\s+/)[0]?.toLowerCase() || "";
  return ALIAS_TO_LANG[token] ?? null;
}

export function getLanguageLabel(id: LanguageId): string {
  return LANGUAGE_OPTIONS.find((opt) => opt.id === id)?.label ?? "Plain Text";
}
