import { createMemo, createUniqueId } from "solid-js";

export interface FileTypeIconProps {
  name: string;
  isDir: boolean;
  isAppPkg?: boolean;
  size?: number;
}

type FileCategory =
  | "app"
  | "folder"
  | "image"
  | "video"
  | "audio"
  | "markdown"
  | "code"
  | "archive"
  | "crdt"
  | "doc";

const IMAGE_EXTS = new Set([".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".avif", ".ico", ".bmp"]);
const VIDEO_EXTS = new Set([".mp4", ".mov", ".webm", ".mkv", ".avi", ".m4v"]);
const AUDIO_EXTS = new Set([".mp3", ".wav", ".flac", ".ogg", ".m4a", ".aac"]);
const MD_EXTS = new Set([".md", ".markdown", ".txt", ".rtf", ".pdf", ".doc", ".docx", ".log"]);
const CODE_EXTS = new Set([
  ".ts", ".tsx", ".js", ".mjs", ".cjs", ".jsx", ".rs", ".dart", ".py", ".go",
  ".c", ".h", ".cpp", ".hpp", ".java", ".kt", ".swift", ".rb", ".php", ".lua",
  ".html", ".htm", ".css", ".scss", ".json", ".toml", ".yaml", ".yml", ".xml",
  ".sh", ".bash", ".zsh", ".sql", ".ini", ".cfg", ".conf", ".env",
]);
const ARCHIVE_EXTS = new Set([".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".xz"]);

function extOf(name: string): string {
  const lower = name.trim().toLowerCase();
  if (lower === "dockerfile" || lower === "makefile") return `.${lower}`;
  const idx = lower.lastIndexOf(".");
  return idx === -1 ? "" : lower.slice(idx);
}

function classify(name: string, isDir: boolean, isAppPkg?: boolean): FileCategory {
  if (isAppPkg) return "app";
  if (isDir) return "folder";
  const ext = extOf(name);
  if (ext === ".noocrdt") return "crdt";
  if (IMAGE_EXTS.has(ext)) return "image";
  if (VIDEO_EXTS.has(ext)) return "video";
  if (AUDIO_EXTS.has(ext)) return "audio";
  if (CODE_EXTS.has(ext)) return "code";
  if (ARCHIVE_EXTS.has(ext)) return "archive";
  if (MD_EXTS.has(ext)) return "markdown";
  return "doc";
}

const GRADIENTS: Record<FileCategory, readonly [string, string]> = {
  folder: ["#60A5FA", "#2563EB"],
  app: ["#A78BFA", "#6D28D9"],
  image: ["#FB7185", "#E11D48"],
  video: ["#C084FC", "#7E22CE"],
  audio: ["#FB923C", "#EA580C"],
  markdown: ["#38BDF8", "#0284C7"],
  code: ["#34D399", "#059669"],
  archive: ["#FBBF24", "#D97706"],
  crdt: ["#818CF8", "#4338CA"],
  doc: ["#94A3B8", "#475569"],
};

export function FileTypeIcon(props: FileTypeIconProps) {
  const uid = createUniqueId();
  const size = () => props.size ?? 32;
  const cat = createMemo(() => classify(props.name, props.isDir, props.isAppPkg));
  const colors = createMemo(() => GRADIENTS[cat()]);
  const gradId = `ns-ft-${uid}`;

  return (
    <span
      class="ns-file-icon"
      aria-hidden="true"
      style={{
        width: `${size()}px`,
        height: `${size()}px`,
        display: "inline-flex",
        "align-items": "center",
        "justify-content": "center",
        "flex-shrink": "0",
      }}
    >
      <svg width={size()} height={size()} viewBox="0 0 36 36" fill="none">
        <defs>
          <linearGradient id={gradId} x1="4" y1="2" x2="32" y2="34" gradientUnits="userSpaceOnUse">
            <stop offset="0%" stop-color={colors()[0]} />
            <stop offset="100%" stop-color={colors()[1]} />
          </linearGradient>
        </defs>
        {cat() === "folder" ? (
          <>
            <path
              d="M4 9.5C4 7.567 5.567 6 7.5 6H13.4C14.32 6 15.2 6.38 15.83 7.05L17.4 8.7H28.5C30.433 8.7 32 10.267 32 12.2V26.5C32 28.433 30.433 30 28.5 30H7.5C5.567 30 4 28.433 4 26.5V9.5Z"
              fill={colors()[1]}
              fill-opacity="0.72"
            />
            <rect x="4" y="10.5" width="28" height="19.5" rx="4.2" fill={`url(#${gradId})`} />
            <path d="M5.5 11.5H30.5" stroke="#ffffff" stroke-opacity="0.38" stroke-width="1.2" stroke-linecap="round" />
          </>
        ) : (
          <>
            <rect x="3" y="3" width="30" height="30" rx="9" fill={`url(#${gradId})`} />
            <rect
              x="3.5"
              y="3.5"
              width="29"
              height="29"
              rx="8.5"
              stroke="#ffffff"
              stroke-opacity="0.26"
            />
            {cat() === "app" && (
              <g fill="#ffffff" fill-opacity="0.95">
                <rect x="10.5" y="10.5" width="6.2" height="6.2" rx="1.8" />
                <rect x="19.3" y="10.5" width="6.2" height="6.2" rx="1.8" fill-opacity="0.72" />
                <rect x="10.5" y="19.3" width="6.2" height="6.2" rx="1.8" fill-opacity="0.72" />
                <rect x="19.3" y="19.3" width="6.2" height="6.2" rx="1.8" />
              </g>
            )}
            {cat() === "image" && (
              <g>
                <circle cx="13" cy="13" r="2.2" fill="#ffffff" fill-opacity="0.95" />
                <path
                  d="M9.5 24.5L15 18.2L19 22L22 19L26.5 24.5H9.5Z"
                  fill="#ffffff"
                  fill-opacity="0.92"
                />
              </g>
            )}
            {cat() === "video" && (
              <path
                d="M14.2 12.2C14.2 11.35 15.14 10.84 15.86 11.3L24.2 16.6C24.85 17.02 24.85 17.98 24.2 18.4L15.86 23.7C15.14 24.16 14.2 23.65 14.2 22.8V12.2Z"
                fill="#ffffff"
              />
            )}
            {cat() === "audio" && (
              <path
                d="M15.5 21.8V12.5L23.5 11V19.8M15.5 21.8C15.5 23.18 14.38 24.3 13 24.3C11.62 24.3 10.5 23.18 10.5 21.8C10.5 20.42 11.62 19.3 13 19.3C14.38 19.3 15.5 20.42 15.5 21.8ZM23.5 19.8C23.5 21.18 22.38 22.3 21 22.3C19.62 22.3 18.5 21.18 18.5 19.8C18.5 18.42 19.62 17.3 21 17.3C22.38 17.3 23.5 18.42 23.5 19.8Z"
                stroke="#ffffff"
                stroke-width="2"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            )}
            {cat() === "code" && (
              <path
                d="M14 13.5L9.5 18L14 22.5M22 13.5L26.5 18L22 22.5M19.5 11.8L16.5 24.2"
                stroke="#ffffff"
                stroke-width="2.1"
                stroke-linecap="round"
                stroke-linejoin="round"
              />
            )}
            {cat() === "archive" && (
              <path
                d="M18 9.5V26.5M15.5 12H18M18 15H20.5M15.5 18H18M18 21H20.5M14.5 24.5H21.5"
                stroke="#ffffff"
                stroke-width="2.1"
                stroke-linecap="round"
              />
            )}
            {cat() === "crdt" && (
              <g stroke="#ffffff" stroke-width="2" stroke-linecap="round">
                <circle cx="12.5" cy="13" r="2.1" fill="#ffffff" />
                <circle cx="23.5" cy="13" r="2.1" fill="#ffffff" />
                <circle cx="18" cy="23.5" r="2.1" fill="#ffffff" />
                <path d="M14.3 14.3L16.8 21.6M21.7 14.3L19.2 21.6M14.6 13H21.4" />
              </g>
            )}
            {(cat() === "markdown" || cat() === "doc") && (
              <path
                d="M12 13H24M12 18H24M12 23H19"
                stroke="#ffffff"
                stroke-width="2.2"
                stroke-linecap="round"
              />
            )}
          </>
        )}
      </svg>
    </span>
  );
}
