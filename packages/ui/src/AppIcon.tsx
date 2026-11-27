import { Show, createMemo } from "solid-js";
import {
  PKG_AGENT,
  PKG_APP_STORE,
  PKG_CHAT,
  PKG_FILES,
  PKG_MARKDOWN,
  PKG_MEDIA_VIEWER,
  PKG_MEMBERS,
  PKG_SETTINGS,
  PKG_TERMINAL,
  PKG_TEXT_EDITOR,
  PKG_WORKBENCH,
} from "@spacekernel/sdk";
import {
  AppWindowIcon,
  FileTextIcon,
  FolderIcon,
  Grid2x2PlusIcon,
  ImageIcon,
  MessageSquareIcon,
  SlidersIcon,
  SparklesIcon,
  SquareTerminalIcon,
  UsersIcon,
} from "./icons";

export interface AppIconProps {
  appId: string;
  iconDataUrl?: string | null;
  accent?: string | null;
  size?: number;
  radius?: number;
  class?: string;
}

const BUILTIN_ACCENTS: Record<string, string> = {
  [PKG_WORKBENCH]: "#2563EB",
  [PKG_FILES]: "#0284C7",
  [PKG_CHAT]: "#0D9488",
  [PKG_MEMBERS]: "#059669",
  [PKG_APP_STORE]: "#A21CAF",
  [PKG_TERMINAL]: "#1B2230",
  [PKG_MARKDOWN]: "#4338CA",
  [PKG_TEXT_EDITOR]: "#EA580C",
  [PKG_MEDIA_VIEWER]: "#E11D48",
  [PKG_AGENT]: "#7C3AED",
  [PKG_SETTINGS]: "#334155",
};

const PALETTES: ReadonlyArray<readonly [string, string]> = [
  ["#60A5FA", "#2563EB"],
  ["#FBBF24", "#EA580C"],
  ["#34D399", "#059669"],
  ["#A78BFA", "#6D28D9"],
  ["#FB7185", "#E11D48"],
  ["#38BDF8", "#0284C7"],
];

function fallbackGradient(appId: string, accent?: string | null): string {
  const effectiveAccent = accent ?? BUILTIN_ACCENTS[appId];
  if (effectiveAccent && /^#[0-9a-fA-F]{6}$/.test(effectiveAccent)) {
    return `linear-gradient(145deg, color-mix(in srgb, ${effectiveAccent} 80%, #ffffff), ${effectiveAccent})`;
  }
  let h = 0;
  for (let i = 0; i < appId.length; i++) {
    h = (h * 31 + appId.charCodeAt(i)) >>> 0;
  }
  const palette = PALETTES[h % PALETTES.length] ?? PALETTES[0] ?? ["#1d4ed8", "#1e3a8a"];
  const [from, to] = palette;
  return `linear-gradient(145deg, ${from}, ${to})`;
}

function BuiltinFallbackGlyph(props: { appId: string; size: number }) {
  const glyphSize = () => Math.round(props.size * 0.54);

  if (props.appId === PKG_FILES) {
    return <FolderIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_CHAT) {
    return <MessageSquareIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_MEMBERS) {
    return <UsersIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_APP_STORE) {
    return <Grid2x2PlusIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_TERMINAL) {
    return <SquareTerminalIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_TEXT_EDITOR) {
    return <FileTextIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_MEDIA_VIEWER) {
    return <ImageIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_WORKBENCH) {
    return <AppWindowIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_AGENT) {
    return <SparklesIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_SETTINGS) {
    return <SlidersIcon size={glyphSize()} color="#ffffff" strokeWidth={2} />;
  }
  if (props.appId === PKG_MARKDOWN) {
    return (
      <svg
        width={glyphSize()}
        height={glyphSize()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="#ffffff"
        stroke-width="2"
        stroke-linecap="round"
        stroke-linejoin="round"
      >
        <rect x="3" y="5" width="18" height="14" rx="2.5" />
        <path d="M6.5 15V9l3 3.5L12.5 9v6" />
        <path d="M16.5 9v6m0 0-2-2m2 2 2-2" />
      </svg>
    );
  }
  return (
    <svg
      width={Math.round(props.size * 0.56)}
      height={Math.round(props.size * 0.56)}
      viewBox="0 0 24 24"
      fill="none"
      stroke="#ffffff"
      stroke-width="2"
      stroke-linecap="round"
      stroke-linejoin="round"
    >
      <rect x="4" y="4" width="6.5" height="6.5" rx="2" fill="rgba(255,255,255,0.28)" />
      <rect x="13.5" y="4" width="6.5" height="6.5" rx="2" />
      <rect x="4" y="13.5" width="6.5" height="6.5" rx="2" />
      <rect x="13.5" y="13.5" width="6.5" height="6.5" rx="2" fill="rgba(255,255,255,0.28)" />
    </svg>
  );
}

export function AppIcon(props: AppIconProps) {
  const size = () => props.size ?? 30;
  const radius = () => props.radius ?? Math.round(size() * 0.28);
  const safeSrc = createMemo(() => {
    const url = props.iconDataUrl;
    if (
      typeof url === "string" &&
      /^data:image\/(?:svg\+xml|png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(url)
    ) {
      return url;
    }
    return null;
  });

  return (
    <span
      class={`ns-app-icon${props.class ? ` ${props.class}` : ""}`}
      aria-hidden="true"
      style={{
        width: `${size()}px`,
        height: `${size()}px`,
        "border-radius": `${radius()}px`,
        background: safeSrc() ? "transparent" : fallbackGradient(props.appId, props.accent),
        "box-shadow": safeSrc() ? "none" : undefined,
      }}
    >
      <Show
        when={safeSrc()}
        fallback={<BuiltinFallbackGlyph appId={props.appId} size={size()} />}
      >
        {(src) => <img src={src()} alt="" draggable={false} />}
      </Show>
    </span>
  );
}
