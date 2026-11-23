import {
  PKG_APP_STORE,
  PKG_FILES,
  PKG_MARKDOWN,
  PKG_MEMBERS,
  PKG_TERMINAL,
  PKG_TEXT_EDITOR,
} from "@noosalt/sdk";

export function ChannelGlyph(props: { appId: string; size?: number }) {
  const s = () => props.size ?? 17;

  if (props.appId === PKG_FILES) {
    return (
      <svg
        width={s()}
        height={s()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.9"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d="M3.5 7.5A2.5 2.5 0 0 1 6 5h3.9a2 2 0 0 1 1.5.68l1.2 1.32a2 2 0 0 0 1.5.68H18a2.5 2.5 0 0 1 2.5 2.5V17A2.5 2.5 0 0 1 18 19.5H6A2.5 2.5 0 0 1 3.5 17z" />
      </svg>
    );
  }

  if (props.appId === PKG_MEMBERS) {
    return (
      <svg
        width={s()}
        height={s()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.9"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d="M16 19.5v-1.2a3.8 3.8 0 0 0-3.8-3.8H7.8A3.8 3.8 0 0 0 4 18.3v1.2" />
        <circle cx="10" cy="8.2" r="3.2" />
        <path d="M20 19.5v-1a3.2 3.2 0 0 0-2.3-3.1" />
        <path d="M15.3 5.2a3.1 3.1 0 0 1 0 6" />
      </svg>
    );
  }

  if (props.appId === PKG_APP_STORE) {
    return (
      <svg
        width={s()}
        height={s()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.9"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <rect x="3.5" y="3.5" width="7" height="7" rx="2" />
        <rect x="13.5" y="3.5" width="7" height="7" rx="2" />
        <rect x="3.5" y="13.5" width="7" height="7" rx="2" />
        <path d="M17 14v6M14 17h6" />
      </svg>
    );
  }

  if (props.appId === PKG_TERMINAL) {
    return (
      <svg
        width={s()}
        height={s()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.9"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <rect x="3" y="4.5" width="18" height="15" rx="3" />
        <polyline points="7.5 10 10.5 12.5 7.5 15" />
        <line x1="12.5" y1="15" x2="16.5" y2="15" />
      </svg>
    );
  }

  if (props.appId === PKG_MARKDOWN) {
    return (
      <svg
        width={s()}
        height={s()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.9"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <rect x="3" y="5" width="18" height="14" rx="2.5" />
        <path d="M6.5 15V9l3 3.5L12.5 9v6" />
        <path d="M16.5 9v6m0 0-2-2m2 2 2-2" />
      </svg>
    );
  }

  if (props.appId === PKG_TEXT_EDITOR) {
    return (
      <svg
        width={s()}
        height={s()}
        viewBox="0 0 24 24"
        fill="none"
        stroke="currentColor"
        stroke-width="1.9"
        stroke-linecap="round"
        stroke-linejoin="round"
        aria-hidden="true"
      >
        <path d="M14.5 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" />
        <polyline points="14 3.5 14 8.5 19 8.5" />
        <line x1="8.5" y1="12.5" x2="15.5" y2="12.5" />
        <line x1="8.5" y1="16" x2="13" y2="16" />
      </svg>
    );
  }

  return (
    <svg
      width={s()}
      height={s()}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.9"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <rect x="4" y="4" width="16" height="16" rx="4" />
      <circle cx="12" cy="12" r="2.5" />
    </svg>
  );
}

export function DocumentGlyph(props: { size?: number }) {
  const s = () => props.size ?? 15;
  return (
    <svg
      width={s()}
      height={s()}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      stroke-width="1.9"
      stroke-linecap="round"
      stroke-linejoin="round"
      aria-hidden="true"
    >
      <path d="M14 3.5H7a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8.5z" />
      <polyline points="14 3.5 14 8.5 19 8.5" />
    </svg>
  );
}
