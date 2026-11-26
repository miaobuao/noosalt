export type DocumentLoadState =
  | { kind: "ready" }
  | { kind: "loading" }
  | { kind: "syncing" }
  | { kind: "binary"; byteLength: number }
  | { kind: "too-large"; byteLength: number }
  | { kind: "error"; message: string };

export type EditorBanner =
  | { kind: "save-error"; message: string }
  | { kind: "remote-updated" }
  | { kind: "remote-conflict" }
  | { kind: "remote-removed" };

export type EditorOverlay = "none" | "find" | "replace" | "goto" | "prefs";
