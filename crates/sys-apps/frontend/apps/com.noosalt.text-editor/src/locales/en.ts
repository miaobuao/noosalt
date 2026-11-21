export const textEditorEn = {
  untitled: "Untitled",
  content: "Content",
  history: "History",
  save: "Save",
  saveAs: "Save As…",
  reload: "Reload",
  retry: "Retry",
  unsaved: "Unsaved",
  startWriting: "Start writing…",
  noHistory: "No history yet",
  latest: "Latest",
  you: "You",
  merged: (n: number) => `Merged (${n})`,
  binaryLabel: (sz: number) => `Binary (${sz} B)`,
  bytesExact: (sz: number) => `${sz} B`,
  remoteUpdated: "A newer synced version is available.",
  remoteConflict:
    "File changed externally before saving. Reload to inspect or copy your changes first.",
  remoteRemoved:
    "This file was removed remotely. Your unsaved edits are preserved.",
  syncingBlocks: "Encrypted file blocks are still syncing…",
};

export type TextEditorDict = typeof textEditorEn;
