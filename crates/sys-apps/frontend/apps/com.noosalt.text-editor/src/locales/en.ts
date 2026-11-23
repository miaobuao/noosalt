export const textEditorEn = {
  untitled: "Untitled",
  content: "Editor",
  history: "History",
  save: "Save",
  saveAs: "Save As…",
  saveCopy: "Save Copy…",
  saving: "Saving…",
  reload: "Reload",
  retry: "Retry",
  unsaved: "Unsaved changes",
  readOnly: "Read-only",
  startWriting: "Start typing…",
  noHistory: "No version history yet",
  latest: "Latest",
  you: "You",
  merged: (n: number) => `Merged (${n})`,
  binaryLabel: (sz: string) => `Binary file (${sz})`,
  binaryHint: "Plain text editor cannot edit binary content directly.",
  tooLargeTitle: "File is too large for inline editing",
  tooLargeHint: (sz: string, max: string) =>
    `Size ${sz} exceeds the ${max} plain-text editor limit.`,
  bytesExact: (sz: number) => `${sz} B`,
  remoteUpdated: "A newer synced version is available.",
  remoteConflict:
    "File changed externally before saving. Reload or save your edits as a copy.",
  remoteRemoved:
    "This file was removed remotely. Your unsaved edits are preserved.",
  syncingBlocks: "Encrypted file blocks are still syncing…",
  loadingFile: "Loading file…",

  // Toolbar & actions
  findTitle: "Find & Replace (⌘F / Ctrl+F)",
  wrapOnTitle: "Word Wrap: On (Alt+Z)",
  wrapOffTitle: "Word Wrap: Off (Alt+Z)",
  prefsTitle: "Editor Settings",
  undoTitle: "Undo",
  redoTitle: "Redo",

  // Find & Replace
  findPlaceholder: "Find…",
  replacePlaceholder: "Replace…",
  toggleReplace: "Toggle Replace",
  matchCase: "Match Case",
  wholeWord: "Whole Word",
  useRegex: "Regular Expression",
  prevMatch: "Previous Match (Shift+Enter)",
  nextMatch: "Next Match (Enter)",
  replaceOne: "Replace",
  replaceAll: "Replace All",
  closeFind: "Close (Esc)",
  matchCount: (active: number, total: number) => `${active} / ${total}`,
  noMatches: "No matches",
  invalidRegex: "Invalid regex",

  // Go to line
  gotoTitle: "Go to Line (⌘G / Ctrl+G)",
  gotoPlaceholder: (max: number) => `Line or line:col (1–${max})`,
  gotoAction: "Go",

  // Status bar
  cursorPos: (line: number, col: number) => `Ln ${line}, Col ${col}`,
  selectionChars: (n: number) => `${n} selected`,
  selectionCursors: (n: number) => `${n} cursors`,
  lineCount: (n: number) => (n === 1 ? "1 line" : `${n} lines`),
  spacesIndent: (n: number) => `Spaces: ${n}`,
  tabsIndent: (n: number) => `Tabs: ${n}`,
  languageLabel: "Syntax language",
  indentLabel: "Indentation",
  eolLabel: "Line ending",
  largeFileMode: "Fast mode",
  largeFileTooltip:
    "Large file (>1 MB): syntax highlighting and bracket matching paused for smooth editing.",
  utf8Bom: "UTF-8 BOM",
  utf8: "UTF-8",
  wrapShort: "Wrap",

  // Preferences popover
  prefsWordWrap: "Word Wrap",
  prefsLineNumbers: "Line Numbers",
  prefsActiveLine: "Highlight Active Line",
  prefsFontSize: "Font Size",
  prefsIndentStyle: "Indent Style",
  prefsSpaces: "Spaces",
  prefsTabs: "Tabs",
  prefsTabWidth: "Indent Width",
  prefsDecreaseFont: "Decrease font size",
  prefsIncreaseFont: "Increase font size",
  copyHash: "Copy version hash",
  copiedHash: "Copied",
};

export type TextEditorDict = typeof textEditorEn;
