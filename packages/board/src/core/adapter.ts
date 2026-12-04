import type {
  BoardCrdtDeltaInput,
  BoardCrdtState,
  BoardPresencePacket,
} from "./model.ts";

export interface BoardRemotePresenceEvent {
  authorId: string;
  packet: BoardPresencePacket;
}

/**
 * Backend-agnostic synchronization port for collaborative whiteboards.
 *
 * Implementations bridge any underlying persistence/transport layer
 * (Space Kernel CRDT Bundles, single-file Markdown blocks, IndexedDB, in-memory hubs,
 * WebRTC, etc.) without coupling canvas rendering or UI shells to a specific backend.
 */
export interface BoardSyncAdapter {
  readonly canWrite: boolean;
  readonly selfAuthorId: string;
  getState(): BoardCrdtState;
  nextHlc?(): number;
  subscribeState(fn: (state: BoardCrdtState) => void): () => void;
  subscribePresence(fn: (event: BoardRemotePresenceEvent) => void): () => void;
  subscribeError?(fn: (error: Error | null) => void): () => void;
  applyDelta(delta: BoardCrdtDeltaInput): Promise<void>;
  publishPresence(packet: BoardPresencePacket): void;
  refresh(): Promise<void>;
  dispose(): void;
}

export type BoardExportPngHandler = (
  bytes: Uint8Array,
  suggestedFileName: string,
) => Promise<void> | void;

export interface BoardLabels {
  defaultTitle: string;
  open: string;
  emptyHint: string;
  objectsCount: (n: number) => string;
  collaboratorsCount: (n: number) => string;
  readOnly: string;
  toolSelect: string;
  toolPan: string;
  toolPen: string;
  toolMarker: string;
  toolHighlighter: string;
  toolCalligraphy: string;
  toolEraser: string;
  toolText: string;
  toolSticker: string;
  undo: string;
  redo: string;
  fitView: string;
  zoomIn: string;
  zoomOut: string;
  exportPng: string;
  close: string;
  textPlaceholder: string;
  deleteSelected: string;
  sizeLabel: string;
  colorLabel: string;
  backgroundLabel: string;
  bgDot: string;
  bgGrid: string;
  bgPlain: string;
  saveError?: string;
}

export const DEFAULT_BOARD_LABELS: BoardLabels = {
  defaultTitle: "Shared Board",
  open: "Open board",
  emptyHint: "Tap to draw together",
  objectsCount: (n) => (n === 1 ? "1 item" : `${n} items`),
  collaboratorsCount: (n) => (n === 1 ? "1 live" : `${n} live`),
  readOnly: "Read-only",
  toolSelect: "Select & move",
  toolPan: "Pan canvas",
  toolPen: "Pen",
  toolMarker: "Marker",
  toolHighlighter: "Highlighter",
  toolCalligraphy: "Calligraphy",
  toolEraser: "Eraser",
  toolText: "Text",
  toolSticker: "Stickers",
  undo: "Undo",
  redo: "Redo",
  fitView: "Fit to content",
  zoomIn: "Zoom in",
  zoomOut: "Zoom out",
  exportPng: "Export PNG",
  close: "Close board",
  textPlaceholder: "Type text… (Enter to place)",
  deleteSelected: "Delete selected",
  sizeLabel: "Brush size",
  colorLabel: "Color",
  backgroundLabel: "Canvas pattern",
  bgDot: "Dots",
  bgGrid: "Grid",
  bgPlain: "Plain",
  saveError: "Changes could not be saved.",
};
