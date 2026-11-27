import { mediaViewerEn, type MediaViewerDict } from "./en";
import { mediaViewerZh } from "./zh";

export function getMediaViewerDict(locale: string): MediaViewerDict {
  return String(locale || "").toLowerCase().startsWith("zh")
    ? mediaViewerZh
    : mediaViewerEn;
}

export type { MediaViewerDict };
