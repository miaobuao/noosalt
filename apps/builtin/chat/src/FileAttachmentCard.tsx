import { Show, createMemo } from "solid-js";
import { DownloadIcon, EyeIcon, FileTypeIcon, XIcon } from "@spacekernel/ui";
import {
  classifyFileCategory,
  getFileFormatLabel,
  isInlinePreviewableFile,
} from "@spacekernel/media-viewer";
import { formatByteSize } from "./chatModel";

export interface FileAttachmentCardLabels {
  preview: string;
  save: string;
  remove: string;
}

export interface FileAttachmentCardProps {
  fileName: string;
  sizeBytes: number;
  previewMode?: boolean;
  onPreview?: () => void;
  onSave?: () => void;
  onDiscard?: () => void;
  labels: FileAttachmentCardLabels;
}

export function FileAttachmentCard(props: FileAttachmentCardProps) {
  const category = createMemo(() => classifyFileCategory(props.fileName));
  const formatLabel = createMemo(() => getFileFormatLabel(props.fileName));
  const canPreview = createMemo(
    () => Boolean(props.onPreview) && isInlinePreviewableFile(props.fileName),
  );

  function handlePrimaryClick() {
    if (canPreview()) {
      props.onPreview?.();
      return;
    }
    if (!props.previewMode && props.onSave) {
      props.onSave();
    }
  }

  return (
    <div
      class={`file-card cat-${category()}${props.previewMode ? " preview-mode" : ""}`}
      data-testid={props.previewMode ? "composer-file-card" : "chat-file-card"}
      data-file-category={category()}
    >
      <button
        type="button"
        class="file-card-main"
        title={canPreview() ? props.labels.preview : props.labels.save}
        onClick={handlePrimaryClick}
      >
        <span class="file-card-icon-wrap" aria-hidden="true">
          <FileTypeIcon name={props.fileName} isDir={false} size={32} />
        </span>

        <div class="file-card-info">
          <div class="file-card-name" title={props.fileName}>
            {props.fileName}
          </div>
          <div class="file-card-meta">
            <span class="file-card-format">{formatLabel()}</span>
            <span class="file-card-dot" aria-hidden="true">
              ·
            </span>
            <span>{formatByteSize(props.sizeBytes)}</span>
            <Show when={canPreview()}>
              <span class="file-card-dot" aria-hidden="true">
                ·
              </span>
              <span class="file-card-preview-hint">
                <EyeIcon size={11} />
                <span>{props.labels.preview}</span>
              </span>
            </Show>
          </div>
        </div>
      </button>

      <div class="file-card-actions">
        <Show when={!props.previewMode && props.onSave}>
          <button
            type="button"
            class="file-card-action"
            title={props.labels.save}
            aria-label={props.labels.save}
            onClick={(e) => {
              e.stopPropagation();
              props.onSave?.();
            }}
          >
            <DownloadIcon size={15} />
          </button>
        </Show>
        <Show when={props.previewMode && props.onDiscard}>
          <button
            type="button"
            class="file-card-action danger"
            title={props.labels.remove}
            aria-label={props.labels.remove}
            onClick={(e) => {
              e.stopPropagation();
              props.onDiscard?.();
            }}
          >
            <XIcon size={15} />
          </button>
        </Show>
      </div>
    </div>
  );
}
