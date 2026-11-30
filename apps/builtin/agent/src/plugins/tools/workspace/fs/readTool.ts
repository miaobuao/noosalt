import type { AgentTool } from "@earendil-works/pi-agent-core";
import { int, obj, opt, str } from "@earendil-works/pi-schema";
import type { SpaceKernelApi } from "@spacekernel/sdk";
import {
  MODEL_IMAGE_MAX_BYTES,
  detectImageMimeFromBytes,
  inferMimeType,
  isSupportedVisionImageMime,
  resizeImageForModel,
  uint8ArrayToBase64,
  type RasterImageDecoder,
} from "../../../../attachments/attachmentStore.ts";
import {
  DEFAULT_MAX_BYTES,
  DEFAULT_MAX_LINES,
  formatSize,
  truncateHead,
  utf8ByteLength,
} from "../../../../utils/truncate.ts";
import { normalizeReadablePath } from "../pathPolicy.ts";
import type { FsObservationTracker } from "./observationTracker.ts";

export type ReadToolVfs = Pick<SpaceKernelApi["vfs"], "readText" | "readBytes">;

export interface ReadToolOptions {
  threadId?: string;
  defaultCwd?: string | null;
  observationTracker?: FsObservationTracker;
  imageDecoder?: RasterImageDecoder;
}

export const READ_TOOL_DESCRIPTION = `Read UTF-8 text or vision images from /open/*, /(data|var)/scratch/*, or staged attachments (/data/attachments/*, /var/attachments/*). Relative paths resolve against the active workspace primary folder. Text output is truncated to ${DEFAULT_MAX_LINES} lines or ${DEFAULT_MAX_BYTES / 1024}KB (whichever is hit first). Use offset/limit for large text files.`;

export const READ_TOOL_PARAMETERS = obj({
  path: str({
    description:
      "File path under /open/..., /(data|var)/scratch/..., /data/attachments/..., /var/attachments/..., or relative to the active workspace primary folder",
  }),
  offset: opt(int({ minimum: 1, description: "1-indexed line number to start reading from" })),
  limit: opt(int({ minimum: 1, description: "Maximum number of lines to read" })),
});

export function createReadTool(
  vfs: ReadToolVfs,
  options: ReadToolOptions = {},
): AgentTool<any> {
  const observationThreadId = options.threadId ?? "default";
  return {
    name: "read",
    label: "read",
    description: READ_TOOL_DESCRIPTION,
    parameters: READ_TOOL_PARAMETERS,
    async execute(_id, params, signal) {
      if (signal?.aborted) throw new Error("Operation aborted");
      const target = normalizeReadablePath(params.path, options.defaultCwd);
      const inferredMime = inferMimeType(target);
      if (isSupportedVisionImageMime(inferredMime)) {
        const bytes = await vfs.readBytes(target);
        const effectiveMime = detectImageMimeFromBytes(bytes) ?? inferredMime;
        const resized = await resizeImageForModel(bytes, effectiveMime, {
          decoder: options.imageDecoder,
        });
        if (resized.exceedsMaxBytes) {
          return {
            content: [
              {
                type: "text",
                text: `Read image file ${target} (${effectiveMime}, ${formatSize(bytes.byteLength)}), but it exceeds the ${formatSize(MODEL_IMAGE_MAX_BYTES)} image payload limit and could not be compressed further.`,
              },
            ],
            details: {
              path: target,
              mimeType: effectiveMime,
              sizeBytes: bytes.byteLength,
              omittedOversizedImage: true,
            },
          };
        }
        const summaryLine = `Read image file ${target} (${effectiveMime}, ${formatSize(bytes.byteLength)})`;
        const text = resized.dimensionNote
          ? `${summaryLine}\n${resized.dimensionNote}`
          : summaryLine;
        return {
          content: [
            {
              type: "text",
              text,
            },
            {
              type: "image",
              data: uint8ArrayToBase64(resized.bytes),
              mimeType: resized.mimeType,
            },
          ],
          details: {
            path: target,
            mimeType: effectiveMime,
            sentMimeType: resized.mimeType,
            sizeBytes: bytes.byteLength,
            sentSizeBytes: resized.bytes.byteLength,
            wasResized: resized.wasResized,
            ...(resized.originalWidth ? { originalWidth: resized.originalWidth } : {}),
            ...(resized.originalHeight ? { originalHeight: resized.originalHeight } : {}),
            ...(resized.width ? { width: resized.width } : {}),
            ...(resized.height ? { height: resized.height } : {}),
          },
        };
      }
      const raw = await vfs.readText(target);
      options.observationTracker?.recordRead(observationThreadId, target, raw);
      const allLines = raw.split("\n");
      const totalFileLines = allLines.length;
      const offsetVal = params.offset;
      const limitVal = params.limit;
      const startLine = offsetVal ? Math.max(0, Math.floor(offsetVal) - 1) : 0;
      const startLineDisplay = startLine + 1;

      if (startLine >= totalFileLines) {
        throw new Error(
          `Offset ${offsetVal} is beyond end of file ${target} (${totalFileLines} lines total).`,
        );
      }

      const endLine =
        limitVal !== undefined
          ? Math.min(startLine + Math.floor(limitVal), totalFileLines)
          : undefined;
      const selectedText = allLines.slice(startLine, endLine).join("\n");
      const truncation = truncateHead(selectedText);
      const userLimitedLines =
        limitVal !== undefined
          ? Math.min(startLine + Math.floor(limitVal), totalFileLines) - startLine
          : undefined;

      let outputText: string;
      if (truncation.firstLineExceedsLimit) {
        const firstLineSize = formatSize(utf8ByteLength(allLines[startLine] ?? ""));
        outputText = `[Line ${startLineDisplay} is ${firstLineSize}, exceeds ${formatSize(DEFAULT_MAX_BYTES)} limit.]`;
      } else if (truncation.truncated) {
        const endLineDisplay = startLineDisplay + truncation.outputLines - 1;
        const nextOffset = endLineDisplay + 1;
        outputText = truncation.content;
        if (truncation.truncatedBy === "lines") {
          outputText += `\n\n[Showing lines ${startLineDisplay}-${endLineDisplay} of ${totalFileLines}. Use offset=${nextOffset} to continue.]`;
        } else {
          outputText += `\n\n[Showing lines ${startLineDisplay}-${endLineDisplay} of ${totalFileLines} (${formatSize(DEFAULT_MAX_BYTES)} limit). Use offset=${nextOffset} to continue.]`;
        }
      } else if (
        userLimitedLines !== undefined &&
        startLine + userLimitedLines < totalFileLines
      ) {
        const remaining = totalFileLines - (startLine + userLimitedLines);
        const nextOffset = startLine + userLimitedLines + 1;
        outputText = `${truncation.content}\n\n[${remaining} more lines in file. Use offset=${nextOffset} to continue.]`;
      } else {
        outputText = truncation.content;
      }

      const endDisplay = Math.min(
        totalFileLines,
        startLineDisplay + Math.max(1, truncation.outputLines) - 1,
      );
      return {
        content: [{ type: "text", text: outputText }],
        details: {
          path: target,
          startLine: startLineDisplay,
          endLine: endDisplay,
          totalLines: totalFileLines,
          truncated: truncation.truncated,
        },
      };
    },
  };
}
