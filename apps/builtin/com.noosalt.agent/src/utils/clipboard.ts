/**
 * Sandbox-safe clipboard copy & assistant turn plain-text extraction utilities.
 * Pure TypeScript with zero DOM-only top-level assumptions so Node v24 tests can import it directly.
 */

export async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;

  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Blocked or restricted inside opaque <iframe sandbox="allow-scripts"> — fall through
    }
  }

  if (typeof document === "undefined" || !document.body) {
    return false;
  }

  const prevActive =
    typeof HTMLElement !== "undefined" &&
    document.activeElement instanceof HTMLElement
      ? document.activeElement
      : null;

  const ta = document.createElement("textarea");
  ta.value = text;
  ta.setAttribute("readonly", "");
  ta.style.position = "fixed";
  ta.style.top = "-9999px";
  ta.style.left = "-9999px";
  ta.style.opacity = "0";
  ta.style.pointerEvents = "none";

  let ok = false;
  document.body.appendChild(ta);
  try {
    ta.focus({ preventScroll: true });
    ta.select();
    ta.setSelectionRange(0, text.length);
    ok = document.execCommand("copy");
  } catch {
    ok = false;
  } finally {
    ta.remove();
    if (prevActive && prevActive.isConnected) {
      try {
        prevActive.focus({ preventScroll: true });
      } catch {
        // Ignore focus restoration failures
      }
    }
  }
  return ok;
}

export interface AssistantTurnTextMessage {
  content: ReadonlyArray<{ type: string; text?: string }>;
  errorMessage?: string;
}

export function extractAssistantTurnText(
  messages: ReadonlyArray<AssistantTurnTextMessage>,
): string {
  const parts: string[] = [];
  for (const msg of messages) {
    for (const part of msg.content) {
      if (part.type === "text" && typeof part.text === "string") {
        const trimmed = part.text.trim();
        if (trimmed.length > 0) {
          parts.push(trimmed);
        }
      }
    }
  }
  if (parts.length > 0) {
    return parts.join("\n\n");
  }

  const errors: string[] = [];
  for (const msg of messages) {
    const err = typeof msg.errorMessage === "string" ? msg.errorMessage.trim() : "";
    if (err.length > 0) {
      errors.push(err);
    }
  }
  return errors.join("\n\n");
}
