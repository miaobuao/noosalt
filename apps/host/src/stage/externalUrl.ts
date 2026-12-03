import { HostClientError } from "../transport/types.ts";

export const MAX_EXTERNAL_URL_LENGTH = 4096;

export interface ValidatedExternalUrl {
  url: string;
  protocol: "http:" | "https:" | "mailto:";
  displayHost: string;
}

function hasControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

/**
 * Strictly validates and normalizes an external URL requested by an app via `sys.open({ url })`.
 * Only `http:`, `https:`, and `mailto:` are accepted; embedded credentials and control characters
 * are rejected so the Host confirmation dialog always displays an unambiguous target.
 */
export function validateExternalUrl(raw: string): ValidatedExternalUrl {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new HostClientError("InvalidInput", "external URL is required");
  }
  if (trimmed.length > MAX_EXTERNAL_URL_LENGTH) {
    throw new HostClientError("InvalidInput", "external URL exceeds maximum length");
  }
  if (hasControlChar(trimmed)) {
    throw new HostClientError("InvalidInput", "external URL contains invalid control characters");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new HostClientError("InvalidInput", "invalid external URL");
  }

  const protocol = parsed.protocol.toLowerCase();
  if (protocol !== "http:" && protocol !== "https:" && protocol !== "mailto:") {
    throw new HostClientError(
      "InvalidInput",
      `unsupported external URL scheme '${parsed.protocol}'`,
    );
  }

  if (protocol === "http:" || protocol === "https:") {
    if (parsed.username || parsed.password) {
      throw new HostClientError(
        "InvalidInput",
        "external URLs with embedded credentials are not allowed",
      );
    }
    if (!parsed.hostname) {
      throw new HostClientError("InvalidInput", "external URL host is required");
    }
    return {
      url: parsed.href,
      protocol,
      displayHost: parsed.host,
    };
  }

  const recipient = parsed.pathname.trim();
  if (!recipient) {
    throw new HostClientError("InvalidInput", "mailto URL recipient is required");
  }
  return {
    url: parsed.href,
    protocol: "mailto:",
    displayHost: recipient,
  };
}
