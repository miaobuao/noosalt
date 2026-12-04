import type { PackageSummary } from "../transport/types.ts";

function optionalTrimmedString(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

export function isUpdateInstallStatus(status: string | null | undefined): boolean {
  if (!status) return false;
  const normalized = status.trim().toLowerCase().replaceAll("_", "");
  return normalized === "updateavailable";
}

export function parsePackageSummary(raw: Record<string, unknown>): PackageSummary {
  const rawName =
    raw.name && typeof raw.name === "object" ? (raw.name as Record<string, string>) : {};
  const rawGranted = Array.isArray(raw.approvedCapabilities)
    ? raw.approvedCapabilities
    : Array.isArray(raw.grantedCapabilities)
      ? raw.grantedCapabilities
      : [];
  return {
    appId: String(raw.appId ?? ""),
    sourceSpaceHex: optionalTrimmedString(raw.sourceSpaceHex),
    sourceSpaceName: optionalTrimmedString(raw.sourceSpaceName),
    name: rawName,
    iconDataUrl: optionalTrimmedString(raw.iconDataUrl),
    requestedCapabilities: Array.isArray(raw.requestedCapabilities)
      ? raw.requestedCapabilities.map(String)
      : [],
    grantedCapabilities: rawGranted.map(String),
    installStatus: optionalTrimmedString(raw.installStatus) ?? undefined,
    sourceHashHex: optionalTrimmedString(raw.sourceHashHex),
    installedHashHex: optionalTrimmedString(raw.installedHashHex),
    fileHandlers: Array.isArray(raw.fileHandlers) ? raw.fileHandlers : [],
    services: Array.isArray(raw.services) ? raw.services : [],
    units: Array.isArray(raw.units) ? raw.units : [],
  };
}
