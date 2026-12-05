#!/usr/bin/env node
/**
 * Release metadata helpers:
 * - Normalizes `vYYYY.mm.seq` / SemVer release tags by stripping leading zeros on numeric
 *   version segments while keeping the original Git tag verbatim for URLs and git refs.
 * - Parses `git-cliff` CHANGELOG.md into structured `changelog.json`.
 * - Generates Tauri v2-compatible `latest.json` with signed desktop artifacts and Android APK info.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const RAW_VERSION_RE = /^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/;

function stripLeadingZeros(segment) {
  return segment.replace(/^0+(?=\d)/, "");
}

/**
 * Validates and normalizes a numeric/CalVer/SemVer version string (without leading `v`),
 * removing leading zeros from major, minor, patch, and purely numeric prerelease identifiers.
 * Examples:
 * - `2026.01.03` -> `2026.1.3`
 * - `2026.01.0` -> `2026.1.0`
 * - `2026.04.02-rc.01` -> `2026.4.2-rc.1`
 */
export function normalizeVersionString(raw) {
  const trimmed = String(raw ?? "").trim();
  const match = RAW_VERSION_RE.exec(trimmed);
  if (!match) {
    throw new Error(
      `Invalid version '${trimmed}': expected MAJOR.MINOR.PATCH (optional -prerelease), e.g. 2026.01.1 or 0.1.0-rc.1`,
    );
  }
  const major = stripLeadingZeros(match[1]);
  const minor = stripLeadingZeros(match[2]);
  const patch = stripLeadingZeros(match[3]);
  const rawPre = match[4];

  if (rawPre === undefined) {
    return `${major}.${minor}.${patch}`;
  }

  const preParts = rawPre.split(".");
  if (preParts.some((part) => part.length === 0)) {
    throw new Error(`Invalid prerelease suffix in version '${trimmed}'`);
  }
  const normalizedPre = preParts
    .map((part) => (/^\d+$/.test(part) ? stripLeadingZeros(part) : part))
    .join(".");
  return `${major}.${minor}.${patch}-${normalizedPre}`;
}

/**
 * Validates and normalizes a Git release tag (`vYYYY.mm.seq` or `vMAJOR.MINOR.PATCH[-pre]`).
 */
export function normalizeReleaseTag(rawTag) {
  const tag = String(rawTag ?? "").trim();
  if (!tag.startsWith("v")) {
    throw new Error(
      `Invalid release tag '${tag}': must start with 'v' (e.g. v2026.01.1 or v2026.01.1-rc.1)`,
    );
  }
  const rawVersion = tag.slice(1);
  const version = normalizeVersionString(rawVersion);
  const isPrerelease = version.includes("-");
  return { tag, version, isPrerelease };
}

/**
 * Strict SemVer 2.0.0 comparison (also tolerates leading zeros via `normalizeVersionString`).
 * Returns -1, 0, or 1.
 */
export function compareSemver(aRaw, bRaw) {
  const a = normalizeVersionString(aRaw);
  const b = normalizeVersionString(bRaw);
  const [aCore, aPre = ""] = a.split("-", 2);
  const [bCore, bPre = ""] = b.split("-", 2);
  const aNums = aCore.split(".").map((n) => BigInt(n));
  const bNums = bCore.split(".").map((n) => BigInt(n));
  for (let i = 0; i < 3; i++) {
    if (aNums[i] < bNums[i]) return -1;
    if (aNums[i] > bNums[i]) return 1;
  }
  if (!aPre && !bPre) return 0;
  if (!aPre) return 1;
  if (!bPre) return -1;

  const aIds = aPre.split(".");
  const bIds = bPre.split(".");
  const len = Math.max(aIds.length, bIds.length);
  for (let i = 0; i < len; i++) {
    if (i >= aIds.length) return -1;
    if (i >= bIds.length) return 1;
    const x = aIds[i];
    const y = bIds[i];
    const xNum = /^\d+$/.test(x);
    const yNum = /^\d+$/.test(y);
    if (xNum && yNum) {
      const bx = BigInt(x);
      const by = BigInt(y);
      if (bx < by) return -1;
      if (bx > by) return 1;
    } else if (xNum !== yNum) {
      return xNum ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

function parseBulletItem(rawBody) {
  let text = rawBody.trim();
  let scope = null;
  let commit = null;

  const scopeMatch = /^\*\*\(([^)]+)\)\*\*\s+(.*)$/.exec(text);
  if (scopeMatch) {
    scope = scopeMatch[1].trim();
    text = scopeMatch[2].trim();
  }

  const commitMatch = /^(.*)\s+\(([0-9a-f]{7,40})\)$/.exec(text);
  if (commitMatch) {
    text = commitMatch[1].trim();
    commit = commitMatch[2];
  }

  const item = { text };
  if (scope) item.scope = scope;
  if (commit) item.commit = commit;
  return item;
}

/**
 * Parses `git-cliff`-formatted CHANGELOG.md into structured JSON suitable for
 * client-side range aggregation without raw HTML/Markdown injection.
 */
export function parseChangelogMarkdown(markdown, options = {}) {
  const lines = String(markdown ?? "").split(/\r?\n/);
  const releases = [];
  let currentRelease = null;
  let currentSection = null;
  let lastItem = null;

  const flushSection = () => {
    if (currentRelease && currentSection && currentSection.items.length > 0) {
      currentRelease.sections.push(currentSection);
    }
    currentSection = null;
    lastItem = null;
  };

  const flushRelease = () => {
    flushSection();
    if (currentRelease) {
      releases.push(currentRelease);
    }
    currentRelease = null;
  };

  for (const line of lines) {
    const releaseHeader = /^##\s+\[([^\]]+)\](?:\s*-\s*(\d{4}-\d{2}-\d{2}))?\s*$/.exec(line);
    if (releaseHeader) {
      flushRelease();
      const rawLabel = releaseHeader[1].trim();
      if (rawLabel.toLowerCase() === "unreleased") {
        continue;
      }
      const rawVersion = rawLabel.startsWith("v") ? rawLabel.slice(1) : rawLabel;
      let version;
      try {
        version = normalizeVersionString(rawVersion);
      } catch {
        continue;
      }
      currentRelease = {
        version,
        tag: rawLabel.startsWith("v") ? rawLabel : `v${rawVersion}`,
        date: releaseHeader[2] ?? null,
        sections: [],
      };
      continue;
    }

    if (!currentRelease) continue;

    const sectionHeader = /^###\s+(.+?)\s*$/.exec(line);
    if (sectionHeader) {
      flushSection();
      currentSection = {
        title: sectionHeader[1].trim(),
        items: [],
      };
      continue;
    }

    const subBullet = /^\s{2,}-\s+(.+?)\s*$/.exec(line);
    if (subBullet && lastItem) {
      lastItem.details = lastItem.details ? [...lastItem.details, subBullet[1].trim()] : [subBullet[1].trim()];
      continue;
    }

    const bullet = /^-\s+(.+?)\s*$/.exec(line);
    if (bullet) {
      if (!currentSection) {
        currentSection = { title: "Changes", items: [] };
      }
      const item = parseBulletItem(bullet[1]);
      if (item.text.length > 0) {
        currentSection.items.push(item);
        lastItem = item;
      }
    }
  }

  flushRelease();

  const generatedAt = options.generatedAt ?? new Date().toISOString();
  let latestTag = options.latestTag ?? releases[0]?.tag ?? null;
  let latestVersion = releases[0]?.version ?? null;
  if (options.latestTag) {
    const parsed = normalizeReleaseTag(options.latestTag);
    latestTag = parsed.tag;
    latestVersion = parsed.version;
  }

  return {
    schemaVersion: 1,
    generatedAt,
    latestVersion,
    latestTag,
    releases,
  };
}

function sha256FileHex(filePath) {
  const hash = createHash("sha256");
  hash.update(fs.readFileSync(filePath));
  return hash.digest("hex");
}

function readOptionalSig(filePath) {
  if (!fs.existsSync(filePath)) return null;
  const sig = fs.readFileSync(filePath, "utf8").trim();
  return sig.length > 0 ? sig : null;
}

/**
 * Builds a Tauri v2-compatible `latest.json` update manifest from staged release assets.
 * Desktop platforms are populated only when their `.sig` signature file exists alongside
 * the updater bundle, so unsigned builds still emit a valid manifest and gracefully fall
 * back to the GitHub Release page on desktop while supporting Web & Android update checks.
 */
export function buildLatestManifest({
  tag,
  repository,
  brandSlug,
  assetsDir,
  downloadBaseUrl = null,
  releaseUrl = null,
  notes = "",
  pubDate = new Date().toISOString(),
}) {
  const normalized = normalizeReleaseTag(tag);
  const repo = String(repository ?? "").trim().replace(/^\/+|\/+$/g, "");
  const slug = String(brandSlug ?? "").trim();
  if (!slug) {
    throw new Error("buildLatestManifest requires non-empty brandSlug");
  }
  const baseDownload =
    downloadBaseUrl?.replace(/\/+$/, "") ??
    (repo ? `https://github.com/${repo}/releases/download/${normalized.tag}` : "");
  const resolvedReleaseUrl =
    releaseUrl ?? (repo ? `https://github.com/${repo}/releases/tag/${normalized.tag}` : "");
  if (!baseDownload) {
    throw new Error("buildLatestManifest requires repository or downloadBaseUrl");
  }

  const platforms = {};

  const linuxAsset = `${slug}-${normalized.tag}-linux-x86_64.AppImage`;
  const linuxSig = readOptionalSig(path.join(assetsDir, `${linuxAsset}.sig`));
  if (fs.existsSync(path.join(assetsDir, linuxAsset)) && linuxSig) {
    platforms["linux-x86_64"] = {
      signature: linuxSig,
      url: `${baseDownload}/${linuxAsset}`,
    };
  }

  const macAsset = `${slug}-${normalized.tag}-macos-universal.app.tar.gz`;
  const macSig = readOptionalSig(path.join(assetsDir, `${macAsset}.sig`));
  if (fs.existsSync(path.join(assetsDir, macAsset)) && macSig) {
    const macEntry = {
      signature: macSig,
      url: `${baseDownload}/${macAsset}`,
    };
    platforms["darwin-aarch64"] = macEntry;
    platforms["darwin-x86_64"] = { ...macEntry };
  }

  const winAsset = `${slug}-${normalized.tag}-windows-x86_64-setup.exe`;
  const winSig = readOptionalSig(path.join(assetsDir, `${winAsset}.sig`));
  if (fs.existsSync(path.join(assetsDir, winAsset)) && winSig) {
    platforms["windows-x86_64"] = {
      signature: winSig,
      url: `${baseDownload}/${winAsset}`,
    };
  }

  const signedApk = `${slug}-${normalized.tag}-android.apk`;
  const unsignedApk = `${slug}-${normalized.tag}-android-unsigned.apk`;
  let android = null;
  for (const candidate of [signedApk, unsignedApk]) {
    const full = path.join(assetsDir, candidate);
    if (fs.existsSync(full)) {
      android = {
        url: `${baseDownload}/${candidate}`,
        sha256: sha256FileHex(full),
      };
      break;
    }
  }

  const manifest = {
    version: normalized.version,
    tag: normalized.tag,
    notes: String(notes ?? "").trim(),
    pub_date: pubDate,
    release_url: resolvedReleaseUrl,
    platforms,
  };
  if (android) {
    manifest.android = android;
  }
  return manifest;
}

function parseFlags(args) {
  const flags = {};
  for (const arg of args) {
    if (!arg.startsWith("--")) {
      throw new Error(`Unexpected positional argument: '${arg}'`);
    }
    const eq = arg.indexOf("=");
    if (eq === -1) {
      flags[arg.slice(2)] = "true";
    } else {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
    }
  }
  return flags;
}

function runCli(argv) {
  const [command, ...rest] = argv;
  const flags = parseFlags(rest);

  if (command === "parse-tag") {
    const info = normalizeReleaseTag(flags.tag);
    const buildNumber = flags["build-number"] ?? null;
    if (buildNumber !== null && !/^\d+$/.test(buildNumber)) {
      throw new Error(`Invalid --build-number '${buildNumber}'`);
    }
    const lines = [
      `tag=${info.tag}`,
      `version=${info.version}`,
      `is_prerelease=${info.isPrerelease ? "true" : "false"}`,
    ];
    if (buildNumber !== null) {
      lines.push(`build_number=${buildNumber}`);
    }
    if (flags["github-output"]) {
      fs.appendFileSync(flags["github-output"], `${lines.join("\n")}\n`, "utf8");
    } else {
      process.stdout.write(`${JSON.stringify({ ...info, buildNumber }, null, 2)}\n`);
    }
    return;
  }

  if (command === "build-changelog") {
    if (!flags.input || !flags.output) {
      throw new Error("build-changelog requires --input=<CHANGELOG.md> and --output=<changelog.json>");
    }
    const markdown = fs.readFileSync(flags.input, "utf8");
    const doc = parseChangelogMarkdown(markdown, {
      latestTag: flags["latest-tag"] || undefined,
      generatedAt: flags["generated-at"] || undefined,
    });
    fs.mkdirSync(path.dirname(path.resolve(flags.output)), { recursive: true });
    fs.writeFileSync(flags.output, `${JSON.stringify(doc, null, 2)}\n`, "utf8");
    return;
  }

  if (command === "build-latest") {
    if (!flags.tag || !flags["brand-slug"] || !flags["assets-dir"] || !flags.output) {
      throw new Error(
        "build-latest requires --tag, --brand-slug, --assets-dir, --output, and --repository or --download-base-url",
      );
    }
    const notes = flags["notes-file"] && fs.existsSync(flags["notes-file"])
      ? fs.readFileSync(flags["notes-file"], "utf8")
      : (flags.notes ?? "");
    const manifest = buildLatestManifest({
      tag: flags.tag,
      repository: flags.repository,
      brandSlug: flags["brand-slug"],
      assetsDir: flags["assets-dir"],
      downloadBaseUrl: flags["download-base-url"] || null,
      releaseUrl: flags["release-url"] || null,
      notes,
      pubDate: flags["pub-date"] || new Date().toISOString(),
    });
    fs.mkdirSync(path.dirname(path.resolve(flags.output)), { recursive: true });
    fs.writeFileSync(flags.output, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
    return;
  }

  throw new Error(
    `Unknown release_meta command '${command ?? ""}'. Expected one of: parse-tag, build-changelog, build-latest`,
  );
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  runCli(process.argv.slice(2));
}
