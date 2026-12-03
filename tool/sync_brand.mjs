#!/usr/bin/env node
/**
 * Synchronizes commercial brand metadata from `/brand.json` (and optional release
 * version metadata) into generated host shell configuration, i18n brand strings,
 * Web PWA metadata, Cloudflare Workers config, and Tauri packaging descriptors
 * without modifying kernel, protocol, or SDK code.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const SEMVER_RE = /^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/;
const VALID_PLATFORMS = new Set(["android", "ios", "macos", "linux", "windows"]);

function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function assertSingleLine(name, value) {
  const str = String(value ?? "");
  if (!str || /[\r\n]/.test(str)) {
    throw new Error(`Invalid brand metadata field '${name}': must be a non-empty single line`);
  }
  return str;
}

function replaceRequired(src, pattern, replacement, relPath, label) {
  if (!pattern.test(src)) {
    throw new Error(`Missing brand sync anchor '${label}' in ${relPath}`);
  }
  return src.replace(pattern, replacement);
}

export function parseSyncBrandArgs(argv) {
  const options = {
    root: DEFAULT_ROOT,
    version: null,
    buildNumber: null,
    platform: null,
    githubOutputPath: null,
  };

  for (const arg of argv) {
    if (arg.startsWith("--root=")) {
      options.root = path.resolve(arg.slice("--root=".length));
    } else if (arg.startsWith("--version=")) {
      const raw = arg.slice("--version=".length).trim();
      if (!SEMVER_RE.test(raw)) {
        throw new Error(
          `Invalid --version value '${raw}': expected semantic version (e.g. 0.1.0 or 0.1.0-rc.1)`,
        );
      }
      options.version = raw;
    } else if (arg.startsWith("--build-number=")) {
      const raw = arg.slice("--build-number=".length).trim();
      if (!/^\d+$/.test(raw)) {
        throw new Error(`Invalid --build-number value '${raw}': expected positive integer`);
      }
      const parsed = Number.parseInt(raw, 10);
      if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 2_100_000_000) {
        throw new Error(
          `Invalid --build-number value '${raw}': must be between 1 and 2100000000`,
        );
      }
      options.buildNumber = parsed;
    } else if (arg.startsWith("--platform=")) {
      const raw = arg.slice("--platform=".length).trim();
      if (!VALID_PLATFORMS.has(raw)) {
        throw new Error(
          `Invalid --platform value '${raw}': expected one of ${[...VALID_PLATFORMS].join(", ")}`,
        );
      }
      options.platform = raw;
    } else if (arg.startsWith("--github-output=")) {
      options.githubOutputPath = arg.slice("--github-output=".length).trim();
      if (!options.githubOutputPath) {
        throw new Error("Invalid --github-output value: path must be non-empty");
      }
    } else {
      throw new Error(`Unknown sync_brand argument: '${arg}'`);
    }
  }

  return options;
}

export function syncBrand({
  root = DEFAULT_ROOT,
  version = null,
  buildNumber = null,
  platform = null,
  githubOutputPath = null,
  logger = (line) => process.stdout.write(`${line}\n`),
} = {}) {
  const brandPath = path.join(root, "brand.json");
  const brand = JSON.parse(fs.readFileSync(brandPath, "utf8"));

  const brandName = assertSingleLine("name", brand.name);
  const brandShortName = assertSingleLine("shortName", brand.shortName ?? brand.name);
  const brandSlug = assertSingleLine("slug", brand.slug);
  const descriptionEn = assertSingleLine("description.en", brand.description?.en);
  const bundleId = brand.bundleId ?? {};

  const updatedFiles = [];
  function updateFile(relPath, transform) {
    const full = path.join(root, relPath);
    if (!fs.existsSync(full)) return;
    const before = fs.readFileSync(full, "utf8");
    const after = transform(before);
    if (after !== before) {
      fs.writeFileSync(full, after, "utf8");
      updatedFiles.push(relPath);
      logger(`updated ${relPath}`);
    }
  }

  // 1. Web PWA index.html and manifest.webmanifest
  updateFile("apps/host/index.html", (src) => {
    let next = replaceRequired(
      src,
      /<meta name="description" content="[^"]*"\s*\/?>/,
      `<meta name="description" content="${xmlEscape(descriptionEn)}" />`,
      "apps/host/index.html",
      'meta[name="description"]',
    );
    next = replaceRequired(
      next,
      /<meta name="apple-mobile-web-app-title" content="[^"]*"\s*\/?>/,
      `<meta name="apple-mobile-web-app-title" content="${xmlEscape(brandName)}" />`,
      "apps/host/index.html",
      'meta[name="apple-mobile-web-app-title"]',
    );
    next = replaceRequired(
      next,
      /<title>[^<]*<\/title>/,
      `<title>${xmlEscape(brandName)}</title>`,
      "apps/host/index.html",
      "title",
    );
    return next;
  });

  updateFile("apps/host/public/manifest.webmanifest", (src) => {
    const json = JSON.parse(src);
    json.name = brandName;
    json.short_name = brandShortName;
    json.description = descriptionEn;
    return `${JSON.stringify(json, null, 2)}\n`;
  });

  // 2. Host i18n brand strings
  updateFile("apps/host/src/i18n/en.ts", (src) => {
    let next = replaceRequired(
      src,
      /appTitle: "[^"]*",/,
      `appTitle: ${JSON.stringify(brandName)},`,
      "apps/host/src/i18n/en.ts",
      "appTitle",
    );
    next = replaceRequired(
      next,
      /removeAccountBody:\s*\n?\s*"[^"]*",/,
      `removeAccountBody:\n    ${JSON.stringify(`${brandName} is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.`)},`,
      "apps/host/src/i18n/en.ts",
      "removeAccountBody",
    );
    return next;
  });

  updateFile("apps/host/src/i18n/zh.ts", (src) => {
    let next = replaceRequired(
      src,
      /appTitle: "[^"]*",/,
      `appTitle: ${JSON.stringify(brandName)},`,
      "apps/host/src/i18n/zh.ts",
      "appTitle",
    );
    next = replaceRequired(
      next,
      /removeAccountBody:\s*\n?\s*"[^"]*",/,
      `removeAccountBody:\n    ${JSON.stringify(`${brandName} 是去中心化应用，没有云端服务器副本。移除该账号将永久删除其本地存储、身份密钥及该设备上已缓存的同步数据。`)},`,
      "apps/host/src/i18n/zh.ts",
      "removeAccountBody",
    );
    return next;
  });

  // 3. Tauri desktop/mobile shell configuration
  const selectedIdentifier =
    (platform ? bundleId[platform] : null) ??
    bundleId.macos ??
    bundleId.linux ??
    bundleId.windows ??
    bundleId.android ??
    null;

  updateFile("apps/host/src-tauri/tauri.conf.json", (src) => {
    const json = JSON.parse(src);
    json.productName = brandName;
    if (selectedIdentifier) {
      json.identifier = assertSingleLine("bundleId", selectedIdentifier);
    }
    if (version) {
      json.version = version;
    }
    if (Number.isInteger(buildNumber) && buildNumber >= 1) {
      json.bundle = json.bundle ?? {};
      json.bundle.android = {
        ...(json.bundle.android ?? {}),
        versionCode: buildNumber,
      };
    }
    return `${JSON.stringify(json, null, 2)}\n`;
  });

  // 4. Cloudflare Workers configuration
  updateFile("wrangler.json", (src) => {
    const json = JSON.parse(src);
    json.name = brandSlug;
    return `${JSON.stringify(json, null, 2)}\n`;
  });

  const outputs = {
    brand_name: brandName,
    brand_short_name: brandShortName,
    brand_slug: brandSlug,
    android_bundle_id: bundleId.android ? assertSingleLine("bundleId.android", bundleId.android) : "",
    ios_bundle_id: bundleId.ios ? assertSingleLine("bundleId.ios", bundleId.ios) : "",
    macos_bundle_id: bundleId.macos ? assertSingleLine("bundleId.macos", bundleId.macos) : "",
    linux_bundle_id: bundleId.linux ? assertSingleLine("bundleId.linux", bundleId.linux) : "",
    windows_bundle_id: bundleId.windows ? assertSingleLine("bundleId.windows", bundleId.windows) : "",
    volunteer_directory_url: brand.volunteerDirectoryUrl
      ? assertSingleLine("volunteerDirectoryUrl", brand.volunteerDirectoryUrl)
      : "",
  };

  if (githubOutputPath) {
    const lines = Object.entries(outputs).map(([k, v]) => `${k}=${v}`);
    fs.appendFileSync(githubOutputPath, `${lines.join("\n")}\n`, "utf8");
  }

  logger(`sync-brand: ok (${brandName}${version ? ` v${version}` : ""})`);
  return { brand, outputs, updatedFiles };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const options = parseSyncBrandArgs(process.argv.slice(2));
  syncBrand(options);
}
