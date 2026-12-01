#!/usr/bin/env node
/**
 * Synchronizes commercial brand metadata from `/brand.json` into generated
 * host shell configuration, i18n brand strings, Web PWA metadata, and Tauri
 * packaging descriptors without modifying kernel, protocol, or SDK code.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const brandPath = path.join(root, "brand.json");
const brand = JSON.parse(fs.readFileSync(brandPath, "utf8"));

function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function updateFile(relPath, transform) {
  const full = path.join(root, relPath);
  if (!fs.existsSync(full)) return;
  const before = fs.readFileSync(full, "utf8");
  const after = transform(before);
  if (after !== before) {
    fs.writeFileSync(full, after, "utf8");
    process.stdout.write(`updated ${relPath}\n`);
  }
}

// 1. Web PWA index.html and manifest.webmanifest
updateFile("apps/host/index.html", (src) =>
  src
    .replace(
      /<meta name="description" content="[^"]*"\s*\/?>/,
      `<meta name="description" content="${xmlEscape(brand.description.en)}" />`,
    )
    .replace(
      /<meta name="apple-mobile-web-app-title" content="[^"]*"\s*\/?>/,
      `<meta name="apple-mobile-web-app-title" content="${xmlEscape(brand.name)}" />`,
    )
    .replace(/<title>[^<]*<\/title>/, `<title>${xmlEscape(brand.name)}</title>`),
);

updateFile("apps/host/public/manifest.webmanifest", (src) => {
  const json = JSON.parse(src);
  json.name = brand.name;
  json.short_name = brand.shortName;
  json.description = brand.description.en;
  return `${JSON.stringify(json, null, 2)}\n`;
});

// 2. Host i18n brand strings
updateFile("apps/host/src/i18n/en.ts", (src) =>
  src
    .replace(/appTitle: "[^"]*",/, `appTitle: ${JSON.stringify(brand.name)},`)
    .replace(
      /removeAccountBody:\s*\n?\s*"[^"]*",/,
      `removeAccountBody:\n    ${JSON.stringify(`${brand.name} is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.`)},`,
    ),
);

updateFile("apps/host/src/i18n/zh.ts", (src) =>
  src
    .replace(/appTitle: "[^"]*",/, `appTitle: ${JSON.stringify(brand.name)},`)
    .replace(
      /removeAccountBody:\s*\n?\s*"[^"]*",/,
      `removeAccountBody:\n    ${JSON.stringify(`${brand.name} 是去中心化应用，没有云端服务器副本。移除该账号将永久删除其本地存储、身份密钥及该设备上已缓存的同步数据。`)},`,
    ),
);

// 3. Tauri desktop/mobile shell configuration
updateFile("apps/host/src-tauri/tauri.conf.json", (src) => {
  const json = JSON.parse(src);
  json.productName = brand.name;
  if (brand.bundleId?.macos) {
    json.identifier = brand.bundleId.macos;
  }
  return `${JSON.stringify(json, null, 2)}\n`;
});

process.stdout.write(`sync-brand: ok (${brand.name})\n`);
