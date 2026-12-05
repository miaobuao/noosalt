import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { parseSyncBrandArgs, syncBrand } from "./sync_brand.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

function copyRepoFilesForBrandSync(tmpRoot, brandOverride = null) {
  const files = [
    "brand.json",
    "wrangler.json",
    "apps/host/index.html",
    "apps/host/public/manifest.webmanifest",
    "apps/host/src/i18n/en.ts",
    "apps/host/src/i18n/zh.ts",
    "apps/host/src-tauri/tauri.conf.json",
  ];
  for (const rel of files) {
    const dst = path.join(tmpRoot, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(path.join(REPO_ROOT, rel), dst);
  }
  if (brandOverride) {
    fs.writeFileSync(
      path.join(tmpRoot, "brand.json"),
      `${JSON.stringify(brandOverride, null, 2)}\n`,
      "utf8",
    );
  }
}

test("syncBrand synchronizes brand metadata, release version, wrangler config, and GitHub outputs", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sync-brand-test-"));
  try {
    copyRepoFilesForBrandSync(tmpRoot, {
      name: "Acme Space",
      shortName: "Acme",
      slug: "acme-space",
      organization: "com.acme",
      description: {
        en: "Encrypted team workspace.",
        zh: "加密团队工作空间。",
      },
      bundleId: {
        android: "com.acme.space.android",
        ios: "com.acme.space.ios",
        macos: "com.acme.space.macos",
        linux: "com.acme.space.linux",
        windows: "com.acme.space.windows",
      },
    });
    const ghOutput = path.join(tmpRoot, "github-output.txt");

    const res = syncBrand({
      root: tmpRoot,
      version: "1.4.2-rc.1",
      buildNumber: 42,
      platform: "android",
      githubOutputPath: ghOutput,
      logger: () => {},
    });

    assert.equal(res.outputs.brand_name, "Acme Space");
    assert.equal(res.outputs.brand_slug, "acme-space");
    assert.equal(res.outputs.android_bundle_id, "com.acme.space.android");

    const indexHtml = fs.readFileSync(path.join(tmpRoot, "apps/host/index.html"), "utf8");
    assert.match(indexHtml, /<title>Acme Space<\/title>/);
    assert.match(indexHtml, /<meta name="description" content="Encrypted team workspace\." \/>/);
    assert.match(indexHtml, /<meta name="apple-mobile-web-app-title" content="Acme Space" \/>/);

    const manifest = JSON.parse(
      fs.readFileSync(path.join(tmpRoot, "apps/host/public/manifest.webmanifest"), "utf8"),
    );
    assert.equal(manifest.name, "Acme Space");
    assert.equal(manifest.short_name, "Acme");
    assert.equal(manifest.description, "Encrypted team workspace.");

    const enTs = fs.readFileSync(path.join(tmpRoot, "apps/host/src/i18n/en.ts"), "utf8");
    assert.match(enTs, /appTitle: "Acme Space",/);
    assert.match(enTs, /Acme Space is decentralized with no cloud backup\./);

    const zhTs = fs.readFileSync(path.join(tmpRoot, "apps/host/src/i18n/zh.ts"), "utf8");
    assert.match(zhTs, /appTitle: "Acme Space",/);
    assert.match(zhTs, /Acme Space 是去中心化应用/);

    const tauriConf = JSON.parse(
      fs.readFileSync(path.join(tmpRoot, "apps/host/src-tauri/tauri.conf.json"), "utf8"),
    );
    assert.equal(tauriConf.productName, "Acme Space");
    assert.equal(tauriConf.identifier, "com.acme.space.android");
    assert.equal(tauriConf.version, "1.4.2-rc.1");
    assert.equal(tauriConf.bundle.android.versionCode, 42);

    const wrangler = JSON.parse(fs.readFileSync(path.join(tmpRoot, "wrangler.json"), "utf8"));
    assert.equal(wrangler.name, "acme-space");

    const ghOutputText = fs.readFileSync(ghOutput, "utf8");
    assert.match(ghOutputText, /^brand_name=Acme Space$/m);
    assert.match(ghOutputText, /^brand_slug=acme-space$/m);
    assert.match(ghOutputText, /^android_bundle_id=com\.acme\.space\.android$/m);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("syncBrand works against real workspace files without missing anchors", () => {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "sync-brand-real-"));
  try {
    copyRepoFilesForBrandSync(tmpRoot);
    const res = syncBrand({
      root: tmpRoot,
      version: "0.2.0",
      logger: () => {},
    });
    assert.ok(res.outputs.brand_name.length > 0);
    assert.ok(res.outputs.brand_slug.length > 0);
    const tauriConf = JSON.parse(
      fs.readFileSync(path.join(tmpRoot, "apps/host/src-tauri/tauri.conf.json"), "utf8"),
    );
    assert.equal(tauriConf.version, "0.2.0");
    assert.equal(tauriConf.productName, res.outputs.brand_name);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test("parseSyncBrandArgs rejects invalid versions, platforms, and unknown flags", () => {
  assert.throws(() => parseSyncBrandArgs(["--version=v1.0.0"]), /Invalid --version/);
  assert.throws(() => parseSyncBrandArgs(["--build-number=0"]), /Invalid --build-number/);
  assert.throws(() => parseSyncBrandArgs(["--build-number=abc"]), /Invalid --build-number/);
  assert.throws(() => parseSyncBrandArgs(["--platform=web"]), /Invalid --platform/);
  assert.throws(() => parseSyncBrandArgs(["--bogus"]), /Unknown sync_brand argument/);
  const parsed = parseSyncBrandArgs([
    "--version=2026.01.03-rc.01",
    "--build-number=99",
    "--platform=linux",
  ]);
  assert.equal(parsed.version, "2026.1.3-rc.1");
  assert.equal(parsed.buildNumber, 99);
  assert.equal(parsed.platform, "linux");
});
