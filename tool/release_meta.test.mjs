import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  buildLatestManifest,
  compareSemver,
  normalizeReleaseTag,
  normalizeVersionString,
  parseChangelogMarkdown,
} from "./release_meta.mjs";

test("normalizeVersionString strips leading zeros on CalVer and SemVer numeric segments", () => {
  assert.equal(normalizeVersionString("2026.01.1"), "2026.1.1");
  assert.equal(normalizeVersionString("2026.01.03"), "2026.1.3");
  assert.equal(normalizeVersionString("2026.00.00"), "2026.0.0");
  assert.equal(normalizeVersionString("000.01.000"), "0.1.0");
  assert.equal(normalizeVersionString("2026.04.02-rc.01"), "2026.4.2-rc.1");
  assert.equal(normalizeVersionString("2026.04.02-0alpha.00"), "2026.4.2-0alpha.0");

  assert.throws(() => normalizeVersionString("v2026.01.1"), /Invalid version/);
  assert.throws(() => normalizeVersionString("2026.01"), /Invalid version/);
  assert.throws(() => normalizeVersionString("2026.01.1-"), /Invalid version|Invalid prerelease/);
  assert.throws(() => normalizeVersionString("2026.01.1-rc..1"), /Invalid prerelease/);
});

test("normalizeReleaseTag preserves raw tag while normalizing SemVer version", () => {
  assert.deepEqual(normalizeReleaseTag("v2026.01.03"), {
    tag: "v2026.01.03",
    version: "2026.1.3",
    isPrerelease: false,
  });
  assert.deepEqual(normalizeReleaseTag("v2026.09.12-rc.02"), {
    tag: "v2026.09.12-rc.02",
    version: "2026.9.12-rc.2",
    isPrerelease: true,
  });
  assert.throws(() => normalizeReleaseTag("2026.01.03"), /must start with 'v'/);
});

test("compareSemver follows SemVer 2.0 precedence including CalVer and prereleases", () => {
  assert.equal(compareSemver("2026.01.03", "2026.1.3"), 0);
  assert.equal(compareSemver("2026.1.2", "2026.1.10"), -1);
  assert.equal(compareSemver("2026.2.1", "2026.1.99"), 1);
  assert.equal(compareSemver("2026.1.3-rc.1", "2026.1.3"), -1);
  assert.equal(compareSemver("2026.1.3-rc.2", "2026.1.3-rc.10"), -1);
  assert.equal(compareSemver("2026.1.3-alpha.1", "2026.1.3-beta.1"), -1);
});

test("parseChangelogMarkdown extracts structured releases and normalizes CalVer tags", () => {
  const sample = `# Changelog

All notable changes are documented in this file.

## [Unreleased]

### Features
- Unreleased work should be skipped (aaaaaaa)

## [2026.02.01] - 2026-02-01

### Breaking Changes
- **(sync)** Require updated envelope header (1234567)
  - Clients must upgrade before connecting.

### Features
- **(host)** Add unified app updater (abcdef1)

### Bug Fixes
- Fix reconnection backoff (7654321)

## [2026.01.05] - 2026-01-05

### Performance
- Reduce startup memory usage (fedcba9)
`;

  const parsed = parseChangelogMarkdown(sample, {
    generatedAt: "2026-02-01T10:00:00Z",
    latestTag: "v2026.02.01",
  });

  assert.equal(parsed.schemaVersion, 1);
  assert.equal(parsed.latestVersion, "2026.2.1");
  assert.equal(parsed.latestTag, "v2026.02.01");
  assert.equal(parsed.releases.length, 2);

  assert.equal(parsed.releases[0].version, "2026.2.1");
  assert.equal(parsed.releases[0].tag, "v2026.02.01");
  assert.equal(parsed.releases[0].date, "2026-02-01");
  assert.equal(parsed.releases[0].sections.length, 3);
  assert.deepEqual(parsed.releases[0].sections[0], {
    title: "Breaking Changes",
    items: [
      {
        scope: "sync",
        text: "Require updated envelope header",
        commit: "1234567",
        details: ["Clients must upgrade before connecting."],
      },
    ],
  });
  assert.deepEqual(parsed.releases[0].sections[1].items[0], {
    scope: "host",
    text: "Add unified app updater",
    commit: "abcdef1",
  });
  assert.deepEqual(parsed.releases[0].sections[2].items[0], {
    text: "Fix reconnection backoff",
    commit: "7654321",
  });

  assert.equal(parsed.releases[1].version, "2026.1.5");
  assert.equal(parsed.releases[1].tag, "v2026.01.05");
});

test("buildLatestManifest builds Tauri updater entries when signatures exist and falls back cleanly when unsigned", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "release-meta-test-"));
  try {
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-linux-x86_64.AppImage"), "linux-bin");
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-linux-x86_64.AppImage.sig"), "LINUX_SIG\n");
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-macos-universal.app.tar.gz"), "mac-bin");
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-macos-universal.app.tar.gz.sig"), "MAC_SIG");
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-windows-x86_64-setup.exe"), "win-bin");
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-windows-x86_64-setup.exe.sig"), "WIN_SIG");
    fs.writeFileSync(path.join(dir, "demo-v2026.01.03-android.apk"), "apk-bin");

    const signed = buildLatestManifest({
      tag: "v2026.01.03",
      repository: "example/repo",
      brandSlug: "demo",
      assetsDir: dir,
      notes: "Release summary",
      pubDate: "2026-01-03T00:00:00Z",
    });

    assert.equal(signed.version, "2026.1.3");
    assert.equal(signed.tag, "v2026.01.03");
    assert.equal(signed.release_url, "https://github.com/example/repo/releases/tag/v2026.01.03");
    assert.equal(signed.platforms["linux-x86_64"].signature, "LINUX_SIG");
    assert.equal(
      signed.platforms["linux-x86_64"].url,
      "https://github.com/example/repo/releases/download/v2026.01.03/demo-v2026.01.03-linux-x86_64.AppImage",
    );
    assert.equal(signed.platforms["darwin-aarch64"].signature, "MAC_SIG");
    assert.equal(signed.platforms["darwin-x86_64"].signature, "MAC_SIG");
    assert.equal(signed.platforms["windows-x86_64"].signature, "WIN_SIG");
    assert.equal(
      signed.android.url,
      "https://github.com/example/repo/releases/download/v2026.01.03/demo-v2026.01.03-android.apk",
    );
    assert.match(signed.android.sha256, /^[0-9a-f]{64}$/);

    // Remove .sig files and test unsigned fallback
    for (const f of fs.readdirSync(dir)) {
      if (f.endsWith(".sig")) fs.rmSync(path.join(dir, f));
    }
    const unsigned = buildLatestManifest({
      tag: "v2026.01.03",
      repository: "example/repo",
      brandSlug: "demo",
      assetsDir: dir,
    });
    assert.deepEqual(unsigned.platforms, {});
    assert.ok(unsigned.android.url.endsWith("-android.apk"));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
