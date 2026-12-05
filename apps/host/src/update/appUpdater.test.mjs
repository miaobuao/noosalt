import assert from "node:assert/strict";
import test from "node:test";

import {
  aggregateChangelogBetween,
  buildUpdateAvailabilityFromNativeCheck,
  checkWebUpdate,
  compareSemver,
  normalizeSemver,
  parseChangelogDocument,
  parseLatestManifest,
  resolveUpdateActionMode,
  resolveWebBuildUpdate,
} from "./appUpdater.ts";

const SAMPLE_CHANGELOG = {
  schemaVersion: 1,
  generatedAt: "2026-03-01T00:00:00Z",
  latestVersion: "2026.3.1",
  latestTag: "v2026.03.01",
  releases: [
    {
      version: "2026.03.01",
      tag: "v2026.03.01",
      date: "2026-03-01",
      sections: [
        { title: "Features", items: [{ scope: "host", text: "Add automatic updater" }] },
      ],
    },
    {
      version: "2026.02.02",
      tag: "v2026.02.02",
      date: "2026-02-02",
      sections: [
        { title: "Bug Fixes", items: [{ text: "Fix offline relay reconnection" }] },
      ],
    },
    {
      version: "2026.01.01",
      tag: "v2026.01.01",
      date: "2026-01-01",
      sections: [
        { title: "Features", items: [{ text: "Initial release" }] },
      ],
    },
  ],
};

test("normalizeSemver and compareSemver handle CalVer leading zeros and prereleases", () => {
  assert.equal(normalizeSemver("v2026.01.03"), "2026.1.3");
  assert.equal(normalizeSemver("2026.04.00-rc.01"), "2026.4.0-rc.1");
  assert.equal(normalizeSemver("bad"), null);

  assert.equal(compareSemver("2026.01.03", "2026.1.3"), 0);
  assert.equal(compareSemver("2026.1.3", "2026.1.10"), -1);
  assert.equal(compareSemver("2026.3.1", "2026.2.9"), 1);
  assert.equal(compareSemver("2026.3.1-rc.1", "2026.3.1"), -1);
});

test("aggregateChangelogBetween collects strictly newer versions up to latest in descending order", () => {
  const doc = parseChangelogDocument(SAMPLE_CHANGELOG);
  assert.ok(doc);

  const range = aggregateChangelogBetween(doc, "2026.01.01", "2026.03.01");
  assert.deepEqual(
    range.map((r) => r.version),
    ["2026.3.1", "2026.2.2"],
  );

  // When skipping from 2026.2.2 -> 2026.3.1, only 2026.3.1 is shown
  const single = aggregateChangelogBetween(doc, "2026.2.2", "2026.3.1");
  assert.deepEqual(
    single.map((r) => r.version),
    ["2026.3.1"],
  );

  // Unsorted input is still sorted newest-first and deduplicated
  const shuffledDoc = parseChangelogDocument({
    schemaVersion: 1,
    releases: [
      SAMPLE_CHANGELOG.releases[1],
      SAMPLE_CHANGELOG.releases[0],
      SAMPLE_CHANGELOG.releases[0],
      SAMPLE_CHANGELOG.releases[2],
    ],
  });
  const sorted = aggregateChangelogBetween(shuffledDoc, "2026.1.1", "2026.3.1");
  assert.deepEqual(
    sorted.map((r) => r.version),
    ["2026.3.1", "2026.2.2"],
  );
});

test("parseLatestManifest rejects unsafe schemes and credentials", () => {
  const scriptSchemeUrl = ["javascript", "alert(1)"].join(":");
  const parsed = parseLatestManifest({
    version: "2026.03.01",
    tag: "v2026.03.01",
    release_url: scriptSchemeUrl,
    android: {
      url: "https://github.com/example/repo/releases/download/v2026.03.01/app.apk",
      sha256: "a".repeat(64),
    },
  });
  assert.ok(parsed);
  assert.equal(parsed.version, "2026.3.1");
  assert.equal(parsed.releaseUrl, null);
  assert.equal(
    parsed.androidUrl,
    "https://github.com/example/repo/releases/download/v2026.03.01/app.apk",
  );
  assert.equal(parsed.androidSha256, "a".repeat(64));

  const credManifest = parseLatestManifest({
    version: "2026.03.01",
    release_url: "https://user:pass@example.com/release",
    android: { url: "http://untrusted.example.com/app.apk" },
  });
  assert.ok(credManifest);
  assert.equal(credManifest.releaseUrl, null);
  assert.equal(credManifest.androidUrl, null);
});

test("resolveUpdateActionMode picks web-reload, desktop-auto, or external-download accurately", () => {
  const manifest = parseLatestManifest({
    version: "2026.3.1",
    tag: "v2026.03.01",
    release_url: "https://github.com/example/repo/releases/tag/v2026.03.01",
    android: {
      url: "https://github.com/example/repo/releases/download/v2026.03.01/app.apk",
    },
  });

  assert.deepEqual(
    resolveUpdateActionMode({ runtimeKind: "web", manifest }),
    { actionMode: "web-reload", downloadUrl: null },
  );
  assert.deepEqual(
    resolveUpdateActionMode({
      runtimeKind: "tauri",
      nativePlatform: "desktop",
      autoInstallReady: true,
      manifest,
    }),
    {
      actionMode: "desktop-auto",
      downloadUrl: "https://github.com/example/repo/releases/tag/v2026.03.01",
    },
  );
  assert.deepEqual(
    resolveUpdateActionMode({
      runtimeKind: "tauri",
      nativePlatform: "desktop",
      autoInstallReady: false,
      manifest,
    }),
    {
      actionMode: "external-download",
      downloadUrl: "https://github.com/example/repo/releases/tag/v2026.03.01",
    },
  );
  assert.deepEqual(
    resolveUpdateActionMode({
      runtimeKind: "tauri",
      nativePlatform: "android",
      autoInstallReady: false,
      manifest,
    }),
    {
      actionMode: "external-download",
      downloadUrl: "https://github.com/example/repo/releases/download/v2026.03.01/app.apk",
    },
  );
});

test("checkWebUpdate and buildUpdateAvailabilityFromNativeCheck produce identical aggregated results", async () => {
  const manifestRaw = {
    version: "2026.3.1",
    tag: "v2026.03.01",
    notes: "Fallback summary",
    release_url: "https://github.com/example/repo/releases/tag/v2026.03.01",
    android: {
      url: "https://github.com/example/repo/releases/download/v2026.03.01/app.apk",
    },
  };

  const mockFetch = async (url) => {
    if (url === "/updates/latest.json") {
      return new Response(JSON.stringify(manifestRaw), { status: 200 });
    }
    if (url === "/updates/changelog.json") {
      return new Response(JSON.stringify(SAMPLE_CHANGELOG), { status: 200 });
    }
    return new Response("Not Found", { status: 404 });
  };

  const webUpdate = await checkWebUpdate("2026.1.1", mockFetch);
  assert.ok(webUpdate);
  assert.equal(webUpdate.actionMode, "web-reload");
  assert.equal(webUpdate.latestVersion, "2026.3.1");
  assert.deepEqual(
    webUpdate.releases.map((r) => r.version),
    ["2026.3.1", "2026.2.2"],
  );

  // Up-to-date returns null
  assert.equal(await checkWebUpdate("2026.3.1", mockFetch), null);

  // Offline / network errors stay completely silent
  const failingFetch = async () => {
    throw new Error("offline");
  };
  assert.equal(await checkWebUpdate("2026.1.1", failingFetch), null);

  // Build-only fallback (e.g. SW waiting without manifests) still resolves cleanly
  const buildFallback = await resolveWebBuildUpdate("2026.1.1", "abc123", failingFetch);
  assert.equal(buildFallback.actionMode, "web-reload");
  assert.equal(buildFallback.latestVersion, null);
  assert.deepEqual(buildFallback.releases, []);

  // Native desktop check produces identical aggregated release list
  const desktopUpdate = buildUpdateAvailabilityFromNativeCheck({
    currentVersion: "2026.1.1",
    platform: "desktop",
    manifest: manifestRaw,
    changelog: SAMPLE_CHANGELOG,
    autoInstallReady: true,
  });
  assert.ok(desktopUpdate);
  assert.equal(desktopUpdate.actionMode, "desktop-auto");
  assert.deepEqual(desktopUpdate.releases, webUpdate.releases);
});
