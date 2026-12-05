import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import { bootApp, getBaseUrl } from "../helpers.mjs";

const MOCK_LATEST_JSON = {
  version: "2026.3.1",
  tag: "v2026.03.01",
  notes: "Fallback release notes.",
  pub_date: "2026-03-01T12:00:00Z",
  release_url: "https://github.com/example/workspace/releases/tag/v2026.03.01",
  platforms: {},
  android: {
    url: "https://github.com/example/workspace/releases/download/v2026.03.01/app-v2026.03.01-android.apk",
  },
};

const MOCK_CHANGELOG_JSON = {
  schemaVersion: 1,
  generatedAt: "2026-03-01T12:00:00Z",
  latestVersion: "2026.3.1",
  latestTag: "v2026.03.01",
  releases: [
    {
      version: "2026.03.01",
      tag: "v2026.03.01",
      date: "2026-03-01",
      sections: [
        {
          title: "Breaking Changes",
          items: [
            {
              scope: "sync",
              text: "Require updated handshake header",
              details: ["Upgrade all devices to stay in sync."],
            },
          ],
        },
        {
          title: "Features",
          items: [
            {
              scope: "host",
              text: "Add unified app updater & aggregated changelog modal <img src=x onerror=window.__xss=1>",
            },
            {
              scope: "push",
              text: "Add background push relay onboarding and private invite QR codes",
            },
            {
              scope: "files",
              text: "Support drag-and-drop folder upload with incremental progress",
            },
          ],
        },
        {
          title: "Bug Fixes",
          items: [
            {
              scope: "chat",
              text: "Prevent scroll jump when media previews finish decoding",
            },
            {
              scope: "storage",
              text: "Persist directory snapshot cache uniformly across Web and Native",
            },
          ],
        },
      ],
    },
    {
      version: "2026.02.02",
      tag: "v2026.02.02",
      date: "2026-02-02",
      sections: [
        {
          title: "Performance",
          items: [
            {
              scope: "wasm",
              text: "Trim release binary and APK sizes with thin LTO and size optimization",
            },
          ],
        },
        {
          title: "Bug Fixes",
          items: [
            {
              scope: "relay",
              text: "Fix automatic reconnection backoff after sleep",
            },
            {
              scope: "directory",
              text: "Retry transient directory outages with exponential backoff",
            },
          ],
        },
      ],
    },
    {
      version: "2026.01.05",
      tag: "v2026.01.05",
      date: "2026-01-05",
      sections: [
        {
          title: "Features",
          items: [
            {
              scope: "workbench",
              text: "Add vertical split layout for portrait tablets and compact mobile dock",
            },
          ],
        },
      ],
    },
    {
      version: "0.1.0",
      tag: "v0.1.0",
      date: "2026-01-01",
      sections: [
        {
          title: "Features",
          items: [{ text: "Old baseline entry that must NOT appear in range" }],
        },
      ],
    },
  ],
};

test("Web auto-update detects newer version, aggregates changelog range safely, and reloads on click", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const screenshotsDir = process.env.PW_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  const pageErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  let serveNewVersion = true;
  await page.route("**/updates/latest.json", async (route) => {
    if (!serveNewVersion) {
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ ...MOCK_LATEST_JSON, version: "0.1.0", tag: "v0.1.0" }),
      });
      return;
    }
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(MOCK_LATEST_JSON),
    });
  });

  await page.route("**/updates/changelog.json", async (route) => {
    await route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify(MOCK_CHANGELOG_JSON),
    });
  });

  await bootApp(page, `${baseUrl}/?profile=pw-app-update`);

  // 1. Floating update pill appears with the detected latest version
  const banner = page.locator('[data-testid="version-mismatch-banner"]');
  await expect(banner).toBeVisible({ timeout: 15_000 });
  await expect(banner).toContainText("2026.3.1");

  // 2. Click "View update" to inspect aggregated changelog BEFORE refreshing
  await page.locator('[data-testid="app-update-open-modal"]').click();
  const modal = page.locator('[data-testid="app-update-modal"]');
  await expect(modal).toBeVisible({ timeout: 10_000 });

  // Aggregated releases strictly > 0.1.0 and <= 2026.3.1 in newest-first order
  const list = modal.locator('[data-testid="app-update-changelog-list"]');
  await expect(list).toBeVisible();
  const listText = await list.innerText();
  assert.ok(listText.includes("v2026.3.1"), "missing latest release v2026.3.1");
  assert.ok(listText.includes("v2026.2.2"), "missing intermediate release v2026.2.2");
  assert.ok(
    listText.indexOf("v2026.3.1") < listText.indexOf("v2026.2.2"),
    "releases must be ordered newest-first",
  );
  assert.ok(
    !listText.includes("Old baseline entry"),
    "current version 0.1.0 entry must be excluded from aggregated range",
  );
  assert.ok(
    listText.includes("Require updated handshake header"),
    "breaking change entry missing",
  );
  assert.ok(
    listText.includes("Fix automatic reconnection backoff after sleep"),
    "intermediate bug fix entry missing",
  );

  // Zero XSS: untrusted HTML tags inside changelog text render strictly as literal text
  const xssFlag = await page.evaluate(() => Boolean(window.__xss));
  assert.equal(xssFlag, false, "changelog content must never execute HTML/JS");

  // Optional visual audit captures across desktop, half-screen, mobile, light & dark modes
  if (screenshotsDir) {
    const viewports = [
      { name: "desktop-1440", width: 1440, height: 900 },
      { name: "half-768", width: 768, height: 900 },
      { name: "mobile-390", width: 390, height: 844 },
    ];
    for (const scheme of ["light", "dark"]) {
      await page.emulateMedia({ colorScheme: scheme });
      for (const vp of viewports) {
        await page.setViewportSize({ width: vp.width, height: vp.height });
        await page.waitForTimeout(150);
        await page.screenshot({
          path: path.join(screenshotsDir, `update-modal-${scheme}-${vp.name}.png`),
        });
      }
    }
    await page.emulateMedia({ colorScheme: "light" });
    await page.setViewportSize({ width: 1280, height: 800 });
  }

  // 3. Clicking primary CTA refreshes the page to load the new build
  serveNewVersion = false;
  const navPromise = page.waitForNavigation({ waitUntil: "domcontentloaded" });
  await modal.locator('[data-testid="app-update-primary-action"]').click();
  await navPromise;

  // After reload with matching version, update banner stays hidden
  await page.waitForTimeout(600);
  await expect(page.locator('[data-testid="version-mismatch-banner"]')).toBeHidden();
  assert.deepEqual(pageErrors, []);
});

test("Web auto-update stays silent when offline or update manifest is absent", async ({ page }) => {
  const baseUrl = getBaseUrl();
  const pageErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message));

  await page.route("**/updates/latest.json", (route) => route.abort("failed"));
  await bootApp(page, `${baseUrl}/?profile=pw-app-update-offline`);

  await page.waitForTimeout(600);
  await expect(page.locator('[data-testid="version-mismatch-banner"]')).toBeHidden();
  assert.deepEqual(pageErrors, []);
});
