import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceViaFiles,
  fillCodeEditor,
  getBaseUrl,
  getWorkbenchAndFilesFrames,
  launchApp,
  sleep,
  waitForSurfaceSettled,
} from "../helpers.mjs";

test("Portrait Tablet vertical BSP split & Mobile Activity Stack form factors", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const screenshotsDir = process.env.NOOSALT_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  await bootApp(page, `${baseUrl}/?profile=pw-responsive`);
  await createIdentity(page);
  await createSpaceViaFiles(page, "Responsive Space");

  const { workbenchFrame, filesFrame } = await getWorkbenchAndFilesFrames(page, "Responsive Space");
  await filesFrame.locator("#newFileBtn").click();
  const fileModalInput = filesFrame.locator('.ns-modal input[type="text"]');
  await fileModalInput.waitFor({ timeout: 15000 });
  await fileModalInput.fill("notes.md");
  await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();

  const notesIframeEl = page
    .locator('iframe[data-role="window"][data-app-id="sys.markdown"]:not([inert])')
    .first();
  await waitForSurfaceSettled(notesIframeEl, 25000);
  const notesEditor = page
    .frameLocator('iframe[data-role="window"][data-app-id="sys.markdown"]:not([inert])')
    .first();
  await notesEditor.locator("#tabHistoryBtn:not([disabled])").waitFor({ state: "visible", timeout: 25000 });
  await fillCodeEditor(page, notesEditor, "responsive-layout-note");
  const saveBtn = notesEditor.locator("#saveBtn:not([disabled])");
  await saveBtn.waitFor({ state: "visible", timeout: 20000 });
  await saveBtn.click();
  await notesEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

  // 1. Portrait Tablet (768x980) form factor check: single Dock rail + real vertical BSP split!
  await page.setViewportSize({ width: 768, height: 980 });
  await sleep(300);
  const closeNotesBtn = workbenchFrame
    .locator('[role="tab"]', { hasText: "notes.md" })
    .locator('button[aria-label="Close"]')
    .first();
  if ((await closeNotesBtn.count()) > 0) {
    await closeNotesBtn.click();
    await sleep(150);
  }
  await page
    .locator('iframe[data-role="window"][data-app-id="sys.markdown"]')
    .waitFor({ state: "detached", timeout: 10000 });

  await launchApp(page, workbenchFrame, "sys.files");
  await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).first().dblclick();
  await workbenchFrame.locator('[data-testid="bsp-split-vertical"]').waitFor({ state: "visible", timeout: 15000 });
  const tabletFilesIframe = page
    .locator('iframe[data-role="window"][data-app-id="sys.files"]:not([inert])')
    .first();
  const tabletMdIframe = page
    .locator('iframe[data-role="window"][data-app-id="sys.markdown"]:not([inert])')
    .first();
  await waitForSurfaceSettled(tabletFilesIframe, 10000);
  await waitForSurfaceSettled(tabletMdIframe, 10000);
  const tabletFilesBox = await tabletFilesIframe.boundingBox();
  const tabletMdBox = await tabletMdIframe.boundingBox();
  assert(
    tabletFilesBox &&
      tabletMdBox &&
      tabletFilesBox.height >= 250 &&
      tabletMdBox.height >= 250 &&
      tabletFilesBox.y + tabletFilesBox.height <= tabletMdBox.y + 2,
    `Expected stacked vertical BSP split on Portrait Tablet, got files=${JSON.stringify(tabletFilesBox)} md=${JSON.stringify(tabletMdBox)}`,
  );
  await sleep(250);
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "tablet-768x980.png") });
  }

  // 2. Mobile (390x844) form factor check: Activity Stack (notes.md -> Files -> Mobile App Home) + centered header.
  await page.setViewportSize({ width: 390, height: 844 });
  await sleep(300);
  for (let step = 0; step < 5; step++) {
    if ((await workbenchFrame.locator('[data-testid="compact-back-btn"]').count()) === 0) break;
    await workbenchFrame.locator('[data-testid="compact-back-btn"]').click();
    await sleep(150);
  }
  await workbenchFrame.locator('[data-testid="mobile-app-home"]').waitFor({ state: "visible", timeout: 15000 });
  const mobileHomeBox = await workbenchFrame.locator('[data-testid="mobile-app-home"]').boundingBox();
  assert(
    mobileHomeBox && mobileHomeBox.x >= 0 && mobileHomeBox.x + mobileHomeBox.width <= 391,
    `Expected mobile App Home to fit cleanly within 390px viewport, got ${JSON.stringify(mobileHomeBox)}`,
  );
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "mobile-390x844.png") });
  }
  await workbenchFrame.locator('[data-testid="drawer-app-sys.files"]').click();
  await waitForSurfaceSettled(
    page
      .locator('iframe[data-role="window"][data-app-id="sys.files"]:not([inert])')
      .first(),
    15000,
  );
  const mobileHeaderEl = workbenchFrame.locator('[data-testid="compact-window-header"]');
  await mobileHeaderEl.waitFor({ state: "visible", timeout: 15000 });
  await mobileHeaderEl.evaluate(async (el) => {
    const anims = typeof el.getAnimations === "function" ? el.getAnimations({ subtree: true }) : [];
    if (anims.length > 0) {
      await Promise.allSettled(anims.map((a) => a.finished));
    }
  });
  const mobileHeaderBox = await mobileHeaderEl.boundingBox();
  const mobileTitleBox = await workbenchFrame
    .locator('[data-testid="compact-window-title"]')
    .boundingBox();
  const mobileBackBox = await workbenchFrame
    .locator('[data-testid="compact-back-btn"]')
    .boundingBox();
  const mobileCloseBox = await workbenchFrame
    .locator('[data-testid="compact-close-btn"]')
    .boundingBox();
  assert(
    mobileHeaderBox && mobileTitleBox && mobileBackBox && mobileCloseBox,
    `Expected mobile compact window header controls, got header=${JSON.stringify(mobileHeaderBox)} title=${JSON.stringify(mobileTitleBox)} back=${JSON.stringify(mobileBackBox)} close=${JSON.stringify(mobileCloseBox)}`,
  );
  const mobileHeaderCenterX = mobileHeaderBox.x + mobileHeaderBox.width / 2;
  const mobileTitleCenterX = mobileTitleBox.x + mobileTitleBox.width / 2;
  assert(
    Math.abs(mobileTitleCenterX - mobileHeaderCenterX) <= 1.5 &&
      mobileBackBox.x + mobileBackBox.width <= mobileTitleBox.x + 1 &&
      mobileTitleBox.x + mobileTitleBox.width <= mobileCloseBox.x + 1,
    `Expected mobile window title to be centered without overlapping controls: headerCenter=${mobileHeaderCenterX.toFixed(1)} titleCenter=${mobileTitleCenterX.toFixed(1)} back=${JSON.stringify(mobileBackBox)} title=${JSON.stringify(mobileTitleBox)} close=${JSON.stringify(mobileCloseBox)}`,
  );
  if (screenshotsDir) {
    await sleep(200);
    await page.screenshot({ path: path.join(screenshotsDir, "mobile-files-390x844.png") });
  }
});
