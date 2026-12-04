import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "@playwright/test";
import {
  bootApp,
  closeAppDrawer,
  createIdentity,
  createSpaceViaFiles,
  fillCodeEditor,
  fillHostTextBox,
  getBaseUrl,
  getWorkbenchAndFilesFrames,
  getWorkbenchFrame,
  launchApp,
  openAppDrawer,
  sleep,
  waitForClipboardHex,
  waitForSurfaceSettled,
} from "../helpers.mjs";

test("Flat Stage, lazy-loading, Members invite isolation, BSP split, Save As, Quick Switcher, Settings", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const screenshotsDir = process.env.PW_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  const sysAppRequests = [];
  page.on("request", (req) => {
    const url = req.url();
    if (url.includes("/sys-apps/")) {
      sysAppRequests.push(url);
    }
  });

  await bootApp(page, `${baseUrl}/?profile=pw-stage-apps`);
  await createIdentity(page);

  const { workbenchIframeEl, workbenchFrame } = await getWorkbenchFrame(page);
  await createSpaceViaFiles(page, "Desktop Space");

  // 1. Flat Stage & Workbench invariants: ZERO nested iframes, strict allow-scripts only.
  const { filesIframeEl, filesFrame } = await getWorkbenchAndFilesFrames(page, "Desktop Space");
  assert(
    (await page.getByRole("button", { name: "Desktop", exact: true }).count()) === 0,
    "Legacy dual-track Desktop toggle must not exist in outer host chrome",
  );
  assert(
    (await workbenchIframeEl.getAttribute("sandbox")) === "allow-scripts",
    `Expected workbench iframe sandbox="allow-scripts", got ${JSON.stringify(await workbenchIframeEl.getAttribute("sandbox"))}`,
  );
  assert(
    (await workbenchIframeEl.getAttribute("data-app-id")) === "sys.workbench",
    `Expected workbench data-app-id=sys.workbench, got ${JSON.stringify(await workbenchIframeEl.getAttribute("data-app-id"))}`,
  );
  assert(
    (await workbenchFrame.locator("iframe").count()) === 0,
    "Flat Stage invariant violated: Workbench MUST NOT embed nested child iframes",
  );
  assert(
    (await filesIframeEl.getAttribute("sandbox")) === "allow-scripts",
    `Expected sibling Files iframe sandbox="allow-scripts", got ${JSON.stringify(await filesIframeEl.getAttribute("sandbox"))}`,
  );

  const wbPrimary = await workbenchFrame
    .locator(":root")
    .evaluate((el) => getComputedStyle(el).getPropertyValue("--ui-primary").trim());
  const filesSurface = await filesFrame
    .locator(":root")
    .evaluate((el) => getComputedStyle(el).getPropertyValue("--ui-surface").trim());
  assert(wbPrimary.length > 0, "Expected --ui-primary injected on Workbench");
  assert(filesSurface.length > 0, "Expected --ui-surface injected on Files App");

  // Verify lazy loading of non-booted system apps.
  for (const lazyApp of [
    "sys.chat",
    "sys.terminal",
    "sys.members",
    "sys.markdown",
    "sys.text-editor",
    "sys.settings",
  ]) {
    assert(
      !sysAppRequests.some((u) => u.includes(`/sys-apps/apps/${lazyApp}/`)),
      `${lazyApp} assets must not be fetched eagerly on boot, saw: ${JSON.stringify(sysAppRequests)}`,
    );
  }

  // 2. Launch global self-hosted Members app from System & Global in App Drawer
  //    -> verify zero duplicate Space sections in Drawer, hidden Files iframe becomes inert,
  //       auto-selected Desktop Space, & Trusted Invite isolates secret.
  await openAppDrawer(workbenchFrame);
  const duplicateSpaceSections = await workbenchFrame
    .locator('[data-testid^="drawer-section-space-"]')
    .count();
  assert(
    duplicateSpaceSections === 0,
    `Expected zero duplicate Space sections in App Drawer when no Space-scoped third-party apps are installed, got ${duplicateSpaceSections}`,
  );
  await closeAppDrawer(workbenchFrame);

  const { appIframeEl: membersIframeEl, appFrame: membersFrame } = await launchApp(
    page,
    workbenchFrame,
    "sys.members",
  );
  await membersFrame
    .locator("#membersTitle")
    .getByText("Desktop Space", { exact: true })
    .waitFor({ state: "visible", timeout: 15000 });
  assert(
    (await membersIframeEl.getAttribute("sandbox")) === "allow-scripts",
    "Members app iframe must stay sandboxed with allow-scripts only",
  );
  const filesInertWhileHidden = await page
    .locator('iframe[data-role="window"][data-app-id="sys.files"]')
    .first()
    .evaluate((el) => Boolean(el.inert));
  assert(
    filesInertWhileHidden,
    "Hidden Files sibling iframe must be marked inert when replaced in the active leaf",
  );
  await membersFrame.locator("[data-member-id]").first().waitFor({ timeout: 15000 });
  await membersFrame.getByText("Owner", { exact: true }).first().waitFor({ timeout: 10000 });
  await membersFrame.getByText("You", { exact: true }).first().waitFor({ timeout: 10000 });

  await membersFrame.locator("#createInviteBtn").click();
  await page.getByText("Confirm Space Invitation").first().waitFor({ timeout: 15000 });
  await page.getByRole("button", { name: "Create Invite", exact: true }).click();
  const copyInviteBtn = page.getByRole("button", { name: "Copy", exact: true });
  await copyInviteBtn.waitFor({ timeout: 20000 });
  await copyInviteBtn.click();
  const inviteBundleHex = await waitForClipboardHex(page, 15000);
  await page.getByRole("button", { name: "Done", exact: true }).click();

  await membersFrame.locator("#inviteStatus").getByText(/^Invitation created · #/).waitFor({ timeout: 15000 });
  const membersBodyText = await membersFrame.locator("body").innerText();
  assert(
    !membersBodyText.includes(inviteBundleHex),
    "Invitation secret bundleHex must never leak into sandboxed Members iframe DOM",
  );

  // 3. Create notes.md in Files -> auto-opens Markdown via sys.open in a horizontal BSP split -> save & verify history.
  await launchApp(page, workbenchFrame, "sys.files");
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
  await fillCodeEditor(page, notesEditor, "hello-os-kernel");
  assert(
    sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.markdown/assets/main.js")),
    `Expected Markdown main.js to be lazily fetched when opening notes.md, saw: ${JSON.stringify(sysAppRequests)}`,
  );
  const saveBtn = notesEditor.locator("#saveBtn:not([disabled])");
  await saveBtn.waitFor({ state: "visible", timeout: 20000 });
  await saveBtn.click();
  await notesEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

  // Assert real horizontal BSP split on Desktop (1280x800): Files left | Markdown right, both visible & non-overlapping!
  await workbenchFrame.locator('[data-testid="bsp-split-horizontal"]').waitFor({ state: "visible", timeout: 10000 });
  await filesFrame.locator('[data-testid="files-places-sidebar"]').waitFor({ state: "visible", timeout: 10000 });
  await filesFrame.locator("#breadcrumbs").getByText("Desktop Space", { exact: true }).first().waitFor({ state: "visible", timeout: 10000 });
  const desktopFilesIframe = page
    .locator('iframe[data-role="window"][data-app-id="sys.files"]:not([inert])')
    .first();
  const desktopMdIframe = page
    .locator('iframe[data-role="window"][data-app-id="sys.markdown"]:not([inert])')
    .first();
  await waitForSurfaceSettled(desktopFilesIframe, 10000);
  await waitForSurfaceSettled(desktopMdIframe, 10000);
  const desktopFilesBox = await desktopFilesIframe.boundingBox();
  const desktopMdBox = await desktopMdIframe.boundingBox();
  assert(
    desktopFilesBox &&
      desktopMdBox &&
      desktopFilesBox.width >= 300 &&
      desktopMdBox.width >= 300 &&
      desktopFilesBox.x + desktopFilesBox.width <= desktopMdBox.x + 2,
    `Expected side-by-side horizontal BSP split on Desktop, got files=${JSON.stringify(desktopFilesBox)} md=${JSON.stringify(desktopMdBox)}`,
  );
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-1280x800.png") });
    await openAppDrawer(workbenchFrame);
    await sleep(180);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-drawer-1280x800.png") });
    await closeAppDrawer(workbenchFrame);
  }

  const notesByteLen = Buffer.byteLength("hello-os-kernel", "utf8");
  await notesEditor.locator("#tabHistoryBtn").click();
  await notesEditor.locator('[data-testid="history-view"]').getByText(new RegExp(`\\b${notesByteLen} B\\b`)).first().waitFor({ timeout: 15000 });
  await notesEditor.locator("#tabHistoryBtn").click();

  // 4. Launch global Text Editor -> Trusted Save As modal (defaults to Desktop Space) -> scratch.txt appears in Files.
  const { appFrame: scratchEditor } = await launchApp(
    page,
    workbenchFrame,
    "sys.text-editor",
  );
  assert(
    sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.text-editor/assets/main.js")),
    `Expected Text Editor main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
  );
  await fillCodeEditor(page, scratchEditor, "scratch-saved-via-host");
  await scratchEditor.locator("#saveBtn").click();

  await page.getByText("Save As").first().waitFor({ timeout: 15000 });
  await fillHostTextBox(page, "scratch.txt", { nth: -1 });
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await scratchEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

  await launchApp(page, workbenchFrame, "sys.files");
  await filesFrame.locator("#entries").getByRole("button", { name: "scratch.txt", exact: true }).waitFor({ timeout: 15000 });

  // 4b. Verify unified physical-root exploration from `/` up/down, two-root layout (`data`, `.meta`), `/local`, and in-app AppendLog inspection.
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-files-workspace.png") });
  }
  await filesFrame.locator("#breadcrumbs").getByRole("button", { name: "Desktop Space", exact: true }).click();
  for (const partName of ["data", ".meta"]) {
    await filesFrame.locator("#entries").getByRole("button", { name: partName, exact: true }).first().waitFor({ timeout: 15000 });
  }
  const dirActionsHidden = await filesFrame.locator("#dirActions").evaluate((el) => getComputedStyle(el).display === "none");
  assert(dirActionsHidden, "Space volume root must not show write toolbar buttons");
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-files-partitions.png") });
  }

  await filesFrame.locator("#entries").getByRole("button", { name: ".meta", exact: true }).first().dblclick();
  await filesFrame.locator("#entries").getByRole("button", { name: "members", exact: true }).first().waitFor({ timeout: 15000 });
  await filesFrame.locator("#entries").getByRole("button", { name: "members", exact: true }).first().dblclick();
  await filesFrame.locator("#entries").getByRole("button", { name: "profiles", exact: true }).first().waitFor({ timeout: 15000 });
  await filesFrame.locator("#entries").getByRole("button", { name: "profiles", exact: true }).first().dblclick();
  await filesFrame.locator('[data-testid="file-inspector-modal"]').waitFor({ state: "visible", timeout: 15000 });
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-files-inspector.png") });
  }
  await filesFrame.locator('[data-testid="file-inspector-modal"]').getByRole("button", { name: "Close", exact: true }).click();
  await filesFrame.locator('[data-testid="file-inspector-modal"]').waitFor({ state: "detached", timeout: 10000 });

  await filesFrame.locator('[data-testid="system-place-root"]').click();
  for (const sysEntry of ["local", "spaces", "sys", "var"]) {
    await filesFrame.locator("#entries").getByRole("button", { name: sysEntry, exact: true }).first().waitFor({ timeout: 15000 });
  }
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-files-root.png") });
  }

  await filesFrame.locator('[data-testid="system-place-local"]').click();
  await filesFrame.locator('[data-testid="active-volume-trust-pill"]').getByText("Read-only", { exact: true }).waitFor({ timeout: 10000 });
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-files-local.png") });
  }
  await filesFrame.locator('[data-testid="files-places-sidebar"]').getByText("Desktop Space", { exact: true }).first().click();
  await filesFrame.locator("#entries").getByRole("button", { name: "scratch.txt", exact: true }).waitFor({ timeout: 15000 });

  // 5. Open Quick Switcher -> fuzzy search -> launch Terminal lazily.
  assert(
    !sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.terminal/")),
    `Terminal assets must stay unfetched until opened, saw: ${JSON.stringify(sysAppRequests)}`,
  );
  await workbenchFrame.locator('[data-testid="open-quick-switcher"]').click();
  await workbenchFrame.locator('[data-testid="quick-switcher-overlay"]').waitFor({ state: "visible", timeout: 10000 });
  await workbenchFrame.locator('[data-testid="quick-switcher-overlay"] input').fill("term");
  await workbenchFrame.locator('[data-testid="quick-switcher-overlay"] input').press("Enter");
  const termFrame = page
    .frameLocator('iframe[data-role="window"][data-app-id="sys.terminal"]:not([inert])')
    .first();
  await termFrame.locator("#terminalStage").waitFor({ state: "visible", timeout: 20000 });
  assert(
    sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.terminal/assets/main.js")),
    `Expected Terminal main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
  );

  // 6. Launch self-hosted Settings sys-app lazily from Dock -> verify live state & trusted Devices modal.
  const { appIframeEl: settingsIframeEl, appFrame: settingsFrame } = await launchApp(
    page,
    workbenchFrame,
    "sys.settings",
  );
  assert(
    (await settingsIframeEl.getAttribute("sandbox")) === "allow-scripts",
    "Settings sys-app iframe must stay sandboxed with allow-scripts only",
  );
  assert(
    sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.settings/assets/main.js")),
    `Expected Settings main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
  );
  await settingsFrame.locator('[data-testid="settings-app-root"]').waitFor({ state: "visible", timeout: 15000 });
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-settings-1280x800.png") });
  }
  await settingsFrame.locator('[data-testid="settings-nav-devices"]').click();
  await settingsFrame.locator('[data-testid="settings-open-pairing-btn"]').click();
  await page.getByRole("button", { name: "Generate Offer", exact: true }).waitFor({ timeout: 15000 });
  await page.keyboard.press("Escape");
});
