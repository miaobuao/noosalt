import assert from "node:assert/strict";

export function getBaseUrl() {
  const baseUrl = process.env.PW_BASE_URL;
  assert(baseUrl, "PW_BASE_URL must be initialized by globalSetup");
  return baseUrl;
}

export function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function bootApp(page, url) {
  const pageErrors = [];
  const onPageError = (err) => pageErrors.push(err.message || String(err));
  page.on("pageerror", onPageError);

  try {
    await page.goto(url, { waitUntil: "domcontentloaded" });
    const placeholder = page.locator("flt-semantics-placeholder");
    await placeholder.waitFor({ state: "attached", timeout: 25000 });
    await placeholder.evaluate((el) => el.click());
    await page.waitForFunction(
      () =>
        document.querySelectorAll('[role="button"], [role="tab"], [role="textbox"]').length > 0 ||
        Boolean(document.querySelector("flt-semantics")?.textContent?.trim()) ||
        Boolean(document.querySelector('iframe[data-surface-id="wm"]')),
      { timeout: 25000 },
    );
    if (pageErrors.length > 0) {
      throw new Error(`Uncaught pageerror(s): ${pageErrors.join("; ")}`);
    }
  } finally {
    page.off("pageerror", onPageError);
  }
}

export async function fillFlutterTextBox(page, text, { nth = -1 } = {}) {
  const boxes = page.locator('[role="textbox"], input, textarea');
  await boxes.first().waitFor({ state: "attached", timeout: 15000 });
  const count = await boxes.count();
  const idx = nth < 0 ? count - 1 : nth;
  const target = boxes.nth(idx);
  await target.click({ force: true });
  await sleep(80);
  // After tapping a Flutter semantics textbox, Flutter focuses a real <input> or <textarea>.
  const activeEditable = page.locator("input:focus, textarea:focus");
  if ((await activeEditable.count()) > 0) {
    await activeEditable.first().fill(text);
  } else {
    await target.fill(text);
  }
}

export async function fillCodeEditor(page, editorFrame, text) {
  const content = editorFrame.locator("#editor .cm-content");
  await content.waitFor({ state: "visible", timeout: 25000 });
  await content.click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.press("Backspace");
  if (text.length > 0) {
    await page.keyboard.insertText(text);
  }
}

export async function readCodeEditor(editorFrame) {
  const content = editorFrame.locator("#editor .cm-content");
  await content.waitFor({ state: "visible", timeout: 25000 });
  return content.evaluate((el) =>
    Array.from(el.querySelectorAll(".cm-line"))
      .map((line) => line.textContent ?? "")
      .join("\n"),
  );
}

export async function waitForButtonEnabled(page, name, timeoutMs = 15000) {
  const btn = page.getByRole("button", { name, exact: true }).first();
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if ((await btn.count()) > 0) {
      const disabled = await btn.evaluate(
        (el) => el.getAttribute("aria-disabled") === "true" || el.hasAttribute("disabled"),
      );
      if (!disabled) return;
    }
    await sleep(100);
  }
  throw new Error(`Timed out waiting for button "${name}" to become enabled`);
}

export async function fillFlutterFieldByName(page, name, text) {
  const target = page.getByRole("textbox", { name }).first();
  await target.waitFor({ state: "attached", timeout: 15000 });
  await target.click({ force: true });
  await sleep(80);
  const activeEditable = page.locator("input:focus, textarea:focus");
  if ((await activeEditable.count()) > 0) {
    await activeEditable.first().fill(text);
  } else {
    await target.fill(text);
  }
}

export async function waitForClipboardMatch(page, regex, label, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const text = (await page.evaluate(() => navigator.clipboard.readText())).trim();
    if (regex.test(text)) {
      return text;
    }
    await sleep(100);
  }
  throw new Error(`Timed out reading ${label} from clipboard`);
}

export async function waitForClipboardHex(page, timeoutMs = 10000) {
  return waitForClipboardMatch(
    page,
    /^[0-9a-fA-F]{32,}$/,
    "hex bundle",
    timeoutMs,
  );
}

export async function createIdentity(
  page,
  { password = "pw-recovery-pass-1234", hint = "" } = {},
) {
  await page.getByRole("button", { name: "Create Identity", exact: true }).click();
  await fillFlutterFieldByName(page, /^Recovery Password/, password);
  await fillFlutterFieldByName(page, /^Confirm Recovery Password/, password);
  if (hint) {
    await fillFlutterFieldByName(page, /^Password Hint/, hint);
  }
  const genBtn = page.getByRole("button", {
    name: "Generate Encrypted Card",
    exact: true,
  });
  await waitForButtonEnabled(page, "Generate Encrypted Card", 15000);
  await genBtn.click();

  const copyBtn = page.getByRole("button", {
    name: "Copy Recovery Text",
    exact: true,
  });
  await copyBtn.waitFor({ timeout: 25000 });
  await copyBtn.click();
  const armor = await waitForClipboardMatch(
    page,
    /^space-recovery-v1:/,
    "encrypted recovery armor",
    15000,
  );
  const confirmBtn = page.getByRole("button", { name: "I Have Saved It", exact: true });
  await waitForButtonEnabled(page, "I Have Saved It", 10000);
  await confirmBtn.click();
  await waitForWorkbenchReady(page, 25000);
  return { armor, password };
}

export async function getWorkbenchFrame(page, timeout = 25000) {
  const workbenchIframeEl = page.locator('iframe[data-surface-id="wm"]').first();
  await workbenchIframeEl.waitFor({ state: "attached", timeout });
  const workbenchFrame = page.frameLocator('iframe[data-surface-id="wm"]').first();
  await workbenchFrame.locator('[data-testid="workbench-root"]').waitFor({ state: "visible", timeout });
  return { workbenchIframeEl, workbenchFrame };
}

export async function waitForWorkbenchReady(page, timeout = 25000) {
  const { workbenchFrame } = await getWorkbenchFrame(page, timeout);
  await workbenchFrame
    .locator('[data-testid="workbench-dock"], [data-testid="mobile-app-home"]')
    .first()
    .waitFor({ state: "visible", timeout });
  return workbenchFrame;
}

export async function openAppDrawer(workbenchFrame, { timeout = 15000 } = {}) {
  const overlay = workbenchFrame.locator('[data-testid="app-drawer-overlay"]');
  if ((await overlay.count()) === 0) {
    await workbenchFrame.locator('[data-testid="dock-launcher-btn"]').click();
    await overlay.waitFor({ state: "visible", timeout });
  }
  return overlay;
}

export async function closeAppDrawer(workbenchFrame) {
  const overlay = workbenchFrame.locator('[data-testid="app-drawer-overlay"]');
  if ((await overlay.count()) > 0) {
    const closeBtn = overlay.locator('button[aria-label="Close"]').first();
    if ((await closeBtn.count()) > 0) {
      await closeBtn.click();
    } else {
      await overlay.click({ position: { x: 8, y: 8 } });
    }
    await overlay.waitFor({ state: "detached", timeout: 10000 }).catch(() => {});
  }
}

export async function waitForSurfaceSettled(iframeLocator, timeout = 25000) {
  await iframeLocator.waitFor({ state: "visible", timeout });
  const handle = await iframeLocator.elementHandle({ timeout });
  if (!handle) return;
  try {
    await handle.evaluate(async (el) => {
      const anims = typeof el.getAnimations === "function" ? el.getAnimations() : [];
      if (anims.length === 0) return;
      await Promise.allSettled(anims.map((a) => a.finished));
    });
  } finally {
    await handle.dispose();
  }
}

export async function launchApp(page, workbenchFrame, appId, { spaceName = null, timeout = 25000 } = {}) {
  if (!spaceName) {
    const dockBtn = workbenchFrame.locator(`[data-testid="dock-app-${appId}"]`).first();
    if ((await dockBtn.count()) > 0) {
      await dockBtn.click();
    } else {
      await openAppDrawer(workbenchFrame, { timeout });
      const tile = workbenchFrame.locator(`[data-testid="drawer-app-${appId}"]`).first();
      await tile.waitFor({ state: "visible", timeout });
      await tile.click();
    }
  } else {
    await openAppDrawer(workbenchFrame, { timeout });
    const section = workbenchFrame
      .locator(`[data-testid^="drawer-section-space-"][data-space-name="${spaceName}"]`)
      .first();
    await section.waitFor({ state: "visible", timeout });
    const tile = section.locator(`[data-app-id="${appId}"]`).first();
    await tile.waitFor({ state: "visible", timeout });
    await tile.click();
  }
  const appIframeEl = page
    .locator(`iframe[data-role="window"][data-app-id="${appId}"]:not([inert])`)
    .first();
  await waitForSurfaceSettled(appIframeEl, timeout);
  const appFrame = page
    .frameLocator(`iframe[data-role="window"][data-app-id="${appId}"]:not([inert])`)
    .first();
  return { appIframeEl, appFrame };
}

export async function getWorkbenchAndFilesFrames(page, spaceName, { timeout = 25000 } = {}) {
  const { workbenchIframeEl, workbenchFrame } = await getWorkbenchFrame(page, timeout);
  const { appIframeEl: filesIframeEl, appFrame: filesFrame } = await launchApp(
    page,
    workbenchFrame,
    "sys.files",
    { timeout },
  );
  await filesFrame.locator('[data-testid="toggle-places-btn"]').waitFor({ state: "visible", timeout });
  if (spaceName) {
    const places = filesFrame.locator('[data-testid="files-places-sidebar"]');
    if ((await places.count()) === 0) {
      await filesFrame.locator('[data-testid="toggle-places-btn"]').click();
      await places.waitFor({ state: "visible", timeout });
    }
    const volBtn = filesFrame
      .locator('[data-testid^="volume-item-"]', { hasText: spaceName })
      .first();
    await volBtn.waitFor({ state: "visible", timeout });
    await volBtn.click();
    await filesFrame.locator("#breadcrumbs").getByText(spaceName, { exact: true }).first().waitFor({ timeout });
  }
  await filesFrame.locator("#newFileBtn").waitFor({ state: "visible", timeout });
  return { workbenchIframeEl, workbenchFrame, filesIframeEl, filesFrame };
}

export async function waitForSpaceVolume(page, spaceName, { timeout = 25000 } = {}) {
  const { filesFrame } = await getWorkbenchAndFilesFrames(page, null, { timeout });
  const places = filesFrame.locator('[data-testid="files-places-sidebar"]');
  if ((await places.count()) === 0) {
    await filesFrame.locator('[data-testid="toggle-places-btn"]').click();
    await places.waitFor({ state: "visible", timeout });
  }
  await filesFrame
    .locator('[data-testid^="volume-item-"]', { hasText: spaceName })
    .first()
    .waitFor({ state: "visible", timeout });
}

export async function assertSpaceVolumeAbsent(page, spaceName, message) {
  const { filesFrame } = await getWorkbenchAndFilesFrames(page, null, { timeout: 20000 });
  const places = filesFrame.locator('[data-testid="files-places-sidebar"]');
  if ((await places.count()) === 0) {
    await filesFrame.locator('[data-testid="toggle-places-btn"]').click();
    await places.waitFor({ state: "visible", timeout: 10000 });
  }
  const count = await filesFrame
    .locator('[data-testid^="volume-item-"]', { hasText: spaceName })
    .count();
  assert(count === 0, message);
}

export async function createSpaceViaFiles(page, spaceName) {
  const { filesFrame } = await getWorkbenchAndFilesFrames(page, null);
  const places = filesFrame.locator('[data-testid="files-places-sidebar"]');
  if ((await places.count()) === 0) {
    await filesFrame.locator('[data-testid="toggle-places-btn"]').click();
    await places.waitFor({ state: "visible", timeout: 15000 });
  }
  await filesFrame.locator('[data-testid="places-create-space-btn"]').click();
  await fillFlutterTextBox(page, spaceName);
  await page.getByRole("button", { name: "Create", exact: true }).click();
}

export async function createSpaceAndSaveFile(page, spaceName, fileName, content) {
  await createSpaceViaFiles(page, spaceName);

  const { filesFrame } = await getWorkbenchAndFilesFrames(page, spaceName);
  await filesFrame.locator("#newFileBtn").click();
  const modalInput = filesFrame.locator('.ns-modal input[type="text"]');
  await modalInput.waitFor({ timeout: 15000 });
  await modalInput.fill(fileName);
  await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();

  const editorIframeEl = page
    .locator('iframe[data-role="window"][data-app-id="sys.text-editor"]:not([inert])')
    .first();
  await waitForSurfaceSettled(editorIframeEl, 25000);
  const editorFrame = page
    .frameLocator('iframe[data-role="window"][data-app-id="sys.text-editor"]:not([inert])')
    .first();
  await fillCodeEditor(page, editorFrame, content);
  const saveBtn = editorFrame.locator("#saveBtn");
  await saveBtn.click();
  await editorFrame.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });
  const byteLen = Buffer.byteLength(content, "utf8");
  await editorFrame.locator("#tabHistoryBtn").click();
  await editorFrame
    .locator("#historyView")
    .getByText(new RegExp(`\\b${byteLen} B\\b`))
    .first()
    .waitFor({ timeout: 20000 });
  await editorFrame.locator("#tabContentBtn").click();
  await editorFrame.locator("#editor .cm-content").waitFor({ state: "visible", timeout: 20000 });
}

export async function openSpaceAndFile(page, spaceName, fileName, { timeout = 30000 } = {}) {
  const { filesFrame } = await getWorkbenchAndFilesFrames(page, spaceName, { timeout });
  const entryBtn = filesFrame
    .locator("#entries")
    .getByRole("button", { name: fileName, exact: true })
    .first();
  await entryBtn.waitFor({ timeout });
  await entryBtn.click();
  const editorFrame = page
    .frameLocator('iframe[data-role="window"][data-app-id="sys.text-editor"]:not([inert])')
    .first();
  await editorFrame.locator("#tabHistoryBtn:not([disabled])").waitFor({ state: "visible", timeout });
  await waitForSurfaceSettled(
    page.locator('iframe[data-role="window"][data-app-id="sys.text-editor"]:not([inert])').first(),
    timeout,
  );
  await editorFrame.locator("#editor .cm-content").waitFor({ state: "visible", timeout });
  return editorFrame;
}

export async function openDevicesInTrustedSettings(page) {
  const { workbenchFrame } = await getWorkbenchFrame(page);
  const { appFrame: settingsFrame } = await launchApp(
    page,
    workbenchFrame,
    "sys.settings",
  );
  await settingsFrame.locator('[data-testid="settings-nav-devices"]').click();
  await settingsFrame.locator('[data-testid="settings-open-pairing-btn"]').click();
}
