import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../..");
const webRoot = path.join(repoRoot, "apps/gui/build/web");

// Keep TMPDIR short so Chromium's SingletonSocket stays under Linux's 108-byte path limit.
process.env.TMPDIR = "/tmp";

const MIME_TYPES = {
  ".css": "text/css; charset=utf-8",
  ".html": "text/html; charset=utf-8",
  ".ico": "image/x-icon",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".otf": "font/otf",
  ".png": "image/png",
  ".svg": "image/svg+xml",
  ".ttf": "font/ttf",
  ".wasm": "application/wasm",
  ".woff": "font/woff",
  ".woff2": "font/woff2",
};

function loadPlaywright() {
  if (process.env.PLAYWRIGHT_MODULE) {
    return require(process.env.PLAYWRIGHT_MODULE);
  }
  try {
    return require("playwright");
  } catch {
    // Fallback to pre-cached npx Playwright packages on developer/CI machines without polluting repo deps.
    const npxRoot = path.join(os.homedir(), ".npm/_npx");
    if (fs.existsSync(npxRoot)) {
      const candidates = [];
      for (const entry of fs.readdirSync(npxRoot)) {
        const pkgJson = path.join(npxRoot, entry, "node_modules/playwright/package.json");
        const entryJs = path.join(npxRoot, entry, "node_modules/playwright/index.js");
        if (fs.existsSync(pkgJson) && fs.existsSync(entryJs)) {
          const version = JSON.parse(fs.readFileSync(pkgJson, "utf8")).version || "";
          candidates.push({ entryJs, version });
        }
      }
      candidates.sort((a, b) => {
        const aAlpha = a.version.includes("-") ? 1 : 0;
        const bAlpha = b.version.includes("-") ? 1 : 0;
        if (aAlpha !== bAlpha) return aAlpha - bAlpha;
        return b.version.localeCompare(a.version);
      });
      if (candidates.length > 0) {
        return require(candidates[0].entryJs);
      }
    }
  }
  throw new Error(
    "Unable to locate Playwright. Install 'playwright' or set PLAYWRIGHT_MODULE.",
  );
}

function resolveChromiumExecutable(chromium) {
  if (process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH) {
    return process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH;
  }
  try {
    const defaultPath = chromium.executablePath();
    if (defaultPath && fs.existsSync(defaultPath)) {
      return defaultPath;
    }
  } catch {
    // Continue searching ~/.cache/ms-playwright.
  }
  const cacheDir = path.join(os.homedir(), ".cache/ms-playwright");
  if (fs.existsSync(cacheDir)) {
    const dirs = fs
      .readdirSync(cacheDir)
      .filter((d) => d.startsWith("chromium-"))
      .sort()
      .reverse();
    for (const dir of dirs) {
      for (const sub of ["chrome-linux64/chrome", "chrome-linux/chrome"]) {
        const candidate = path.join(cacheDir, dir, sub);
        if (fs.existsSync(candidate)) {
          return candidate;
        }
      }
    }
  }
  throw new Error(
    "Unable to locate Chromium executable. Set PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH.",
  );
}

function assertWebBundleBuilt() {
  const indexHtml = path.join(webRoot, "index.html");
  const wasmBridge = path.join(webRoot, "pkg/gui_bridge_bg.wasm");
  const wasmShell = path.join(webRoot, "pkg/space_shell_wasm_bg.wasm");
  if (!fs.existsSync(indexHtml) || !fs.existsSync(wasmBridge) || !fs.existsSync(wasmShell)) {
    throw new Error(
      `Missing Web build artifacts in ${webRoot}. Run 'mise run build-web' first.`,
    );
  }
}

function startStaticServer() {
  const server = http.createServer((req, res) => {
    const urlPath = (req.url || "/").split("?")[0];
    if (urlPath === "/__test_blank.html") {
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html><head><title>blank</title></head><body>blank</body></html>");
      return;
    }
    const rel = path.posix.normalize(urlPath === "/" ? "/index.html" : urlPath).replace(/^\/+/, "");
    let filePath = path.resolve(webRoot, rel);
    if (!filePath.startsWith(webRoot) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
      filePath = path.join(webRoot, "index.html");
    }
    const ext = path.extname(filePath);
    res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
    fs.createReadStream(filePath).pipe(res);
  });

  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: addr.port });
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function assert(cond, msg) {
  if (!cond) {
    throw new Error(`Assertion failed: ${msg}`);
  }
}

async function bootApp(page, url) {
  const pageErrors = [];
  const onPageError = (err) => pageErrors.push(err.message || String(err));
  page.on("pageerror", onPageError);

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
}

async function fillFlutterTextBox(page, text, { nth = -1 } = {}) {
  const boxes = page.locator('[role="textbox"], input, textarea');
  await boxes.first().waitFor({ state: "attached", timeout: 15000 });
  const count = await boxes.count();
  const idx = nth < 0 ? count - 1 : nth;
  const target = boxes.nth(idx);
  await target.click({ force: true });
  await sleep(80);
  // After tapping a Flutter semantics textbox, Flutter focuses a real <input> or <textarea>.
  const activeEditable = page.locator('input:focus, textarea:focus');
  if ((await activeEditable.count()) > 0) {
    await activeEditable.first().fill(text);
  } else {
    await target.fill(text);
  }
}

async function readEditorText(page) {
  return page.evaluate(() => {
    const inputs = Array.from(document.querySelectorAll("textarea, input"));
    for (const el of inputs.reverse()) {
      if (el.value) return el.value;
    }
    const boxes = Array.from(document.querySelectorAll('[role="textbox"]'));
    return boxes.map((el) => el.getAttribute("aria-label") || el.textContent || "").join("\n");
  });
}

async function fillCodeEditor(page, editorFrame, text) {
  const content = editorFrame.locator("#editor .cm-content");
  await content.waitFor({ state: "visible", timeout: 25000 });
  await content.click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.press("Backspace");
  if (text.length > 0) {
    await page.keyboard.insertText(text);
  }
}

async function readCodeEditor(editorFrame) {
  const content = editorFrame.locator("#editor .cm-content");
  await content.waitFor({ state: "visible", timeout: 25000 });
  return content.evaluate((el) =>
    Array.from(el.querySelectorAll(".cm-line"))
      .map((line) => line.textContent ?? "")
      .join("\n"),
  );
}

async function waitForButtonEnabled(page, name, timeoutMs = 15000) {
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

async function fillFlutterFieldByName(page, name, text) {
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

async function createIdentity(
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

async function getWorkbenchFrame(page, timeout = 25000) {
  const workbenchIframeEl = page.locator('iframe[data-surface-id="wm"]').first();
  await workbenchIframeEl.waitFor({ state: "attached", timeout });
  const workbenchFrame = page.frameLocator('iframe[data-surface-id="wm"]').first();
  await workbenchFrame.locator('[data-testid="workbench-root"]').waitFor({ state: "visible", timeout });
  return { workbenchIframeEl, workbenchFrame };
}

async function waitForWorkbenchReady(page, timeout = 25000) {
  const { workbenchFrame } = await getWorkbenchFrame(page, timeout);
  await workbenchFrame
    .locator('[data-testid="workbench-dock"], [data-testid="mobile-app-home"]')
    .first()
    .waitFor({ state: "visible", timeout });
  return workbenchFrame;
}

async function openAppDrawer(workbenchFrame, { timeout = 15000 } = {}) {
  const overlay = workbenchFrame.locator('[data-testid="app-drawer-overlay"]');
  if ((await overlay.count()) === 0) {
    await workbenchFrame.locator('[data-testid="dock-launcher-btn"]').click();
    await overlay.waitFor({ state: "visible", timeout });
  }
  return overlay;
}

async function closeAppDrawer(workbenchFrame) {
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

async function waitForSpaceVolume(page, spaceName, { timeout = 25000 } = {}) {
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

async function assertSpaceVolumeAbsent(page, spaceName, message) {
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

async function waitForSurfaceSettled(iframeLocator, timeout = 25000) {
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

async function launchApp(page, workbenchFrame, appId, { spaceName = null, timeout = 25000 } = {}) {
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

async function getWorkbenchAndFilesFrames(page, spaceName, { timeout = 25000 } = {}) {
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

async function createSpaceViaFiles(page, spaceName) {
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

async function createSpaceAndSaveFile(page, spaceName, fileName, content) {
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

async function openSpaceAndFile(page, spaceName, fileName, { timeout = 30000 } = {}) {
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

async function openDevicesInTrustedSettings(page) {
  const { workbenchFrame } = await getWorkbenchFrame(page);
  const { appFrame: settingsFrame } = await launchApp(
    page,
    workbenchFrame,
    "sys.settings",
  );
  await settingsFrame.locator('[data-testid="settings-nav-devices"]').click();
  await settingsFrame.locator('[data-testid="settings-open-pairing-btn"]').click();
}

async function testMultiTabWebLocks(browser, baseUrl) {
  console.log("[1/6] Running Scenario 1: multi-tab Web Locks contention & recovery...");
  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write", "microphone"],
  });
  try {
    const profileUrl = `${baseUrl}/?profile=pw-multitab`;
    const tabA = await ctx.newPage();
    await bootApp(tabA, profileUrl);
    await createIdentity(tabA);
    await createSpaceAndSaveFile(tabA, "Lock Space", "lock.txt", "committed-before-tab-b");

    const tabB = await ctx.newPage();
    await bootApp(tabB, profileUrl);
    await tabB
      .getByText("Workspace storage is already open in another window.")
      .waitFor({ timeout: 20000 });
    assert(
      (await tabB.locator('iframe[data-surface-id="wm"]').count()) === 0,
      "Tab B must not enter workspace while Tab A holds the Web Lock",
    );

    await tabA.close();
    await sleep(250);
    await bootApp(tabB, profileUrl);
    await waitForWorkbenchReady(tabB, 25000);
    assert(
      (await tabB.getByText("Workspace storage is already open in another window.").count()) === 0,
      "Tab B must unlock once Tab A releases Web Lock",
    );
    const lockFilesFrame = await openSpaceAndFile(tabB, "Lock Space", "lock.txt");
    const val = await readCodeEditor(lockFilesFrame);
    assert(val.includes("committed-before-tab-b"), `Expected persisted file content, got: ${JSON.stringify(val)}`);
    console.log("  -> Scenario 1 passed.");
  } finally {
    await ctx.close();
  }
}

async function testCrossTabIdbBlocked(browser, baseUrl) {
  console.log("[2/6] Running Scenario 2: real cross-tab IndexedDB versionchange & blocked...");
  const ctx = await browser.newContext({ locale: "en-US" });
  try {
    const blankUrl = `${baseUrl}/__test_blank.html`;
    const tab1 = await ctx.newPage();
    const tab2 = await ctx.newPage();
    await tab1.goto(blankUrl);
    await tab2.goto(blankUrl);

    const dbName = "spacekernel-keyhost-v1:pw-real-blocked";
    await tab1.evaluate(
      (name) =>
        new Promise((resolve, reject) => {
          const req = indexedDB.open(name, 1);
          req.onupgradeneeded = () => {
            if (!req.result.objectStoreNames.contains("s")) {
              req.result.createObjectStore("s");
            }
          };
          req.onsuccess = () => {
            window.__heldDb = req.result;
            window.__versionChangeSeen = false;
            window.__heldDb.onversionchange = () => {
              window.__versionChangeSeen = true;
            };
            resolve();
          };
          req.onerror = () => reject(req.error);
        }),
      dbName,
    );

    await tab2.evaluate((name) => {
      window.__deleteBlocked = false;
      window.__deleteDone = false;
      const req = indexedDB.deleteDatabase(name);
      req.onblocked = () => {
        window.__deleteBlocked = true;
      };
      req.onsuccess = () => {
        window.__deleteDone = true;
      };
      req.onerror = () => {
        window.__deleteErr = String(req.error);
      };
    }, dbName);

    await tab2.waitForFunction(() => window.__deleteBlocked === true, { timeout: 10000 });
    const vcSeen = await tab1.evaluate(() => window.__versionChangeSeen === true);
    const stillWaiting = await tab2.evaluate(() => window.__deleteDone === false && !window.__deleteErr);
    assert(vcSeen, "Tab 1 must receive genuine IDB versionchange");
    assert(stillWaiting, "Tab 2 deleteDatabase must remain blocked until Tab 1 closes db");

    await tab1.evaluate(() => window.__heldDb.close());
    await tab2.waitForFunction(() => window.__deleteDone === true, { timeout: 10000 });
    console.log("  -> Scenario 2 passed.");
  } finally {
    await ctx.close();
  }
}

function findPidsByCmdline(needle) {
  try {
    const out = execFileSync("pgrep", ["-f", needle], { encoding: "utf8" });
    return out
      .split(/\s+/)
      .map((s) => Number(s.trim()))
      .filter((n) => Number.isInteger(n) && n > 1 && n !== process.pid);
  } catch {
    return [];
  }
}

async function testSigkillCrashRecovery(chromium, executablePath, baseUrl) {
  console.log("[3/6] Running Scenario 3: Chromium SIGKILL crash & cold IndexedDB/KEK recovery...");
  const userDataDir = fs.mkdtempSync("/tmp/noosalt-pw-crash-");
  let ctx1 = null;
  let ctx2 = null;
  const profileUrl = `${baseUrl}/?profile=pw-crash`;

  try {
    ctx1 = await chromium.launchPersistentContext(userDataDir, {
      executablePath,
      headless: true,
      locale: "en-US",
      viewport: { width: 1280, height: 800 },
      permissions: ["clipboard-read", "clipboard-write"],
    });
    const page1 = ctx1.pages()[0] || (await ctx1.newPage());
    await bootApp(page1, profileUrl);
    await createIdentity(page1);
    await createSpaceAndSaveFile(page1, "Crash Space", "durable.txt", "survived-sigkill-v1");

    const pids = findPidsByCmdline(userDataDir);
    assert(pids.length > 0, `Expected Chromium PID(s) bound to ${userDataDir}`);
    for (const pid of pids) {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        // Process already exited with parent.
      }
    }
    const deadline = Date.now() + 10000;
    while (Date.now() < deadline && findPidsByCmdline(userDataDir).length > 0) {
      await sleep(100);
    }
    ctx1 = null;

    ctx2 = await chromium.launchPersistentContext(userDataDir, {
      executablePath,
      headless: true,
      locale: "en-US",
      viewport: { width: 1280, height: 800 },
      permissions: ["clipboard-read", "clipboard-write"],
    });
    const page2 = ctx2.pages()[0] || (await ctx2.newPage());
    await bootApp(page2, profileUrl);
    await waitForWorkbenchReady(page2, 25000);
    assert(
      (await page2.getByText("Workspace storage is already open in another window.").count()) === 0,
      "OS crash must release Web Lock automatically on restart",
    );
    const crashFilesFrame = await openSpaceAndFile(page2, "Crash Space", "durable.txt");
    const recovered = await readCodeEditor(crashFilesFrame);
    assert(
      recovered.includes("survived-sigkill-v1"),
      `Expected recovered file content after SIGKILL, got: ${JSON.stringify(recovered)}`,
    );
    console.log("  -> Scenario 3 passed.");
  } finally {
    if (ctx1) {
      try {
        await ctx1.close();
      } catch {}
    }
    if (ctx2) {
      try {
        await ctx2.close();
      } catch {}
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
}

async function waitForClipboardMatch(page, regex, label, timeoutMs = 10000) {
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

async function waitForClipboardHex(page, timeoutMs = 10000) {
  return waitForClipboardMatch(
    page,
    /^[0-9a-fA-F]{32,}$/,
    "hex bundle",
    timeoutMs,
  );
}

async function testDualBrowserRelaySync(browser, baseUrl) {
  if (process.env.NOOSALT_SKIP_RELAY_E2E === "1") {
    console.log("[4/6] Skipped Scenario 4 (NOOSALT_SKIP_RELAY_E2E=1).");
    return;
  }
  console.log("[4/6] Running Scenario 4: dual isolated browser pairing & encrypted Relay sync...");
  const ctxA = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const ctxB = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write"],
  });

  try {
    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    await bootApp(pageA, `${baseUrl}/?profile=pw-sync-a`);
    await createIdentity(pageA);
    await createSpaceAndSaveFile(pageA, "Relay Space", "synced.txt", "browser-to-browser-relay-ok");

    await openDevicesInTrustedSettings(pageA);
    await pageA.getByRole("button", { name: "Generate Offer", exact: true }).click();
    const copyBtn = pageA.getByRole("button", { name: "Copy", exact: true });
    await copyBtn.waitFor({ timeout: 20000 });
    await copyBtn.click();
    const offerHex = await waitForClipboardHex(pageA);

    await bootApp(pageB, `${baseUrl}/?profile=pw-sync-b`);
    await pageB.getByRole("tab", { name: "Pair Device", exact: true }).click();
    await fillFlutterTextBox(pageB, offerHex);
    await pageB.getByRole("button", { name: "Join Pairing", exact: true }).click();
    await pageB
      .getByText(/Connecting & verifying device|Awaiting Approval/)
      .first()
      .waitFor({ timeout: 25000 });

    // Wait for Browser A to verify Browser B over iroh Relay and enable the Approve button.
    const approveBtn = pageA.getByRole("button", { name: "Approve", exact: true }).first();
    const syncDeadline = Date.now() + 60000;
    let readyToApprove = false;
    while (Date.now() < syncDeadline) {
      if ((await approveBtn.count()) > 0) {
        const disabled = await approveBtn.evaluate(
          (el) => el.getAttribute("aria-disabled") === "true" || el.hasAttribute("disabled"),
        );
        if (!disabled) {
          readyToApprove = true;
          break;
        }
      }
      await sleep(1000);
    }
    assert(readyToApprove, "Browser A did not reach verified Approve state within 60s");
    await approveBtn.click();
    await pageA.getByRole("button", { name: "Approve", exact: true }).last().click();

    await waitForWorkbenchReady(pageB, 60000);
    await waitForSpaceVolume(pageB, "Relay Space", { timeout: 60000 });
    const relayFilesFrame = await openSpaceAndFile(pageB, "Relay Space", "synced.txt", { timeout: 60000 });
    const syncedContent = await readCodeEditor(relayFilesFrame);
    assert(
      syncedContent.includes("browser-to-browser-relay-ok"),
      `Expected synced file content on Browser B, got: ${JSON.stringify(syncedContent)}`,
    );
    console.log("  -> Scenario 4 passed.");
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
}

async function testOsKernelAppStoreAndOpenWith(browser, baseUrl) {
  console.log("[5/8] Running Scenario 5: Flat Stage, Self-Hosted Workbench, App Store, Open-With, Save As, Container-Violation Proofs & 3-Form-Factor Visuals...");
  const screenshotsDir = process.env.NOOSALT_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }
  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write", "microphone"],
  });
  try {
    const page = await ctx.newPage();
    const sysAppRequests = [];
    page.on("request", (req) => {
      const url = req.url();
      if (url.includes("/sys-apps/")) {
        sysAppRequests.push(url);
      }
    });
    await bootApp(page, `${baseUrl}/?profile=pw-desktop`);
    await createIdentity(page);

    const { workbenchIframeEl, workbenchFrame } = await getWorkbenchFrame(page);
    await createSpaceViaFiles(page, "Desktop Space");

    // 1. Flat Stage & Workbench invariants: ZERO nested iframes, strict allow-scripts only.
    const { filesIframeEl, filesFrame } = await getWorkbenchAndFilesFrames(page, "Desktop Space");
    assert(
      (await page.getByRole("button", { name: "Desktop", exact: true }).count()) === 0,
      "Legacy dual-track Desktop toggle must not exist in outer Flutter chrome",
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

    // Capture Desktop (1280x800) screenshot with Workbench + Files active.
    if (screenshotsDir) {
      await page.screenshot({ path: path.join(screenshotsDir, "desktop-1280x800.png") });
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
    await membersFrame.locator('[data-member-id]').first().waitFor({ timeout: 15000 });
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
    await fillCodeEditor(page, notesEditor, "hello-os-kernel");
    assert(
      sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.markdown/assets/main.js")),
      `Expected Markdown main.js to be lazily fetched when opening notes.md, saw: ${JSON.stringify(sysAppRequests)}`,
    );
    await notesEditor.locator("#saveBtn").click();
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
      desktopFilesBox && desktopMdBox && desktopFilesBox.width >= 300 && desktopMdBox.width >= 300 &&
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
    await notesEditor.locator("#historyView").getByText(new RegExp(`\\b${notesByteLen} B\\b`)).first().waitFor({ timeout: 15000 });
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
    await fillFlutterTextBox(page, "scratch.txt", { nth: -1 });
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await scratchEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    await launchApp(page, workbenchFrame, "sys.files");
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

    // 5b. Launch self-hosted Settings sys-app lazily from Dock -> verify live state, preferences, & trusted Devices modal.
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
    await sleep(150);
    // Close Settings tab so subsequent Portrait Tablet vertical-split check starts cleanly with Files.
    const closeSettingsBtn = workbenchFrame
      .locator('[role="tab"]', { hasText: "Settings" })
      .locator('button[aria-label="Close"]')
      .first();
    if ((await closeSettingsBtn.count()) > 0) {
      await closeSettingsBtn.click();
      await sleep(150);
    }

    // 5c. Launch global Discord-style Chat app -> verify least-privilege microphone policy,
    //     multi-Space rail, live WAV voice recording, pre-send preview, Universal Audio Card,
    //     and AppendLog reactions end-to-end.
    const { appIframeEl: chatIframeEl, appFrame: chatFrame } = await launchApp(
      page,
      workbenchFrame,
      "sys.chat",
    );
    assert(
      (await chatIframeEl.getAttribute("sandbox")) === "allow-scripts",
      "Chat sys-app iframe must stay sandboxed with allow-scripts only",
    );
    assert(
      (await chatIframeEl.getAttribute("allow")) === "microphone 'none'",
      `All sandboxed guest iframes must deny direct microphone access (host-mediated only), got: ${await chatIframeEl.getAttribute("allow")}`,
    );
    const filesAllowAttr = await page
      .locator('iframe[data-role="window"][data-app-id="sys.files"]')
      .first()
      .getAttribute("allow");
    assert(
      filesAllowAttr === "microphone 'none'",
      `Files sys-app iframe without media@1:microphone must deny microphone, got: ${filesAllowAttr}`,
    );
    assert(
      sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.chat/assets/main.js")),
      `Expected Chat main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
    );
    await chatFrame.locator('[data-testid="chat-space-rail"]').waitFor({ state: "visible", timeout: 15000 });
    await chatFrame.locator('[data-conv-id="channel:general"]').waitFor({ state: "visible", timeout: 15000 });

    // Send a text message and add reactions via quick-bar & picker
    await chatFrame.locator("#composerInput").fill("Syncing the voice note design — listen below!");
    await chatFrame.locator("#sendBtn").click();
    const firstMsg = chatFrame.locator(".msg-row").first();
    await firstMsg.waitFor({ state: "visible", timeout: 15000 });

    // Start real Web Audio recording via the streamlined + insert menu
    await chatFrame.locator('[data-testid="composer-plus-btn"]').click();
    await chatFrame.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
    if (screenshotsDir) {
      await sleep(140);
      await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-insert-menu-1280x800.png") });
    }
    await chatFrame.locator('[data-testid="record-voice-btn"]').click();
    await chatFrame.locator('[data-testid="voice-recording-bar"]').waitFor({ state: "visible", timeout: 15000 });
    await sleep(1100);
    if (screenshotsDir) {
      await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-recording-1280x800.png") });
    }
    await chatFrame.locator('[data-testid="stop-recording-btn"]').click();

    // Verify pre-send Voice WAV preview card appears with zero horizontal overflow
    const previewCard = chatFrame.locator('[data-testid="voice-preview-card"]');
    await previewCard.waitFor({ state: "visible", timeout: 15000 });
    const previewOverflow = await previewCard.evaluate((el) => ({
      cardOverflow: el.scrollWidth - el.clientWidth,
      waveOverflow:
        (el.querySelector(".wave-bars")?.scrollWidth ?? 0) -
        (el.querySelector(".wave-bars")?.clientWidth ?? 0),
    }));
    assert(
      previewOverflow.cardOverflow <= 1 && previewOverflow.waveOverflow <= 1,
      `Voice preview card must never overflow horizontally: ${JSON.stringify(previewOverflow)}`,
    );
    if (screenshotsDir) {
      await sleep(150);
      await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-preview-1280x800.png") });
    }

    // Send the recorded WAV voice attachment
    await chatFrame.locator("#sendBtn").click();
    const sentAudioCard = chatFrame.locator('[data-testid="audio-card"]').first();
    await sentAudioCard.waitFor({ state: "visible", timeout: 15000 });
    assert(
      (await sentAudioCard.getAttribute("data-file-name") || "").endsWith(".wav"),
      "Sent voice note must be stored and displayed as a .wav attachment",
    );
    const sentCardOverflow = await sentAudioCard.evaluate((el) => {
      const bubble = el.closest(".msg-bubble");
      const thread = el.closest(".thread-messages");
      const bRect = bubble?.getBoundingClientRect();
      const tRect = thread?.getBoundingClientRect();
      return {
        cardOverflow: el.scrollWidth - el.clientWidth,
        waveOverflow:
          (el.querySelector(".wave-bars")?.scrollWidth ?? 0) -
          (el.querySelector(".wave-bars")?.clientWidth ?? 0),
        leftGapPx: bRect && tRect ? Math.round(bRect.left - tRect.left) : 0,
      };
    });
    assert(
      sentCardOverflow.cardOverflow <= 1 &&
        sentCardOverflow.waveOverflow <= 1 &&
        sentCardOverflow.leftGapPx >= 20,
      `Sent AudioCard must stay cleanly bounded inside thread with breathing room: ${JSON.stringify(sentCardOverflow)}`,
    );

    // Exercise Universal Audio Card controls (speed toggle + waveform scrub + play/pause)
    const speedBtn = sentAudioCard.locator('[data-testid="audio-speed-btn"]');
    assert((await speedBtn.innerText()).trim() === "1×", "Initial audio speed should be 1×");
    await speedBtn.click();
    assert((await speedBtn.innerText()).trim() === "1.5×", "Audio speed should cycle to 1.5×");
    const waveStage = sentAudioCard.locator('[data-testid="audio-wave-stage"]');
    const waveBox = await waveStage.boundingBox();
    assert(waveBox && waveBox.width > 40, "Waveform stage must have measurable width");
    await page.mouse.click(waveBox.x + waveBox.width * 0.45, waveBox.y + waveBox.height * 0.5);
    await sentAudioCard.locator('[data-testid="audio-play-btn"]').click();
    await sleep(200);
    await sentAudioCard.locator('[data-testid="audio-play-btn"]').click();

    // Add reactions to both messages + toggle off & back on (proving mutateLog in-place Edit!)
    await firstMsg.hover();
    await firstMsg.locator('[data-testid="quick-react-👍"]').click();
    await firstMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "visible", timeout: 10000 });
    await firstMsg.locator('[data-testid="reaction-pill-👍"]').click();
    await firstMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "hidden", timeout: 10000 });
    await firstMsg.hover();
    await firstMsg.locator('[data-testid="quick-react-👍"]').click();
    await firstMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "visible", timeout: 10000 });

    const voiceMsg = chatFrame.locator(".msg-row").nth(1);
    await voiceMsg.hover();
    await voiceMsg.locator('[data-testid="open-reaction-picker-btn"]').click();
    await voiceMsg.locator('[data-testid="reaction-emoji-popover"]').waitFor({ state: "visible", timeout: 10000 });
    await voiceMsg.locator('[data-testid="picker-react-🔥"]').click();
    await voiceMsg.locator('[data-testid="reaction-pill-🔥"]').waitFor({ state: "visible", timeout: 10000 });
    await voiceMsg.hover();
    await voiceMsg.locator('[data-testid="quick-react-👍"]').click();
    await voiceMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "visible", timeout: 10000 });

    // 5d. Shared collaborative whiteboard in Chatbox via the + insert menu: create board card, draw strokes + sticker + text,
    //     verify undo/redo, close modal, verify live preview card zero-overflow and reload persistence.
    await chatFrame.locator('[data-testid="composer-plus-btn"]').click();
    await chatFrame.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
    await chatFrame.locator('[data-testid="new-board-btn"]').click();
    await chatFrame.locator('[data-testid="board-title-input"]').waitFor({ state: "visible", timeout: 10000 });
    await chatFrame.locator('[data-testid="board-title-input"]').fill("System Architecture");
    await chatFrame.locator('[data-testid="create-board-confirm-btn"]').click();

    const boardModal = chatFrame.locator('[data-testid="board-modal"]');
    await boardModal.waitFor({ state: "visible", timeout: 15000 });
    const boardCanvas = boardModal.locator('[data-testid="board-canvas"]');
    const canvasBox = await boardCanvas.boundingBox();
    assert(canvasBox && canvasBox.width > 200 && canvasBox.height > 150, "Board canvas must have measurable size");

    // 1. Draw pen stroke immediately (verifies zero dropped early strokes before bundle open settles!)
    await page.mouse.move(canvasBox.x + 120, canvasBox.y + 120);
    await page.mouse.down();
    await page.mouse.move(canvasBox.x + 260, canvasBox.y + 140, { steps: 6 });
    await page.mouse.move(canvasBox.x + 320, canvasBox.y + 220, { steps: 6 });
    await page.mouse.up();

    // 2. Switch to calligraphy brush and draw second stroke
    await boardModal.locator('[data-testid="board-tool-calligraphy"]').click();
    await page.mouse.move(canvasBox.x + 150, canvasBox.y + 240);
    await page.mouse.down();
    await page.mouse.move(canvasBox.x + 340, canvasBox.y + 260, { steps: 6 });
    await page.mouse.up();

    // 3. Stamp a sticker
    await boardModal.locator('[data-testid="board-tool-sticker"]').click();
    await boardModal.locator('[data-testid="board-sticker-🚀"]').waitFor({ state: "visible", timeout: 5000 });
    await boardModal.locator('[data-testid="board-sticker-🚀"]').click();
    await page.mouse.click(canvasBox.x + 420, canvasBox.y + 160);

    // 4. Place editable text label
    await boardModal.locator('[data-testid="board-tool-text"]').click();
    await page.mouse.click(canvasBox.x + 180, canvasBox.y + 90);
    const boardTextInput = boardModal.locator('[data-testid="board-text-input"]');
    await boardTextInput.waitFor({ state: "visible", timeout: 5000 });
    await boardTextInput.fill("CRDT Sync Layer");
    await boardTextInput.press("Enter");

    await boardModal
      .locator('[data-testid="board-modal-count"]')
      .getByText("4 items", { exact: true })
      .waitFor({ timeout: 10000 });

    if (screenshotsDir) {
      await sleep(160);
      await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-board-modal-1280x800.png") });
    }

    // Exercise Undo -> 3 items, Redo -> 4 items
    await boardModal.locator('[data-testid="board-undo-btn"]').click();
    await boardModal
      .locator('[data-testid="board-modal-count"]')
      .getByText("3 items", { exact: true })
      .waitFor({ timeout: 10000 });
    await boardModal.locator('[data-testid="board-redo-btn"]').click();
    await boardModal
      .locator('[data-testid="board-modal-count"]')
      .getByText("4 items", { exact: true })
      .waitFor({ timeout: 10000 });

    // Close modal & verify preview card in thread
    await boardModal.locator('[data-testid="board-close-btn"]').click();
    await boardModal.waitFor({ state: "hidden", timeout: 10000 });

    const boardCard = chatFrame.locator('[data-testid="board-preview-card"]').first();
    await boardCard.waitFor({ state: "visible", timeout: 10000 });
    await boardCard
      .locator('[data-testid="board-card-count"]')
      .getByText("4 items", { exact: true })
      .waitFor({ timeout: 10000 });
    const boardCardOverflow = await boardCard.evaluate((el) => el.scrollWidth - el.clientWidth);
    assert(
      boardCardOverflow <= 1,
      `Board preview card must never overflow horizontally: ${boardCardOverflow}`,
    );

    // Refresh Chat and confirm WAV card, reactions, and whiteboard card + 4 items all persisted!
    await chatFrame.locator("#refreshChatsBtn").click();
    await sleep(350);
    await chatFrame.locator('[data-testid="audio-card"]').first().waitFor({ state: "visible", timeout: 10000 });
    await chatFrame.locator('[data-testid="reaction-pill-🔥"]').first().waitFor({ state: "visible", timeout: 10000 });
    await chatFrame.locator('[data-testid="reaction-pill-👍"]').first().waitFor({ state: "visible", timeout: 10000 });
    await chatFrame
      .locator('[data-testid="board-preview-card"]')
      .first()
      .locator('[data-testid="board-card-count"]')
      .getByText("4 items", { exact: true })
      .waitFor({ timeout: 10000 });
    if (screenshotsDir) {
      await sleep(180);
      await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-1280x800.png") });
    }
    const closeChatBtn = workbenchFrame
      .locator('[role="tab"]', { hasText: "Chat" })
      .locator('button[aria-label="Close"]')
      .first();
    if ((await closeChatBtn.count()) > 0) {
      await closeChatBtn.click();
      await sleep(150);
    }

    // 6. Real-browser security proofs: forged stage-attach nonce, sandbox penetration, and container_violation destroy+kill.
    const forgedAttachIgnored = await page.evaluate(() => {
      const ch = new MessageChannel();
      let gotInit = false;
      ch.port1.onmessage = () => {
        gotInit = true;
      };
      ch.port1.start();
      window.postMessage(
        { type: "spacekernel:stage-attach", attachNonce: "0000000000000000" },
        "*",
        [ch.port2],
      );
      return new Promise((resolve) => setTimeout(() => resolve(!gotInit), 120));
    });
    assert(forgedAttachIgnored, "Stage MUST reject forged stage-attach nonce / wrong ev.source");

    const probe = await termFrame.locator("body").evaluate(async () => {
      const result = {
        origin: window.origin,
        parentDomBlocked: false,
        storageBlocked: false,
        procSpawnDenied: false,
        membersDenied: false,
      };
      try {
        void window.top?.document?.title;
      } catch {
        result.parentDomBlocked = true;
      }
      try {
        window.localStorage.setItem("__noosalt_probe", "1");
      } catch {
        result.storageBlocked = true;
      }
      if (globalThis.spacekernel && typeof globalThis.spacekernel.call === "function") {
        try {
          await globalThis.spacekernel.call("proc.spawn", { appId: "sys.files" });
        } catch {
          result.procSpawnDenied = true;
        }
        try {
          await globalThis.spacekernel.call("members.list", {});
        } catch {
          result.membersDenied = true;
        }
      } else {
        result.procSpawnDenied = true;
        result.membersDenied = true;
      }
      return result;
    });
    assert(
      probe.origin === "null" && probe.parentDomBlocked && probe.storageBlocked,
      `Child iframe broke opaque sandbox isolation: ${JSON.stringify(probe)}`,
    );
    assert(
      probe.procSpawnDenied && probe.membersDenied,
      `Child iframe bypassed kernel capability denial: ${JSON.stringify(probe)}`,
    );

    // Inject nested <iframe> inside Terminal -> Stage MUST detect contentWindow.length > 0 and destroy+kill the offending iframe!
    await termFrame.locator("body").evaluate(() => {
      const f = document.createElement("iframe");
      f.srcdoc = "<!doctype html><html><body>nested</body></html>";
      document.body.appendChild(f);
    });
    await page
      .locator('iframe[data-role="window"][data-app-id="sys.terminal"]')
      .waitFor({ state: "detached", timeout: 5000 });

    // 7. Portrait Tablet (768x980) form factor check: single Dock rail + real vertical BSP split!
    await page.setViewportSize({ width: 768, height: 980 });
    await sleep(300);
    // Close secondary-leaf tabs (notes.md + scratch.txt/Text Editor) so the right pane collapses back to
    // sole-leaf Files, then re-open notes.md at 768x980 to prove vertical BSP split (H >= 640, W < 840)!
    for (const tabLabel of ["notes.md", "scratch.txt", "Text Editor"]) {
      const closeBtn = workbenchFrame
        .locator('[role="tab"]', { hasText: tabLabel })
        .locator('button[aria-label="Close"]')
        .first();
      if ((await closeBtn.count()) > 0) {
        await closeBtn.click();
        await sleep(150);
      }
    }
    await page
      .locator('iframe[data-role="window"][data-app-id="sys.markdown"]')
      .waitFor({ state: "detached", timeout: 10000 });
    await launchApp(page, workbenchFrame, "sys.files");
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).first().click();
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
      tabletFilesBox && tabletMdBox && tabletFilesBox.height >= 250 && tabletMdBox.height >= 250 &&
        tabletFilesBox.y + tabletFilesBox.height <= tabletMdBox.y + 2,
      `Expected stacked vertical BSP split on Portrait Tablet, got files=${JSON.stringify(tabletFilesBox)} md=${JSON.stringify(tabletMdBox)}`,
    );
    await sleep(250);
    if (screenshotsDir) {
      await page.screenshot({ path: path.join(screenshotsDir, "tablet-768x980.png") });
    }

    // 8. Mobile (390x844) form factor check: Activity Stack (notes.md -> Files -> Mobile App Home) + screenshot.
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
    await page
      .locator('iframe[data-role="window"][data-app-id="sys.files"]:not([inert])')
      .first()
      .waitFor({ state: "visible", timeout: 15000 });
    const mobileHeaderBox = await workbenchFrame
      .locator('[data-testid="compact-window-header"]')
      .boundingBox();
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
    console.log("  -> Scenario 5 passed (flat Stage, container_violation proof & 3 form factors).");
  } finally {
    await ctx.close();
  }
}

async function testEncryptedCardColdRecoveryAndDevices(browser, baseUrl) {
  if (process.env.NOOSALT_SKIP_RELAY_E2E === "1") {
    console.log("[6/6] Skipped Scenario 6 (NOOSALT_SKIP_RELAY_E2E=1).");
    return;
  }
  console.log("[6/6] Running Scenario 6: encrypted recovery card cold recovery & device management...");
  const ctxA = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const ctxB = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write"],
  });
  try {
    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    await bootApp(pageA, `${baseUrl}/?profile=pw-recover-a`);
    const { armor, password } = await createIdentity(pageA, {
      password: "correct-horse-battery",
      hint: "favorite coffee shop",
    });
    await createSpaceAndSaveFile(
      pageA,
      "Recovery Vault",
      "secret.txt",
      "cold-recovery-e2e-ok",
    );

    await openDevicesInTrustedSettings(pageA);
    await pageA.getByRole("tab", { name: /^Devices/ }).click();
    const assistBtn = pageA.getByRole("button", {
      name: "Copy Recovery Assist Code",
      exact: true,
    });
    await assistBtn.waitFor({ timeout: 20000 });
    await assistBtn.click();
    const assistBundle = await waitForClipboardHex(pageA, 15000);

    await bootApp(pageB, `${baseUrl}/?profile=pw-recover-b`);
    await pageB.getByRole("tab", { name: "Recover", exact: true }).click();
    await fillFlutterFieldByName(pageB, /^Or paste encrypted recovery text/, armor);
    await pageB.getByText(/favorite coffee shop/).first().waitFor({ timeout: 15000 });

    await fillFlutterFieldByName(pageB, /^Recovery Password/, "wrong-pass-000");
    await fillFlutterFieldByName(pageB, /^Recovery Assist Code/, assistBundle);
    await waitForButtonEnabled(pageB, "Verify & Recover", 15000);
    await pageB.getByRole("button", { name: "Verify & Recover", exact: true }).click();
    await pageB
      .getByText("Incorrect recovery password.")
      .first()
      .waitFor({ timeout: 25000 });

    await fillFlutterFieldByName(pageB, /^Recovery Password/, password);
    await waitForButtonEnabled(pageB, "Verify & Recover", 10000);
    await pageB.getByRole("button", { name: "Verify & Recover", exact: true }).click();

    await waitForWorkbenchReady(pageB, 60000);
    await waitForSpaceVolume(pageB, "Recovery Vault", { timeout: 60000 });
    const vaultFilesFrame = await openSpaceAndFile(
      pageB,
      "Recovery Vault",
      "secret.txt",
      { timeout: 60000 },
    );
    const recoveredContent = await readCodeEditor(vaultFilesFrame);
    assert(
      recoveredContent.includes("cold-recovery-e2e-ok"),
      `Expected recovered file content on Browser B, got: ${JSON.stringify(recoveredContent)}`,
    );

    await openDevicesInTrustedSettings(pageB);
    await pageB.getByRole("tab", { name: /^Devices/ }).click();
    await pageB.getByText("This device", { exact: true }).first().waitFor({ timeout: 20000 });
    await pageB.getByText("Management host", { exact: true }).first().waitFor({ timeout: 20000 });
    console.log("  -> Scenario 6 passed.");
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
}

async function renameAccountInOpenSwitcher(page, rowIndex, label) {
  const menuBtn = page.getByRole("button", { name: "Show menu" }).nth(rowIndex);
  await menuBtn.waitFor({ timeout: 15000 });
  await menuBtn.click();
  const renameItem = page
    .getByRole("menuitem", { name: "Rename account" })
    .or(page.getByRole("button", { name: "Rename account" }))
    .first();
  await renameItem.waitFor({ timeout: 10000 });
  await renameItem.click();
  await fillFlutterTextBox(page, label);
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByRole("group", { name: new RegExp(label) }).first().waitFor({ timeout: 15000 });
}

async function testMultiAccountSwitchingAndIsolation(browser, baseUrl) {
  console.log("[7/7] Running Scenario 7: multi-account switching, isolation, persistence, and removal...");
  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write", "microphone"],
  });
  try {
    const page = await ctx.newPage();
    await bootApp(page, `${baseUrl}/?profile=pw-multi-acct`);

    await createIdentity(page, { password: "pw-alpha-account-123" });
    await createSpaceAndSaveFile(
      page,
      "Alpha Space",
      "alpha.txt",
      "alpha-only-payload",
    );

    // Rename Account Alpha, then create a second account slot.
    let { workbenchFrame: wbFrame } = await getWorkbenchFrame(page);
    await wbFrame.locator('[data-testid="host-action-accounts"]').click();
    await page.getByRole("button", { name: "Add account", exact: true }).waitFor({ timeout: 15000 });
    await renameAccountInOpenSwitcher(page, 0, "Account Alpha");

    await page.getByRole("button", { name: "Add account", exact: true }).click();
    await page.getByRole("button", { name: "Create Identity", exact: true }).waitFor({ timeout: 20000 });
    await page.getByRole("button", { name: "Switch account", exact: true }).first().waitFor({ timeout: 15000 });

    await createIdentity(page, { password: "pw-beta-account-456" });
    await createSpaceAndSaveFile(
      page,
      "Beta Space",
      "beta.txt",
      "beta-only-payload",
    );
    ({ workbenchFrame: wbFrame } = await getWorkbenchFrame(page));
    await assertSpaceVolumeAbsent(
      page,
      "Alpha Space",
      "Alpha Space must stay isolated from Account Beta",
    );

    await wbFrame.locator('[data-testid="host-action-accounts"]').click();
    await page.getByRole("button", { name: "Add account", exact: true }).waitFor({ timeout: 15000 });
    await renameAccountInOpenSwitcher(page, 1, "Account Beta");
    await page.getByRole("group", { name: /Account Alpha/ }).first().click();

    ({ workbenchFrame: wbFrame } = await getWorkbenchFrame(page));
    await waitForSpaceVolume(page, "Alpha Space", { timeout: 20000 });
    await assertSpaceVolumeAbsent(
      page,
      "Beta Space",
      "Beta Space must stay isolated from Account Alpha",
    );
    const alphaEditor = await openSpaceAndFile(page, "Alpha Space", "alpha.txt", {
      timeout: 30000,
    });
    const alphaContent = await readCodeEditor(alphaEditor);
    assert(
      alphaContent.includes("alpha-only-payload"),
      `Expected Alpha file content after switch back, got: ${JSON.stringify(alphaContent)}`,
    );

    // Reload browser page and verify active account & both accounts survive cold reopen.
    await bootApp(page, `${baseUrl}/?profile=pw-multi-acct`);
    wbFrame = await waitForWorkbenchReady(page, 45000);
    await waitForSpaceVolume(page, "Alpha Space", { timeout: 20000 });
    await assertSpaceVolumeAbsent(
      page,
      "Beta Space",
      "Active account after reload must remain Account Alpha",
    );

    await wbFrame.locator('[data-testid="host-action-accounts"]').click();
    await page.getByRole("group", { name: /Account Alpha/ }).first().waitFor({ timeout: 15000 });
    await page.getByRole("group", { name: /Account Beta/ }).first().waitFor({ timeout: 15000 });

    // Remove Account Beta and verify it is purged locally while Account Alpha stays intact.
    await page.getByRole("button", { name: "Show menu" }).nth(1).click();
    await page
      .getByRole("menuitem", { name: "Remove local account" })
      .or(page.getByRole("button", { name: "Remove local account" }))
      .first()
      .click();
    await page.getByRole("button", { name: "Remove local account", exact: true }).last().waitFor({ timeout: 15000 });
    await page.getByRole("button", { name: "Remove local account", exact: true }).last().click();
    await page.getByRole("group", { name: /Account Beta/ }).waitFor({ state: "detached", timeout: 25000 });
    await page.getByRole("button", { name: "Close", exact: true }).last().click();
    await waitForSpaceVolume(page, "Alpha Space", { timeout: 15000 });
    console.log("  -> Scenario 7 passed.");
  } finally {
    await ctx.close();
  }
}

async function testWebHttpEgressAndRedirectGuards(browser, baseUrl) {
  console.log("[8/8] Running Scenario 8: Web HTTP egress (same-origin, octal IPv4, credentials omit, redirect zero next-hop)...");
  let sinkHits = 0;
  let okHits = 0;
  let seenCookie = null;
  let secondApprovedHits = 0;

  const sinkServer = http.createServer((req, res) => {
    sinkHits += 1;
    res.writeHead(200, {
      "Content-Type": "text/plain",
      "Access-Control-Allow-Origin": "*",
    });
    res.end("SINK_REACHED");
  });
  const secondApprovedServer = http.createServer((req, res) => {
    secondApprovedHits += 1;
    res.writeHead(200, {
      "Content-Type": "text/plain",
      "Access-Control-Allow-Origin": "*",
    });
    res.end("SECOND_APPROVED_OK");
  });

  await new Promise((resolve) => sinkServer.listen(0, "127.0.0.1", resolve));
  await new Promise((resolve) => secondApprovedServer.listen(0, "127.0.0.1", resolve));
  const sinkPort = sinkServer.address().port;
  const secondApprovedPort = secondApprovedServer.address().port;

  const redirServer = http.createServer((req, res) => {
    const cors = {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    };
    if (req.method === "OPTIONS") {
      res.writeHead(204, cors);
      res.end();
      return;
    }
    if (req.url === "/ok") {
      okHits += 1;
      seenCookie = req.headers.cookie || null;
      res.writeHead(200, { ...cors, "Content-Type": "text/plain" });
      res.end("APPROVED_LOOPBACK_OK");
      return;
    }
    if (req.url === "/redir-loopback-unapproved") {
      res.writeHead(302, { ...cors, Location: `http://127.0.0.1:${sinkPort}/secret` });
      res.end();
      return;
    }
    if (req.url === "/redir-public") {
      res.writeHead(302, { ...cors, Location: "https://example.com/secret" });
      res.end();
      return;
    }
    if (req.url === "/redir-other-approved") {
      res.writeHead(302, { ...cors, Location: `http://127.0.0.1:${secondApprovedPort}/also-approved` });
      res.end();
      return;
    }
    res.writeHead(404, cors);
    res.end();
  });
  await new Promise((resolve) => redirServer.listen(0, "127.0.0.1", resolve));
  const redirPort = redirServer.address().port;

  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write", "microphone"],
  });
  try {
    const page = await ctx.newPage();
    await bootApp(page, `${baseUrl}/?profile=pw-web-egress`);
    await createIdentity(page, { password: "pw-egress-test-123" });

    // Set a cookie on 127.0.0.1 to prove fetch uses credentials: 'omit'.
    await page.evaluate(() => {
      document.cookie = "noosalt_host_cookie=must_not_leak; path=/";
    });

    // Launch the built-in Agent via Workbench Dock (holds sys.net@1:http).
    const { workbenchFrame } = await getWorkbenchFrame(page);
    await launchApp(page, workbenchFrame, "sys.agent");
    const agentIframe = page.locator('iframe[data-role="window"][data-app-id="sys.agent"]').first();
    await agentIframe.waitFor({ state: "attached", timeout: 25000 });
    const agentFrameHandle = await agentIframe.elementHandle();
    const agentFrame = await agentFrameHandle.contentFrame();
    assert(agentFrame, "Expected sys.agent contentFrame");
    await agentFrame.waitForFunction(() => Boolean(window.spacekernel?.http?.fetch), { timeout: 20000 });

    const basePort = new URL(baseUrl).port;

    // 1. Same-origin & octal/shortened IPv4 disguised same-origin MUST be rejected BEFORE policy/fetch!
    for (const blockedUrl of [
      `${baseUrl}/__test_blank.html`,
      `http://0177.0.0.1:${basePort}/__test_blank.html`,
      `http://127.1:${basePort}/__test_blank.html`,
    ]) {
      const res = await agentFrame.evaluate(async (url) => {
        try {
          await window.spacekernel.http.fetch({ url, method: "GET" });
          return { ok: true };
        } catch (err) {
          return { ok: false, message: String(err && err.message ? err.message : err) };
        }
      }, blockedUrl);
      assert(
        !res.ok && /same-origin/i.test(res.message),
        `Expected Web HTTP proxy to block same-origin ${blockedUrl} with same-origin error, got ${JSON.stringify(res)}`,
      );
    }

    // 2. Non-canonical private octal IPv4 (`https://012.0.0.1/` -> 10.0.0.1) MUST NOT match static "*"
    //    (must require trusted host approval, and even if user cancels/denies it fails closed with zero fetch).
    const octalPrivPromise = agentFrame.evaluate(async () => {
      try {
        await window.spacekernel.http.fetch({ url: "https://012.0.0.1/", method: "GET" });
        return { ok: true };
      } catch (err) {
        return { ok: false, message: String(err && err.message ? err.message : err) };
      }
    });
    const denyBtn = page.getByRole("button", { name: /^(Deny|Cancel)$/i }).first();
    await denyBtn.waitFor({ timeout: 15000 });
    await denyBtn.click();
    const octalPrivRes = await octalPrivPromise;
    assert(
      !octalPrivRes.ok && /denied/i.test(octalPrivRes.message),
      `Expected octal private IPv4 to require approval & fail on deny, got ${JSON.stringify(octalPrivRes)}`,
    );

    // Helper to trigger a fetch that pops the trusted host HTTP approval modal and approve it.
    const approveAndFetch = async (url) => {
      const fetchPromise = agentFrame.evaluate(async (targetUrl) => {
        const resp = await window.spacekernel.http.fetch({ url: targetUrl, method: "GET" });
        const text = await resp.text();
        return { status: resp.status, text };
      }, url);
      const allowBtn = page.getByRole("button", { name: /Allow/i }).first();
      await allowBtn.waitFor({ timeout: 15000 });
      await allowBtn.click();
      return fetchPromise;
    };

    // 3. Approve redirPort & secondApprovedPort, verify credentials: 'omit' on /ok!
    const okRes = await approveAndFetch(`http://127.0.0.1:${redirPort}/ok`);
    assert(okRes.status === 200 && okRes.text === "APPROVED_LOOPBACK_OK", `Unexpected /ok result: ${JSON.stringify(okRes)}`);
    assert(seenCookie === null, `Expected credentials: 'omit' (zero cookies), saw: ${seenCookie}`);
    assert(okHits === 1, `Expected 1 hit on /ok, got ${okHits}`);

    const secondRes = await approveAndFetch(`http://127.0.0.1:${secondApprovedPort}/also-approved`);
    assert(secondRes.status === 200 && secondRes.text === "SECOND_APPROVED_OK", `Unexpected second approved result: ${JSON.stringify(secondRes)}`);
    const baselineSecondHits = secondApprovedHits;

    // 4. All 3 redirect variants (unapproved loopback, unapproved public, ANOTHER approved loopback)
    //    MUST fail under redirect: 'error' AND emit ZERO next-hop requests!
    for (const redirPath of [
      "/redir-loopback-unapproved",
      "/redir-public",
      "/redir-other-approved",
    ]) {
      const redirOutcome = await agentFrame.evaluate(async (url) => {
        try {
          await window.spacekernel.http.fetch({ url, method: "GET" });
          return { ok: true };
        } catch (err) {
          return { ok: false, message: String(err && err.message ? err.message : err) };
        }
      }, `http://127.0.0.1:${redirPort}${redirPath}`);
      assert(
        !redirOutcome.ok && !/url is required/i.test(redirOutcome.message),
        `Expected Web fetch({ redirect: 'error' }) to reject ${redirPath}, got ${JSON.stringify(redirOutcome)}`,
      );
    }
    await sleep(200);
    assert(sinkHits === 0, `Expected ZERO next-hop requests to unapproved sinkServer, got ${sinkHits}`);
    assert(
      secondApprovedHits === baselineSecondHits,
      `Expected ZERO next-hop requests to secondApprovedServer on redirect, got delta=${secondApprovedHits - baselineSecondHits}`,
    );
    console.log("  -> Scenario 8 passed.");
  } finally {
    await ctx.close();
    redirServer.close();
    sinkServer.close();
    secondApprovedServer.close();
  }
}

async function main() {
  assertWebBundleBuilt();
  const { chromium } = loadPlaywright();
  const executablePath = resolveChromiumExecutable(chromium);
  const { server, port } = await startStaticServer();
  const baseUrl = `http://127.0.0.1:${port}`;
  const onlyEgress = process.argv.includes("--only-egress");
  let browser = null;

  try {
    if (onlyEgress) {
      browser = await chromium.launch({
      executablePath,
      headless: true,
      args: [
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
      ],
    });
      await testWebHttpEgressAndRedirectGuards(browser, baseUrl);
      console.log("Playwright Web HTTP egress check passed.");
      return;
    }

    browser = await chromium.launch({
      executablePath,
      headless: true,
      args: [
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
      ],
    });
    await testMultiTabWebLocks(browser, baseUrl);
    await testCrossTabIdbBlocked(browser, baseUrl);
    await browser.close();
    browser = null;

    await testSigkillCrashRecovery(chromium, executablePath, baseUrl);

    browser = await chromium.launch({
      executablePath,
      headless: true,
      args: [
        "--use-fake-device-for-media-stream",
        "--use-fake-ui-for-media-stream",
      ],
    });
    await testDualBrowserRelaySync(browser, baseUrl);
    await testOsKernelAppStoreAndOpenWith(browser, baseUrl);
    await testEncryptedCardColdRecoveryAndDevices(browser, baseUrl);
    await testMultiAccountSwitchingAndIsolation(browser, baseUrl);
    await testWebHttpEgressAndRedirectGuards(browser, baseUrl);
    console.log("All Playwright real-browser checks passed.");
  } finally {
    if (browser) {
      try {
        await browser.close();
      } catch {}
    }
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
