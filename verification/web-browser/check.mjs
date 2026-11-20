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
  if (!fs.existsSync(indexHtml) || !fs.existsSync(wasmBridge)) {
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
      Boolean(document.querySelector("flt-semantics")?.textContent?.trim()),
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

async function createIdentity(page) {
  await page.getByRole("button", { name: "Create Identity", exact: true }).click();
  await page.getByRole("button", { name: "Copy Hex", exact: true }).waitFor({ timeout: 20000 });
  await page.getByRole("button", { name: "Copy Hex", exact: true }).click();
  const confirmBtn = page.getByRole("button", { name: "I Have Saved It", exact: true });
  await confirmBtn.waitFor({ timeout: 10000 });
  await confirmBtn.click();
  await page.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 25000 });
}

async function getDesktopAndFilesFrames(page) {
  const outerIframeEl = page.locator("iframe[data-space-hex]").first();
  await outerIframeEl.waitFor({ timeout: 25000 });
  const desktopFrame = page.frameLocator("iframe[data-space-hex]").first();
  const filesIframeEl = desktopFrame.locator('noosalt-app iframe[data-app-id="files"]').first();
  await filesIframeEl.waitFor({ timeout: 25000 });
  const filesFrame = desktopFrame.frameLocator('noosalt-app iframe[data-app-id="files"]').first();
  await filesFrame.locator("#newFileBtn").waitFor({ timeout: 20000 });
  return { outerIframeEl, desktopFrame, filesIframeEl, filesFrame };
}

async function createSpaceAndSaveFile(page, spaceName, fileName, content) {
  await page.getByRole("button", { name: "New Space", exact: true }).first().click();
  await fillFlutterTextBox(page, spaceName);
  await page.getByRole("button", { name: "Create", exact: true }).click();

  const { desktopFrame, filesFrame } = await getDesktopAndFilesFrames(page);
  await filesFrame.locator("#newFileBtn").click();
  const modalInput = filesFrame.locator('.ns-modal input[type="text"]');
  await modalInput.waitFor({ timeout: 15000 });
  await modalInput.fill(fileName);
  await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();

  const editorFrame = desktopFrame
    .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="text-editor"]')
    .first();
  const editor = editorFrame.locator("#editor");
  await editor.waitFor({ state: "visible", timeout: 25000 });
  await editor.fill(content);
  const saveBtn = editorFrame.locator("#saveBtn");
  await saveBtn.click();
  await editorFrame.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });
  // Confirm persisted file version length via History tab inside Text Editor.
  const byteLen = Buffer.byteLength(content, "utf8");
  await editorFrame.locator("#tabHistoryBtn").click();
  await editorFrame
    .locator("#historyView")
    .getByText(new RegExp(`\\b${byteLen} B\\b`))
    .first()
    .waitFor({ timeout: 20000 });
  await editorFrame.locator("#tabContentBtn").click();
  await editor.waitFor({ state: "visible", timeout: 20000 });
}

async function openSpaceAndFile(page, spaceName, fileName, { timeout = 30000 } = {}) {
  await page.getByRole("button", { name: new RegExp(spaceName) }).first().click();
  const { desktopFrame, filesFrame } = await getDesktopAndFilesFrames(page);
  const entryBtn = filesFrame
    .locator("#entries")
    .getByRole("button", { name: fileName, exact: true })
    .first();
  await entryBtn.waitFor({ timeout });
  await entryBtn.click();
  const editorFrame = desktopFrame
    .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="text-editor"]')
    .first();
  await editorFrame.locator("#editor").waitFor({ state: "visible", timeout });
  return editorFrame;
}

async function testMultiTabWebLocks(browser, baseUrl) {
  console.log("[1/5] Running Scenario 1: multi-tab Web Locks contention & recovery...");
  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write"],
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
      (await tabB.getByRole("button", { name: "New Space", exact: true }).count()) === 0,
      "Tab B must not enter workspace while Tab A holds the Web Lock",
    );

    await tabA.close();
    await sleep(250);
    await bootApp(tabB, profileUrl);
    await tabB.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 25000 });
    assert(
      (await tabB.getByText("Workspace storage is already open in another window.").count()) === 0,
      "Tab B must unlock once Tab A releases Web Lock",
    );
    const lockFilesFrame = await openSpaceAndFile(tabB, "Lock Space", "lock.txt");
    const val = await lockFilesFrame.locator("#editor").inputValue();
    assert(val.includes("committed-before-tab-b"), `Expected persisted file content, got: ${JSON.stringify(val)}`);
    console.log("  -> Scenario 1 passed.");
  } finally {
    await ctx.close();
  }
}

async function testCrossTabIdbBlocked(browser, baseUrl) {
  console.log("[2/5] Running Scenario 2: real cross-tab IndexedDB versionchange & blocked...");
  const ctx = await browser.newContext({ locale: "en-US" });
  try {
    const blankUrl = `${baseUrl}/__test_blank.html`;
    const tab1 = await ctx.newPage();
    const tab2 = await ctx.newPage();
    await tab1.goto(blankUrl);
    await tab2.goto(blankUrl);

    const dbName = "noosalt-keyhost-v1:pw-real-blocked";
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
  console.log("[3/5] Running Scenario 3: Chromium SIGKILL crash & cold IndexedDB/KEK recovery...");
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
    await page2.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 25000 });
    assert(
      (await page2.getByText("Workspace storage is already open in another window.").count()) === 0,
      "OS crash must release Web Lock automatically on restart",
    );
    const crashFilesFrame = await openSpaceAndFile(page2, "Crash Space", "durable.txt");
    const recovered = await crashFilesFrame.locator("#editor").inputValue();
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

async function waitForClipboardHex(page, timeoutMs = 10000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const text = (await page.evaluate(() => navigator.clipboard.readText())).trim();
    if (/^[0-9a-fA-F]{32,}$/.test(text)) {
      return text;
    }
    await sleep(100);
  }
  throw new Error("Timed out reading non-empty pairing offer hex from clipboard");
}

async function testDualBrowserRelaySync(browser, baseUrl) {
  if (process.env.NOOSALT_SKIP_RELAY_E2E === "1") {
    console.log("[4/5] Skipped Scenario 4 (NOOSALT_SKIP_RELAY_E2E=1).");
    return;
  }
  console.log("[4/5] Running Scenario 4: dual isolated browser pairing & encrypted Relay sync...");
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

    await pageA.getByRole("button", { name: /^Pairing/ }).first().click();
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

    await pageB.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 60000 });
    await pageB.getByRole("button", { name: /Relay Space/ }).first().waitFor({ timeout: 60000 });
    const relayFilesFrame = await openSpaceAndFile(pageB, "Relay Space", "synced.txt", { timeout: 60000 });
    const syncedContent = await relayFilesFrame.locator("#editor").inputValue();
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
  console.log("[5/5] Running Scenario 5: OS Kernel, App Store, Single-File Open-With, Save As & Sandbox...");
  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 840 },
    permissions: ["clipboard-read", "clipboard-write"],
  });
  try {
    const page = await ctx.newPage();
    await bootApp(page, `${baseUrl}/?profile=pw-desktop`);
    await createIdentity(page);

    await page.getByRole("button", { name: "New Space", exact: true }).first().click();
    await fillFlutterTextBox(page, "Desktop Space");
    await page.getByRole("button", { name: "Create", exact: true }).click();

    // 1. Single Desktop entry & sandbox + design token checks.
    const { outerIframeEl, desktopFrame, filesIframeEl, filesFrame } = await getDesktopAndFilesFrames(page);
    assert(
      (await page.getByRole("button", { name: "Desktop", exact: true }).count()) === 0,
      "Legacy dual-track Desktop toggle must not exist in outer Flutter chrome",
    );
    const outerSandbox = await outerIframeEl.getAttribute("sandbox");
    assert(
      outerSandbox === "allow-scripts",
      `Expected outer desktop iframe sandbox="allow-scripts", got ${JSON.stringify(outerSandbox)}`,
    );
    assert(
      (await outerIframeEl.getAttribute("data-app-id")) === "desktop",
      "Expected outer iframe to launch with data-app-id=desktop",
    );
    const filesSandbox = await filesIframeEl.getAttribute("sandbox");
    assert(
      filesSandbox === "allow-scripts",
      `Expected auto-launched Files app iframe sandbox="allow-scripts", got ${JSON.stringify(filesSandbox)}`,
    );

    const desktopPrimary = await desktopFrame
      .locator(":root")
      .evaluate((el) => getComputedStyle(el).getPropertyValue("--ns-primary").trim());
    const filesSurface = await filesFrame
      .locator(":root")
      .evaluate((el) => getComputedStyle(el).getPropertyValue("--ns-surface").trim());
    assert(desktopPrimary.length > 0, "Expected --ns-primary injected on Desktop");
    assert(filesSurface.length > 0, "Expected --ns-surface injected on Files App");

    // 2. Verify Dock lists ONLY the 3 built-in userland apps (no crdt-pad / terminal / sample-app).
    const dockLaunchIds = await desktopFrame
      .locator("[data-app-launch]")
      .evaluateAll((els) => els.map((e) => e.getAttribute("data-app-launch")));
    assert(
      dockLaunchIds.join(",") === "files,text-editor,app-store",
      `Expected only built-in dock [files,text-editor,app-store], got ${JSON.stringify(dockLaunchIds)}`,
    );

    // 3. Create notes.md in Files -> auto-opens Text Editor via sys.open -> keep-alive & reuse check.
    await filesFrame.locator("#newFileBtn").click();
    const fileModalInput = filesFrame.locator('.ns-modal input[type="text"]');
    await fileModalInput.waitFor({ timeout: 15000 });
    await fileModalInput.fill("notes.md");
    await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();

    const notesEditor = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="text-editor"]')
      .first();
    await notesEditor.locator("#editor").waitFor({ state: "visible", timeout: 25000 });
    await notesEditor.locator("#editor").fill("hello-os-kernel");
    await notesEditor.locator("#saveBtn").click();
    await notesEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    const notesByteLen = Buffer.byteLength("hello-os-kernel", "utf8");
    await notesEditor.locator("#tabHistoryBtn").click();
    await notesEditor.locator("#historyView").getByText(new RegExp(`\\b${notesByteLen} B\\b`)).first().waitFor({ timeout: 15000 });
    await notesEditor.locator("#tabContentBtn").click();

    // Switch to Files tab (keep-alive) and re-click notes.md -> reuses existing Text Editor window.
    await desktopFrame.locator('.win-tab[data-window-app="files"] .win-tab-btn').first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).waitFor({ timeout: 15000 });
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await notesEditor.locator("#editor").waitFor({ state: "visible", timeout: 15000 });
    assert(
      (await desktopFrame.locator('noosalt-app iframe[data-app-id="text-editor"]').count()) === 1,
      "Expected re-opening notes.md to reuse the single open Text Editor window",
    );

    // 4. Multi-instance blank Text Editor + Trusted Save As modal.
    await desktopFrame.locator('[data-app-launch="text-editor"]').click();
    await desktopFrame
      .locator('noosalt-app iframe[data-app-id="text-editor"]')
      .nth(1)
      .waitFor({ timeout: 20000 });
    const scratchEditor = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="text-editor"]')
      .first();
    await scratchEditor.locator("#editor").waitFor({ state: "visible", timeout: 15000 });
    await scratchEditor.locator("#editor").fill("scratch-saved-via-host");
    await scratchEditor.locator("#saveBtn").click();

    await page.getByText("Save As").first().waitFor({ timeout: 15000 });
    await fillFlutterTextBox(page, "scratch.txt", { nth: -1 });
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await scratchEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    await desktopFrame.locator('.win-tab[data-window-app="files"] .win-tab-btn').first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "scratch.txt", exact: true }).waitFor({ timeout: 15000 });

    // 5. Dogfood custom app creation inside /space/apps/custom-editor via Files + Text Editor.
    const createSubdir = async (dirName) => {
      await filesFrame.locator("#newFolderBtn").click();
      const dirInput = filesFrame.locator('.ns-modal input[type="text"]');
      await dirInput.waitFor({ timeout: 15000 });
      await dirInput.fill(dirName);
      await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();
      const dirBtn = filesFrame.locator("#entries").getByRole("button", { name: dirName, exact: true }).first();
      await dirBtn.waitFor({ timeout: 15000 });
      await dirBtn.click();
    };
    await createSubdir("apps");
    await createSubdir("custom-editor");

    const createAndSaveFileInCwd = async (name, bodyText) => {
      await filesFrame.locator("#newFileBtn").click();
      const inp = filesFrame.locator('.ns-modal input[type="text"]');
      await inp.waitFor({ timeout: 15000 });
      await inp.fill(name);
      await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();
      const ed = desktopFrame
        .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="text-editor"]')
        .first();
      await ed.locator("#editor").waitFor({ state: "visible", timeout: 20000 });
      await ed.locator("#editor").fill(bodyText);
      await ed.locator("#saveBtn").click();
      await ed.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });
      await desktopFrame.locator('.win-tab[data-window-app="files"] .win-tab-btn').first().click();
      await filesFrame.locator("#entries").getByRole("button", { name, exact: true }).waitFor({ timeout: 15000 });
    };

    const customManifest = JSON.stringify(
      {
        schema_version: 1,
        id: "custom-editor",
        name: "Custom Editor",
        version: "1",
        entry: "index.html",
        description: "Test custom markdown viewer",
        ui_kit: true,
        launch_mode: "multi_instance",
        capabilities: [],
        requested_mounts: [],
        file_handlers: [
          {
            id: "md-open",
            actions: ["view", "edit"],
            mime_types: ["text/markdown"],
            extensions: [".md"],
          },
        ],
      },
      null,
      2,
    );
    const customHtml = [
      "<!doctype html>",
      '<html><head><meta charset="utf-8"><title>Custom Editor</title></head>',
      "<body>",
      '  <div id="snap">SNAP_V1</div>',
      '  <pre id="content"></pre>',
      '  <div id="varStatus"></div>',
      '  <div id="egressStatus"></div>',
      "  <script>",
      "    (async function() {",
      "      await noosalt.ready();",
      '      await noosalt.vfs.writeText("/var/seen.txt", "VAR_OK");',
      '      document.getElementById("varStatus").textContent = await noosalt.vfs.readText("/var/seen.txt");',
      "      const tgt = noosalt.sys.launchTarget();",
      "      if (tgt && tgt.path) {",
      '        document.getElementById("content").textContent = await noosalt.vfs.readText(tgt.path);',
      "      }",
      "      try {",
      '        await fetch("https://example.com/");',
      '        document.getElementById("egressStatus").textContent = "EGRESS_UNEXPECTED_OK";',
      "      } catch (e) {",
      '        document.getElementById("egressStatus").textContent = "EGRESS_BLOCKED:" + (e && e.message ? e.message : String(e));',
      "      }",
      "    })();",
      "  </" + "script>",
      "</body></html>",
    ].join("\n");

    await createAndSaveFileInCwd("manifest.json", customManifest);
    await createAndSaveFileInCwd("index.html", customHtml);

    // 6. Uninstalled Space app must NOT appear on Dock or hijack notes.md.
    await desktopFrame.locator("#refreshBtn").click();
    await sleep(250);
    assert(
      (await desktopFrame.locator('[data-app-launch="custom-editor"]').count()) === 0,
      "Uninstalled Space app must never appear on Desktop Dock",
    );
    await filesFrame.locator("#breadcrumbs button").first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await notesEditor.locator("#editor").waitFor({ state: "visible", timeout: 15000 });
    assert(
      (await page.getByText("Open with").count()) === 0,
      "Uninstalled Space app must not trigger Open With chooser or hijack sys.open",
    );

    // 7. Open App Store -> inspect & install custom-editor via Trusted Flutter Install modal.
    await desktopFrame.locator('[data-app-launch="app-store"]').click();
    const storeFrame = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="app-store"]')
      .first();
    const customCard = storeFrame.locator('[data-pkg-id="custom-editor"]');
    await customCard.waitFor({ timeout: 20000 });
    await customCard.getByText("Not Installed", { exact: true }).waitFor({ timeout: 15000 });
    await storeFrame.locator('[data-pkg-install="custom-editor"]').click();

    await page.getByText("Install App").waitFor({ timeout: 15000 });
    await page.getByText("Source Hash (BLAKE3)").waitFor({ timeout: 10000 });
    await page.getByText("File Handlers").waitFor({ timeout: 10000 });
    await page.getByRole("button", { name: "Install", exact: true }).click();

    await customCard.getByText("Installed", { exact: true }).waitFor({ timeout: 20000 });
    await desktopFrame.locator('[data-app-launch="custom-editor"]').waitFor({ timeout: 20000 });

    // 8. Click notes.md -> Trusted Open With chooser -> select Custom Editor + Always -> isolated /open & /var & zero egress.
    await desktopFrame.locator('.win-tab[data-window-app="files"] .win-tab-btn').first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await page.getByText("Open with").first().waitFor({ timeout: 15000 });
    await page.getByText("Custom Editor").first().click();
    await page.getByRole("button", { name: "Always", exact: true }).click();

    const customIframeEl = desktopFrame
      .locator('noosalt-app:not(.hidden) iframe[data-app-id="custom-editor"]')
      .first();
    await customIframeEl.waitFor({ timeout: 20000 });
    assert(
      (await customIframeEl.getAttribute("sandbox")) === "allow-scripts",
      "Custom app iframe must stay sandboxed with allow-scripts only",
    );
    const customFrame = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="custom-editor"]')
      .first();
    await customFrame.locator("#snap").getByText("SNAP_V1").waitFor({ timeout: 15000 });
    await customFrame.locator("#content").getByText("hello-os-kernel").waitFor({ timeout: 15000 });
    await customFrame.locator("#varStatus").getByText("VAR_OK").waitFor({ timeout: 15000 });
    await customFrame.locator("#egressStatus").getByText(/^EGRESS_BLOCKED:/).waitFor({ timeout: 15000 });

    // 9. Mutate /space/apps/custom-editor/index.html -> installed snapshot stays SNAP_V1 while App Store reports Update Available.
    await desktopFrame.locator('.win-tab[data-window-app="files"] .win-tab-btn').first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "apps", exact: true }).click();
    await filesFrame.locator("#entries").getByRole("button", { name: "custom-editor", exact: true }).click();
    await filesFrame.locator("#entries").getByRole("button", { name: "index.html", exact: true }).click();

    const indexEditor = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="text-editor"]')
      .first();
    await indexEditor.locator("#editor").waitFor({ state: "visible", timeout: 15000 });
    await indexEditor.locator("#editor").fill(customHtml.replace("SNAP_V1", "SNAP_V2_TAMPERED"));
    await indexEditor.locator("#saveBtn").click();
    await indexEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    await desktopFrame.locator('.win-tab[data-window-app="custom-editor"] [data-window-close]').first().click();
    await desktopFrame.locator('[data-app-launch="custom-editor"]').click();
    await customFrame.locator("#snap").getByText("SNAP_V1").waitFor({ timeout: 20000 });
    assert(
      (await customFrame.locator("#snap").textContent()) === "SNAP_V1",
      "Space source mutation must never silently overwrite installed local snapshot",
    );

    await desktopFrame.locator('.win-tab[data-window-app="app-store"] .win-tab-btn').first().click();
    await customCard.getByText("Update Available", { exact: true }).waitFor({ timeout: 20000 });

    // 10. Reset Default Apps preference + Uninstall custom-editor -> disappears from Dock & notes.md reverts to Text Editor.
    await storeFrame.locator("#tabDefaultsBtn").click();
    const clearBtn = storeFrame.locator('[data-clear-pref*=".md"]').first();
    await clearBtn.waitFor({ timeout: 15000 });
    await clearBtn.click();
    await storeFrame.locator("#tabPackagesBtn").click();
    await storeFrame.locator('[data-pkg-uninstall="custom-editor"]').click();

    await customCard.getByText("Not Installed", { exact: true }).waitFor({ timeout: 20000 });
    await sleep(250);
    assert(
      (await desktopFrame.locator('[data-app-launch="custom-editor"]').count()) === 0,
      "Uninstalled app must disappear from Desktop Dock",
    );

    await desktopFrame.locator('.win-tab[data-window-app="files"] .win-tab-btn').first().click();
    await filesFrame.locator("#breadcrumbs button").first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await notesEditor.locator("#editor").waitFor({ state: "visible", timeout: 20000 });
    assert(
      (await notesEditor.locator("#editor").inputValue()).includes("hello-os-kernel"),
      "After uninstalling custom-editor, clicking notes.md must auto-open built-in Text Editor",
    );
    console.log("  -> Scenario 5 passed.");
  } finally {
    await ctx.close();
  }
}

async function main() {
  assertWebBundleBuilt();
  const { chromium } = loadPlaywright();
  const executablePath = resolveChromiumExecutable(chromium);
  const { server, port } = await startStaticServer();
  const baseUrl = `http://127.0.0.1:${port}`;
  let browser = null;

  try {
    browser = await chromium.launch({ executablePath, headless: true });
    await testMultiTabWebLocks(browser, baseUrl);
    await testCrossTabIdbBlocked(browser, baseUrl);
    await browser.close();
    browser = null;

    await testSigkillCrashRecovery(chromium, executablePath, baseUrl);

    browser = await chromium.launch({ executablePath, headless: true });
    await testDualBrowserRelaySync(browser, baseUrl);
    await testOsKernelAppStoreAndOpenWith(browser, baseUrl);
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
