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
    /^noosalt-recovery-v1:/,
    "encrypted recovery armor",
    15000,
  );
  const confirmBtn = page.getByRole("button", { name: "I Have Saved It", exact: true });
  await waitForButtonEnabled(page, "I Have Saved It", 10000);
  await confirmBtn.click();
  await page.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 25000 });
  return { armor, password };
}

async function getDesktopAndFilesFrames(page) {
  const outerIframeEl = page.locator("iframe[data-space-hex]").first();
  await outerIframeEl.waitFor({ timeout: 25000 });
  const desktopFrame = page.frameLocator("iframe[data-space-hex]").first();
  const filesIframeEl = desktopFrame.locator('noosalt-app iframe[data-app-id="com.noosalt.files"]').first();
  await filesIframeEl.waitFor({ timeout: 25000 });
  const filesFrame = desktopFrame.frameLocator('noosalt-app iframe[data-app-id="com.noosalt.files"]').first();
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
    .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.text-editor"]')
    .first();
  await fillCodeEditor(page, editorFrame, content);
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
  await editorFrame.locator("#editor .cm-content").waitFor({ state: "visible", timeout: 20000 });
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
    .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.text-editor"]')
    .first();
  await editorFrame.locator("#editor .cm-content").waitFor({ state: "visible", timeout });
  return editorFrame;
}

async function testMultiTabWebLocks(browser, baseUrl) {
  console.log("[1/6] Running Scenario 1: multi-tab Web Locks contention & recovery...");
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
    await page2.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 25000 });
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

    await pageA.getByRole("button", { name: /^Devices|^Pairing/ }).first().click();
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
  console.log("[5/6] Running Scenario 5: OS Kernel, App Store, Single-File Open-With, Save As & Sandbox...");
  const ctx = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 840 },
    permissions: ["clipboard-read", "clipboard-write"],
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
      (await outerIframeEl.getAttribute("data-app-id")) === "com.noosalt.desktop",
      "Expected outer iframe to launch with data-app-id=com.noosalt.desktop",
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

    // 2. Verify outer Space bar / Members button is gone & Dock lists the 5 built-in userland apps.
    assert(
      (await page.getByRole("button", { name: /^Members/ }).count()) === 0,
      "Outer Flutter chrome must not render a Space Members button once self-hosted",
    );
    const channelLaunchIds = await desktopFrame
      .locator("#spaceSidebar [data-app-launch]")
      .evaluateAll((els) => els.map((e) => e.getAttribute("data-app-launch")));
    assert(
      channelLaunchIds.join(",") ===
        "com.noosalt.files,com.noosalt.chat,com.noosalt.members,com.noosalt.app-store,com.noosalt.terminal,com.noosalt.markdown,com.noosalt.text-editor",
      `Expected Space-First sidebar channels [com.noosalt.files,com.noosalt.chat,com.noosalt.members,com.noosalt.app-store,com.noosalt.terminal,com.noosalt.markdown,com.noosalt.text-editor], got ${JSON.stringify(channelLaunchIds)}`,
    );
    const channelGlyphsOk = await desktopFrame
      .locator("#spaceSidebar [data-app-launch] img")
      .evaluateAll(
        (imgs) =>
          imgs.length === 7 &&
          imgs.every((img) =>
            (img.getAttribute("src") || "").startsWith("data:image/svg+xml;base64,"),
          ),
      );
    assert(channelGlyphsOk, "Expected all 7 built-in Space sidebar channels to render SVG data-URL icons");
    for (const lazyApp of [
      "com.noosalt.chat",
      "com.noosalt.terminal",
      "com.noosalt.members",
      "com.noosalt.markdown",
      "com.noosalt.text-editor",
    ]) {
      assert(
        !sysAppRequests.some((u) => u.includes(`/sys-apps/apps/${lazyApp}/`)),
        `${lazyApp} assets must not be fetched eagerly on boot, saw: ${JSON.stringify(sysAppRequests)}`,
      );
    }

    // 2b. Launch self-hosted Members app -> verify sandbox & Trusted Host invite flow with secret isolation.
    await desktopFrame.locator('[data-app-launch="com.noosalt.members"]').click();
    const membersIframeEl = desktopFrame
      .locator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.members"]')
      .first();
    await membersIframeEl.waitFor({ timeout: 20000 });
    assert(
      (await membersIframeEl.getAttribute("sandbox")) === "allow-scripts",
      "Members app iframe must stay sandboxed with allow-scripts only",
    );
    const membersFrame = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.members"]')
      .first();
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
    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();

    // 3. Create notes.md in Files -> auto-opens Markdown via sys.open -> keep-alive & reuse check.
    await filesFrame.locator("#newFileBtn").click();
    const fileModalInput = filesFrame.locator('.ns-modal input[type="text"]');
    await fileModalInput.waitFor({ timeout: 15000 });
    await fileModalInput.fill("notes.md");
    await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();

    const notesEditor = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.markdown"]')
      .first();
    await fillCodeEditor(page, notesEditor, "hello-os-kernel");
    assert(
      sysAppRequests.some((u) => u.includes("/sys-apps/apps/com.noosalt.markdown/assets/main.js")),
      `Expected Markdown main.js to be lazily fetched when opening notes.md, saw: ${JSON.stringify(sysAppRequests)}`,
    );
    await notesEditor.locator("#saveBtn").click();
    await notesEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    const notesByteLen = Buffer.byteLength("hello-os-kernel", "utf8");
    await notesEditor.locator("#tabHistoryBtn").click();
    await notesEditor.locator("#historyView").getByText(new RegExp(`\\b${notesByteLen} B\\b`)).first().waitFor({ timeout: 15000 });
    await notesEditor.locator("#tabHistoryBtn").click();

    // Switch to Files tab (keep-alive) and re-click notes.md -> reuses existing Markdown window.
    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).waitFor({ timeout: 15000 });
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await notesEditor.locator("#editor .cm-content").waitFor({ state: "visible", timeout: 15000 });
    assert(
      (await desktopFrame.locator('noosalt-app iframe[data-app-id="com.noosalt.markdown"]').count()) === 1,
      "Expected re-opening notes.md to reuse the single open Markdown window",
    );

    // 4. Multi-instance blank Text Editor + Trusted Save As modal.
    await desktopFrame
      .locator('[data-app-launch="com.noosalt.text-editor"]')
      .click();
    await desktopFrame
      .locator('noosalt-app iframe[data-app-id="com.noosalt.text-editor"]')
      .nth(0)
      .waitFor({ timeout: 20000 });
    assert(
      sysAppRequests.some((u) => u.includes("/sys-apps/apps/com.noosalt.text-editor/assets/main.js")),
      `Expected Text Editor main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
    );
    const textEditorRow = desktopFrame
      .locator('.ws-nav-row:has([data-app-launch="com.noosalt.text-editor"])')
      .first();
    await textEditorRow.hover();
    await desktopFrame
      .locator('[data-app-new-window="com.noosalt.text-editor"]')
      .click();
    await desktopFrame
      .locator('noosalt-app iframe[data-app-id="com.noosalt.text-editor"]')
      .nth(1)
      .waitFor({ timeout: 20000 });
    const scratchEditor = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.text-editor"]')
      .first();
    await fillCodeEditor(page, scratchEditor, "scratch-saved-via-host");
    await scratchEditor.locator("#saveBtn").click();

    await page.getByText("Save As").first().waitFor({ timeout: 15000 });
    await fillFlutterTextBox(page, "scratch.txt", { nth: -1 });
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await scratchEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await filesFrame.locator("#entries").getByRole("button", { name: "scratch.txt", exact: true }).waitFor({ timeout: 15000 });

    // 5. Dogfood multi-file custom app creation inside /space/apps/org.example.custom-editor via Files + Text Editor.
    const createSubdir = async (dirName, writePolicy) => {
      await filesFrame.locator("#newFolderBtn").click();
      const dirInput = filesFrame.locator('.ns-modal input[type="text"]');
      await dirInput.waitFor({ timeout: 15000 });
      await dirInput.fill(dirName);
      if (writePolicy) {
        const policyLabels = {
          domain_editors: "All members (default)",
          author_only: "Author only",
          managers_only: "Managers only",
        };
        await filesFrame.locator("#folderWritePolicySelect").click();
        await filesFrame
          .getByRole("option", { name: policyLabels[writePolicy] || writePolicy, exact: true })
          .click();
      }
      await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();
      const dirBtn = filesFrame.locator("#entries").getByRole("button", { name: dirName, exact: true }).first();
      await dirBtn.waitFor({ timeout: 15000 });
      await dirBtn.click();
    };
    await createSubdir("apps", "managers_only");
    await createSubdir("org.example.custom-editor");

    const createAndSaveFileInCwd = async (name, bodyText) => {
      await filesFrame.locator("#newFileBtn").click();
      const inp = filesFrame.locator('.ns-modal input[type="text"]');
      await inp.waitFor({ timeout: 15000 });
      await inp.fill(name);
      await filesFrame.locator(".ns-modal").getByRole("button", { name: "Create", exact: true }).click();
      const ed = desktopFrame
        .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.text-editor"]')
        .first();
      await fillCodeEditor(page, ed, bodyText);
      await ed.locator("#saveBtn").click();
      await ed.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });
      await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
      await filesFrame.locator("#entries").getByRole("button", { name, exact: true }).waitFor({ timeout: 15000 });
    };

    const customManifest = JSON.stringify(
      {
        name: "org.example.custom-editor",
        version: "0.1.0",
        description: "Test custom multi-file markdown viewer",
        noosalt: {
          schemaVersion: 1,
          displayName: "Custom Editor",
          icon: "assets/icon.svg",
          scope: "space",
          entry: "index.html",
          uiKit: true,
          launchType: "specified",
          capabilities: [],
          triggers: [
            {
              kind: "intent",
              id: "md-open",
              actions: ["view", "edit"],
              mimeTypes: ["text/markdown"],
              extensions: [".md"],
            },
          ],
        },
      },
      null,
      2,
    );
    const customIconSvg =
      '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="#EC4899"/><circle cx="32" cy="32" r="14" fill="#FFFFFF"/></svg>';
    const customCss = "#snap { color: rgb(236, 72, 153); font-weight: 700; }\n";
    const customHelperJs = 'export const SNAP_LABEL = "SNAP_V1";\n';
    const customMainJs = [
      'import { SNAP_LABEL } from "./helper.js";',
      "(async function () {",
      '  document.getElementById("snap").textContent = SNAP_LABEL;',
      "  await noosalt.ready();",
      '  await noosalt.vfs.writeText("/var/seen.txt", "VAR_OK");',
      '  document.getElementById("varStatus").textContent = await noosalt.vfs.readText("/var/seen.txt");',
      "  const tgt = noosalt.sys.launchTarget();",
      "  if (tgt && tgt.path) {",
      '    document.getElementById("content").textContent = await noosalt.vfs.readText(tgt.path);',
      "  }",
      "  try {",
      '    await fetch("https://example.com/");',
      '    document.getElementById("egressStatus").textContent = "EGRESS_UNEXPECTED_OK";',
      "  } catch (e) {",
      '    document.getElementById("egressStatus").textContent = "EGRESS_BLOCKED:" + (e && e.message ? e.message : String(e));',
      "  }",
      "})();",
    ].join("\n");
    const customHtml = [
      "<!doctype html>",
      '<html><head><meta charset="utf-8"><title>Custom Editor</title>',
      '  <link rel="stylesheet" href="./styles/custom.css">',
      "</head>",
      "<body>",
      '  <div id="snap">LOADING</div>',
      '  <pre id="content"></pre>',
      '  <div id="varStatus"></div>',
      '  <div id="egressStatus"></div>',
      '  <script type="module" src="./src/main.js"></' + "script>",
      "</body></html>",
    ].join("\n");

    await createAndSaveFileInCwd("package.json", customManifest);
    await createAndSaveFileInCwd("index.html", customHtml);
    await createSubdir("assets");
    await createAndSaveFileInCwd("icon.svg", customIconSvg);
    await filesFrame.locator("#breadcrumbs button", { hasText: "org.example.custom-editor" }).click();
    await createSubdir("styles");
    await createAndSaveFileInCwd("custom.css", customCss);
    await filesFrame.locator("#breadcrumbs button", { hasText: "org.example.custom-editor" }).click();
    await createSubdir("src");
    await createAndSaveFileInCwd("helper.js", customHelperJs);
    await createAndSaveFileInCwd("main.js", customMainJs);

    // 6. Uninstalled Space app must NOT appear on Dock or hijack notes.md.
    await desktopFrame.locator("#appDrawerBtn").click();
    await desktopFrame.locator("#refreshBtn").waitFor({ state: "visible", timeout: 10000 });
    await desktopFrame.locator("#refreshBtn").click();
    await sleep(250);
    await desktopFrame.locator("#appDrawerCloseBtn").click();
    await desktopFrame.locator("#appDrawer").waitFor({ state: "detached", timeout: 10000 });
    assert(
      (await desktopFrame.locator('[data-app-launch="org.example.custom-editor"]').count()) === 0,
      "Uninstalled Space app must never appear on Desktop Dock",
    );
    await filesFrame.locator("#breadcrumbs button").first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await notesEditor.locator("#editor .cm-content").waitFor({ state: "visible", timeout: 15000 });
    assert(
      (await page.getByText("Open with").count()) === 0,
      "Uninstalled Space app must not trigger Open With chooser or hijack sys.open",
    );

    // 7. Open App Store -> inspect & install org.example.custom-editor via Trusted Flutter Install modal.
    await desktopFrame.locator('[data-app-launch="com.noosalt.app-store"]').click();
    const storeFrame = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.app-store"]')
      .first();
    const customCard = storeFrame.locator('[data-pkg-id="org.example.custom-editor"]');
    await customCard.waitFor({ timeout: 20000 });
    await customCard
      .locator('[data-pkg-install="org.example.custom-editor"]')
      .waitFor({ timeout: 15000 });
    const storeIconSrc = await customCard.locator("img").first().getAttribute("src");
    assert(
      (storeIconSrc || "").startsWith("data:image/svg+xml;base64,"),
      `Expected App Store card to render org.example.custom-editor SVG icon, got ${storeIconSrc}`,
    );
    await storeFrame.locator('[data-pkg-install="org.example.custom-editor"]').click();

    await page.getByText("Install App").waitFor({ timeout: 15000 });
    await page.getByText("Technical details").waitFor({ timeout: 10000 });
    await page.getByText("Technical details").click();
    await page.getByText("Source Hash (BLAKE3)").waitFor({ timeout: 10000 });
    await page.getByText("File Handlers").waitFor({ timeout: 10000 });
    await page.getByRole("button", { name: "Install", exact: true }).click();

    await customCard
      .locator('[data-pkg-uninstall="org.example.custom-editor"]')
      .waitFor({ timeout: 20000 });
    const customDockBtn = desktopFrame.locator('[data-app-launch="org.example.custom-editor"]');
    await customDockBtn.waitFor({ timeout: 20000 });
    const customDockIcon = await customDockBtn.locator("img").first().getAttribute("src");
    assert(
      (customDockIcon || "").startsWith("data:image/svg+xml;base64,"),
      `Expected Desktop Dock to render org.example.custom-editor SVG icon, got ${customDockIcon}`,
    );

    // 8. Click notes.md -> Trusted Open With chooser -> select Custom Editor + Always -> multi-file ESM + CSS + /open + /var + zero egress.
    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    await page.getByText("Open with").first().waitFor({ timeout: 15000 });
    await page.getByText("Custom Editor").first().click();
    await page.getByRole("button", { name: "Always", exact: true }).click();

    const customIframeEl = desktopFrame
      .locator('noosalt-app:not(.hidden) iframe[data-app-id="org.example.custom-editor"]')
      .first();
    await customIframeEl.waitFor({ timeout: 20000 });
    assert(
      (await customIframeEl.getAttribute("sandbox")) === "allow-scripts",
      "Custom app iframe must stay sandboxed with allow-scripts only",
    );
    const customFrame = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="org.example.custom-editor"]')
      .first();
    await customFrame.locator("#snap").getByText("SNAP_V1").waitFor({ timeout: 15000 });
    const snapColor = await customFrame
      .locator("#snap")
      .evaluate((el) => getComputedStyle(el).color);
    assert(
      snapColor === "rgb(236, 72, 153)",
      `Expected external styles/custom.css to apply inside sandboxed iframe, got ${snapColor}`,
    );
    await customFrame.locator("#content").getByText("hello-os-kernel").waitFor({ timeout: 15000 });
    await customFrame.locator("#varStatus").getByText("VAR_OK").waitFor({ timeout: 15000 });
    await customFrame.locator("#egressStatus").getByText(/^EGRESS_BLOCKED:/).waitFor({ timeout: 15000 });

    // 9. Mutate /space/apps/org.example.custom-editor/src/helper.js -> installed snapshot stays SNAP_V1 while App Store reports Update Available.
    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await filesFrame.locator("#entries").getByRole("button", { name: "apps", exact: true }).click();
    await filesFrame.locator("#entries").getByRole("button", { name: "org.example.custom-editor", exact: true }).click();
    await filesFrame.locator("#entries").getByRole("button", { name: "src", exact: true }).click();
    await filesFrame.locator("#entries").getByRole("button", { name: "helper.js", exact: true }).click();

    const helperEditor = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.text-editor"]')
      .first();
    await fillCodeEditor(page, helperEditor, customHelperJs.replace("SNAP_V1", "SNAP_V2_TAMPERED"));
    await helperEditor.locator("#saveBtn").click();
    await helperEditor.locator("#saveBtn[disabled]").waitFor({ timeout: 20000 });

    await desktopFrame.locator("#appDrawerBtn").click();
    await desktopFrame.locator("#appDrawer").waitFor({ state: "visible", timeout: 10000 });
    await desktopFrame
      .locator('#appDrawer [data-window-app="org.example.custom-editor"] [data-window-close]')
      .first()
      .click();
    await desktopFrame.locator("#appDrawerCloseBtn").click();
    await desktopFrame.locator("#appDrawer").waitFor({ state: "detached", timeout: 5000 });
    await desktopFrame.locator('[data-app-launch="org.example.custom-editor"]').click();
    await customFrame.locator("#snap").getByText("SNAP_V1").waitFor({ timeout: 20000 });
    assert(
      (await customFrame.locator("#snap").textContent()) === "SNAP_V1",
      "Space source mutation must never silently overwrite installed local snapshot",
    );

    await desktopFrame.locator('[data-app-launch="com.noosalt.app-store"]').click();
    await customCard
      .locator('[data-pkg-update="org.example.custom-editor"]')
      .waitFor({ timeout: 20000 });

    // 10. Reset Default Bindings + Uninstall org.example.custom-editor -> disappears from Space Apps & App Store sidebar badge surfaces it.
    await storeFrame.locator("#tabDefaultsBtn").click();
    const clearBtn = storeFrame.locator('[data-clear-pref*=".md"]').first();
    await clearBtn.waitFor({ timeout: 15000 });
    await clearBtn.click();
    await storeFrame.locator("#tabPackagesBtn").click();
    await storeFrame.locator('[data-pkg-uninstall="org.example.custom-editor"]').click();

    await customCard
      .locator('[data-pkg-install="org.example.custom-editor"]')
      .waitFor({ timeout: 20000 });
    await sleep(250);
    assert(
      (await desktopFrame.locator('[data-app-launch="org.example.custom-editor"]').count()) === 0,
      "Uninstalled app must disappear from Space Apps sidebar",
    );
    await desktopFrame
      .locator('#spaceSidebar [data-app-launch="com.noosalt.app-store"] [aria-label="1"]')
      .waitFor({ state: "visible", timeout: 10000 });

    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await filesFrame.locator("#breadcrumbs button").first().click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).click();
    assert(
      (await readCodeEditor(notesEditor)).includes("hello-os-kernel"),
      "After uninstalling org.example.custom-editor, clicking notes.md must auto-open built-in Markdown",
    );

    // 11. Space-First Discord/Slack sidebar, Open Documents list, Quick Switcher (⌘K), Folder Access shield, Split View (no floating OS windows), and Mobile nav.
    assert(
      (await desktopFrame.locator("#spaceSidebar").count()) === 1 &&
        (await desktopFrame.locator("#layoutFloatBtn").count()) === 0,
      "Expected Space-First sidebar and zero floating OS window mode",
    );

    // Close Members via Quick Switcher so we can cleanly verify unpin/repin on an unopened channel.
    await desktopFrame.locator("#appDrawerBtn").click();
    await desktopFrame.locator("#appDrawer").waitFor({ state: "visible", timeout: 10000 });
    const membersClose = desktopFrame.locator(
      '#appDrawer [data-window-app="com.noosalt.members"] [data-window-close]',
    );
    if ((await membersClose.count()) > 0) {
      await membersClose.first().click();
    }
    await desktopFrame.locator("#appDrawerCloseBtn").click();
    await desktopFrame.locator("#appDrawer").waitFor({ state: "detached", timeout: 10000 });

    // Open Documents section lists open Text Editor document tabs directly in the sidebar.
    await desktopFrame.locator("#openPanesSection [data-open-pane-app='com.noosalt.text-editor']").first().waitFor({ state: "visible", timeout: 10000 });
    assert(
      (await desktopFrame.locator("#openPanesSection [data-open-pane-app='com.noosalt.text-editor']").count()) >= 2,
      "Expected Open section in Space Sidebar to list multiple open document panes",
    );

    // Quick Switcher: subsequence fuzzy search (apps + open documents), pin/unpin toggle, Enter launch & Escape close.
    await desktopFrame.locator("#appDrawerBtn").click();
    await desktopFrame.locator("#appDrawer").waitFor({ state: "visible", timeout: 10000 });
    await desktopFrame.locator("#appDrawerSearch").fill("nmd");
    await desktopFrame.locator('#appDrawer [data-drawer-win-pid]').first().waitFor({ state: "visible", timeout: 5000 });
    await desktopFrame.locator("#appDrawerSearch").fill("ted");
    await desktopFrame.locator('#appDrawer [data-drawer-app="com.noosalt.text-editor"]').waitFor({ state: "visible", timeout: 5000 });
    assert(
      (await desktopFrame.locator('#appDrawer [data-drawer-app="com.noosalt.app-store"]').count()) === 0,
      "Expected Quick Switcher fuzzy search 'ted' to filter out 'com.noosalt.app-store'",
    );
    await desktopFrame.locator("#appDrawerSearch").fill("as");
    await desktopFrame.locator('#appDrawer [data-drawer-app="com.noosalt.app-store"]').waitFor({ state: "visible", timeout: 5000 });
    assert(
      (await desktopFrame.locator('#appDrawer [data-drawer-app="com.noosalt.files"]').count()) === 0,
      "Expected Quick Switcher fuzzy search 'as' to filter out 'com.noosalt.files'",
    );
    await desktopFrame.locator("#appDrawerSearch").fill("");
    await desktopFrame.locator('#appDrawer [data-drawer-app="com.noosalt.members"]').hover();
    await desktopFrame.locator('#appDrawer [data-pin-toggle="com.noosalt.members"]').click();
    assert(
      (await desktopFrame.locator('[data-app-launch="com.noosalt.members"]').count()) === 0,
      "Expected unpinning Members to remove its channel from the sidebar",
    );
    await desktopFrame.locator('#appDrawer [data-pin-toggle="com.noosalt.members"]').click();
    await desktopFrame.locator('[data-app-launch="com.noosalt.members"]').waitFor({ state: "visible", timeout: 5000 });
    await desktopFrame.locator("#appDrawerSearch").fill("as");
    await desktopFrame.locator("#appDrawerSearch").press("Enter");
    await desktopFrame.locator("#appDrawer").waitFor({ state: "detached", timeout: 10000 });
    await desktopFrame
      .locator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.app-store"]')
      .waitFor({ state: "visible", timeout: 10000 });

    // Folder Access shield popover (#activePermPill -> #permPopover + #grantDirBtn).
    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await desktopFrame.locator("#activePermPill").click();
    await desktopFrame.locator("#permPopover").waitFor({ state: "visible", timeout: 10000 });
    await desktopFrame.locator("#permPopover #grantDirBtn").waitFor({ state: "visible", timeout: 5000 });
    await desktopFrame.locator("#activePermPill").click();
    await desktopFrame.locator("#permPopover").waitFor({ state: "detached", timeout: 10000 });

    await filesFrame.locator("#viewListBtn").click();
    await filesFrame.locator('#viewListBtn[aria-pressed="true"]').waitFor({ timeout: 10000 });
    await filesFrame.locator("#viewGridBtn").click();
    await filesFrame.locator('#viewGridBtn[aria-pressed="true"]').waitFor({ timeout: 10000 });
    const notesTile = filesFrame
      .locator(".entry-tile")
      .filter({ has: filesFrame.getByRole("button", { name: "notes.md", exact: true }) })
      .first();
    await notesTile.hover();
    await notesTile.getByRole("button", { name: "Quick Look", exact: true }).click();
    await filesFrame.getByRole("dialog").locator("pre").getByText("hello-os-kernel").waitFor({ timeout: 10000 });
    await page.keyboard.press("Escape");
    await filesFrame.getByRole("dialog").waitFor({ state: "detached", timeout: 10000 });

    // Sidebar collapse -> mini-rail -> expand.
    await desktopFrame.locator("#sidebarToggleBtn").click();
    await desktopFrame.locator("#spaceSidebar.mini").waitFor({ state: "visible", timeout: 5000 });
    await desktopFrame.locator("#sidebarToggleBtn").click();
    await desktopFrame.locator("#spaceSidebar:not(.mini)").waitFor({ state: "visible", timeout: 5000 });

    // Split View with 2+ open panes -> 2 visible panes + draggable divider.
    await desktopFrame.locator("#layoutSplitBtn").click();
    await desktopFrame.locator("#windowsHost.flex-row").waitFor({ timeout: 10000 });
    await desktopFrame.locator("#windowsHost .cursor-col-resize").waitFor({ timeout: 10000 });
    assert(
      (await desktopFrame.locator(".ws-pane:not(.hidden)").count()) === 2,
      "Expected Split View to display exactly 2 panes side-by-side",
    );

    // Back to Single View -> 1 visible pane, and all background panes stay alive when switched back.
    await desktopFrame.locator("#layoutSingleBtn").click();
    await desktopFrame.locator("#windowsHost.flex-col").waitFor({ timeout: 10000 });
    assert(
      (await desktopFrame.locator(".ws-pane:not(.hidden)").count()) === 1,
      "Expected Single View to show 1 visible pane",
    );
    await desktopFrame.locator('[data-app-launch="com.noosalt.files"]').click();
    await filesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).waitFor({ timeout: 10000 });

    // Launch Terminal lazily -> fetches /sys-apps/apps/com.noosalt.terminal/... only on first spawn.
    assert(
      !sysAppRequests.some((u) => u.includes("/sys-apps/apps/com.noosalt.terminal/")),
      `Terminal assets must stay unfetched until opened, saw: ${JSON.stringify(sysAppRequests)}`,
    );
    await desktopFrame.locator('[data-app-launch="com.noosalt.terminal"]').click();
    const termFrame = desktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.terminal"]')
      .first();
    await termFrame.locator("#terminalStage").waitFor({ state: "visible", timeout: 20000 });
    assert(
      sysAppRequests.some((u) => u.includes("/sys-apps/apps/com.noosalt.terminal/assets/main.js")),
      `Expected Terminal main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
    );

    // Resize to mobile (390x844) -> Activity Stack shell (no persistent bottom tab bar),
    // Space Home launcher, push App Activity, Quick Switcher, and back stack navigation.
    await page.setViewportSize({ width: 390, height: 844 });
    const mobileDesktopFrame = page
      .frameLocator('iframe[data-app-id="com.noosalt.desktop"]')
      .first();
    await mobileDesktopFrame.locator("#mobileSpaceHome").waitFor({ state: "visible", timeout: 15000 });
    assert(
      (await mobileDesktopFrame.locator("#mobileNavBar").count()) === 0,
      "Expected no persistent bottom MobileNavBar in Activity Stack layout",
    );
    const mobileHomeBox = await mobileDesktopFrame.locator("#mobileSpaceHome").boundingBox();
    assert(
      mobileHomeBox && mobileHomeBox.x >= 0 && mobileHomeBox.x + mobileHomeBox.width <= 391,
      `Expected mobile Space Home to fit cleanly within 390px viewport, got ${JSON.stringify(mobileHomeBox)}`,
    );
    // Open Quick Switcher from Space Home search trigger.
    await mobileDesktopFrame.locator("#mobileQuickSearchBtn").click();
    await mobileDesktopFrame.locator('#appDrawer [data-drawer-app="com.noosalt.files"]').waitFor({ state: "visible", timeout: 10000 });
    await mobileDesktopFrame.locator("#appDrawerCloseBtn").click();
    await mobileDesktopFrame.locator("#appDrawer").waitFor({ state: "detached", timeout: 10000 });
    // Push Files Activity from Space Home, verify full-screen without bottom nav bar.
    await mobileDesktopFrame.locator('#mobileSpaceHome [data-app-launch="com.noosalt.files"]').click();
    await mobileDesktopFrame.locator("#windowsHost.flex-col").waitFor({ state: "visible", timeout: 15000 });
    await mobileDesktopFrame.locator("#mobileSpaceHome").waitFor({ state: "detached", timeout: 10000 });
    const mobileFilesFrame = mobileDesktopFrame
      .frameLocator('noosalt-app:not(.hidden) iframe[data-app-id="com.noosalt.files"]')
      .first();
    await mobileFilesFrame.locator("#entries").getByRole("button", { name: "notes.md", exact: true }).waitFor({ timeout: 15000 });

    // Adversarial sandbox penetration probes inside the running child iframe:
    // Verify opaque-origin isolation, blocked parent DOM / localStorage / cookie access,
    // and strict capability denial for privileged kernel syscalls (proc.spawn / members.list).
    const probe = await mobileFilesFrame.locator("body").evaluate(async () => {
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
      if (globalThis.noosalt && typeof globalThis.noosalt.call === "function") {
        try {
          await globalThis.noosalt.call("proc.spawn", { appId: "com.noosalt.terminal" });
        } catch {
          result.procSpawnDenied = true;
        }
        try {
          await globalThis.noosalt.call("members.list", {});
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
    console.log("  -> Scenario 5 passed (including sandbox penetration probes).");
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

    await pageA.getByRole("button", { name: /^Devices|^Pairing/ }).first().click();
    await pageA.getByRole("tab", { name: "Devices", exact: true }).click();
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

    await pageB.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 60000 });
    await pageB.getByRole("button", { name: /Recovery Vault/ }).first().waitFor({ timeout: 60000 });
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

    await pageB.getByRole("button", { name: /^Devices|^Pairing/ }).first().click();
    await pageB.getByRole("tab", { name: "Devices", exact: true }).click();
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
    permissions: ["clipboard-read", "clipboard-write"],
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
    await page.getByRole("button", { name: "Switch account", exact: true }).first().click();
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
    assert(
      (await page.getByRole("button", { name: /Alpha Space/ }).count()) === 0,
      "Alpha Space must stay isolated from Account Beta",
    );

    await page.getByRole("button", { name: "Switch account", exact: true }).first().click();
    await page.getByRole("button", { name: "Add account", exact: true }).waitFor({ timeout: 15000 });
    await renameAccountInOpenSwitcher(page, 1, "Account Beta");
    await page.getByRole("group", { name: /Account Alpha/ }).first().click();

    await page.getByRole("button", { name: /Alpha Space/ }).first().waitFor({ timeout: 20000 });
    await page.getByRole("button", { name: /Beta Space/ }).waitFor({ state: "detached", timeout: 10000 });
    assert(
      (await page.getByRole("button", { name: /Beta Space/ }).count()) === 0,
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
    await page.getByRole("button", { name: "New Space", exact: true }).first().waitFor({ timeout: 45000 });
    await page.getByRole("button", { name: /Alpha Space/ }).first().waitFor({ timeout: 20000 });
    assert(
      (await page.getByRole("button", { name: /Beta Space/ }).count()) === 0,
      "Active account after reload must remain Account Alpha",
    );

    await page.getByRole("button", { name: "Switch account", exact: true }).first().click();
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
    await page.getByRole("button", { name: /Alpha Space/ }).first().waitFor({ timeout: 15000 });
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
    permissions: ["clipboard-read", "clipboard-write"],
  });
  try {
    const page = await ctx.newPage();
    await bootApp(page, `${baseUrl}/?profile=pw-web-egress`);
    await createIdentity(page, { password: "pw-egress-test-123" });

    // Set a cookie on 127.0.0.1 to prove fetch uses credentials: 'omit'.
    await page.evaluate(() => {
      document.cookie = "noosalt_host_cookie=must_not_leak; path=/";
    });

    // Open the built-in Agent companion drawer (which holds com.noosalt.net@1:http).
    const agentBtn = page.getByRole("button", { name: /Agent/i }).first();
    await agentBtn.waitFor({ timeout: 20000 });
    await agentBtn.click();
    const agentIframe = page.locator('iframe[data-app-id="com.noosalt.agent"]').first();
    await agentIframe.waitFor({ state: "attached", timeout: 25000 });
    const agentFrameHandle = await agentIframe.elementHandle();
    const agentFrame = await agentFrameHandle.contentFrame();
    assert(agentFrame, "Expected com.noosalt.agent contentFrame");
    await agentFrame.waitForFunction(() => Boolean(window.noosalt?.http?.fetch), { timeout: 20000 });

    const basePort = new URL(baseUrl).port;

    // 1. Same-origin & octal/shortened IPv4 disguised same-origin MUST be rejected BEFORE policy/fetch!
    for (const blockedUrl of [
      `${baseUrl}/__test_blank.html`,
      `http://0177.0.0.1:${basePort}/__test_blank.html`,
      `http://127.1:${basePort}/__test_blank.html`,
    ]) {
      const res = await agentFrame.evaluate(async (url) => {
        try {
          await window.noosalt.http.fetch({ url, method: "GET" });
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
    //    (must require L5 approval, and even if user cancels/denies it fails closed with zero fetch).
    const octalPrivPromise = agentFrame.evaluate(async () => {
      try {
        await window.noosalt.http.fetch({ url: "https://012.0.0.1/", method: "GET" });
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

    // Helper to trigger a fetch that pops the L5 trusted HTTP host approval modal and approve it.
    const approveAndFetch = async (url) => {
      const fetchPromise = agentFrame.evaluate(async (targetUrl) => {
        const resp = await window.noosalt.http.fetch({ url: targetUrl, method: "GET" });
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
          await window.noosalt.http.fetch({ url, method: "GET" });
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
      browser = await chromium.launch({ executablePath, headless: true });
      await testWebHttpEgressAndRedirectGuards(browser, baseUrl);
      console.log("Playwright Web HTTP egress check passed.");
      return;
    }

    browser = await chromium.launch({ executablePath, headless: true });
    await testMultiTabWebLocks(browser, baseUrl);
    await testCrossTabIdbBlocked(browser, baseUrl);
    await browser.close();
    browser = null;

    await testSigkillCrashRecovery(chromium, executablePath, baseUrl);

    browser = await chromium.launch({ executablePath, headless: true });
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
