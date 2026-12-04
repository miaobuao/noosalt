import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { chromium, test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceAndSaveFile,
  getBaseUrl,
  openSpaceAndFile,
  readCodeEditor,
  sleep,
  waitForWorkbenchReady,
} from "../helpers.mjs";
import { resolveChromiumExecutable } from "../static-server.mjs";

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

test("Chromium SIGKILL crash & cold IndexedDB/KEK recovery", async () => {
  const baseUrl = getBaseUrl();
  const executablePath = resolveChromiumExecutable(chromium);
  const userDataDir = fs.mkdtempSync("/tmp/pw-crash-recovery-");
  const profileUrl = `${baseUrl}/?profile=pw-crash`;
  let ctx1 = null;
  let ctx2 = null;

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
  } finally {
    if (ctx1) {
      try {
        await ctx1.close();
      } catch {
        // Ignore cleanup failure after crash.
      }
    }
    if (ctx2) {
      try {
        await ctx2.close();
      } catch {
        // Ignore cleanup failure after crash.
      }
    }
    fs.rmSync(userDataDir, { recursive: true, force: true });
  }
});
