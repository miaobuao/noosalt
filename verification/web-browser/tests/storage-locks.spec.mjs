import assert from "node:assert/strict";
import { test } from "@playwright/test";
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

test("multi-tab Web Locks contention & recovery", async ({ context }) => {
  const baseUrl = getBaseUrl();
  const profileUrl = `${baseUrl}/?profile=pw-multitab`;

  const tabA = await context.newPage();
  await bootApp(tabA, profileUrl);
  await createIdentity(tabA);
  await createSpaceAndSaveFile(tabA, "Lock Space", "lock.txt", "committed-before-tab-b");

  const tabB = await context.newPage();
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
  assert(
    val.includes("committed-before-tab-b"),
    `Expected persisted file content, got: ${JSON.stringify(val)}`,
  );
});

test("cross-tab IndexedDB versionchange & blocked", async ({ context }) => {
  const baseUrl = getBaseUrl();
  const blankUrl = `${baseUrl}/__test_blank.html`;
  const tab1 = await context.newPage();
  const tab2 = await context.newPage();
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
  const stillWaiting = await tab2.evaluate(
    () => window.__deleteDone === false && !window.__deleteErr,
  );
  assert(vcSeen, "Tab 1 must receive genuine IDB versionchange");
  assert(stillWaiting, "Tab 2 deleteDatabase must remain blocked until Tab 1 closes db");

  await tab1.evaluate(() => window.__heldDb.close());
  await tab2.waitForFunction(() => window.__deleteDone === true, { timeout: 10000 });
});
