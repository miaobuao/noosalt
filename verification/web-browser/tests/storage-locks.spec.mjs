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

test("production host-wasm IndexedDB versionchange, blocked, and durable reopen", async ({
  context,
}) => {
  const baseUrl = getBaseUrl();

  // Phase 1: Boot real production host-wasm, persist actual Space data, and verify that
  // WasmIdbRawStore closes its live IDBDatabase handle cleanly upon a cross-tab versionchange
  // (so an external deleteDatabase completes instead of deadlocking forever).
  const liveProfileUrl = `${baseUrl}/?profile=pw-idb-live`;
  const liveTab = await context.newPage();
  await bootApp(liveTab, liveProfileUrl);
  await createIdentity(liveTab);
  await createSpaceAndSaveFile(liveTab, "Live VC Space", "live.txt", "before-versionchange");

  const liveDbs = await liveTab.evaluate(() => indexedDB.databases());
  const liveRawstore = liveDbs.find(
    (d) => typeof d.name === "string" && d.name.startsWith("spacekernel-rawstore:"),
  );
  const liveRegistry = liveDbs.find(
    (d) => typeof d.name === "string" && d.name === "spacekernel-registry:web-pw-idb-live",
  );
  assert(
    liveRawstore?.name,
    `Expected production host-wasm rawstore IndexedDB, got: ${JSON.stringify(liveDbs)}`,
  );
  assert(
    liveRegistry?.name,
    `Expected production host-wasm registry IndexedDB, got: ${JSON.stringify(liveDbs)}`,
  );

  const helperTab = await context.newPage();
  await bootApp(helperTab, `${baseUrl}/?profile=pw-idb-helper`);

  const deleteOutcome = await helperTab.evaluate(
    (dbName) =>
      new Promise((resolve, reject) => {
        let sawBlocked = false;
        const timer = setTimeout(
          () => reject(new Error("deleteDatabase hung waiting on live host-wasm")),
          10000,
        );
        const req = indexedDB.deleteDatabase(dbName);
        req.onblocked = () => {
          sawBlocked = true;
        };
        req.onsuccess = () => {
          clearTimeout(timer);
          resolve({ deleted: true, sawBlocked });
        };
        req.onerror = () => {
          clearTimeout(timer);
          reject(req.error || new Error("deleteDatabase failed"));
        };
      }),
    liveRawstore.name,
  );
  assert.equal(
    deleteOutcome.deleted,
    true,
    "Production WasmIdbRawStore must close its handle on versionchange so deleteDatabase completes",
  );
  await liveTab.close();
  await sleep(200);

  // Phase 2: Exercise genuine IDB versionchange + blocked contention against a real production
  // host-wasm workspace database, release & roll back the pending upgrade, and verify production
  // host-wasm cleanly reopens and reads back committed workspace data.
  const beforeReopenNames = new Set(
    (await helperTab.evaluate(() => indexedDB.databases())).map((d) => d.name),
  );
  const reopenProfileUrl = `${baseUrl}/?profile=pw-idb-reopen`;
  const writerTab = await context.newPage();
  await bootApp(writerTab, reopenProfileUrl);
  await createIdentity(writerTab);
  await createSpaceAndSaveFile(
    writerTab,
    "Reopen Space",
    "reopen.txt",
    "durable-across-idb-blocked-reopen",
  );

  const afterReopenDbs = await writerTab.evaluate(() => indexedDB.databases());
  const reopenRawstore = afterReopenDbs.find(
    (d) =>
      typeof d.name === "string" &&
      d.name.startsWith("spacekernel-rawstore:") &&
      !beforeReopenNames.has(d.name),
  );
  assert(
    reopenRawstore?.name,
    `Expected production rawstore DB for reopen profile, got: ${JSON.stringify(afterReopenDbs)}`,
  );
  const originalVersion = Number(reopenRawstore.version || 1);

  await writerTab.close();
  await sleep(250);

  // Hold the real production rawstore DB open in helperTab while blockerTab requests a higher
  // version (aborted inside onupgradeneeded so schema version & data stay untouched).
  await helperTab.evaluate(
    ({ dbName, version }) =>
      new Promise((resolve, reject) => {
        const req = indexedDB.open(dbName, version);
        req.onsuccess = () => {
          window.__heldProdDb = req.result;
          window.__prodVersionChangeSeen = false;
          window.__heldProdDb.onversionchange = () => {
            window.__prodVersionChangeSeen = true;
          };
          resolve();
        };
        req.onerror = () => reject(req.error);
      }),
    { dbName: reopenRawstore.name, version: originalVersion },
  );

  const blockerTab = await context.newPage();
  await bootApp(blockerTab, `${baseUrl}/?profile=pw-idb-blocker`);
  await blockerTab.evaluate(
    ({ dbName, nextVersion }) => {
      window.__prodUpgradeBlocked = false;
      window.__prodUpgradeAborted = false;
      const req = indexedDB.open(dbName, nextVersion);
      req.onblocked = () => {
        window.__prodUpgradeBlocked = true;
      };
      req.onupgradeneeded = () => {
        req.transaction.abort();
      };
      req.onerror = () => {
        window.__prodUpgradeAborted = req.error?.name === "AbortError";
      };
    },
    { dbName: reopenRawstore.name, nextVersion: originalVersion + 1 },
  );

  await blockerTab.waitForFunction(() => window.__prodUpgradeBlocked === true, { timeout: 10000 });
  assert.equal(
    await helperTab.evaluate(() => window.__prodVersionChangeSeen === true),
    true,
    "Holder of production rawstore DB must receive genuine IDB versionchange",
  );

  // Start reopening real production host-wasm while the blocked upgrade sits in the IDB queue,
  // then release the holder so host-wasm unblocks cleanly and loads persisted workspace data.
  const reopenTab = await context.newPage();
  const reopenBootPromise = bootApp(reopenTab, reopenProfileUrl);
  await sleep(250);
  await helperTab.evaluate(() => {
    window.__heldProdDb?.close();
    window.__heldProdDb = null;
  });

  await blockerTab.waitForFunction(() => window.__prodUpgradeAborted === true, { timeout: 10000 });
  await reopenBootPromise;
  await waitForWorkbenchReady(reopenTab, 25000);

  const editorFrame = await openSpaceAndFile(reopenTab, "Reopen Space", "reopen.txt");
  const content = await readCodeEditor(editorFrame);
  assert(
    content.includes("durable-across-idb-blocked-reopen"),
    `Expected persisted app storage after versionchange/blocked/reopen, got: ${JSON.stringify(content)}`,
  );
});
