import assert from "node:assert/strict";
import { test } from "@playwright/test";
import {
  assertSpaceVolumeAbsent,
  bootApp,
  createIdentity,
  createSpaceAndSaveFile,
  fillFlutterTextBox,
  getBaseUrl,
  getWorkbenchFrame,
  openSpaceAndFile,
  readCodeEditor,
  waitForSpaceVolume,
  waitForWorkbenchReady,
} from "../helpers.mjs";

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

test("multi-account switching, isolation, persistence, and removal", async ({ page }) => {
  const baseUrl = getBaseUrl();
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
  // Wait for the confirmation dialog (distinct from the Account Switcher and popup menu by its
  // Cancel button) before clicking Remove local account, avoiding fade-out races on CI runners.
  const confirmDialog = page.getByRole("dialog").filter({
    has: page.getByRole("button", { name: "Cancel", exact: true }),
  });
  await confirmDialog.waitFor({ timeout: 15000 });
  const confirmRemoveBtn = confirmDialog.getByRole("button", {
    name: "Remove local account",
    exact: true,
  });
  await confirmRemoveBtn.waitFor({ timeout: 15000 });
  await confirmRemoveBtn.click();
  await page.getByRole("group", { name: /Account Beta/ }).waitFor({ state: "detached", timeout: 25000 });
  await page.getByRole("button", { name: "Close", exact: true }).last().click();
  await waitForSpaceVolume(page, "Alpha Space", { timeout: 15000 });
});
