import assert from "node:assert/strict";
import { test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceAndSaveFile,
  exportRecoveryBackupFromSettings,
  fillHostFieldByName,
  fillHostTextBox,
  getBaseUrl,
  openDevicesInTrustedSettings,
  openSpaceAndFile,
  readCodeEditor,
  sleep,
  waitForButtonEnabled,
  waitForClipboardHex,
  waitForSpaceVolume,
  waitForWorkbenchReady,
} from "../helpers.mjs";

test.skip(process.env.NOOSALT_SKIP_RELAY_E2E === "1", "NOOSALT_SKIP_RELAY_E2E=1");

test("dual isolated browser pairing & encrypted Relay sync", async ({ browser }) => {
  const baseUrl = getBaseUrl();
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
    await fillHostTextBox(pageB, offerHex);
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
      await sleep(150);
    }
    assert(readyToApprove, "Browser A did not reach verified Approve state within 60s");
    await approveBtn.click();
    await pageA.getByRole("button", { name: "Approve", exact: true }).last().click();

    await waitForWorkbenchReady(pageB, 60000);
    await waitForSpaceVolume(pageB, "Relay Space", { timeout: 60000 });
    const relayFilesFrame = await openSpaceAndFile(pageB, "Relay Space", "synced.txt", {
      timeout: 60000,
    });
    const syncedContent = await readCodeEditor(relayFilesFrame);
    assert(
      syncedContent.includes("browser-to-browser-relay-ok"),
      `Expected synced file content on Browser B, got: ${JSON.stringify(syncedContent)}`,
    );
  } finally {
    await ctxA.close();
    await ctxB.close();
  }
});

test("encrypted recovery card cold recovery & device management", async ({ browser }) => {
  const baseUrl = getBaseUrl();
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
  const ctxC = await browser.newContext({
    locale: "en-US",
    viewport: { width: 1280, height: 800 },
    permissions: ["clipboard-read", "clipboard-write"],
  });

  try {
    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    const pageC = await ctxC.newPage();
    await bootApp(pageA, `${baseUrl}/?profile=pw-recover-a`);
    await createIdentity(pageA, { displayName: "Alice" });
    await createSpaceAndSaveFile(
      pageA,
      "Recovery Vault",
      "secret.txt",
      "cold-recovery-e2e-ok",
    );

    // Export an encrypted backup with a short (<8 char) password from Settings → Account.
    const { armor, password, settingsFrame } = await exportRecoveryBackupFromSettings(pageA, {
      password: "short",
      hint: "favorite coffee shop",
    });
    await settingsFrame
      .locator('[data-testid="settings-recovery-backup-status"]')
      .getByText(/Backed up/)
      .waitFor({ timeout: 15000 });
    await settingsFrame
      .locator('[data-testid="settings-key-tier-badge"]')
      .getByText(/Browser non-extractable key/)
      .waitFor({ timeout: 15000 });

    // Also export an explicit unencrypted plaintext backup for standalone cold recovery.
    const { armor: plainArmor } = await exportRecoveryBackupFromSettings(pageA, {
      password: "",
      hint: "paper copy",
    });

    await openDevicesInTrustedSettings(pageA);
    await pageA.getByRole("tab", { name: /^Devices/ }).click();
    const assistBtn = pageA.getByRole("button", {
      name: "Copy Recovery Assist Code",
      exact: true,
    });
    await assistBtn.waitFor({ timeout: 20000 });
    await assistBtn.click();
    const assistBundle = await waitForClipboardHex(pageA, 15000);

    // Peer-assisted cold recovery on Browser B with wrong password rejection + short password open.
    await bootApp(pageB, `${baseUrl}/?profile=pw-recover-b`);
    await pageB.getByRole("tab", { name: "Recover", exact: true }).click();
    await pageB.locator('[data-testid="recover-armor-input"]').fill(armor);
    await pageB.getByText(/favorite coffee shop/).first().waitFor({ timeout: 15000 });

    await pageB.locator('[data-testid="recover-password-input"]').fill("wrong-pass-000");
    await pageB.locator('[data-testid="recover-assist-input"]').fill(assistBundle);
    await waitForButtonEnabled(pageB, "Verify & Recover", 15000);
    await pageB.getByRole("button", { name: "Verify & Recover", exact: true }).click();
    await pageB
      .getByText("Incorrect recovery password.")
      .first()
      .waitFor({ timeout: 25000 });

    await pageB.locator('[data-testid="recover-password-input"]').fill(password);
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

    // Standalone disaster cold recovery on Browser C using explicit unencrypted plaintext backup (no assist code!).
    await bootApp(pageC, `${baseUrl}/?profile=pw-recover-standalone`);
    await pageC.getByRole("tab", { name: "Recover", exact: true }).click();
    await pageC.locator('[data-testid="recover-armor-input"]').fill(plainArmor);
    await pageC.getByText(/Unencrypted plaintext/).first().waitFor({ timeout: 15000 });
    await pageC.locator('[data-testid="recover-standalone-confirm"]').check();
    await waitForButtonEnabled(pageC, "Verify & Recover", 10000);
    await pageC.getByRole("button", { name: "Verify & Recover", exact: true }).click();
    await waitForWorkbenchReady(pageC, 45000);
  } finally {
    await ctxA.close();
    await ctxB.close();
    await ctxC.close();
  }
});
