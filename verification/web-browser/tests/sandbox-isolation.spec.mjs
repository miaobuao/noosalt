import assert from "node:assert/strict";
import { test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  getBaseUrl,
  getWorkbenchFrame,
  launchApp,
} from "../helpers.mjs";

test("sandbox isolation, forged stage-attach nonce, capability denial, and nested iframe kill", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  await bootApp(page, `${baseUrl}/?profile=pw-sandbox`);
  await createIdentity(page);

  const { workbenchFrame } = await getWorkbenchFrame(page);
  const { appFrame: termFrame } = await launchApp(page, workbenchFrame, "sys.terminal");
  await termFrame.locator("#terminalStage").waitFor({ state: "visible", timeout: 20000 });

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
      sdkMounted: false,
      procSpawnDenied: false,
      procSpawnError: null,
      membersDenied: false,
      domainsError: null,
      directoryError: null,
    };
    try {
      void window.top?.document?.title;
    } catch {
      result.parentDomBlocked = true;
    }
    try {
      window.localStorage.setItem("__sandbox_storage_probe", "1");
    } catch {
      result.storageBlocked = true;
    }

    const sdk = globalThis.spacekernel;
    if (
      !sdk ||
      typeof sdk.wm?.launch !== "function" ||
      typeof sdk.srv?.connect !== "function"
    ) {
      return result;
    }
    result.sdkMounted = true;

    try {
      await sdk.wm.launch({ appId: "sys.files", domainHex: "00".repeat(32) });
    } catch (err) {
      result.procSpawnDenied = true;
      result.procSpawnError = err instanceof Error ? err.message : String(err);
    }

    let domainsDenied = false;
    let directoryDenied = false;
    try {
      await sdk.srv.connect({
        kind: "contract",
        contract: "kernel.domains.read@1",
      });
    } catch (err) {
      domainsDenied = true;
      result.domainsError = err instanceof Error ? err.message : String(err);
    }
    try {
      await sdk.srv.connect({
        kind: "contract",
        contract: "std.members.directory@1",
      });
    } catch (err) {
      directoryDenied = true;
      result.directoryError = err instanceof Error ? err.message : String(err);
    }
    result.membersDenied = domainsDenied && directoryDenied;
    return result;
  });
  assert(
    probe.origin === "null" && probe.parentDomBlocked && probe.storageBlocked,
    `Child iframe broke opaque sandbox isolation: ${JSON.stringify(probe)}`,
  );
  assert.equal(
    probe.sdkMounted,
    true,
    `Expected globalThis.spacekernel SDK to be mounted inside sandboxed child iframe: ${JSON.stringify(probe)}`,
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
});
