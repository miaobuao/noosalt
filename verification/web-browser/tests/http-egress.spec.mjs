import assert from "node:assert/strict";
import http from "node:http";
import { test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  getBaseUrl,
  getWorkbenchFrame,
  launchApp,
  sleep,
} from "../helpers.mjs";

test("Web HTTP egress guards (same-origin, octal IPv4, credentials omit, redirect zero next-hop)", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  let sinkHits = 0;
  let okHits = 0;
  let seenCookie = null;
  let secondApprovedHits = 0;

  const sinkServer = http.createServer((_req, res) => {
    sinkHits += 1;
    res.writeHead(200, {
      "Content-Type": "text/plain",
      "Access-Control-Allow-Origin": "*",
    });
    res.end("SINK_REACHED");
  });
  const secondApprovedServer = http.createServer((_req, res) => {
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

  try {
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
    assert(
      okRes.status === 200 && okRes.text === "APPROVED_LOOPBACK_OK",
      `Unexpected /ok result: ${JSON.stringify(okRes)}`,
    );
    assert(seenCookie === null, `Expected credentials: 'omit' (zero cookies), saw: ${seenCookie}`);
    assert(okHits === 1, `Expected 1 hit on /ok, got ${okHits}`);

    const secondRes = await approveAndFetch(`http://127.0.0.1:${secondApprovedPort}/also-approved`);
    assert(
      secondRes.status === 200 && secondRes.text === "SECOND_APPROVED_OK",
      `Unexpected second approved result: ${JSON.stringify(secondRes)}`,
    );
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
  } finally {
    redirServer.close();
    sinkServer.close();
    secondApprovedServer.close();
  }
});
