import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import zlib from "node:zlib";
import { chromium, test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceViaFiles,
  getBaseUrl,
  getWorkbenchAndFilesFrames,
  getWorkbenchFrame,
  launchApp,
  sleep,
  waitForSpaceVolume,
} from "../helpers.mjs";
import { resolveChromiumExecutable } from "../static-server.mjs";

test.skip(process.env.NOOSALT_SKIP_RELAY_E2E === "1", "NOOSALT_SKIP_RELAY_E2E=1");

function buildTestPng(width, height) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const crcTable = new Uint32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    crcTable[n] = c >>> 0;
  }
  const crc32 = (buf) => {
    let c = 0xffffffff;
    for (let i = 0; i < buf.length; i += 1) {
      c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
    }
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type, data) => {
    const typeBuf = Buffer.from(type, "ascii");
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32BE(data.length, 0);
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8;
  ihdr[9] = 6;

  const stride = 1 + width * 4;
  const raw = Buffer.alloc(stride * height);
  for (let y = 0; y < height; y += 1) {
    raw[y * stride] = 0;
    for (let x = 0; x < width; x += 1) {
      const idx = y * stride + 1 + x * 4;
      raw[idx] = Math.round((x / width) * 200 + 30);
      raw[idx + 1] = Math.round((y / height) * 180 + 50);
      raw[idx + 2] = 220;
      raw[idx + 3] = 255;
    }
  }
  return Buffer.concat([
    sig,
    chunk("IHDR", ihdr),
    chunk("IDAT", zlib.deflateSync(raw)),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

function attachStrictTelemetry(page, baseUrl) {
  const errors = {
    pageErrors: [],
    consoleErrors: [],
    httpErrors: [],
  };
  page.on("pageerror", (err) => {
    errors.pageErrors.push(err.message || String(err));
  });
  page.on("console", (msg) => {
    if (msg.type() === "error") {
      errors.consoleErrors.push(msg.text());
    }
  });
  page.on("response", (res) => {
    if (res.status() >= 400 && res.url().startsWith(baseUrl)) {
      errors.httpErrors.push(`${res.status()} ${res.url()}`);
    }
  });
  return errors;
}

async function openChatForSpace(page, spaceName) {
  const { workbenchFrame } = await getWorkbenchFrame(page, 30000);
  const { appFrame: chatFrame } = await launchApp(page, workbenchFrame, "sys.chat", {
    timeout: 30000,
  });
  const rail = chatFrame.locator('[data-testid="chat-space-rail"]');
  await rail.waitFor({ state: "visible", timeout: 30000 });
  const spacePill = rail.locator(`button[data-space-name="${spaceName}"]`).first();
  await spacePill.waitFor({ state: "visible", timeout: 30000 });
  if ((await spacePill.getAttribute("aria-pressed")) !== "true") {
    await spacePill.click();
  }
  const generalConv = chatFrame.locator('[data-conv-id="channel:general"]').first();
  await generalConv.waitFor({ state: "visible", timeout: 30000 });
  await generalConv.click();
  await chatFrame.locator("#composerInput").waitFor({ state: "visible", timeout: 20000 });
  return chatFrame;
}

test("two independent browser processes invite, join Space, and exchange multimodal chat & whiteboard over Relay", async () => {
  const baseUrl = getBaseUrl();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "dual-chat-e2e-"));
  const pngPath = path.join(tmpDir, "architecture-diagram.png");
  const jsonPath = path.join(tmpDir, "telemetry-payload.json");
  fs.writeFileSync(pngPath, buildTestPng(320, 200));
  fs.writeFileSync(
    jsonPath,
    JSON.stringify(
      {
        kind: "dual-browser-e2e",
        entries: Array.from({ length: 800 }, (_, i) => ({
          seq: i,
          token: `entry-${String(i).padStart(4, "0")}`,
        })),
      },
      null,
      2,
    ),
  );

  const executablePath = resolveChromiumExecutable(chromium);
  const launchOpts = {
    executablePath,
    headless: true,
    args: [
      "--use-fake-device-for-media-stream",
      "--use-fake-ui-for-media-stream",
    ],
  };

  // Spawn TWO completely separate OS Chromium browser processes (distinct PIDs, isolated OPFS/IDB/Workers).
  const serverA = await chromium.launchServer(launchOpts);
  const serverB = await chromium.launchServer(launchOpts);
  const pidA = serverA.process()?.pid ?? null;
  const pidB = serverB.process()?.pid ?? null;
  assert(pidA && pidB && pidA !== pidB, `Expected two distinct browser OS PIDs, got A=${pidA}, B=${pidB}`);

  const browserA = await chromium.connect(serverA.wsEndpoint());
  const browserB = await chromium.connect(serverB.wsEndpoint());
  const metrics = {};

  try {
    const ctxA = await browserA.newContext({
      locale: "en-US",
      viewport: { width: 1280, height: 800 },
      permissions: ["clipboard-read", "clipboard-write", "microphone"],
    });
    const ctxB = await browserB.newContext({
      locale: "en-US",
      viewport: { width: 1280, height: 800 },
      permissions: ["clipboard-read", "clipboard-write", "microphone"],
    });

    const pageA = await ctxA.newPage();
    const pageB = await ctxB.newPage();
    const errA = attachStrictTelemetry(pageA, baseUrl);
    const errB = attachStrictTelemetry(pageB, baseUrl);

    try {
      const spaceName = "Multimodal Lab";

      // 1. Parallel cold boot & fresh identity onboarding (no artificial relay sleep).
      const tBoot = performance.now();
      await Promise.all([
        (async () => {
          await bootApp(pageA, `${baseUrl}/?profile=pw-dual-alice`);
          await createIdentity(pageA, { password: "alice-e2e-pass-01" });
        })(),
        (async () => {
          await bootApp(pageB, `${baseUrl}/?profile=pw-dual-bob`);
          await createIdentity(pageB, { password: "bob-e2e-pass-02" });
        })(),
      ]);
      metrics.bootAndLoginMs = Math.round(performance.now() - tBoot);

      // 2. Alice creates Space & mints an open Space invitation via sys.members + Trusted Host Dialog.
      await createSpaceViaFiles(pageA, spaceName);
      await waitForSpaceVolume(pageA, spaceName, { timeout: 25000 });

      const tInvite = performance.now();
      const { workbenchFrame: wbA } = await getWorkbenchFrame(pageA, 25000);
      const { appFrame: membersA } = await launchApp(pageA, wbA, "sys.members", { timeout: 25000 });
      await membersA.locator("#membersTitle").getByText(spaceName, { exact: true }).waitFor({ timeout: 25000 });
      await membersA.locator("#createInviteBtn").click();
      const inviteDialog = pageA.locator('dialog[data-testid="trusted-invite-dialog"]');
      await inviteDialog.waitFor({ state: "visible", timeout: 15000 });
      await inviteDialog.getByRole("button", { name: "Create Invite", exact: true }).click();
      const invitePre = inviteDialog.locator("pre");
      await invitePre.waitFor({ state: "visible", timeout: 25000 });
      const inviteToken = (await invitePre.innerText()).trim();
      assert(
        inviteToken.startsWith("sk-invite-v1-") && inviteToken.length > 40,
        `Unexpected invitation bundle token: ${inviteToken.slice(0, 40)}`,
      );
      await inviteDialog.getByRole("button", { name: "Done", exact: true }).click();
      await inviteDialog.waitFor({ state: "hidden", timeout: 10000 });
      metrics.createInviteMs = Math.round(performance.now() - tInvite);

      // 3. Bob joins Space via invitation code over live iroh Relay.
      const { filesFrame: filesB } = await getWorkbenchAndFilesFrames(pageB, null, { timeout: 25000 });
      const placesB = filesB.locator('[data-testid="files-places-sidebar"]');
      if ((await placesB.count()) === 0) {
        await filesB.locator('[data-testid="toggle-places-btn"]').click();
        await placesB.waitFor({ state: "visible", timeout: 15000 });
      }
      await filesB.locator('[data-testid="places-join-space-btn"]').click();
      const joinDialog = pageB.locator('dialog[data-testid="join-space-dialog"]');
      await joinDialog.waitFor({ state: "visible", timeout: 15000 });
      await joinDialog.locator("textarea").fill(inviteToken);
      const joinPreview = joinDialog.locator('[data-testid="join-space-preview"]');
      await joinPreview.waitFor({ state: "visible", timeout: 15000 });
      await joinPreview.getByText(spaceName).waitFor({ state: "visible", timeout: 10000 });
      const joinNameInput = joinDialog.locator('[data-testid="join-space-display-name"]');
      await joinNameInput.waitFor({ state: "visible", timeout: 10000 });
      await joinNameInput.fill("Bob Joiner");
      const tJoin = performance.now();
      await joinDialog.getByRole("button", { name: "Join Space", exact: true }).click();
      await joinDialog.waitFor({ state: "hidden", timeout: 60000 });
      await waitForSpaceVolume(pageB, spaceName, { timeout: 60000 });
      // Confirm Bob's join-time display name flushed to /.meta/members/profiles and synced to Alice!
      await membersA.getByText("Bob Joiner").first().waitFor({ state: "visible", timeout: 30000 });
      metrics.joinSpaceMs = Math.round(performance.now() - tJoin);

      // 4. Both Alice & Bob open sys.chat concurrently (directly exercises concurrent #general init!).
      const [chatA, chatB] = await Promise.all([
        openChatForSpace(pageA, spaceName),
        openChatForSpace(pageB, spaceName),
      ]);

      // 5. Round 1 (Alice -> Bob): Text message.
      const text1 = "Hello Bob from independent Browser Process A!";
      await chatA.locator("#composerInput").fill(text1);
      const tText1 = performance.now();
      await chatA.locator("#sendBtn").click();
      await chatB.locator(".msg-row", { hasText: text1 }).first().waitFor({ state: "visible", timeout: 30000 });
      metrics.textAliceToBobMs = Math.round(performance.now() - tText1);

      // 6. Round 2 (Bob -> Alice): Text reply.
      const text2 = "Loud and clear Alice from Browser Process B!";
      await chatB.locator("#composerInput").fill(text2);
      const tText2 = performance.now();
      await chatB.locator("#sendBtn").click();
      await chatA.locator(".msg-row", { hasText: text2 }).first().waitFor({ state: "visible", timeout: 30000 });
      metrics.textBobToAliceMs = Math.round(performance.now() - tText2);

      // 7. Round 3 (Bob -> Alice): Emoji reaction 👍.
      const bobMsg1 = chatB.locator(".msg-row", { hasText: text1 }).first();
      await bobMsg1.hover();
      const tReact = performance.now();
      await bobMsg1.locator('[data-testid="quick-react-👍"]').click();
      await chatA
        .locator(".msg-row", { hasText: text1 })
        .first()
        .locator('[data-testid="reaction-pill-👍"]')
        .waitFor({ state: "visible", timeout: 30000 });
      metrics.reactionBobToAliceMs = Math.round(performance.now() - tReact);

      // 8. Round 4 (Alice -> Bob): PNG Image (320x200) via real filechooser + decode verification.
      await chatA.locator('[data-testid="composer-plus-btn"]').click();
      await chatA.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
      const [fcImg] = await Promise.all([
        pageA.waitForEvent("filechooser", { timeout: 15000 }),
        chatA.locator('[data-testid="insert-attach-file-btn"]').click(),
      ]);
      await fcImg.setFiles(pngPath);
      await chatA.locator('[data-testid="composer-image-preview"]').waitFor({ state: "visible", timeout: 15000 });
      const imgCaption = "Diagram 320x200 PNG";
      await chatA.locator("#composerInput").fill(imgCaption);
      const tImg = performance.now();
      await chatA.locator("#sendBtn").click();
      const bobImgEl = chatB
        .locator(".msg-row", { hasText: imgCaption })
        .first()
        .locator('[data-testid="chat-image-card"] img')
        .first();
      await bobImgEl.waitFor({ state: "visible", timeout: 35000 });
      const imgDeadline = Date.now() + 35000;
      let dims = null;
      while (Date.now() < imgDeadline) {
        dims = await bobImgEl.evaluate((img) => ({
          complete: img.complete,
          naturalWidth: img.naturalWidth,
          naturalHeight: img.naturalHeight,
        }));
        if (dims.complete && dims.naturalWidth === 320 && dims.naturalHeight === 200) break;
        await sleep(30);
      }
      assert(
        dims && dims.naturalWidth === 320 && dims.naturalHeight === 200,
        `Expected decoded 320x200 PNG on Bob, got: ${JSON.stringify(dims)}`,
      );
      metrics.pngAliceToBobMs = Math.round(performance.now() - tImg);

      // 9. Round 5 (Bob -> Alice): Real host-mediated WAV voice note.
      await chatB.locator('[data-testid="composer-plus-btn"]').click();
      await chatB.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
      await chatB.locator('[data-testid="record-voice-btn"]').click();
      await chatB.locator('[data-testid="voice-recording-bar"]').waitFor({ state: "visible", timeout: 15000 });
      await sleep(1100);
      await chatB.locator('[data-testid="stop-recording-btn"]').click();
      await chatB.locator('[data-testid="voice-preview-card"]').waitFor({ state: "visible", timeout: 15000 });
      const tWav = performance.now();
      await chatB.locator("#sendBtn").click();
      const aliceAudioCard = chatA.locator('.msg-row [data-testid="audio-card"]').first();
      await aliceAudioCard.waitFor({ state: "visible", timeout: 35000 });
      const wavName = (await aliceAudioCard.getAttribute("data-file-name")) || "";
      assert(wavName.endsWith(".wav"), `Expected .wav audio on Alice, got ${wavName}`);
      const audioTime = aliceAudioCard.locator('[data-testid="audio-time"]');
      const audioDeadline = Date.now() + 35000;
      while (Date.now() < audioDeadline) {
        const txt = (await audioTime.innerText()).trim();
        if (/\d+:\d{2}/.test(txt) && txt !== "0:00") break;
        await sleep(30);
      }
      metrics.wavBobToAliceMs = Math.round(performance.now() - tWav);

      // 10. Round 6 (Alice -> Bob): 75 KB JSON file attachment.
      await chatA.locator('[data-testid="composer-plus-btn"]').click();
      await chatA.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
      const [fcFile] = await Promise.all([
        pageA.waitForEvent("filechooser", { timeout: 15000 }),
        chatA.locator('[data-testid="insert-attach-file-btn"]').click(),
      ]);
      await fcFile.setFiles(jsonPath);
      await chatA.locator('[data-testid="composer-file-card"]').waitFor({ state: "visible", timeout: 15000 });
      const fileCaption = "Attached 75KB JSON payload";
      await chatA.locator("#composerInput").fill(fileCaption);
      const tFile = performance.now();
      await chatA.locator("#sendBtn").click();
      const bobFileCard = chatB
        .locator(".msg-row", { hasText: fileCaption })
        .first()
        .locator('[data-testid="chat-file-card"]')
        .first();
      await bobFileCard.waitFor({ state: "visible", timeout: 35000 });
      assert(
        (await bobFileCard.innerText()).includes("telemetry-payload.json"),
        "Expected telemetry-payload.json on Bob",
      );
      metrics.file75kbAliceToBobMs = Math.round(performance.now() - tFile);

      // 11. Round 7 (Bob <-> Alice): Collaborative CRDT Whiteboard create + live cross-user edit.
      await chatB.locator('[data-testid="composer-plus-btn"]').click();
      await chatB.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
      await chatB.locator('[data-testid="new-board-btn"]').click();
      await chatB.locator('[data-testid="board-title-input"]').fill("Live Sync Board");
      await chatB.locator('[data-testid="create-board-confirm-btn"]').click();
      const boardModalB = chatB.locator('[data-testid="board-modal"]');
      await boardModalB.waitFor({ state: "visible", timeout: 15000 });
      const boxB = await boardModalB.locator('[data-testid="board-canvas"]').boundingBox();
      assert(boxB && boxB.width > 200, "Bob board canvas missing");
      await pageB.mouse.move(boxB.x + 100, boxB.y + 100);
      await pageB.mouse.down();
      await pageB.mouse.move(boxB.x + 250, boxB.y + 150, { steps: 5 });
      await pageB.mouse.up();
      await boardModalB.locator('[data-testid="board-tool-sticker"]').click();
      await boardModalB.locator('[data-testid="board-sticker-🚀"]').click();
      await pageB.mouse.click(boxB.x + 320, boxB.y + 140);
      await boardModalB.locator('[data-testid="board-tool-text"]').click();
      await pageB.mouse.click(boxB.x + 150, boxB.y + 210);
      const textInputB = boardModalB.locator('[data-testid="board-text-input"]');
      await textInputB.waitFor({ state: "visible", timeout: 5000 });
      await textInputB.fill("Bob was here");
      await textInputB.press("Enter");
      await boardModalB.locator('[data-testid="board-modal-count"]').getByText("3 items", { exact: true }).waitFor({ timeout: 10000 });
      const tBoardSync = performance.now();
      await boardModalB.locator('[data-testid="board-close-btn"]').click();
      await boardModalB.waitFor({ state: "hidden", timeout: 10000 });

      const aliceBoardCard = chatA.locator('[data-testid="board-preview-card"]').first();
      await aliceBoardCard.waitFor({ state: "visible", timeout: 35000 });
      await aliceBoardCard.locator('[data-testid="board-card-count"]').getByText("3 items", { exact: true }).waitFor({ timeout: 35000 });
      metrics.board3ItemsBobToAliceMs = Math.round(performance.now() - tBoardSync);

      // Alice adds 4th item -> Bob converges to 4 items.
      await aliceBoardCard.click();
      const boardModalA = chatA.locator('[data-testid="board-modal"]');
      await boardModalA.waitFor({ state: "visible", timeout: 15000 });
      const boxA = await boardModalA.locator('[data-testid="board-canvas"]').boundingBox();
      assert(boxA && boxA.width > 200, "Alice board canvas missing");
      await boardModalA.locator('[data-testid="board-tool-sticker"]').click();
      await boardModalA.locator('[data-testid="board-sticker-🚀"]').click();
      const tBoardEdit = performance.now();
      await pageA.mouse.click(boxA.x + 210, boxA.y + 120);
      await boardModalA.locator('[data-testid="board-modal-count"]').getByText("4 items", { exact: true }).waitFor({ timeout: 10000 });
      await boardModalA.locator('[data-testid="board-close-btn"]').click();
      await boardModalA.waitFor({ state: "hidden", timeout: 10000 });
      await chatB
        .locator('[data-testid="board-preview-card"]')
        .first()
        .locator('[data-testid="board-card-count"]')
        .getByText("4 items", { exact: true })
        .waitFor({ timeout: 35000 });
      metrics.boardCollabEditAliceToBobMs = Math.round(performance.now() - tBoardEdit);

      // Strict zero-error assertions on both independent browser processes.
      assert.deepEqual(errA.pageErrors, [], `Alice pageerrors: ${JSON.stringify(errA.pageErrors)}`);
      assert.deepEqual(errB.pageErrors, [], `Bob pageerrors: ${JSON.stringify(errB.pageErrors)}`);
      assert.deepEqual(errA.consoleErrors, [], `Alice console.errors: ${JSON.stringify(errA.consoleErrors)}`);
      assert.deepEqual(errB.consoleErrors, [], `Bob console.errors: ${JSON.stringify(errB.consoleErrors)}`);
      assert.deepEqual(errA.httpErrors, [], `Alice HTTP errors: ${JSON.stringify(errA.httpErrors)}`);
      assert.deepEqual(errB.httpErrors, [], `Bob HTTP errors: ${JSON.stringify(errB.httpErrors)}`);

      console.log(`[dual-user-chat-e2e] PIDs=(${pidA},${pidB}) metrics=${JSON.stringify(metrics)}`);
    } catch (err) {
      const dumpChat = async (label, page) => {
        try {
          const cf = page.frameLocator('iframe[data-role="window"][data-app-id="sys.chat"]:not([inert])').first();
          const msgs = await cf.locator(".msg-row").allInnerTexts().catch(() => []);
          const imgs = await cf.locator('[data-testid="chat-image-card"]').evaluateAll((els) => els.map((e) => e.outerHTML.slice(0, 300))).catch(() => []);
          const errs = await cf.locator(".chat-error-banner").allInnerTexts().catch(() => []);
          const comp = await cf.locator("#composerInput").inputValue().catch(() => "<none>");
          console.error(`[dual-user-chat-e2e DIAG ${label}] msgs=${JSON.stringify(msgs)} imgs=${JSON.stringify(imgs)} errs=${JSON.stringify(errs)} composer=${JSON.stringify(comp)}`);
        } catch {
          // Ignore diagnostic errors during teardown.
        }
      };
      await Promise.all([dumpChat("Alice", pageA), dumpChat("Bob", pageB)]);
      console.error(`[dual-user-chat-e2e DIAG errors] A=${JSON.stringify(errA)} B=${JSON.stringify(errB)}`);
      throw err;
    } finally {
      await ctxA.close();
      await ctxB.close();
    }
  } finally {
    await browserA.close().catch(() => {});
    await browserB.close().catch(() => {});
    await serverA.close().catch(() => {});
    await serverB.close().catch(() => {});
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
