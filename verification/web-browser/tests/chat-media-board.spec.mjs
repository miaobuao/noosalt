import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceViaFiles,
  getBaseUrl,
  getWorkbenchAndFilesFrames,
  getWorkbenchFrame,
  launchApp,
  sleep,
} from "../helpers.mjs";

test("Chat microphone least-privilege, WAV recording, AudioCard, reactions, and whiteboard persistence", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const screenshotsDir = process.env.NOOSALT_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  const sysAppRequests = [];
  page.on("request", (req) => {
    const url = req.url();
    if (url.includes("/sys-apps/")) {
      sysAppRequests.push(url);
    }
  });

  await bootApp(page, `${baseUrl}/?profile=pw-chat-board`);
  await createIdentity(page);
  await createSpaceViaFiles(page, "Chat Space");
  await getWorkbenchAndFilesFrames(page, "Chat Space");

  const { workbenchFrame } = await getWorkbenchFrame(page);
  assert(
    !sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.chat/")),
    `Chat assets must stay unfetched before launch, saw: ${JSON.stringify(sysAppRequests)}`,
  );

  const { appIframeEl: chatIframeEl, appFrame: chatFrame } = await launchApp(
    page,
    workbenchFrame,
    "sys.chat",
  );
  assert(
    (await chatIframeEl.getAttribute("sandbox")) === "allow-scripts",
    "Chat sys-app iframe must stay sandboxed with allow-scripts only",
  );
  const parseAllowTokens = (raw) =>
    String(raw ?? "")
      .split(";")
      .map((s) => s.trim())
      .filter(Boolean);
  const chatAllowAttr = await chatIframeEl.getAttribute("allow");
  const chatAllowTokens = parseAllowTokens(chatAllowAttr);
  assert(
    chatAllowTokens.includes("microphone 'none'") && chatAllowTokens.includes("camera 'none'"),
    `All sandboxed guest iframes must deny direct microphone/camera access (host-mediated only), got: ${chatAllowAttr}`,
  );
  const filesAllowAttr = await page
    .locator('iframe[data-role="window"][data-app-id="sys.files"]')
    .first()
    .getAttribute("allow");
  const filesAllowTokens = parseAllowTokens(filesAllowAttr);
  assert(
    filesAllowTokens.includes("microphone 'none'") && filesAllowTokens.includes("camera 'none'"),
    `Files sys-app iframe without media@1:microphone must deny microphone/camera, got: ${filesAllowAttr}`,
  );
  assert(
    sysAppRequests.some((u) => u.includes("/sys-apps/apps/sys.chat/assets/main.js")),
    `Expected Chat main.js to be lazily fetched on launch, saw: ${JSON.stringify(sysAppRequests)}`,
  );
  await chatFrame.locator('[data-testid="chat-space-rail"]').waitFor({ state: "visible", timeout: 15000 });
  await chatFrame.locator('[data-conv-id="channel:general"]').waitFor({ state: "visible", timeout: 15000 });

  // Send a text message and add reactions via quick-bar & picker
  await chatFrame.locator("#composerInput").fill("Syncing the voice note design — listen below!");
  await chatFrame.locator("#sendBtn").click();
  const firstMsg = chatFrame.locator(".msg-row").first();
  await firstMsg.waitFor({ state: "visible", timeout: 15000 });

  // Start real Web Audio recording via the streamlined + insert menu
  await chatFrame.locator('[data-testid="composer-plus-btn"]').click();
  await chatFrame.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
  if (screenshotsDir) {
    await sleep(140);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-insert-menu-1280x800.png") });
  }
  await chatFrame.locator('[data-testid="record-voice-btn"]').click();
  await chatFrame.locator('[data-testid="voice-recording-bar"]').waitFor({ state: "visible", timeout: 15000 });
  await sleep(1100);
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-recording-1280x800.png") });
  }
  await chatFrame.locator('[data-testid="stop-recording-btn"]').click();

  // Verify pre-send Voice WAV preview card appears with zero horizontal overflow
  const previewCard = chatFrame.locator('[data-testid="voice-preview-card"]');
  await previewCard.waitFor({ state: "visible", timeout: 15000 });
  const previewOverflow = await previewCard.evaluate((el) => ({
    cardOverflow: el.scrollWidth - el.clientWidth,
    waveOverflow:
      (el.querySelector(".wave-bars")?.scrollWidth ?? 0) -
      (el.querySelector(".wave-bars")?.clientWidth ?? 0),
  }));
  assert(
    previewOverflow.cardOverflow <= 1 && previewOverflow.waveOverflow <= 1,
    `Voice preview card must never overflow horizontally: ${JSON.stringify(previewOverflow)}`,
  );
  if (screenshotsDir) {
    await sleep(150);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-preview-1280x800.png") });
  }

  // Send the recorded WAV voice attachment
  await chatFrame.locator("#sendBtn").click();
  await previewCard.waitFor({ state: "detached", timeout: 15000 });
  const sentAudioCard = chatFrame.locator('.msg-row [data-testid="audio-card"]').first();
  await sentAudioCard.waitFor({ state: "visible", timeout: 15000 });
  assert(
    ((await sentAudioCard.getAttribute("data-file-name")) || "").endsWith(".wav"),
    "Sent voice note must be stored and displayed as a .wav attachment",
  );
  await expect(async () => {
    const sentCardOverflow = await sentAudioCard.evaluate((el) => {
      const bubble = el.closest(".msg-bubble");
      const thread = el.closest(".thread-messages");
      const bRect = bubble?.getBoundingClientRect();
      const tRect = thread?.getBoundingClientRect();
      return {
        cardOverflow: el.scrollWidth - el.clientWidth,
        waveOverflow:
          (el.querySelector(".wave-bars")?.scrollWidth ?? 0) -
          (el.querySelector(".wave-bars")?.clientWidth ?? 0),
        leftGapPx: bRect && tRect ? Math.round(bRect.left - tRect.left) : 0,
      };
    });
    assert(
      sentCardOverflow.cardOverflow <= 1 &&
        sentCardOverflow.waveOverflow <= 1 &&
        sentCardOverflow.leftGapPx >= 20,
      `Sent AudioCard must stay cleanly bounded inside thread with breathing room: ${JSON.stringify(sentCardOverflow)}`,
    );
  }).toPass({ timeout: 10000 });

  // Exercise Universal Audio Card controls (speed toggle + waveform scrub + play/pause)
  await expect(sentAudioCard.locator('[data-testid="audio-time"]')).toContainText(/\d+:\d{2}/);
  const speedBtn = sentAudioCard.locator('[data-testid="audio-speed-btn"]');
  await expect(speedBtn).toHaveText("1×");
  await expect(async () => {
    const label = (await speedBtn.innerText()).trim();
    if (label === "1×") {
      await speedBtn.click();
    }
    await expect(speedBtn).toHaveText("1.5×", { timeout: 2000 });
  }).toPass({ timeout: 15000 });
  const waveStage = sentAudioCard.locator('[data-testid="audio-wave-stage"]');
  const waveBox = await waveStage.boundingBox();
  assert(waveBox && waveBox.width > 40, "Waveform stage must have measurable width");
  await page.mouse.click(waveBox.x + waveBox.width * 0.45, waveBox.y + waveBox.height * 0.5);
  await sentAudioCard.locator('[data-testid="audio-play-btn"]').click();
  await sleep(200);
  await sentAudioCard.locator('[data-testid="audio-play-btn"]').click();

  // Add reactions to both messages + toggle off & back on (proving mutateLog in-place Edit!)
  await firstMsg.hover();
  await firstMsg.locator('[data-testid="quick-react-👍"]').click();
  await firstMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "visible", timeout: 10000 });
  await firstMsg.locator('[data-testid="reaction-pill-👍"]').click();
  await firstMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "hidden", timeout: 10000 });
  await firstMsg.hover();
  await firstMsg.locator('[data-testid="quick-react-👍"]').click();
  await firstMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "visible", timeout: 10000 });

  const voiceMsg = chatFrame.locator(".msg-row").nth(1);
  await voiceMsg.hover();
  await voiceMsg.locator('[data-testid="open-reaction-picker-btn"]').click();
  await voiceMsg.locator('[data-testid="reaction-emoji-popover"]').waitFor({ state: "visible", timeout: 10000 });
  await voiceMsg.locator('[data-testid="picker-react-🔥"]').click();
  await voiceMsg.locator('[data-testid="reaction-pill-🔥"]').waitFor({ state: "visible", timeout: 10000 });
  await voiceMsg.hover();
  await voiceMsg.locator('[data-testid="quick-react-👍"]').click();
  await voiceMsg.locator('[data-testid="reaction-pill-👍"]').waitFor({ state: "visible", timeout: 10000 });

  // Shared collaborative whiteboard in Chatbox via the + insert menu: create board card, draw strokes + sticker + text,
  // verify undo/redo, close modal, verify live preview card zero-overflow and reload persistence.
  await chatFrame.locator('[data-testid="composer-plus-btn"]').click();
  await chatFrame.locator('[data-testid="composer-insert-menu"]').waitFor({ state: "visible", timeout: 10000 });
  await chatFrame.locator('[data-testid="new-board-btn"]').click();
  await chatFrame.locator('[data-testid="board-title-input"]').waitFor({ state: "visible", timeout: 10000 });
  await chatFrame.locator('[data-testid="board-title-input"]').fill("System Architecture");
  await chatFrame.locator('[data-testid="create-board-confirm-btn"]').click();

  const boardModal = chatFrame.locator('[data-testid="board-modal"]');
  await boardModal.waitFor({ state: "visible", timeout: 15000 });
  const boardCanvas = boardModal.locator('[data-testid="board-canvas"]');
  const canvasBox = await boardCanvas.boundingBox();
  assert(canvasBox && canvasBox.width > 200 && canvasBox.height > 150, "Board canvas must have measurable size");

  // 1. Draw pen stroke immediately (verifies zero dropped early strokes before bundle open settles!)
  await page.mouse.move(canvasBox.x + 120, canvasBox.y + 120);
  await page.mouse.down();
  await page.mouse.move(canvasBox.x + 260, canvasBox.y + 140, { steps: 6 });
  await page.mouse.move(canvasBox.x + 320, canvasBox.y + 220, { steps: 6 });
  await page.mouse.up();

  // 2. Switch to calligraphy brush and draw second stroke
  await boardModal.locator('[data-testid="board-tool-calligraphy"]').click();
  await page.mouse.move(canvasBox.x + 150, canvasBox.y + 240);
  await page.mouse.down();
  await page.mouse.move(canvasBox.x + 340, canvasBox.y + 260, { steps: 6 });
  await page.mouse.up();

  // 3. Stamp a sticker
  await boardModal.locator('[data-testid="board-tool-sticker"]').click();
  await boardModal.locator('[data-testid="board-sticker-🚀"]').waitFor({ state: "visible", timeout: 5000 });
  await boardModal.locator('[data-testid="board-sticker-🚀"]').click();
  await page.mouse.click(canvasBox.x + 420, canvasBox.y + 160);

  // 4. Place editable text label
  await boardModal.locator('[data-testid="board-tool-text"]').click();
  await page.mouse.click(canvasBox.x + 180, canvasBox.y + 90);
  const boardTextInput = boardModal.locator('[data-testid="board-text-input"]');
  await boardTextInput.waitFor({ state: "visible", timeout: 5000 });
  await boardTextInput.fill("CRDT Sync Layer");
  await boardTextInput.press("Enter");

  await boardModal
    .locator('[data-testid="board-modal-count"]')
    .getByText("4 items", { exact: true })
    .waitFor({ timeout: 10000 });

  if (screenshotsDir) {
    await sleep(160);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-board-modal-1280x800.png") });
  }

  // Exercise Undo -> 3 items, Redo -> 4 items
  await boardModal.locator('[data-testid="board-undo-btn"]').click();
  await boardModal
    .locator('[data-testid="board-modal-count"]')
    .getByText("3 items", { exact: true })
    .waitFor({ timeout: 10000 });
  await boardModal.locator('[data-testid="board-redo-btn"]').click();
  await boardModal
    .locator('[data-testid="board-modal-count"]')
    .getByText("4 items", { exact: true })
    .waitFor({ timeout: 10000 });

  // Close modal & verify preview card in thread
  await boardModal.locator('[data-testid="board-close-btn"]').click();
  await boardModal.waitFor({ state: "hidden", timeout: 10000 });

  const boardCard = chatFrame.locator('[data-testid="board-preview-card"]').first();
  await boardCard.waitFor({ state: "visible", timeout: 10000 });
  await boardCard
    .locator('[data-testid="board-card-count"]')
    .getByText("4 items", { exact: true })
    .waitFor({ timeout: 10000 });
  const boardCardOverflow = await boardCard.evaluate((el) => el.scrollWidth - el.clientWidth);
  assert(
    boardCardOverflow <= 1,
    `Board preview card must never overflow horizontally: ${boardCardOverflow}`,
  );

  // Refresh Chat and confirm WAV card, reactions, and whiteboard card + 4 items all persisted!
  await chatFrame.locator("#refreshChatsBtn").click();
  await sleep(350);
  await chatFrame.locator('[data-testid="audio-card"]').first().waitFor({ state: "visible", timeout: 10000 });
  await chatFrame.locator('[data-testid="reaction-pill-🔥"]').first().waitFor({ state: "visible", timeout: 10000 });
  await chatFrame.locator('[data-testid="reaction-pill-👍"]').first().waitFor({ state: "visible", timeout: 10000 });
  await chatFrame
    .locator('[data-testid="board-preview-card"]')
    .first()
    .locator('[data-testid="board-card-count"]')
    .getByText("4 items", { exact: true })
    .waitFor({ timeout: 10000 });
  if (screenshotsDir) {
    await sleep(180);
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-chat-1280x800.png") });
  }
});
