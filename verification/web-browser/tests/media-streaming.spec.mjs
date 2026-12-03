import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  createSpaceViaFiles,
  getBaseUrl,
  getWorkbenchAndFilesFrames,
  sleep,
  waitForSurfaceSettled,
} from "../helpers.mjs";

function buildToneWavBytes(durationSec = 3, sampleRate = 16000) {
  const numSamples = Math.floor(durationSec * sampleRate);
  const dataSize = numSamples * 2;
  const buf = Buffer.alloc(44 + dataSize);
  buf.write("RIFF", 0, "ascii");
  buf.writeUInt32LE(36 + dataSize, 4);
  buf.write("WAVEfmt ", 8, "ascii");
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20); // PCM
  buf.writeUInt16LE(1, 22); // mono
  buf.writeUInt32LE(sampleRate, 24);
  buf.writeUInt32LE(sampleRate * 2, 28);
  buf.writeUInt16LE(2, 32);
  buf.writeUInt16LE(16, 34);
  buf.write("data", 36, "ascii");
  buf.writeUInt32LE(dataSize, 40);
  for (let i = 0; i < numSamples; i++) {
    const sample = Math.round(Math.sin((2 * Math.PI * 440 * i) / sampleRate) * 10000);
    buf.writeInt16LE(sample, 44 + i * 2);
  }
  return buf;
}

// 1x1 solid PNG fixture (valid standalone PNG bytes, zero external dependencies).
const TINY_PNG_BYTES = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==",
  "base64",
);

function tryGenerateMoovEndMp4(outPath) {
  try {
    execFileSync(
      "ffmpeg",
      [
        "-y",
        "-f",
        "lavfi",
        "-i",
        "testsrc2=size=640x360:rate=30:duration=10",
        "-f",
        "lavfi",
        "-i",
        "sine=frequency=440:duration=10",
        "-c:v",
        "libx264",
        "-profile:v",
        "baseline",
        "-level",
        "3.0",
        "-pix_fmt",
        "yuv420p",
        "-g",
        "30",
        "-keyint_min",
        "30",
        "-b:v",
        "5200k",
        "-minrate",
        "5000k",
        "-maxrate",
        "5500k",
        "-bufsize",
        "1000k",
        "-c:a",
        "aac",
        "-b:a",
        "128k",
        outPath,
      ],
      { stdio: "ignore", timeout: 30_000 },
    );
    const bytes = fs.readFileSync(outPath);
    if (bytes.length > 4 * 1024 * 1024) {
      return bytes;
    }
  } catch {
    // ffmpeg unavailable on host — skip MP4 generation while still running audio + gallery E2E.
  }
  return null;
}

test("Media Viewer streams moov-at-end MP4 via MSE inside opaque sandbox, plays audio, and navigates folder gallery", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const pageErrors = [];
  const consoleErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message || String(err)));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  await bootApp(page, `${baseUrl}/?profile=pw-media-streaming`);
  await createIdentity(page);
  await createSpaceViaFiles(page, "Media Space");

  const { filesIframeEl } = await getWorkbenchAndFilesFrames(page, "Media Space");
  const filesHandle = await filesIframeEl.elementHandle();
  assert(filesHandle, "Expected Files iframe element");
  const filesFrame = await filesHandle.contentFrame();
  assert(filesFrame, "Expected Files content frame");

  const spaceHex = await filesFrame.evaluate(async () => {
    const spaces = await window.spacekernel.spaces.list();
    return (spaces.find((s) => s.name === "Media Space") ?? spaces[0]).spaceHex;
  });

  const wavBytes = buildToneWavBytes(3);
  for (const [name, buf] of [
    ["gallery-a.png", TINY_PNG_BYTES],
    ["gallery-b.png", TINY_PNG_BYTES],
    ["studio-tone.wav", wavBytes],
  ]) {
    await filesFrame.evaluate(
      async ({ p, dataB64 }) => {
        const bin = atob(dataB64);
        const u8 = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
        await window.spacekernel.vfs.writeBytes(p, u8);
      },
      { p: `/spaces/${spaceHex}/data/${name}`, dataB64: buf.toString("base64") },
    );
  }

  // 1. Stream >4 MiB moov-at-end MP4 via mp4box + MediaSource when ffmpeg & H.264 MSE are available.
  const hasH264Mse = await page.evaluate(
    () =>
      typeof MediaSource === "function" &&
      MediaSource.isTypeSupported('video/mp4; codecs="avc1.42c01e"') &&
      MediaSource.isTypeSupported('audio/mp4; codecs="mp4a.40.2"'),
  );
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sk-pw-media-"));
  let expectedMediaCount = 3;
  try {
    const mp4Bytes = hasH264Mse ? tryGenerateMoovEndMp4(path.join(tmpDir, "moov-end.mp4")) : null;
    if (mp4Bytes) {
      expectedMediaCount = 4;
      const mp4VfsPath = `/spaces/${spaceHex}/data/moov-end.mp4`;
      const sess = await filesFrame.evaluate(
        async ({ p, total }) =>
          await window.spacekernel.vfs.beginWrite(p, { expectedTotalSize: total }),
        { p: mp4VfsPath, total: mp4Bytes.length },
      );
      const CHUNK = 1024 * 1024;
      for (let off = 0; off < mp4Bytes.length; off += CHUNK) {
        const b64 = mp4Bytes.subarray(off, Math.min(mp4Bytes.length, off + CHUNK)).toString("base64");
        await filesFrame.evaluate(
          async ({ sid, offset, dataB64 }) => {
            const bin = atob(dataB64);
            const u8 = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
            await window.spacekernel.vfs.writeChunk(sid, offset, u8);
          },
          { sid: sess.sessionId, offset: off, dataB64: b64 },
        );
      }
      await filesFrame.evaluate(async (sid) => {
        await window.spacekernel.vfs.commitWrite(sid);
      }, sess.sessionId);

      await filesFrame.evaluate(async (p) => {
        await window.spacekernel.sys.open(p, { action: "view" });
      }, mp4VfsPath);

      const mvIframe = page.locator('iframe[data-app-id="sys.media-viewer"]').last();
      await waitForSurfaceSettled(mvIframe, 20_000);
      assert.equal(await mvIframe.getAttribute("sandbox"), "allow-scripts");

      const mvFrame = page.frameLocator('iframe[data-app-id="sys.media-viewer"]').last();
      const videoLoc = mvFrame.locator('[data-testid="mv-video"]');
      await videoLoc.waitFor({ state: "visible", timeout: 20_000 });

      const videoResult = await videoLoc.evaluate(async (el) => {
        const deadline = Date.now() + 20_000;
        while (Date.now() < deadline) {
          if (el.readyState >= 2 && el.videoWidth > 0 && Number.isFinite(el.duration) && el.duration > 5) {
            break;
          }
          await new Promise((r) => setTimeout(r, 100));
        }
        el.muted = true;
        await Promise.race([
          el.play().catch(() => {}),
          new Promise((r) => setTimeout(r, 2000)),
        ]);
        await new Promise((r) => setTimeout(r, 400));
        const playedTime = el.currentTime;

        el.currentTime = 6.0;
        const seekDeadline = Date.now() + 10_000;
        while (Date.now() < seekDeadline) {
          if (!el.seeking && el.readyState >= 2 && el.currentTime >= 5.5) break;
          await new Promise((r) => setTimeout(r, 100));
        }
        return {
          src: el.src,
          videoWidth: el.videoWidth,
          videoHeight: el.videoHeight,
          duration: el.duration,
          readyState: el.readyState,
          playedTime,
          afterSeekTime: el.currentTime,
          error: el.error ? el.error.message : null,
        };
      });
      assert.equal(videoResult.error, null, `Video error: ${videoResult.error}`);
      assert.equal(videoResult.videoWidth, 640);
      assert.equal(videoResult.videoHeight, 360);
      assert(videoResult.duration >= 9.0, `Expected >=9s duration, got ${videoResult.duration}`);
      assert(videoResult.src.startsWith("blob:"));
      assert(videoResult.afterSeekTime >= 5.5, `Expected seek >=5.5s, got ${videoResult.afterSeekTime}`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  // 2. Open WAV audio in Media Viewer and verify Audio Player card + metadata.
  await filesFrame.evaluate(async (p) => {
    await window.spacekernel.sys.open(p, { action: "view" });
  }, `/spaces/${spaceHex}/data/studio-tone.wav`);

  const audioMvIframe = page.locator('iframe[data-app-id="sys.media-viewer"]').last();
  await waitForSurfaceSettled(audioMvIframe, 15_000);
  const audioMvFrame = page.frameLocator('iframe[data-app-id="sys.media-viewer"]').last();
  await audioMvFrame.locator('[data-testid="mv-audio-card"]').waitFor({ state: "visible", timeout: 15_000 });
  const audioInfo = await audioMvFrame.locator('[data-testid="mv-audio"]').evaluate(async (el) => {
    const deadline = Date.now() + 10_000;
    while (Date.now() < deadline) {
      if (el.readyState >= 1 && Number.isFinite(el.duration) && el.duration > 2) break;
      await new Promise((r) => setTimeout(r, 80));
    }
    return { duration: el.duration, readyState: el.readyState, error: el.error?.code ?? null };
  });
  assert.equal(audioInfo.error, null);
  assert(audioInfo.duration >= 2.8, `Expected >=2.8s audio duration, got ${audioInfo.duration}`);

  // 3. Open folder into Gallery mode via Portal Picker and verify Prev/Next + zero toolbar clipping.
  await audioMvFrame.locator('[data-testid="mv-open-folder-btn"]').click();
  const pickerDialog = page.getByRole("dialog").last();
  await pickerDialog.waitFor({ state: "visible", timeout: 10_000 });
  const mediaSpaceBtn = pickerDialog.getByRole("button", { name: "Media Space", exact: true });
  if ((await mediaSpaceBtn.count()) > 0) {
    await mediaSpaceBtn.first().click();
  }
  await pickerDialog.getByText("studio-tone.wav", { exact: true }).first().waitFor({
    state: "visible",
    timeout: 10_000,
  });
  await pickerDialog.getByRole("button", { name: "Select this folder", exact: true }).click();

  const counter = audioMvFrame.locator('[data-testid="mv-gallery-counter"]');
  await counter.waitFor({ state: "visible", timeout: 10_000 });
  assert.equal((await counter.textContent())?.trim(), `1 / ${expectedMediaCount}`);
  await audioMvFrame.locator('[data-testid="mv-gallery-next"]').click();
  await sleep(300);
  assert.equal((await counter.textContent())?.trim(), `2 / ${expectedMediaCount}`);

  // Narrow split tablet check: toolbar must not overflow horizontally and Files tile corner actions stay above thumbnails
  await page.setViewportSize({ width: 768, height: 900 });
  await sleep(300);
  const toolbarOverflow = await audioMvFrame.locator('[data-testid="media-viewer-toolbar"]').evaluate((el) => {
    return el.scrollWidth - el.clientWidth;
  });
  assert(toolbarOverflow <= 1, `Expected zero narrow-pane toolbar overflow, got ${toolbarOverflow}px`);

  await filesFrame.getByRole("button", { name: "gallery-a.png" }).first().hover();
  await sleep(200);
  const cornerBtnTopmost = await filesFrame
    .locator('[data-open-with="gallery-a.png"]')
    .first()
    .evaluate((btn) => {
      const r = btn.getBoundingClientRect();
      const topEl = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      return Boolean(topEl && (topEl === btn || btn.contains(topEl)));
    });
  assert.equal(cornerBtnTopmost, true, "Expected Files tile corner action button to paint above thumbnail");

  assert.deepEqual(pageErrors, [], `Uncaught pageerror(s): ${pageErrors.join("; ")}`);
  assert.deepEqual(consoleErrors, [], `Console error(s): ${consoleErrors.join("; ")}`);
});
