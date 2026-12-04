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

/**
 * Generates a >4 MiB moov-at-end MP4 encoded strictly with royalty-free VP9 + Opus codecs
 * supported by stock Chromium MSE (zero reliance on proprietary H.264/AAC builds).
 * Throws hard on failure so the MSE streaming test can never silently skip.
 */
function generateRoyaltyFreeMoovEndMp4(outPath) {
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
        "libvpx-vp9",
        "-deadline",
        "realtime",
        "-cpu-used",
        "8",
        "-b:v",
        "4500k",
        "-minrate",
        "4000k",
        "-maxrate",
        "5500k",
        "-g",
        "30",
        "-c:a",
        "libopus",
        "-b:a",
        "128k",
        outPath,
      ],
      { stdio: "pipe", timeout: 30_000 },
    );
  } catch (err) {
    const stderr = err?.stderr ? String(err.stderr).slice(-800) : String(err?.message || err);
    throw new Error(
      `Failed to generate royalty-free VP9+Opus MP4 fixture via ffmpeg (refusing to skip MSE test): ${stderr}`,
    );
  }
  const bytes = fs.readFileSync(outPath);
  assert(
    bytes.length > 4 * 1024 * 1024,
    `Expected >4 MiB MP4 fixture to force MSE streaming path, got ${bytes.length} bytes`,
  );
  const moovOffset = bytes.indexOf(Buffer.from("moov"));
  const mdatOffset = bytes.indexOf(Buffer.from("mdat"));
  assert(
    moovOffset > mdatOffset && mdatOffset >= 0,
    `Expected moov-at-end MP4 fixture (moov=${moovOffset}, mdat=${mdatOffset})`,
  );
  return bytes;
}

test("Media Viewer streams royalty-free moov-at-end VP9+Opus MP4 via MSE inside opaque sandbox, plays audio, and navigates folder gallery", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const pageErrors = [];
  const consoleErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message || String(err)));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  // Instrument MediaSource + SourceBuffer.appendBuffer in every frame (including opaque srcdoc
  // Media Viewer iframes) so the test proves genuine MSE execution rather than Blob fallback.
  await page.addInitScript(() => {
    const stats = { created: 0, sourceBuffers: [], appendCount: 0, appendedBytes: 0 };
    globalThis.__mseStreamStats = stats;

    const patchCtor = (name) => {
      const Orig = globalThis[name];
      if (typeof Orig !== "function") return;
      const Wrapped = function WrappedMediaSource(...args) {
        stats.created += 1;
        return new Orig(...args);
      };
      Wrapped.prototype = Orig.prototype;
      Object.setPrototypeOf(Wrapped, Orig);
      if (typeof Orig.prototype?.addSourceBuffer === "function") {
        const origAdd = Orig.prototype.addSourceBuffer;
        Orig.prototype.addSourceBuffer = function patchedAddSourceBuffer(mime) {
          stats.sourceBuffers.push(String(mime));
          const sb = origAdd.call(this, mime);
          if (sb && typeof sb.appendBuffer === "function") {
            const origAppend = sb.appendBuffer;
            sb.appendBuffer = function patchedAppendBuffer(data) {
              stats.appendCount += 1;
              stats.appendedBytes += data?.byteLength ?? 0;
              return origAppend.call(this, data);
            };
          }
          return sb;
        };
      }
      globalThis[name] = Wrapped;
    };

    patchCtor("MediaSource");
    patchCtor("ManagedMediaSource");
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
        await window.spacekernel.fs.writeBytes(p, u8);
      },
      { p: `/spaces/${spaceHex}/data/${name}`, dataB64: buf.toString("base64") },
    );
  }

  // 1. Stream >4 MiB moov-at-end royalty-free VP9+Opus MP4 via mp4box + MediaSource (MUST execute).
  const hasRoyaltyFreeMse = await page.evaluate(
    () =>
      typeof MediaSource === "function" &&
      MediaSource.isTypeSupported('video/mp4; codecs="vp09.00.21.08.01.02.02.02.00"') &&
      MediaSource.isTypeSupported('audio/mp4; codecs="Opus"'),
  );
  assert.equal(
    hasRoyaltyFreeMse,
    true,
    "Stock Chromium must support royalty-free VP9 + Opus MSE streaming",
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "sk-pw-media-"));
  const expectedMediaCount = 4;
  try {
    const mp4Bytes = generateRoyaltyFreeMoovEndMp4(path.join(tmpDir, "moov-end-vp9-opus.mp4"));
    const mp4FsPath = `/spaces/${spaceHex}/data/moov-end-vp9-opus.mp4`;
    const sess = await filesFrame.evaluate(
      async ({ p, total }) =>
        await window.spacekernel.fs.beginWrite(p, { expectedTotalSize: total }),
      { p: mp4FsPath, total: mp4Bytes.length },
    );
    const CHUNK = 1024 * 1024;
    for (let off = 0; off < mp4Bytes.length; off += CHUNK) {
      const b64 = mp4Bytes.subarray(off, Math.min(mp4Bytes.length, off + CHUNK)).toString("base64");
      await filesFrame.evaluate(
        async ({ sid, offset, dataB64 }) => {
          const bin = atob(dataB64);
          const u8 = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
          await window.spacekernel.fs.writeChunk(sid, offset, u8);
        },
        { sid: sess.sessionId, offset: off, dataB64: b64 },
      );
    }
    await filesFrame.evaluate(async (sid) => {
      await window.spacekernel.fs.commitWrite(sid);
    }, sess.sessionId);

    await filesFrame.evaluate(async (p) => {
      await window.spacekernel.sys.open(p, { action: "view" });
    }, mp4FsPath);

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
        mseStats: globalThis.__mseStreamStats ?? null,
      };
    });
    assert.equal(videoResult.error, null, `Video error: ${videoResult.error}`);
    assert.equal(videoResult.videoWidth, 640);
    assert.equal(videoResult.videoHeight, 360);
    assert(videoResult.duration >= 9.0, `Expected >=9s duration, got ${videoResult.duration}`);
    assert(videoResult.src.startsWith("blob:"));
    assert(videoResult.afterSeekTime >= 5.5, `Expected seek >=5.5s, got ${videoResult.afterSeekTime}`);
    assert(
      videoResult.mseStats &&
        videoResult.mseStats.created >= 1 &&
        videoResult.mseStats.sourceBuffers.length >= 1 &&
        videoResult.mseStats.appendCount >= 2 &&
        videoResult.mseStats.appendedBytes > 0,
      `Expected genuine MediaSource MSE streaming execution (not Blob fallback), got: ${JSON.stringify(videoResult.mseStats)}`,
    );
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
