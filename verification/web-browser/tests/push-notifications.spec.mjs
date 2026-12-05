import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { expect, test } from "@playwright/test";
import {
  bootApp,
  createIdentity,
  getBaseUrl,
  getWorkbenchFrame,
  launchApp,
  sleep,
} from "../helpers.mjs";

test("Service Worker precaches blind-push-sw WASM and decrypts real EncryptedHint via isolated preview keyring", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const pageErrors = [];
  const consoleErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message || String(err)));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  await bootApp(page, `${baseUrl}/?profile=pw-push-sw`);

  const swAudit = await page.evaluate(async () => {
    // Pure JS XChaCha20-Poly1305 + canonical NotificationHintV1 CBOR helpers
    function rotl32(v, n) {
      return ((v << n) | (v >>> (32 - n))) >>> 0;
    }
    function quarterRound(s, a, b, c, d) {
      s[a] = (s[a] + s[b]) >>> 0;
      s[d] = rotl32(s[d] ^ s[a], 16);
      s[c] = (s[c] + s[d]) >>> 0;
      s[b] = rotl32(s[b] ^ s[c], 12);
      s[a] = (s[a] + s[b]) >>> 0;
      s[d] = rotl32(s[d] ^ s[a], 8);
      s[c] = (s[c] + s[d]) >>> 0;
      s[b] = rotl32(s[b] ^ s[c], 7);
    }
    function u32le(bytes, off) {
      return (
        (bytes[off] | (bytes[off + 1] << 8) | (bytes[off + 2] << 16) | (bytes[off + 3] << 24)) >>> 0
      );
    }
    function putU32le(out, off, v) {
      out[off] = v & 0xff;
      out[off + 1] = (v >>> 8) & 0xff;
      out[off + 2] = (v >>> 16) & 0xff;
      out[off + 3] = (v >>> 24) & 0xff;
    }
    function chacha20Block(key, counter, nonce12) {
      const init = new Uint32Array(16);
      init[0] = 0x61707865;
      init[1] = 0x3320646e;
      init[2] = 0x79622d32;
      init[3] = 0x6b206574;
      for (let i = 0; i < 8; i++) init[4 + i] = u32le(key, i * 4);
      init[12] = counter >>> 0;
      init[13] = u32le(nonce12, 0);
      init[14] = u32le(nonce12, 4);
      init[15] = u32le(nonce12, 8);
      const s = new Uint32Array(init);
      for (let i = 0; i < 10; i++) {
        quarterRound(s, 0, 4, 8, 12);
        quarterRound(s, 1, 5, 9, 13);
        quarterRound(s, 2, 6, 10, 14);
        quarterRound(s, 3, 7, 11, 15);
        quarterRound(s, 0, 5, 10, 15);
        quarterRound(s, 1, 6, 11, 12);
        quarterRound(s, 2, 7, 8, 13);
        quarterRound(s, 3, 4, 9, 14);
      }
      const out = new Uint8Array(64);
      for (let i = 0; i < 16; i++) putU32le(out, i * 4, (s[i] + init[i]) >>> 0);
      return out;
    }
    function hchacha20(key, nonce16) {
      const s = new Uint32Array(16);
      s[0] = 0x61707865;
      s[1] = 0x3320646e;
      s[2] = 0x79622d32;
      s[3] = 0x6b206574;
      for (let i = 0; i < 8; i++) s[4 + i] = u32le(key, i * 4);
      for (let i = 0; i < 4; i++) s[12 + i] = u32le(nonce16, i * 4);
      for (let i = 0; i < 10; i++) {
        quarterRound(s, 0, 4, 8, 12);
        quarterRound(s, 1, 5, 9, 13);
        quarterRound(s, 2, 6, 10, 14);
        quarterRound(s, 3, 7, 11, 15);
        quarterRound(s, 0, 5, 10, 15);
        quarterRound(s, 1, 6, 11, 12);
        quarterRound(s, 2, 7, 8, 13);
        quarterRound(s, 3, 4, 9, 14);
      }
      const sub = new Uint8Array(32);
      for (let i = 0; i < 4; i++) putU32le(sub, i * 4, s[i]);
      for (let i = 0; i < 4; i++) putU32le(sub, 16 + i * 4, s[12 + i]);
      return sub;
    }
    function poly1305Tag(otk, macData) {
      const p = (1n << 130n) - 5n;
      const clampMask = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
      const leToBig = (arr) => {
        let x = 0n;
        for (let i = arr.length - 1; i >= 0; i--) x = (x << 8n) | BigInt(arr[i]);
        return x;
      };
      const r = leToBig(otk.subarray(0, 16)) & clampMask;
      const s = leToBig(otk.subarray(16, 32));
      let acc = 0n;
      for (let off = 0; off < macData.length; off += 16) {
        const chunk = macData.subarray(off, Math.min(off + 16, macData.length));
        const n = leToBig(chunk) | (1n << BigInt(chunk.length * 8));
        acc = ((acc + n) * r) % p;
      }
      acc = (acc + s) & ((1n << 128n) - 1n);
      const tag = new Uint8Array(16);
      for (let i = 0; i < 16; i++) {
        tag[i] = Number((acc >> BigInt(i * 8)) & 0xffn);
      }
      return tag;
    }
    function xchacha20Poly1305Encrypt(key, nonce24, aad, plaintext) {
      const subkey = hchacha20(key, nonce24.subarray(0, 16));
      const n12 = new Uint8Array(12);
      n12.set(nonce24.subarray(16, 24), 4);
      const otk = chacha20Block(subkey, 0, n12).subarray(0, 32);
      const ct = new Uint8Array(plaintext.length);
      for (let off = 0, ctr = 1; off < plaintext.length; off += 64, ctr++) {
        const ks = chacha20Block(subkey, ctr, n12);
        const len = Math.min(64, plaintext.length - off);
        for (let i = 0; i < len; i++) ct[off + i] = plaintext[off + i] ^ ks[i];
      }
      const pad16 = (n) => (16 - (n % 16)) % 16;
      const aadPad = pad16(aad.length);
      const ctPad = pad16(ct.length);
      const mac = new Uint8Array(aad.length + aadPad + ct.length + ctPad + 16);
      let pos = 0;
      mac.set(aad, pos);
      pos += aad.length + aadPad;
      mac.set(ct, pos);
      pos += ct.length + ctPad;
      const dv = new DataView(mac.buffer);
      dv.setBigUint64(pos, BigInt(aad.length), true);
      dv.setBigUint64(pos + 8, BigInt(ct.length), true);
      const tag = poly1305Tag(otk, mac);
      const out = new Uint8Array(ct.length + 16);
      out.set(ct, 0);
      out.set(tag, ct.length);
      return out;
    }
    function cborHead(major, value) {
      const p = major << 5;
      if (value <= 23) return [p | value];
      if (value <= 255) return [p | 24, value];
      return [p | 25, (value >>> 8) & 0xff, value & 0xff];
    }
    function cborUint(v) {
      return cborHead(0, v);
    }
    function cborBytes(b) {
      return [...cborHead(2, b.length), ...b];
    }
    function cborText(s) {
      const b = new TextEncoder().encode(s);
      return [...cborHead(3, b.length), ...b];
    }
    function encodeHintOuterPlaintext({
      hintId,
      domain,
      kind,
      spaceTitle,
      channelTitle,
      senderLabel,
      excerpt,
      routeRef,
    }) {
      const hintCbor = new Uint8Array([
        ...cborHead(4, 9),
        ...cborUint(1),
        ...cborBytes(hintId),
        ...cborBytes(domain),
        ...cborUint(kind),
        ...cborText(spaceTitle),
        ...(channelTitle === null ? [0xf6] : cborText(channelTitle)),
        ...cborText(senderLabel),
        ...cborText(excerpt),
        ...(routeRef === null ? [0xf6] : cborText(routeRef)),
      ]);
      return new Uint8Array([
        ...cborHead(4, 3),
        ...cborUint(1),
        ...cborUint(3),
        ...cborBytes(hintCbor),
      ]);
    }
    function packEncryptedHintFrame512(mailboxId, pinId, nonce24, ct) {
      const frame = new Uint8Array(512);
      frame[0] = 0x01;
      frame[1] = 0x01;
      frame.set(mailboxId, 2);
      frame.set(pinId, 34);
      frame.set(nonce24, 66);
      frame[90] = (ct.length >>> 8) & 0xff;
      frame[91] = ct.length & 0xff;
      frame.set(ct, 92);
      return frame;
    }
    function packTickleFrame256(mailboxId, pinId) {
      const frame = new Uint8Array(256);
      frame[0] = 0x01;
      frame[1] = 0x00;
      frame.set(mailboxId, 2);
      frame.set(pinId, 34);
      return frame;
    }

    const manifestRes = await fetch("/version.json", { cache: "no-store" });
    if (!manifestRes.ok) throw new Error("Failed to load /version.json");
    const manifest = await manifestRes.json();
    if (!manifest.pushSwWasmBg || !manifest.pushSwWasmBg.startsWith("/pkg/blind-push-sw.")) {
      throw new Error(`Missing pushSwWasmBg in manifest: ${JSON.stringify(manifest)}`);
    }
    if ("pushSwWasmJs" in manifest) {
      throw new Error(`Redundant pushSwWasmJs should not be emitted in manifest: ${JSON.stringify(manifest)}`);
    }

    // Verify real SW registration & atomic CacheStorage precaching of blind-push-sw.<hash>.wasm.
    const reg = await navigator.serviceWorker.ready;
    if (!reg.active) throw new Error("Service Worker failed to activate");

    const cacheName = `space-host-${manifest.buildId}`;
    const cache = await caches.open(cacheName);
    const cacheKeys = (await cache.keys()).map((r) => new URL(r.url).pathname);
    if (cacheKeys.some((p) => /^\/pkg\/blind-push-sw\..*\.js$/.test(p))) {
      throw new Error(`Redundant blind-push-sw glue JS should not be precached: ${JSON.stringify(cacheKeys)}`);
    }
    const cachedWasmRes = await cache.match(manifest.pushSwWasmBg);
    if (!cachedWasmRes || !cachedWasmRes.ok) {
      throw new Error(`blind-push-sw WASM was not precached in ${cacheName}`);
    }
    const cachedWasmBytes = new Uint8Array(await cachedWasmRes.arrayBuffer());

    // Reset isolated preview DB cleanly.
    await new Promise((resolve) => {
      const del = indexedDB.deleteDatabase("spacekernel-push-preview:v1");
      del.onsuccess = () => resolve();
      del.onerror = () => resolve();
      del.onblocked = () => resolve();
    });

    // Execute the exact built classic /sw.js inside a real Dedicated Worker harness
    // backed by real CacheStorage, real IndexedDB, real WebCrypto, and real blind-push-sw.*.wasm.
    const harnessSource = `
      const captured = [];
      const swListeners = new Map();
      const origAddEventListener = self.addEventListener.bind(self);
      self.addEventListener = function(type, fn) {
        if (type === 'push' || type === 'notificationclick' || type === 'pushsubscriptionchange' || type === 'install' || type === 'activate' || type === 'fetch') {
          const list = swListeners.get(type) || [];
          list.push(fn);
          swListeners.set(type, list);
          return;
        }
        origAddEventListener(type, fn);
      };
      self.registration = {
        showNotification: async (title, options) => {
          captured.push({ title, options });
        },
        pushManager: { subscribe: async () => ({}) },
      };
      self.clients = {
        claim: async () => {},
        matchAll: async () => [],
        openWindow: async () => null,
      };
      self.skipWaiting = () => {};
      importScripts(${JSON.stringify(`${window.location.origin}/sw.js`)});

      origAddEventListener('message', async (ev) => {
        const { id, action, bytes } = ev.data;
        try {
          if (action === 'push') {
            const fns = swListeners.get('push') || [];
            const waits = [];
            const u8 = bytes ? new Uint8Array(bytes) : null;
            for (const fn of fns) {
              fn({
                data: u8 ? { bytes: () => u8, arrayBuffer: () => u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength) } : null,
                waitUntil: (p) => waits.push(p),
              });
            }
            await Promise.all(waits);
            self.postMessage({ id, ok: true, count: captured.length, last: captured[captured.length - 1] ?? null });
          } else if (action === 'dump') {
            self.postMessage({ id, ok: true, notifications: captured });
          }
        } catch (err) {
          self.postMessage({ id, ok: false, error: err instanceof Error ? err.message : String(err) });
        }
      });
    `;
    const blobUrl = URL.createObjectURL(
      new Blob([harnessSource], { type: "application/javascript" }),
    );
    const worker = new Worker(blobUrl);
    let nextMsgId = 1;
    const callWorker = (payload) =>
      new Promise((resolve, reject) => {
        const id = nextMsgId++;
        const onMsg = (ev) => {
          if (ev.data?.id !== id) return;
          worker.removeEventListener("message", onMsg);
          worker.removeEventListener("error", onErr);
          if (ev.data.ok) resolve(ev.data);
          else reject(new Error(ev.data.error || "worker failed"));
        };
        const onErr = (err) => {
          worker.removeEventListener("message", onMsg);
          worker.removeEventListener("error", onErr);
          reject(new Error(err.message || "worker error"));
        };
        worker.addEventListener("message", onMsg);
        worker.addEventListener("error", onErr);
        worker.postMessage({ id, ...payload });
      });

    try {
      // 1. Tickle frame + duplicate pin_id dedup
      const mailboxId = new Uint8Array(32).fill(0x11);
      const pinTickle = new Uint8Array(32).fill(0x22);
      const tickleFrame = packTickleFrame256(mailboxId, pinTickle);
      await callWorker({ action: "push", bytes: tickleFrame });
      await callWorker({ action: "push", bytes: tickleFrame });

      // 2. Seed real spacekernel-push-preview:v1 with non-extractable AES-GCM-256 KEK + wrapped entry
      const notifyKey = new Uint8Array(32).fill(0x55);
      const envelopeAad = new Uint8Array(32).fill(0x66);
      const mailboxHex = Array.from(mailboxId, (b) => b.toString(16).padStart(2, "0")).join("");
      const kek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
        "encrypt",
        "decrypt",
      ]);
      const iv = new Uint8Array(12).fill(0x07);
      const packedMat = new Uint8Array(64);
      packedMat.set(notifyKey, 0);
      packedMat.set(envelopeAad, 32);
      const wrappedCt = new Uint8Array(
        await crypto.subtle.encrypt(
          {
            name: "AES-GCM",
            iv,
            additionalData: new TextEncoder().encode(`spacekernel-push-preview:v1:${mailboxHex}`),
          },
          kek,
          packedMat,
        ),
      );
      await new Promise((resolve, reject) => {
        const openReq = indexedDB.open("spacekernel-push-preview:v1", 1);
        openReq.onupgradeneeded = () => {
          const db = openReq.result;
          for (const s of ["meta", "entries", "seen_pins"]) {
            if (!db.objectStoreNames.contains(s)) db.createObjectStore(s);
          }
        };
        openReq.onerror = () => reject(openReq.error);
        openReq.onsuccess = () => {
          const db = openReq.result;
          const tx = db.transaction(["meta", "entries"], "readwrite");
          tx.objectStore("meta").put(kek, "kek_v1");
          tx.objectStore("meta").put("user:test-e2e", "account_id");
          tx.objectStore("entries").put({ iv, ciphertext: wrappedCt }, mailboxHex);
          tx.oncomplete = () => {
            db.close();
            resolve();
          };
          tx.onerror = () => reject(tx.error);
        };
      });

      const hintId = new Uint8Array(16).fill(0x33);
      const domain = new Uint8Array(32).fill(0x44);
      const pinHint = new Uint8Array(32).fill(0x88);
      const nonce24 = new Uint8Array(24).fill(0x77);
      const routeRef = `/space/${"a".repeat(64)}/chat/alerts`;
      const outerPlain = encodeHintOuterPlaintext({
        hintId,
        domain,
        kind: 2,
        spaceTitle: "Engineering",
        channelTitle: "alerts",
        senderLabel: "Alice",
        excerpt: "Check deployment status",
        routeRef,
      });
      const ct = xchacha20Poly1305Encrypt(notifyKey, nonce24, envelopeAad, outerPlain);
      const hintFrame = packEncryptedHintFrame512(mailboxId, pinHint, nonce24, ct);

      await callWorker({ action: "push", bytes: hintFrame });

      // 3. Wipe keyring (simulating lock / disable / account switch) -> EncryptedHint gracefully falls back
      await new Promise((resolve, reject) => {
        const openReq = indexedDB.open("spacekernel-push-preview:v1", 1);
        openReq.onerror = () => reject(openReq.error);
        openReq.onsuccess = () => {
          const db = openReq.result;
          const tx = db.transaction(["meta", "entries"], "readwrite");
          tx.objectStore("entries").clear();
          tx.objectStore("meta").delete("kek_v1");
          tx.oncomplete = () => {
            db.close();
            resolve();
          };
          tx.onerror = () => reject(tx.error);
        };
      });

      const pinHint2 = new Uint8Array(32).fill(0x99);
      const hintFrame2 = packEncryptedHintFrame512(mailboxId, pinHint2, nonce24, ct);
      await callWorker({ action: "push", bytes: hintFrame2 });

      const dumped = await callWorker({ action: "dump" });
      return {
        wasmBytes: cachedWasmBytes.byteLength,
        notifications: dumped.notifications,
      };
    } finally {
      worker.terminate();
      URL.revokeObjectURL(blobUrl);
    }
  });

  assert.equal(pageErrors.length, 0, `Unexpected pageerror(s): ${pageErrors.join("; ")}`);
  assert.equal(consoleErrors.length, 0, `Unexpected console.error(s): ${consoleErrors.join("; ")}`);
  assert(swAudit.wasmBytes > 0, "Expected non-empty precached blind-push-sw WASM");
  assert.equal(swAudit.notifications.length, 4, "Expected 4 visible notifications (userVisibleOnly)");

  // Tickle #1 + #2 dedup
  assert.equal(swAudit.notifications[0].title, "New message");
  assert.equal(swAudit.notifications[0].options.tag, `push-${"22".repeat(32)}`);
  assert.equal(swAudit.notifications[0].options.silent, false);
  assert.equal(swAudit.notifications[1].options.tag, `push-${"22".repeat(32)}`);
  assert.equal(swAudit.notifications[1].options.silent, true);

  // Real WASM-decrypted EncryptedHint #3
  assert.equal(swAudit.notifications[2].title, "Engineering · #alerts");
  assert.equal(swAudit.notifications[2].options.body, "Alice: Check deployment status");
  assert.equal(swAudit.notifications[2].options.tag, `hint-${"33".repeat(16)}`);
  assert.equal(
    swAudit.notifications[2].options.data.routeRef,
    `/space/${"a".repeat(64)}/chat/alerts`,
  );

  // Wiped keyring graceful fallback #4
  assert.equal(swAudit.notifications[3].title, "New message");
  assert.equal(swAudit.notifications[3].options.body, "You have new activity");
  assert.equal(swAudit.notifications[3].options.tag, `push-${"99".repeat(32)}`);
  assert.equal(swAudit.notifications[3].options.data.routeRef, "/");
});

test("Settings Notifications UI, trusted PushCustomAgentModal, and responsive light/dark layout", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const screenshotsDir = process.env.PW_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  const pageErrors = [];
  const consoleErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message || String(err)));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  await page.setViewportSize({ width: 1440, height: 900 });
  await bootApp(page, `${baseUrl}/?profile=pw-push-ui`);
  await createIdentity(page, { displayName: "Push Auditor" });

  const { workbenchFrame } = await getWorkbenchFrame(page);
  const { appFrame: settingsFrame } = await launchApp(page, workbenchFrame, "sys.settings");

  // Switch explicitly to Light theme first for deterministic visual audit.
  await settingsFrame.locator('[data-testid="settings-nav-appearance"]').click();
  await settingsFrame.getByRole("button", { name: "Light", exact: true }).click();
  await sleep(200);

  // Open Notifications section
  await settingsFrame.locator('[data-testid="settings-nav-notifications"]').click();
  await settingsFrame
    .locator('[data-testid="settings-notifications-section"]')
    .waitFor({ state: "visible", timeout: 15000 });
  await sleep(300);

  // Desktop-only relay service card MUST be hidden on Web!
  assert.equal(
    await settingsFrame.locator('[data-testid="notifications-desktop-service-card"]').count(),
    0,
    "Desktop-only notification relay service card must be hidden on Web",
  );

  // Core controls visible (Kobalte NsSwitch renders a visually-hidden <input role="switch">
  // paired with a visible sibling track control).
  await settingsFrame
    .getByRole("switch", { name: "Background notifications" })
    .waitFor({ state: "attached", timeout: 10000 });
  await settingsFrame
    .getByRole("switch", { name: "Message previews on lock screen" })
    .waitFor({ state: "attached", timeout: 10000 });
  await settingsFrame
    .locator('[data-testid="notifications-relay-row"]')
    .waitFor({ state: "visible", timeout: 10000 });
  await settingsFrame
    .locator('[data-testid="notifications-spaces-list"]')
    .waitFor({ state: "visible", timeout: 10000 });

  // Verify muting & unmuting Personal Space via real Rust host command
  const firstSpaceSwitch = settingsFrame
    .locator('[data-testid^="notifications-space-switch-"]')
    .first();
  const firstSpaceControl = firstSpaceSwitch.locator("xpath=following-sibling::*[1]");
  await firstSpaceControl.waitFor({ state: "visible", timeout: 10000 });
  assert.equal(await firstSpaceSwitch.isChecked(), true, "Expected Space alerts on by default");
  await firstSpaceControl.click();
  await page.waitForTimeout(350);
  assert.equal(
    await firstSpaceSwitch.isChecked(),
    false,
    "Expected Space alerts muted after toggle",
  );
  await firstSpaceControl.click();
  await page.waitForTimeout(350);
  assert.equal(
    await firstSpaceSwitch.isChecked(),
    true,
    "Expected Space alerts re-enabled",
  );

  const checkNoHorizontalOverflow = async (label) => {
    const metrics = await settingsFrame
      .locator('[data-testid="settings-notifications-section"]')
      .evaluate((el) => {
        const scrollContainer = el.closest("main") ?? el.parentElement ?? el;
        return {
          scrollWidth: scrollContainer.scrollWidth,
          clientWidth: scrollContainer.clientWidth,
        };
      });
    assert(
      metrics.scrollWidth <= metrics.clientWidth + 2,
      `Horizontal overflow detected in ${label}: scrollWidth=${metrics.scrollWidth} > clientWidth=${metrics.clientWidth}`,
    );
  };

  await checkNoHorizontalOverflow("desktop-1440-light");
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-1440-light.png") });
  }

  // Open trusted PushCustomAgentModal from Settings
  await settingsFrame.locator('[data-testid="notifications-custom-relay-btn"]').click();
  const customModal = page.locator('[data-testid="push-custom-agent-dialog"]');
  await customModal.waitFor({ state: "visible", timeout: 15000 });

  // Validate invalid URI error feedback inside trusted modal
  await customModal
    .locator('[data-testid="push-custom-agent-uri-input"]')
    .fill("https://bad.invalid");
  await customModal.locator('[data-testid="push-custom-agent-submit-btn"]').click();
  await customModal
    .locator('[data-testid="push-custom-agent-error"]')
    .waitFor({ state: "visible", timeout: 10000 });

  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "modal-desktop-1440-light.png") });
  }
  await customModal.locator('[data-testid="push-custom-agent-done-btn"]').click();
  await customModal.waitFor({ state: "hidden", timeout: 10000 });

  // Half-screen (768x900) Light
  await page.setViewportSize({ width: 768, height: 900 });
  await sleep(300);
  await checkNoHorizontalOverflow("tablet-768-light");
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "tablet-768-light.png") });
  }

  // Mobile (390x844) Light
  await page.setViewportSize({ width: 390, height: 844 });
  await sleep(350);
  await checkNoHorizontalOverflow("mobile-390-light");
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "mobile-390-light.png") });
  }

  // Switch to Dark mode and verify Desktop, Half-screen, Mobile + Modal!
  await page.setViewportSize({ width: 1440, height: 900 });
  await sleep(250);
  await settingsFrame.locator('[data-testid="settings-nav-appearance"]').click();
  await settingsFrame.getByRole("button", { name: "Dark", exact: true }).click();
  await sleep(200);
  await settingsFrame.locator('[data-testid="settings-nav-notifications"]').click();
  await settingsFrame
    .locator('[data-testid="settings-notifications-section"]')
    .waitFor({ state: "visible", timeout: 10000 });
  await sleep(250);
  await checkNoHorizontalOverflow("desktop-1440-dark");
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "desktop-1440-dark.png") });
  }

  await settingsFrame.locator('[data-testid="notifications-custom-relay-btn"]').click();
  await customModal.waitFor({ state: "visible", timeout: 10000 });
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "modal-desktop-1440-dark.png") });
  }
  await customModal.locator('[data-testid="push-custom-agent-done-btn"]').click();
  await customModal.waitFor({ state: "hidden", timeout: 10000 });

  await page.setViewportSize({ width: 768, height: 900 });
  await sleep(300);
  await checkNoHorizontalOverflow("tablet-768-dark");
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "tablet-768-dark.png") });
  }

  await page.setViewportSize({ width: 390, height: 844 });
  await sleep(350);
  await checkNoHorizontalOverflow("mobile-390-dark");
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "mobile-390-dark.png") });
  }

  // Verify trusted PushCustomAgentModal fits cleanly on mobile 390x844 without overflow
  await settingsFrame.locator('[data-testid="notifications-custom-relay-btn"]').click();
  await customModal.waitFor({ state: "visible", timeout: 10000 });
  const mobileModalBox = await customModal.boundingBox();
  assert(
    mobileModalBox && mobileModalBox.width <= 390,
    `Mobile custom relay modal overflowed viewport: ${JSON.stringify(mobileModalBox)}`,
  );
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "modal-mobile-390-dark.png") });
  }
  await customModal.locator('[data-testid="push-custom-agent-done-btn"]').click();
  await customModal.waitFor({ state: "hidden", timeout: 10000 });

  assert.equal(pageErrors.length, 0, `Unexpected pageerror(s): ${pageErrors.join("; ")}`);
  assert.equal(consoleErrors.length, 0, `Unexpected console.error(s): ${consoleErrors.join("; ")}`);
});

test("Real host-wasm writes and wipes isolated preview keyring, uses top-level PushPermissionModal, and normalizes cold-start routeRef", async ({
  page,
}) => {
  const baseUrl = getBaseUrl();
  const screenshotsDir = process.env.PW_SCREENSHOTS_DIR || "";
  if (screenshotsDir) {
    fs.mkdirSync(screenshotsDir, { recursive: true });
  }

  const pageErrors = [];
  const consoleErrors = [];
  page.on("pageerror", (err) => pageErrors.push(err.message || String(err)));
  page.on("console", (msg) => {
    if (msg.type() === "error") consoleErrors.push(msg.text());
  });

  // Simulate a browser with `Notification.permission === "default"` so the host MUST open the
  // top-level PushPermissionModal to capture a genuine top-level user gesture.
  await page.addInitScript(() => {
    let currentPerm = "default";
    window.__pushPermRequestCount = 0;
    const MockNotification = function Notification() {};
    Object.defineProperty(MockNotification, "permission", {
      configurable: true,
      get: () => currentPerm,
    });
    MockNotification.requestPermission = async () => {
      window.__pushPermRequestCount += 1;
      currentPerm = "granted";
      return "granted";
    };
    Object.defineProperty(window, "Notification", {
      configurable: true,
      writable: true,
      value: MockNotification,
    });
    if (!("PushManager" in window)) {
      Object.defineProperty(window, "PushManager", {
        configurable: true,
        writable: true,
        value: function PushManager() {},
      });
    }
  });

  const readPreviewRingState = () =>
    page.evaluate(async () => {
      return new Promise((resolve, reject) => {
        const req = indexedDB.open("spacekernel-push-preview:v1", 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          for (const store of ["meta", "entries", "seen_pins"]) {
            if (!db.objectStoreNames.contains(store)) db.createObjectStore(store);
          }
        };
        req.onerror = () => reject(req.error);
        req.onsuccess = () => {
          const db = req.result;
          const tx = db.transaction(["meta", "entries", "seen_pins"], "readonly");
          const metaStore = tx.objectStore("meta");
          const entriesStore = tx.objectStore("entries");
          const seenStore = tx.objectStore("seen_pins");

          const kekReq = metaStore.get("kek_v1");
          const acctReq = metaStore.get("account_id");
          const entryKeysReq = entriesStore.getAllKeys();
          const entryValsReq = entriesStore.getAll();
          const seenKeysReq = seenStore.getAllKeys();

          tx.oncomplete = () => {
            const kek = kekReq.result;
            const entries = (entryKeysReq.result || []).map((k, idx) => {
              const v = entryValsReq.result[idx];
              return {
                mailboxIdHex: String(k),
                ivLen: v?.iv instanceof Uint8Array ? v.iv.byteLength : -1,
                ciphertextLen: v?.ciphertext instanceof Uint8Array ? v.ciphertext.byteLength : -1,
              };
            });
            db.close();
            resolve({
              hasKek: Boolean(kek),
              kekExtractable: kek ? Boolean(kek.extractable) : null,
              kekAlgoName: kek?.algorithm?.name ?? null,
              kekAlgoLength: kek?.algorithm?.length ?? null,
              accountId: typeof acctReq.result === "string" ? acctReq.result : null,
              entries,
              seenPinCount: (seenKeysReq.result || []).length,
            });
          };
          tx.onerror = () => {
            db.close();
            reject(tx.error);
          };
        };
      });
    });

  await page.setViewportSize({ width: 1440, height: 900 });
  // Also exercise cold-start notification openWindow pathname normalization (preserving query params).
  const coldRoutePath = `/space/${"a".repeat(64)}/chat/alerts`;
  await bootApp(page, `${baseUrl}${coldRoutePath}?profile=pw-push-keyring`);
  await createIdentity(page, { displayName: "Keyring Tester" });

  // Cold-start routeRef must have normalized pathname back to "/" while preserving query string.
  const locAfterBoot = await page.evaluate(() => ({
    pathname: window.location.pathname,
    search: window.location.search,
  }));
  assert.equal(locAfterBoot.pathname, "/", "Expected cold-start pathname normalized to /");
  assert.equal(locAfterBoot.search, "?profile=pw-push-keyring");

  const { workbenchFrame } = await getWorkbenchFrame(page);
  const { appFrame: settingsFrame } = await launchApp(page, workbenchFrame, "sys.settings");
  await settingsFrame.locator('[data-testid="settings-nav-notifications"]').click();
  await settingsFrame
    .locator('[data-testid="settings-notifications-section"]')
    .waitFor({ state: "visible", timeout: 15000 });

  const enabledSwitch = settingsFrame.getByRole("switch", { name: "Background notifications" });
  const enabledControl = enabledSwitch.locator("xpath=following-sibling::*[1]");
  const previewSwitch = settingsFrame.getByRole("switch", {
    name: "Message previews on lock screen",
  });
  const previewControl = previewSwitch.locator("xpath=following-sibling::*[1]");
  await enabledControl.waitFor({ state: "visible", timeout: 10000 });
  await expect(enabledSwitch).toBeEnabled({ timeout: 10000 });
  assert.equal(await enabledSwitch.isChecked(), false);
  assert.equal(await previewSwitch.isChecked(), false);

  // Toggling Background notifications ON with permission="default" MUST open top-level PushPermissionModal
  // BEFORE calling Notification.requestPermission().
  await enabledControl.click();
  const permDialog = page.locator('[data-testid="push-permission-dialog"]');
  await permDialog.waitFor({ state: "visible", timeout: 10000 });
  assert.equal(
    await page.evaluate(() => window.__pushPermRequestCount),
    0,
    "Notification.requestPermission() must not be invoked before top-level modal click",
  );
  if (screenshotsDir) {
    await page.screenshot({ path: path.join(screenshotsDir, "modal-permission-1440.png") });
  }
  await permDialog.locator('[data-testid="push-permission-allow-btn"]').click();
  await permDialog.waitFor({ state: "hidden", timeout: 10000 });
  assert.equal(
    await page.evaluate(() => window.__pushPermRequestCount),
    1,
    "Expected top-level modal Allow button to trigger Notification.requestPermission() once",
  );

  // Wait for Background notifications switch to reflect enabled=true and unlock preview switch.
  await expect(enabledSwitch).toBeChecked({ timeout: 10000 });
  await expect(previewSwitch).toBeEnabled({ timeout: 10000 });

  // Enable Personal Space alerts on public relays so Personal Space mailbox is included
  // in the preview keyring under automatic public relays.
  const personalPublicSwitch = settingsFrame.getByRole("switch", {
    name: "Personal Space alerts on public relays",
  });
  const personalPublicControl = personalPublicSwitch.locator("xpath=following-sibling::*[1]");
  await personalPublicControl.waitFor({ state: "visible", timeout: 10000 });
  await expect(personalPublicSwitch).toBeEnabled({ timeout: 10000 });
  await personalPublicControl.click();
  await expect(personalPublicSwitch).toBeChecked({ timeout: 10000 });

  // Toggle Message previews ON -> real host-wasm MUST populate spacekernel-push-preview:v1!
  await expect(previewSwitch).toBeEnabled({ timeout: 10000 });
  await previewControl.click();
  let ringState = null;
  for (let i = 0; i < 30; i += 1) {
    ringState = await readPreviewRingState();
    if (ringState.hasKek && ringState.entries.length > 0) break;
    await sleep(150);
  }
  assert(ringState && ringState.hasKek, `Expected host-wasm to persist kek_v1: ${JSON.stringify(ringState)}`);
  assert.equal(ringState.kekExtractable, false, "Preview KEK MUST be non-extractable");
  assert.equal(ringState.kekAlgoName, "AES-GCM");
  assert.equal(ringState.kekAlgoLength, 256);
  assert(
    typeof ringState.accountId === "string" && /^user:[0-9a-f]{64}$/.test(ringState.accountId),
    `Expected canonical user:<hex> account binding, got ${ringState.accountId}`,
  );
  assert(ringState.entries.length >= 1, "Expected at least Personal Space wrapped preview entry");
  for (const entry of ringState.entries) {
    assert(
      /^[0-9a-f]{64}$/.test(entry.mailboxIdHex),
      `Expected 64-char hex mailbox key, got ${entry.mailboxIdHex}`,
    );
    assert.equal(entry.ivLen, 12, "Expected 12-byte AES-GCM IV");
    assert.equal(entry.ciphertextLen, 80, "Expected 80-byte AES-GCM ciphertext (64B key+aad + 16B tag)");
  }

  // Seed a seen_pin entry so we verify wipe clears seen_pins as well.
  await page.evaluate(async () => {
    await new Promise((resolve, reject) => {
      const req = indexedDB.open("spacekernel-push-preview:v1", 1);
      req.onerror = () => reject(req.error);
      req.onsuccess = () => {
        const db = req.result;
        const tx = db.transaction(["seen_pins"], "readwrite");
        tx.objectStore("seen_pins").put(Date.now(), "aa".repeat(32));
        tx.oncomplete = () => {
          db.close();
          resolve();
        };
        tx.onerror = () => reject(tx.error);
      };
    });
  });

  // Disable Message previews -> real host-wasm MUST atomically wipe kek_v1, entries, and seen_pins!
  await previewControl.click();
  let wipedAfterDisable = null;
  for (let i = 0; i < 30; i += 1) {
    wipedAfterDisable = await readPreviewRingState();
    if (!wipedAfterDisable.hasKek && wipedAfterDisable.entries.length === 0) break;
    await sleep(150);
  }
  assert.equal(wipedAfterDisable.hasKek, false, "kek_v1 must be wiped when previews disabled");
  assert.equal(wipedAfterDisable.accountId, null, "account_id must be wiped when previews disabled");
  assert.equal(wipedAfterDisable.entries.length, 0, "entries must be wiped when previews disabled");
  assert.equal(wipedAfterDisable.seenPinCount, 0, "seen_pins must be wiped when previews disabled");

  // Re-enable previews so keyring is populated again, then add & switch to a second account ->
  // real host-wasm MUST wipe Account A's preview keyring immediately!
  await previewControl.click();
  for (let i = 0; i < 30; i += 1) {
    ringState = await readPreviewRingState();
    if (ringState.hasKek && ringState.entries.length > 0) break;
    await sleep(150);
  }
  assert.equal(ringState.hasKek, true, "Expected keyring repopulated before account switch");

  await settingsFrame.locator('[data-testid="settings-nav-account"]').click();
  await settingsFrame.locator('[data-testid="settings-switch-account-btn"]').click();
  const acctDialog = page.locator('[data-testid="account-switcher-dialog"]');
  await acctDialog.waitFor({ state: "visible", timeout: 10000 });
  await acctDialog.getByRole("button", { name: "Add Account" }).click();

  let wipedAfterSwitch = null;
  for (let i = 0; i < 40; i += 1) {
    wipedAfterSwitch = await readPreviewRingState();
    if (!wipedAfterSwitch.hasKek && wipedAfterSwitch.entries.length === 0) break;
    await sleep(150);
  }
  assert.equal(wipedAfterSwitch.hasKek, false, "kek_v1 must be wiped on account switch");
  assert.equal(wipedAfterSwitch.accountId, null, "account_id must be wiped on account switch");
  assert.equal(wipedAfterSwitch.entries.length, 0, "entries must be wiped on account switch");

  assert.equal(pageErrors.length, 0, `Unexpected pageerror(s): ${pageErrors.join("; ")}`);
  assert.equal(consoleErrors.length, 0, `Unexpected console.error(s): ${consoleErrors.join("; ")}`);
});
