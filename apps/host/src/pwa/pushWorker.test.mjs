import test from "node:test";
import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import {
  NOTIFICATION_CLICK_MSG_TYPE,
  PREVIEW_AAD_PREFIX,
  PREVIEW_META_KEY_KEK,
  PREVIEW_RING_DB_NAME,
  PREVIEW_STORE_ENTRIES,
  PREVIEW_STORE_META,
  PREVIEW_STORE_SEEN_PINS,
  PUSH_BUCKET_TICKLE_BYTES,
  PUSH_FRAME_KIND_ENCRYPTED_HINT,
  PUSH_FRAME_KIND_TICKLE,
  PUSH_FRAME_VERSION_V1,
  PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE,
  bytesToHex,
  createPushEventProcessor,
  extractColdStartNotificationRoute,
  sanitizeLocalRouteRef,
  tryParseTickleFrameFast,
} from "./pushWorker.ts";
import {
  bytesToBase64Url,
  detectIosBrowserNotInstalledPwa,
  extractPushDeviceTarget,
  parseVapidPublicKeyHex,
  reconcileWebPushOnForeground,
  requestNotificationPermissionFromGesture,
  resolveTargetRelayKeyHex,
} from "./webPush.ts";

function makeFakeIndexedDb() {
  const dbs = new Map();

  function getOrCreateDb(name) {
    let stores = dbs.get(name);
    if (!stores) {
      stores = new Map();
      dbs.set(name, stores);
    }
    return stores;
  }

  function makeReq(executor) {
    const req = {
      result: undefined,
      error: null,
      onsuccess: null,
      onerror: null,
      onupgradeneeded: null,
      onblocked: null,
    };
    queueMicrotask(() => {
      try {
        req.result = executor(req);
        req.onsuccess?.({ target: req });
      } catch (err) {
        req.error = err;
        req.onerror?.({ target: req });
      }
    });
    return req;
  }

  function createDbHandle(name, stores) {
    return {
      name,
      objectStoreNames: {
        contains: (storeName) => stores.has(storeName),
      },
      createObjectStore: (storeName) => {
        if (!stores.has(storeName)) {
          stores.set(storeName, new Map());
        }
        return {};
      },
      transaction: (_storeNames, _mode) => {
        const tx = {
          oncomplete: null,
          onabort: null,
          onerror: null,
          error: null,
          objectStore: (storeName) => {
            const map = stores.get(storeName);
            if (!map) throw new Error(`Missing object store ${storeName}`);
            return {
              get: (key) => makeReq(() => map.get(key)),
              put: (val, key) =>
                makeReq(() => {
                  map.set(key, val);
                  return key;
                }),
              delete: (key) =>
                makeReq(() => {
                  map.delete(key);
                  return undefined;
                }),
              clear: () =>
                makeReq(() => {
                  map.clear();
                  return undefined;
                }),
              getAllKeys: () => makeReq(() => Array.from(map.keys())),
              getAll: () => makeReq(() => Array.from(map.values())),
            };
          },
        };
        setTimeout(() => {
          tx.oncomplete?.({ target: tx });
        }, 0);
        return tx;
      },
      close: () => {},
    };
  }

  return {
    dbs,
    factory: {
      open: (name, _version) => {
        const req = {
          result: undefined,
          error: null,
          onsuccess: null,
          onerror: null,
          onupgradeneeded: null,
          onblocked: null,
        };
        queueMicrotask(() => {
          const isNew = !dbs.has(name);
          const stores = getOrCreateDb(name);
          const handle = createDbHandle(name, stores);
          req.result = handle;
          if (isNew) {
            req.onupgradeneeded?.({ target: req });
          }
          req.onsuccess?.({ target: req });
        });
        return req;
      },
    },
  };
}

function makeTickleFrame(mailboxByte = 0x11, pinByte = 0x22) {
  const bytes = new Uint8Array(PUSH_BUCKET_TICKLE_BYTES);
  bytes[0] = PUSH_FRAME_VERSION_V1;
  bytes[1] = PUSH_FRAME_KIND_TICKLE;
  bytes.fill(mailboxByte, 2, 34);
  bytes.fill(pinByte, 34, 66);
  return bytes;
}

test("tryParseTickleFrameFast validates v1 fixed-bucket tickles and rejects malformed frames", () => {
  const valid = makeTickleFrame(0xaa, 0xbb);
  const parsed = tryParseTickleFrameFast(valid);
  assert.deepEqual(parsed, {
    mailboxIdHex: "aa".repeat(32),
    pinIdHex: "bb".repeat(32),
  });

  // Non-zero trailing padding must fail fast-path.
  const dirtyPad = valid.slice();
  dirtyPad[200] = 1;
  assert.equal(tryParseTickleFrameFast(dirtyPad), null);

  // Encrypted hint kind must bypass tickle fast-path.
  const hintFrame = new Uint8Array(512);
  hintFrame[0] = PUSH_FRAME_VERSION_V1;
  hintFrame[1] = PUSH_FRAME_KIND_ENCRYPTED_HINT;
  assert.equal(tryParseTickleFrameFast(hintFrame), null);

  // Unknown version must fail fast-path.
  const v2 = valid.slice();
  v2[0] = 0x02;
  assert.equal(tryParseTickleFrameFast(v2), null);
});

test("sanitizeLocalRouteRef permits safe relative paths and rejects traversal or external URLs", () => {
  const hex = "a".repeat(64);
  assert.equal(sanitizeLocalRouteRef(`/space/${hex}/chat/general`), `/space/${hex}/chat/general`);
  assert.equal(sanitizeLocalRouteRef(`/chat/${hex}`), `/chat/${hex}`);
  assert.equal(sanitizeLocalRouteRef("/chat/general?msg=42&jump=1"), "/chat/general?msg=42&jump=1");
  assert.equal(sanitizeLocalRouteRef("https://evil.example/phish"), "/");
  assert.equal(sanitizeLocalRouteRef("//evil.example/phish"), "/");
  assert.equal(sanitizeLocalRouteRef("/space//chat/general"), "/");
  assert.equal(sanitizeLocalRouteRef("/space/./chat/general"), "/");
  assert.equal(sanitizeLocalRouteRef("/."), "/");
  assert.equal(sanitizeLocalRouteRef("/chat/"), "/");
  assert.equal(sanitizeLocalRouteRef("/chat?"), "/");
  assert.equal(sanitizeLocalRouteRef("/chat?a=1?b=2"), "/");
  assert.equal(sanitizeLocalRouteRef("/space/../etc/passwd"), "/");
  assert.equal(sanitizeLocalRouteRef(`${"java"}script:alert(1)`), "/");
  assert.equal(sanitizeLocalRouteRef("/" + "a".repeat(200)), "/");
  assert.equal(sanitizeLocalRouteRef(null), "/");
});

test("pushWorker handles empty push, Tickle fast-path without WASM, and pin_id dedup", async () => {
  const shown = [];
  const fakeIdb = makeFakeIndexedDb();
  let wasmLoadCount = 0;

  const scope = {
    location: { origin: "https://space.example", href: "https://space.example/sw.js" },
    indexedDB: fakeIdb.factory,
    crypto: webcrypto,
    registration: {
      showNotification: async (title, options) => {
        shown.push({ title, options });
      },
    },
    clients: {
      matchAll: async () => [],
      openWindow: async () => null,
    },
    addEventListener: () => {},
  };

  const processor = createPushEventProcessor(scope, {
    cacheName: "space-host-test",
    pushSwWasmUrl: "/pkg/blind-push-sw.test.wasm",
    loadWasm: async () => {
      wasmLoadCount += 1;
      throw new Error("WASM must not be loaded for Tickle or empty push");
    },
  });

  // 1. Empty payload still satisfies userVisibleOnly.
  await processor.handlePushData(null);
  assert.equal(shown.length, 1);
  assert.equal(shown[0].title, "New message");
  assert.equal(shown[0].options.tag, "push-activity");
  assert.equal(wasmLoadCount, 0);

  // 2. Tickle frame uses fast path without loading WASM.
  const tickle = makeTickleFrame(0x11, 0x22);
  await processor.handlePushData({ bytes: () => tickle });
  assert.equal(shown.length, 2);
  assert.equal(shown[1].options.tag, `push-${"22".repeat(32)}`);
  assert.equal(shown[1].options.silent, false);
  assert.equal(wasmLoadCount, 0);

  // 3. Duplicate pin_id reuses identical tag with silent: true (no double buzz, userVisibleOnly preserved).
  await processor.handlePushData({ arrayBuffer: () => tickle.buffer.slice(0) });
  assert.equal(shown.length, 3);
  assert.equal(shown[2].options.tag, `push-${"22".repeat(32)}`);
  assert.equal(shown[2].options.silent, true);
  assert.equal(shown[2].options.renotify, false);
  assert.equal(wasmLoadCount, 0);
});

test("pushWorker unwraps AES-GCM preview key, decrypts EncryptedHint, zeroizes buffers, and falls back when wiped", async () => {
  const shown = [];
  const fakeIdb = makeFakeIndexedDb();
  const mailboxId = new Uint8Array(32).fill(0x44);
  const mailboxIdHex = bytesToHex(mailboxId);
  const pinId = new Uint8Array(32).fill(0x55);
  const hintId = new Uint8Array(16).fill(0x66);
  const notifyKey = new Uint8Array(32).fill(0x77);
  const envelopeAad = new Uint8Array(32).fill(0x88);

  // Seed isolated spacekernel-push-preview:v1 with a real non-extractable AES-GCM-256 KEK.
  const kek = await webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, [
    "encrypt",
    "decrypt",
  ]);
  const iv = new Uint8Array(12).fill(0x09);
  const keyMaterial = new Uint8Array(64);
  keyMaterial.set(notifyKey, 0);
  keyMaterial.set(envelopeAad, 32);
  const aad = new TextEncoder().encode(`${PREVIEW_AAD_PREFIX}${mailboxIdHex}`);
  const ctBuf = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    kek,
    keyMaterial,
  );

  const dbStores = new Map([
    [PREVIEW_STORE_META, new Map([[PREVIEW_META_KEY_KEK, kek]])],
    [
      PREVIEW_STORE_ENTRIES,
      new Map([[mailboxIdHex, { iv, ciphertext: new Uint8Array(ctBuf) }]]),
    ],
    [PREVIEW_STORE_SEEN_PINS, new Map()],
  ]);
  fakeIdb.dbs.set(PREVIEW_RING_DB_NAME, dbStores);

  let observedKeyRef = null;
  let observedAadRef = null;
  let capturedKeyCopy = null;
  let capturedAadCopy = null;

  const scope = {
    location: { origin: "https://space.example", href: "https://space.example/sw.js" },
    indexedDB: fakeIdb.factory,
    crypto: webcrypto,
    registration: {
      showNotification: async (title, options) => {
        shown.push({ title, options });
      },
    },
    clients: {
      matchAll: async () => [],
      openWindow: async () => null,
    },
    addEventListener: () => {},
  };

  const processor = createPushEventProcessor(scope, {
    cacheName: "space-host-test",
    pushSwWasmUrl: "/pkg/blind-push-sw.test.wasm",
    loadWasm: async () => ({
      unpack_push_frame: () => ({
        kind: "encrypted_hint",
        mailboxId,
        pinId,
      }),
      decrypt_push_hint: (_frame, k, a) => {
        observedKeyRef = k;
        observedAadRef = a;
        capturedKeyCopy = k.slice();
        capturedAadCopy = a.slice();
        return {
          kind: "hint",
          mailboxId,
          pinId,
          hintId,
          hintKind: "group_message",
          spaceTitle: "Design",
          channelTitle: "general",
          senderLabel: "Alice",
          excerpt: "New mockups uploaded",
          routeRef: `/space/${"a".repeat(64)}/chat/general`,
        };
      },
    }),
  });

  const hintBytes = new Uint8Array(512);
  hintBytes[0] = PUSH_FRAME_VERSION_V1;
  hintBytes[1] = PUSH_FRAME_KIND_ENCRYPTED_HINT;

  await processor.handlePushData({ bytes: () => hintBytes });
  assert.equal(shown.length, 1);
  assert.equal(shown[0].title, "Design · #general");
  assert.equal(shown[0].options.body, "Alice: New mockups uploaded");
  assert.equal(shown[0].options.tag, `hint-${"66".repeat(16)}`);
  assert.equal(shown[0].options.data.routeRef, `/space/${"a".repeat(64)}/chat/general`);
  assert.deepEqual(capturedKeyCopy, notifyKey);
  assert.deepEqual(capturedAadCopy, envelopeAad);
  // Key buffers MUST be zeroized in finally.
  assert.deepEqual(observedKeyRef, new Uint8Array(32));
  assert.deepEqual(observedAadRef, new Uint8Array(32));

  // Wipe keyring -> next EncryptedHint must gracefully fall back to generic notification.
  dbStores.get(PREVIEW_STORE_META).delete(PREVIEW_META_KEY_KEK);
  dbStores.get(PREVIEW_STORE_ENTRIES).clear();
  await processor.handlePushData({ bytes: () => hintBytes });
  assert.equal(shown.length, 2);
  assert.equal(shown[1].title, "New message");
  assert.equal(shown[1].options.body, "You have new activity");
  assert.equal(shown[1].options.tag, `push-${"55".repeat(32)}`);
  assert.equal(shown[1].options.data.routeRef, "/");
});

test("pushWorker notificationclick focuses existing client or opens window, and pushsubscriptionchange broadcasts", async () => {
  const messages = [];
  const openedUrls = [];
  let focused = false;
  let closed = false;
  let resubscribed = false;

  const existingClient = {
    url: "https://space.example/",
    focused: false,
    visibilityState: "visible",
    focus: async () => {
      focused = true;
    },
    postMessage: (msg) => messages.push(msg),
  };

  let currentClients = [existingClient];

  const scope = {
    location: { origin: "https://space.example", href: "https://space.example/sw.js" },
    registration: {
      showNotification: async () => {},
      pushManager: {
        subscribe: async () => {
          resubscribed = true;
          return {};
        },
      },
    },
    clients: {
      matchAll: async () => currentClients,
      openWindow: async (url) => {
        openedUrls.push(url);
        return null;
      },
    },
    addEventListener: () => {},
  };

  const processor = createPushEventProcessor(scope, {
    cacheName: "space-host-test",
    pushSwWasmUrl: "/pkg/blind-push-sw.test.wasm",
  });

  await processor.handleNotificationClick({
    close: () => {
      closed = true;
    },
    data: { routeRef: `/chat/${"b".repeat(64)}` },
  });
  assert.equal(closed, true);
  assert.equal(focused, true);
  assert.deepEqual(messages, [
    { type: NOTIFICATION_CLICK_MSG_TYPE, routeRef: `/chat/${"b".repeat(64)}` },
  ]);

  // No open windows -> opens safe same-origin URL.
  currentClients = [];
  await processor.handleNotificationClick({
    data: { routeRef: "https://evil.example/steal" },
  });
  assert.deepEqual(openedUrls, ["https://space.example/"]);

  // pushsubscriptionchange re-subscribes when newSubscription is absent, and skips duplicate subscribe when present.
  currentClients = [existingClient];
  messages.length = 0;
  resubscribed = false;
  await processor.handlePushSubscriptionChange({
    oldSubscription: { options: { applicationServerKey: new Uint8Array(65).fill(4) } },
    newSubscription: { endpoint: "https://push.example/already-rotated" },
  });
  assert.equal(resubscribed, false);
  assert.deepEqual(messages, [{ type: PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE }]);

  messages.length = 0;
  await processor.handlePushSubscriptionChange({
    oldSubscription: { options: { applicationServerKey: new Uint8Array(65).fill(4) } },
  });
  assert.equal(resubscribed, true);
  assert.deepEqual(messages, [{ type: PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE }]);
});

test("requestNotificationPermissionFromGesture does not coerce thrown NotAllowedError into denied", async () => {
  const origWindow = globalThis.window;
  const origNav = Object.getOwnPropertyDescriptor(globalThis, "navigator");
  const origNotif = globalThis.Notification;
  try {
    const mockNotification = {
      permission: "default",
      requestPermission: async () => {
        throw new Error("NotAllowedError: user gesture required");
      },
    };
    globalThis.window = {
      PushManager: function PushManager() {},
      Notification: mockNotification,
    };
    Object.defineProperty(globalThis, "navigator", {
      configurable: true,
      value: { serviceWorker: {} },
    });
    globalThis.Notification = mockNotification;
    const perm = await requestNotificationPermissionFromGesture();
    assert.equal(perm, "default");
  } finally {
    globalThis.window = origWindow;
    if (origNav) {
      Object.defineProperty(globalThis, "navigator", origNav);
    }
    globalThis.Notification = origNotif;
  }
});

test("webPush environment detection, VAPID parsing, and subscription extraction work accurately", () => {
  // iPhone Safari browser (not installed)
  assert.equal(
    detectIosBrowserNotInstalledPwa({
      userAgent:
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
      platform: "iPhone",
      maxTouchPoints: 5,
      standaloneNavigator: false,
      standaloneDisplayMode: false,
    }),
    true,
  );

  // iPhone installed standalone PWA
  assert.equal(
    detectIosBrowserNotInstalledPwa({
      userAgent:
        "Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148 Safari/604.1",
      platform: "iPhone",
      maxTouchPoints: 5,
      standaloneNavigator: true,
      standaloneDisplayMode: true,
    }),
    false,
  );

  // iPadOS desktop-UA Safari (not installed)
  assert.equal(
    detectIosBrowserNotInstalledPwa({
      userAgent:
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
      platform: "MacIntel",
      maxTouchPoints: 5,
      standaloneNavigator: false,
      standaloneDisplayMode: false,
    }),
    true,
  );

  // Desktop Chrome
  assert.equal(
    detectIosBrowserNotInstalledPwa({
      userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/125.0.0.0",
      platform: "Linux x86_64",
      maxTouchPoints: 0,
    }),
    false,
  );

  const validKeyHex = `04${"1a".repeat(64)}`;
  const parsedKey = parseVapidPublicKeyHex(validKeyHex);
  assert.equal(parsedKey.byteLength, 65);
  assert.equal(parsedKey[0], 0x04);
  assert.throws(() => parseVapidPublicKeyHex("02" + "1a".repeat(64)));
  assert.throws(() => parseVapidPublicKeyHex("zz"));

  const p256dh = new Uint8Array(65);
  p256dh[0] = 0x04;
  p256dh.fill(0x33, 1);
  const auth = new Uint8Array(16).fill(0x99);
  const extracted = extractPushDeviceTarget({
    endpoint: "https://fcm.googleapis.com/fcm/send/sample",
    getKey: (name) => (name === "p256dh" ? p256dh.buffer : name === "auth" ? auth.buffer : null),
  });
  assert.deepEqual(extracted, {
    endpoint: "https://fcm.googleapis.com/fcm/send/sample",
    p256dh: bytesToBase64Url(p256dh),
    auth: bytesToBase64Url(auth),
    useVapid: true,
  });

  assert.equal(
    resolveTargetRelayKeyHex({
      enabled: true,
      previewEnabled: false,
      activeAgentEndpointHex: null,
      activeAgentLabel: null,
      activeAgentVapidPublicKeyHex: null,
      isCustomAgent: false,
      customAgentHasToken: false,
      hasDeviceSubscription: false,
      registrationState: "idle",
      acceptedMailboxCount: 0,
      truncatedCount: 0,
      leaseExpiresAtWallMs: null,
      lastError: null,
      directoryAgentsCount: 1,
      directoryAgents: [
        {
          endpointHex: "aa".repeat(32),
          addrs: [],
          vapidPublicKeyHex: validKeyHex,
          label: "Public",
        },
      ],
      mutedDomainIds: [],
      includePersonalOnThirdParty: false,
    }),
    validKeyHex,
  );
});

test("extractColdStartNotificationRoute preserves route query params, keeps host params, and skips static entry paths", () => {
  assert.equal(extractColdStartNotificationRoute("/", "", ""), null);
  assert.equal(extractColdStartNotificationRoute("/index.html", "?profile=work", ""), null);
  assert.equal(extractColdStartNotificationRoute("/assets/app.js", "", ""), null);
  assert.equal(extractColdStartNotificationRoute("/pkg/host_wasm.wasm", "", ""), null);
  assert.equal(extractColdStartNotificationRoute("/sys-apps/chat/index.html", "", ""), null);
  assert.equal(extractColdStartNotificationRoute("/icons/icon-192.png", "", ""), null);

  assert.deepEqual(
    extractColdStartNotificationRoute("/chat", "?msg=42&profile=work&safe_mode=1", "#top"),
    {
      routeRef: "/chat?msg=42",
      normalizedUrl: "/?profile=work&safe_mode=1#top",
    },
  );
  const spaceHex = "a".repeat(64);
  assert.deepEqual(
    extractColdStartNotificationRoute(`/space/${spaceHex}/chat`, "?msg=99&jump=1", ""),
    {
      routeRef: `/space/${spaceHex}/chat?msg=99&jump=1`,
      normalizedUrl: "/",
    },
  );
  assert.equal(
    extractColdStartNotificationRoute("/chat", "?bad=https://evil.example/x", ""),
    null,
  );
});

test("reconcileWebPushOnForeground honors isStillCurrent guard before mutating PushManager or node state", async () => {
  let invokeCount = 0;
  const fakeBridge = {
    kind: "web",
    invoke: async () => {
      invokeCount += 1;
      throw new Error("should not invoke when stale");
    },
  };
  const status = {
    enabled: false,
    previewEnabled: false,
    activeAgentEndpointHex: null,
    activeAgentLabel: null,
    activeAgentVapidPublicKeyHex: null,
    isCustomAgent: false,
    customAgentHasToken: false,
    hasDeviceSubscription: true,
    registrationState: "registered",
    acceptedMailboxCount: 0,
    truncatedCount: 0,
    leaseExpiresAtWallMs: null,
    lastError: null,
    directoryAgentsCount: 0,
    directoryAgents: [],
    mutedDomainIds: [],
    includePersonalOnThirdParty: false,
  };
  const out = await reconcileWebPushOnForeground(fakeBridge, 1, status, {
    isStillCurrent: () => false,
  });
  assert.equal(out, status);
  assert.equal(invokeCount, 0);
});
