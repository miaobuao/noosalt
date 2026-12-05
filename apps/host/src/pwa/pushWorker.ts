export const PREVIEW_RING_DB_NAME = "spacekernel-push-preview:v1";
export const PREVIEW_RING_DB_VERSION = 1;
export const PREVIEW_STORE_META = "meta";
export const PREVIEW_STORE_ENTRIES = "entries";
export const PREVIEW_STORE_SEEN_PINS = "seen_pins";
export const PREVIEW_META_KEY_KEK = "kek_v1";
export const PREVIEW_AAD_PREFIX = "spacekernel-push-preview:v1:";

export const PUSH_FRAME_VERSION_V1 = 0x01;
export const PUSH_FRAME_KIND_TICKLE = 0x00;
export const PUSH_FRAME_KIND_ENCRYPTED_HINT = 0x01;
export const PUSH_BUCKET_TICKLE_BYTES = 256;
export const PUSH_TICKLE_HEADER_BYTES = 66;
export const MAX_SEEN_PINS = 512;

export const NOTIFICATION_CLICK_MSG_TYPE = "SPACEKERNEL_NOTIFICATION_CLICK";
export const PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE = "SPACEKERNEL_PUSH_SUBSCRIPTION_CHANGED";

const SAFE_ROUTE_REF_REGEX = /^\/[A-Za-z0-9/._?=&-]+$/;
const MAX_ROUTE_REF_LENGTH = 128;

export interface PushSwWasmUnpackedFrame {
  kind: "tickle" | "encrypted_hint";
  mailboxId: Uint8Array;
  pinId: Uint8Array;
  nonce?: Uint8Array;
  ciphertext?: Uint8Array;
}

export interface PushSwWasmDecryptResult {
  kind: "tickle" | "hint";
  mailboxId: Uint8Array;
  pinId: Uint8Array;
  hintId?: Uint8Array;
  domain?: Uint8Array;
  hintKind?: string;
  spaceTitle?: string;
  channelTitle?: string | null;
  senderLabel?: string;
  excerpt?: string;
  routeRef?: string | null;
}

export interface PushSwWasmApi {
  unpack_push_frame(frameBytes: Uint8Array): PushSwWasmUnpackedFrame;
  decrypt_push_hint(
    frameBytes: Uint8Array,
    notifyAeadKey: Uint8Array,
    envelopeAad: Uint8Array,
  ): PushSwWasmDecryptResult;
}

export interface PushWorkerConfig {
  cacheName: string;
  pushSwWasmUrl: string;
  loadWasm?: () => Promise<PushSwWasmApi>;
  fallbackTitle?: string;
  fallbackBody?: string;
  iconUrl?: string;
  badgeUrl?: string;
}

export interface PushWorkerNotificationPayload {
  title: string;
  body: string;
  tag: string;
  silent: boolean;
  renotify: boolean;
  icon: string;
  badge: string;
  data: { routeRef: string };
}

interface WrappedPreviewEntryRecord {
  iv: Uint8Array;
  ciphertext: Uint8Array;
}

interface SeenPinRecord {
  seenAt: number;
}

interface SwClientLike {
  url?: string;
  focused?: boolean;
  visibilityState?: string;
  focus?: () => Promise<unknown>;
  postMessage: (message: unknown) => void;
}

interface SwRegistrationLike {
  showNotification: (
    title: string,
    options?: Record<string, unknown>,
  ) => Promise<void>;
  pushManager?: {
    subscribe: (options: {
      userVisibleOnly: boolean;
      applicationServerKey: BufferSource;
    }) => Promise<unknown>;
  };
}

export interface SwGlobalLike {
  location: { origin: string; href: string };
  registration: SwRegistrationLike;
  clients: {
    matchAll: (options?: {
      type?: string;
      includeUncontrolled?: boolean;
    }) => Promise<SwClientLike[]>;
    openWindow?: (url: string) => Promise<unknown>;
  };
  caches?: CacheStorage;
  indexedDB?: IDBFactory;
  crypto?: Crypto;
  fetch?: typeof fetch;
  addEventListener: (type: string, listener: (event: unknown) => void) => void;
}

const HEX_TABLE: string[] = Array.from({ length: 256 }, (_, idx) =>
  idx.toString(16).padStart(2, "0"),
);

export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    out += HEX_TABLE[bytes[i]!]!;
  }
  return out;
}

export function sanitizeLocalRouteRef(raw: unknown): string {
  if (typeof raw !== "string") return "/";
  const trimmed = raw.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > MAX_ROUTE_REF_LENGTH ||
    !trimmed.startsWith("/") ||
    trimmed.includes("//") ||
    trimmed.includes("..") ||
    trimmed.includes("\\") ||
    trimmed.includes(":") ||
    !SAFE_ROUTE_REF_REGEX.test(trimmed)
  ) {
    return "/";
  }
  const firstQ = trimmed.indexOf("?");
  if (firstQ !== -1) {
    if (trimmed.indexOf("?", firstQ + 1) !== -1 || firstQ === trimmed.length - 1) {
      return "/";
    }
  }
  const pathPart = firstQ === -1 ? trimmed : trimmed.slice(0, firstQ);
  if (pathPart === "/") {
    return "/";
  }
  const segments = pathPart.slice(1).split("/");
  if (segments.length === 0) {
    return "/";
  }
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      return "/";
    }
  }
  return trimmed;
}

const HOST_OWNED_QUERY_KEYS = new Set(["profile", "safe_mode", "session_rescue"]);
const STATIC_HOST_ENTRY_PATHS = new Set([
  "",
  "/",
  "/index.html",
  "/manifest.webmanifest",
  "/sw.js",
  "/favicon.svg",
  "/favicon.ico",
]);
const STATIC_HOST_PATH_PREFIXES = ["/pkg/", "/sys-apps/", "/assets/", "/icons/"];

/**
 * Extracts a safe cold-start notification `routeRef` from `window.location` (such as after
 * Service Worker `clients.openWindow(routeRef)`), skipping static host entry paths and
 * preserving host-owned query parameters (`profile`, `safe_mode`, `session_rescue`) + hash
 * in the normalized browser URL.
 */
export function extractColdStartNotificationRoute(
  pathname: string,
  search = "",
  hash = "",
): { routeRef: string; normalizedUrl: string } | null {
  const path = (pathname || "").trim();
  if (
    STATIC_HOST_ENTRY_PATHS.has(path) ||
    STATIC_HOST_PATH_PREFIXES.some((prefix) => path.startsWith(prefix))
  ) {
    return null;
  }
  const hostParams = new URLSearchParams();
  const routeParams = new URLSearchParams();
  if (search) {
    const parsed = new URLSearchParams(search.startsWith("?") ? search.slice(1) : search);
    for (const [key, value] of parsed.entries()) {
      if (HOST_OWNED_QUERY_KEYS.has(key)) {
        hostParams.append(key, value);
      } else {
        routeParams.append(key, value);
      }
    }
  }
  const routeSearch = routeParams.toString();
  const candidate = routeSearch ? `${path}?${routeSearch}` : path;
  const routeRef = sanitizeLocalRouteRef(candidate);
  if (routeRef === "/") {
    return null;
  }
  const hostSearch = hostParams.toString();
  const normalizedUrl = `/${hostSearch ? `?${hostSearch}` : ""}${hash || ""}`;
  return { routeRef, normalizedUrl };
}

/**
 * Fast-path parser for canonical v1 fixed-bucket tickle frames (256 bytes, zero-padded).
 * Avoids instantiating the WASM decryptor for simple wake tickles.
 */
export function tryParseTickleFrameFast(
  bytes: Uint8Array,
): { mailboxIdHex: string; pinIdHex: string } | null {
  if (
    bytes.byteLength !== PUSH_BUCKET_TICKLE_BYTES ||
    bytes[0] !== PUSH_FRAME_VERSION_V1 ||
    bytes[1] !== PUSH_FRAME_KIND_TICKLE
  ) {
    return null;
  }
  for (let i = PUSH_TICKLE_HEADER_BYTES; i < bytes.byteLength; i++) {
    if (bytes[i] !== 0) {
      return null;
    }
  }
  return {
    mailboxIdHex: bytesToHex(bytes.subarray(2, 34)),
    pinIdHex: bytesToHex(bytes.subarray(34, 66)),
  };
}

export function formatDecryptedHintNotification(
  hint: PushSwWasmDecryptResult,
  opts: {
    pinIdHex: string;
    alreadySeen: boolean;
    iconUrl: string;
    badgeUrl: string;
    fallbackTitle: string;
    fallbackBody: string;
  },
): PushWorkerNotificationPayload {
  const spaceTitle = typeof hint.spaceTitle === "string" ? hint.spaceTitle.trim() : "";
  const channelTitle = typeof hint.channelTitle === "string" ? hint.channelTitle.trim() : "";
  const senderLabel = typeof hint.senderLabel === "string" ? hint.senderLabel.trim() : "";
  const excerpt = typeof hint.excerpt === "string" ? hint.excerpt.trim() : "";
  const hintKind = typeof hint.hintKind === "string" ? hint.hintKind : "";

  let title = opts.fallbackTitle;
  let body = excerpt || opts.fallbackBody;

  if (hintKind === "direct_message") {
    title = senderLabel || spaceTitle || opts.fallbackTitle;
  } else if (hintKind === "invite_or_control") {
    title = spaceTitle || senderLabel || opts.fallbackTitle;
    if (senderLabel && excerpt && senderLabel !== title) {
      body = `${senderLabel}: ${excerpt}`;
    }
  } else {
    if (spaceTitle && channelTitle && channelTitle !== spaceTitle) {
      title = `${spaceTitle} · #${channelTitle}`;
    } else {
      title = spaceTitle || senderLabel || opts.fallbackTitle;
    }
    if (senderLabel && excerpt && senderLabel !== title) {
      body = `${senderLabel}: ${excerpt}`;
    } else if (senderLabel && !excerpt) {
      body = senderLabel;
    }
  }

  const hintIdHex =
    hint.hintId instanceof Uint8Array && hint.hintId.byteLength > 0
      ? bytesToHex(hint.hintId)
      : "";
  const tag = hintIdHex ? `hint-${hintIdHex}` : `push-${opts.pinIdHex}`;
  const routeRef = sanitizeLocalRouteRef(hint.routeRef);

  return {
    title,
    body,
    tag,
    silent: opts.alreadySeen,
    renotify: false,
    icon: opts.iconUrl,
    badge: opts.badgeUrl,
    data: { routeRef },
  };
}

function openPreviewRingDb(idbFactory: IDBFactory): Promise<IDBDatabase> {
  return new Promise<IDBDatabase>((resolve, reject) => {
    const req = idbFactory.open(PREVIEW_RING_DB_NAME, PREVIEW_RING_DB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      for (const name of [PREVIEW_STORE_META, PREVIEW_STORE_ENTRIES, PREVIEW_STORE_SEEN_PINS]) {
        if (!db.objectStoreNames.contains(name)) {
          db.createObjectStore(name);
        }
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("preview ring IndexedDB open failed"));
    req.onblocked = () => reject(new Error("preview ring IndexedDB open blocked"));
  });
}

function idbRequestPromise<T>(req: IDBRequest<T>): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error ?? new Error("IndexedDB request failed"));
  });
}

function waitTxComplete(tx: IDBTransaction): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    tx.oncomplete = () => resolve();
    tx.onabort = () => reject(tx.error ?? new Error("IndexedDB transaction aborted"));
    tx.onerror = () => reject(tx.error ?? new Error("IndexedDB transaction failed"));
  });
}

async function checkAndRecordSeenPin(
  idbFactory: IDBFactory | undefined,
  pinIdHex: string,
): Promise<boolean> {
  if (!idbFactory || !pinIdHex) return false;
  let db: IDBDatabase | null = null;
  try {
    db = await openPreviewRingDb(idbFactory);
    if (!db.objectStoreNames.contains(PREVIEW_STORE_SEEN_PINS)) {
      return false;
    }
    const tx = db.transaction([PREVIEW_STORE_SEEN_PINS], "readwrite");
    const store = tx.objectStore(PREVIEW_STORE_SEEN_PINS);
    const existing = await idbRequestPromise(store.get(pinIdHex));
    const alreadySeen = existing !== undefined && existing !== null;
    const now = Date.now();
    store.put({ seenAt: now } satisfies SeenPinRecord, pinIdHex);

    if (!alreadySeen) {
      const keys = (await idbRequestPromise(store.getAllKeys())) as IDBValidKey[];
      if (keys.length > MAX_SEEN_PINS) {
        const vals = (await idbRequestPromise(store.getAll())) as Array<
          SeenPinRecord | undefined
        >;
        const pairs = keys.map((key, idx) => ({
          key,
          seenAt: typeof vals[idx]?.seenAt === "number" ? vals[idx]!.seenAt : 0,
        }));
        pairs.sort((a, b) => a.seenAt - b.seenAt);
        const excess = pairs.length - MAX_SEEN_PINS;
        for (let i = 0; i < excess; i++) {
          store.delete(pairs[i]!.key);
        }
      }
    }
    await waitTxComplete(tx);
    return alreadySeen;
  } catch {
    return false;
  } finally {
    db?.close();
  }
}

async function readWrappedPreviewEntry(
  idbFactory: IDBFactory | undefined,
  mailboxIdHex: string,
): Promise<{ kek: CryptoKey; entry: WrappedPreviewEntryRecord } | null> {
  if (!idbFactory) return null;
  let db: IDBDatabase | null = null;
  try {
    db = await openPreviewRingDb(idbFactory);
    if (
      !db.objectStoreNames.contains(PREVIEW_STORE_META) ||
      !db.objectStoreNames.contains(PREVIEW_STORE_ENTRIES)
    ) {
      return null;
    }
    const tx = db.transaction([PREVIEW_STORE_META, PREVIEW_STORE_ENTRIES], "readonly");
    const metaStore = tx.objectStore(PREVIEW_STORE_META);
    const entriesStore = tx.objectStore(PREVIEW_STORE_ENTRIES);
    const [rawKek, rawEntry] = await Promise.all([
      idbRequestPromise(metaStore.get(PREVIEW_META_KEY_KEK)),
      idbRequestPromise(entriesStore.get(mailboxIdHex)),
    ]);
    await waitTxComplete(tx);

    if (!rawKek || typeof rawKek !== "object") return null;
    const kek = rawKek as CryptoKey;
    if (kek.extractable !== false || kek.type !== "secret") return null;

    if (!rawEntry || typeof rawEntry !== "object") return null;
    const rec = rawEntry as { iv?: unknown; ciphertext?: unknown };
    const iv =
      rec.iv instanceof Uint8Array
        ? rec.iv
        : rec.iv instanceof ArrayBuffer
          ? new Uint8Array(rec.iv)
          : null;
    const ciphertext =
      rec.ciphertext instanceof Uint8Array
        ? rec.ciphertext
        : rec.ciphertext instanceof ArrayBuffer
          ? new Uint8Array(rec.ciphertext)
          : null;
    if (!iv || iv.byteLength !== 12 || !ciphertext || ciphertext.byteLength < 16) {
      return null;
    }
    return { kek, entry: { iv, ciphertext } };
  } catch {
    return null;
  } finally {
    db?.close();
  }
}

async function unwrapPreviewKeyMaterial(
  subtle: SubtleCrypto,
  kek: CryptoKey,
  mailboxIdHex: string,
  entry: WrappedPreviewEntryRecord,
): Promise<{ notifyKey: Uint8Array; envelopeAad: Uint8Array; backing: Uint8Array } | null> {
  const aad = new TextEncoder().encode(`${PREVIEW_AAD_PREFIX}${mailboxIdHex}`);
  const ivCopy = new Uint8Array(entry.iv.byteLength);
  ivCopy.set(entry.iv);
  const ctCopy = new Uint8Array(entry.ciphertext.byteLength);
  ctCopy.set(entry.ciphertext);

  const plainBuf = await subtle.decrypt(
    { name: "AES-GCM", iv: ivCopy, additionalData: aad },
    kek,
    ctCopy,
  );
  const backing = new Uint8Array(plainBuf);
  if (backing.byteLength !== 64) {
    backing.fill(0);
    return null;
  }
  const notifyKey = backing.slice(0, 32);
  const envelopeAad = backing.slice(32, 64);
  return { notifyKey, envelopeAad, backing };
}

function readPushEventBytes(pushData: unknown): Uint8Array | null {
  if (!pushData || typeof pushData !== "object") return null;
  const data = pushData as {
    bytes?: () => Uint8Array;
    arrayBuffer?: () => ArrayBuffer;
  };
  try {
    if (typeof data.bytes === "function") {
      const out = data.bytes();
      if (out instanceof Uint8Array) return out;
    }
  } catch {
    // Fall back to arrayBuffer().
  }
  try {
    if (typeof data.arrayBuffer === "function") {
      const buf = data.arrayBuffer();
      if (buf instanceof ArrayBuffer) return new Uint8Array(buf);
    }
  } catch {
    // Malformed payload.
  }
  return null;
}

function createLazyWasmLoader(
  scope: SwGlobalLike,
  config: PushWorkerConfig,
): () => Promise<PushSwWasmApi> {
  if (config.loadWasm) {
    return config.loadWasm;
  }
  let cachedPromise: Promise<PushSwWasmApi> | null = null;
  return () => {
    if (cachedPromise) return cachedPromise;
    cachedPromise = (async () => {
      const globalRec = scope as unknown as Record<string, unknown>;
      const glue = globalRec.__spacekernelPushSwWasm as
        | (PushSwWasmApi & ((input: { module_or_path: unknown }) => Promise<unknown>))
        | undefined;
      if (typeof glue !== "function") {
        throw new Error("Push decryptor glue missing from Service Worker bundle");
      }
      const resolvedWasmUrl = new URL(config.pushSwWasmUrl, scope.location.origin).href;
      let moduleSource: unknown = resolvedWasmUrl;
      if (scope.caches) {
        try {
          const cache = await scope.caches.open(config.cacheName);
          const cached =
            (await cache.match(resolvedWasmUrl)) ?? (await cache.match(config.pushSwWasmUrl));
          if (cached) {
            moduleSource = await cached.arrayBuffer();
          }
        } catch {
          // Fall back to URL fetch below.
        }
      }
      if (typeof moduleSource === "string" && typeof scope.fetch === "function") {
        const res = await scope.fetch(moduleSource);
        if (!res.ok) {
          throw new Error(`Failed to fetch push decryptor WASM (${res.status})`);
        }
        moduleSource = await res.arrayBuffer();
      }
      await glue({ module_or_path: moduleSource });
      if (
        typeof glue.unpack_push_frame !== "function" ||
        typeof glue.decrypt_push_hint !== "function"
      ) {
        throw new Error("Push decryptor WASM exports missing");
      }
      return glue;
    })().catch((err) => {
      cachedPromise = null;
      throw err;
    });
    return cachedPromise;
  };
}

export function createPushEventProcessor(scope: SwGlobalLike, config: PushWorkerConfig) {
  const fallbackTitle = config.fallbackTitle ?? "New message";
  const fallbackBody = config.fallbackBody ?? "You have new activity";
  const iconUrl = config.iconUrl ?? "/icons/icon-192.png";
  const badgeUrl = config.badgeUrl ?? "/icons/icon-192.png";
  const loadWasm = createLazyWasmLoader(scope, config);

  async function buildNotificationForPayload(
    frameBytes: Uint8Array | null,
  ): Promise<PushWorkerNotificationPayload> {
    const makeGeneric = (pinIdHex: string, alreadySeen: boolean): PushWorkerNotificationPayload => ({
      title: fallbackTitle,
      body: fallbackBody,
      tag: pinIdHex ? `push-${pinIdHex}` : "push-activity",
      silent: alreadySeen,
      renotify: false,
      icon: iconUrl,
      badge: badgeUrl,
      data: { routeRef: "/" },
    });

    if (!frameBytes || frameBytes.byteLength === 0) {
      return makeGeneric("", false);
    }

    // Fast path for Tickle frames: never block on WASM loading.
    const fastTickle = tryParseTickleFrameFast(frameBytes);
    if (fastTickle) {
      const alreadySeen = await checkAndRecordSeenPin(scope.indexedDB, fastTickle.pinIdHex);
      return makeGeneric(fastTickle.pinIdHex, alreadySeen);
    }

    let pinIdHex = "";
    let alreadySeen = false;
    try {
      const wasm = await loadWasm();
      const unpacked = wasm.unpack_push_frame(frameBytes);
      pinIdHex =
        unpacked.pinId instanceof Uint8Array && unpacked.pinId.byteLength === 32
          ? bytesToHex(unpacked.pinId)
          : "";
      if (pinIdHex) {
        alreadySeen = await checkAndRecordSeenPin(scope.indexedDB, pinIdHex);
      }
      if (unpacked.kind !== "encrypted_hint") {
        return makeGeneric(pinIdHex, alreadySeen);
      }

      const mailboxIdHex =
        unpacked.mailboxId instanceof Uint8Array && unpacked.mailboxId.byteLength === 32
          ? bytesToHex(unpacked.mailboxId)
          : "";
      const subtle = scope.crypto?.subtle;
      if (!mailboxIdHex || !subtle) {
        return makeGeneric(pinIdHex, alreadySeen);
      }

      const stored = await readWrappedPreviewEntry(scope.indexedDB, mailboxIdHex);
      if (!stored) {
        return makeGeneric(pinIdHex, alreadySeen);
      }

      const unwrapped = await unwrapPreviewKeyMaterial(
        subtle,
        stored.kek,
        mailboxIdHex,
        stored.entry,
      );
      if (!unwrapped) {
        return makeGeneric(pinIdHex, alreadySeen);
      }

      try {
        const decrypted = wasm.decrypt_push_hint(
          frameBytes,
          unwrapped.notifyKey,
          unwrapped.envelopeAad,
        );
        if (decrypted.kind === "hint") {
          return formatDecryptedHintNotification(decrypted, {
            pinIdHex: pinIdHex || "activity",
            alreadySeen,
            iconUrl,
            badgeUrl,
            fallbackTitle,
            fallbackBody,
          });
        }
        return makeGeneric(pinIdHex, alreadySeen);
      } finally {
        unwrapped.notifyKey.fill(0);
        unwrapped.envelopeAad.fill(0);
        unwrapped.backing.fill(0);
      }
    } catch {
      return makeGeneric(pinIdHex, alreadySeen);
    }
  }

  async function handlePushData(pushData: unknown): Promise<PushWorkerNotificationPayload> {
    let payload: PushWorkerNotificationPayload;
    try {
      const bytes = readPushEventBytes(pushData);
      payload = await buildNotificationForPayload(bytes);
    } catch {
      payload = {
        title: fallbackTitle,
        body: fallbackBody,
        tag: "push-activity",
        silent: false,
        renotify: false,
        icon: iconUrl,
        badge: badgeUrl,
        data: { routeRef: "/" },
      };
    }

    // Strict userVisibleOnly invariant: ALWAYS show a visible notification for every push event.
    await scope.registration.showNotification(payload.title, {
      body: payload.body,
      tag: payload.tag,
      silent: payload.silent,
      renotify: payload.renotify,
      icon: payload.icon,
      badge: payload.badge,
      data: payload.data,
    });
    return payload;
  }

  async function handleNotificationClick(notification: {
    close?: () => void;
    data?: unknown;
  }): Promise<void> {
    try {
      notification.close?.();
    } catch {
      // Ignore close errors.
    }
    const rawRoute =
      notification.data && typeof notification.data === "object"
        ? (notification.data as { routeRef?: unknown }).routeRef
        : "/";
    const routeRef = sanitizeLocalRouteRef(rawRoute);

    const clientsList = await scope.clients.matchAll({
      type: "window",
      includeUncontrolled: true,
    });
    const sameOrigin = clientsList.filter((client) => {
      if (typeof client.url !== "string" || !client.url) return false;
      try {
        return new URL(client.url).origin === scope.location.origin;
      } catch {
        return false;
      }
    });
    const targetClient =
      sameOrigin.find((c) => c.focused) ??
      sameOrigin.find((c) => c.visibilityState === "visible") ??
      sameOrigin[0];

    if (targetClient) {
      if (typeof targetClient.focus === "function") {
        try {
          await targetClient.focus();
        } catch {
          // Focus may be restricted on some mobile platforms.
        }
      }
      targetClient.postMessage({
        type: NOTIFICATION_CLICK_MSG_TYPE,
        routeRef,
      });
      return;
    }

    if (typeof scope.clients.openWindow === "function") {
      const targetUrl = new URL(routeRef, scope.location.origin).href;
      await scope.clients.openWindow(targetUrl);
    }
  }

  async function handlePushSubscriptionChange(eventObj: {
    oldSubscription?: { options?: { applicationServerKey?: BufferSource | null } } | null;
    newSubscription?: unknown;
  }): Promise<void> {
    const appServerKey = eventObj?.oldSubscription?.options?.applicationServerKey;
    if (!eventObj?.newSubscription && appServerKey && scope.registration.pushManager?.subscribe) {
      try {
        await scope.registration.pushManager.subscribe({
          userVisibleOnly: true,
          applicationServerKey: appServerKey,
        });
      } catch {
        // Host foreground reconciliation will re-subscribe on next wake.
      }
    }

    try {
      const clientsList = await scope.clients.matchAll({
        type: "window",
        includeUncontrolled: true,
      });
      for (const client of clientsList) {
        if (typeof client.url === "string" && client.url) {
          try {
            if (new URL(client.url).origin !== scope.location.origin) continue;
          } catch {
            continue;
          }
        }
        client.postMessage({ type: PUSH_SUBSCRIPTION_CHANGED_MSG_TYPE });
      }
    } catch {
      // Ignore client broadcast errors on background wake.
    }
  }

  return {
    handlePushData,
    handleNotificationClick,
    handlePushSubscriptionChange,
  };
}

export function installPushWorkerListeners(
  scope: SwGlobalLike,
  config: PushWorkerConfig,
): void {
  const processor = createPushEventProcessor(scope, config);

  scope.addEventListener("push", (rawEvent) => {
    const event = rawEvent as { data?: unknown; waitUntil?: (p: Promise<unknown>) => void };
    const work = processor.handlePushData(event?.data);
    if (typeof event?.waitUntil === "function") {
      event.waitUntil(work);
    }
  });

  scope.addEventListener("notificationclick", (rawEvent) => {
    const event = rawEvent as {
      notification?: { close?: () => void; data?: unknown };
      waitUntil?: (p: Promise<unknown>) => void;
    };
    const work = processor.handleNotificationClick(event?.notification ?? {});
    if (typeof event?.waitUntil === "function") {
      event.waitUntil(work);
    }
  });

  scope.addEventListener("pushsubscriptionchange", (rawEvent) => {
    const event = rawEvent as {
      oldSubscription?: { options?: { applicationServerKey?: BufferSource | null } } | null;
      newSubscription?: unknown;
      waitUntil?: (p: Promise<unknown>) => void;
    };
    const work = processor.handlePushSubscriptionChange(event ?? {});
    if (typeof event?.waitUntil === "function") {
      event.waitUntil(work);
    }
  });
}
