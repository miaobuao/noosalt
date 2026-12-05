import type {
  HostBridge,
  PushClientStatusInfo,
  PushDeviceTargetInput,
} from "../transport/types.ts";

export type NotificationPermissionState = "granted" | "denied" | "default" | "unsupported";

export interface WebPushEnvSnapshot {
  supported: boolean;
  iosBrowserNotInstalledPwa: boolean;
  permission: NotificationPermissionState;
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

export function hexToBytes(rawHex: string): Uint8Array {
  const clean = rawHex.trim().toLowerCase();
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-f]+$/.test(clean)) {
    throw new Error("Invalid hexadecimal byte string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.byteLength; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function parseVapidPublicKeyHex(vapidPublicKeyHex: string): Uint8Array<ArrayBuffer> {
  const bytes = hexToBytes(vapidPublicKeyHex);
  if (bytes.byteLength !== 65 || bytes[0] !== 0x04) {
    throw new Error("Notification relay signing key must be 65 uncompressed bytes");
  }
  const exact = new Uint8Array(new ArrayBuffer(65));
  exact.set(bytes);
  return exact;
}

export function isWebPushSupported(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof navigator !== "undefined" &&
    "serviceWorker" in navigator &&
    "PushManager" in window &&
    "Notification" in window
  );
}

export function detectIosBrowserNotInstalledPwa(env: {
  userAgent: string;
  platform?: string;
  maxTouchPoints?: number;
  standaloneNavigator?: boolean;
  standaloneDisplayMode?: boolean;
}): boolean {
  const ua = env.userAgent || "";
  const isClassicIos = /iPhone|iPad|iPod/i.test(ua);
  const isIpadOsDesktopUa =
    (env.platform === "MacIntel" || /Macintosh/i.test(ua)) &&
    typeof env.maxTouchPoints === "number" &&
    env.maxTouchPoints > 1;
  if (!isClassicIos && !isIpadOsDesktopUa) {
    return false;
  }
  const isStandalone = Boolean(env.standaloneNavigator || env.standaloneDisplayMode);
  return !isStandalone;
}

export function isIosBrowserNotInstalledPwa(): boolean {
  if (typeof window === "undefined" || typeof navigator === "undefined") {
    return false;
  }
  const nav = navigator as Navigator & { standalone?: boolean };
  let standaloneDisplayMode = false;
  try {
    standaloneDisplayMode = Boolean(
      window.matchMedia?.("(display-mode: standalone)").matches,
    );
  } catch {
    standaloneDisplayMode = false;
  }
  return detectIosBrowserNotInstalledPwa({
    userAgent: navigator.userAgent ?? "",
    platform: navigator.platform ?? "",
    maxTouchPoints: navigator.maxTouchPoints ?? 0,
    standaloneNavigator: nav.standalone === true,
    standaloneDisplayMode,
  });
}

export function getNotificationPermissionState(): NotificationPermissionState {
  if (typeof window === "undefined" || !("Notification" in window)) {
    return "unsupported";
  }
  const perm = Notification.permission;
  if (perm === "granted" || perm === "denied" || perm === "default") {
    return perm;
  }
  return "unsupported";
}

export function getWebPushEnvSnapshot(): WebPushEnvSnapshot {
  return {
    supported: isWebPushSupported(),
    iosBrowserNotInstalledPwa: isIosBrowserNotInstalledPwa(),
    permission: getNotificationPermissionState(),
  };
}

export function getSubscriptionApplicationServerKeyHex(
  subscription: Pick<PushSubscription, "options">,
): string | null {
  const raw = subscription.options?.applicationServerKey;
  if (!raw) return null;
  if (raw instanceof Uint8Array) {
    return bytesToHex(raw);
  }
  if (raw instanceof ArrayBuffer) {
    return bytesToHex(new Uint8Array(raw));
  }
  return null;
}

export function extractPushDeviceTarget(
  subscription: Pick<PushSubscription, "endpoint" | "getKey">,
): PushDeviceTargetInput | null {
  const endpoint = typeof subscription.endpoint === "string" ? subscription.endpoint.trim() : "";
  if (!endpoint) return null;
  const rawP256dh = subscription.getKey("p256dh");
  const rawAuth = subscription.getKey("auth");
  if (!rawP256dh || !rawAuth) return null;
  const p256dhBytes = new Uint8Array(rawP256dh);
  const authBytes = new Uint8Array(rawAuth);
  if (p256dhBytes.byteLength !== 65 || authBytes.byteLength !== 16) {
    return null;
  }
  return {
    endpoint,
    p256dh: bytesToBase64Url(p256dhBytes),
    auth: bytesToBase64Url(authBytes),
    useVapid: true,
  };
}

async function resolveServiceWorkerRegistration(
  timeoutMs = 8_000,
): Promise<ServiceWorkerRegistration | null> {
  if (typeof navigator === "undefined" || !("serviceWorker" in navigator)) {
    return null;
  }
  try {
    const existing = await navigator.serviceWorker.getRegistration("/");
    if (existing?.active) {
      return existing;
    }
    const readyPromise = navigator.serviceWorker.ready;
    const timeoutPromise = new Promise<null>((resolve) => {
      window.setTimeout(() => resolve(null), timeoutMs);
    });
    const ready = await Promise.race([readyPromise, timeoutPromise]);
    return ready ?? existing ?? null;
  } catch {
    return null;
  }
}

/**
 * Requests browser notification permission strictly from a user gesture.
 */
export async function requestNotificationPermissionFromGesture(): Promise<NotificationPermissionState> {
  if (!isWebPushSupported()) {
    return "unsupported";
  }
  if (Notification.permission === "granted" || Notification.permission === "denied") {
    return Notification.permission;
  }
  try {
    const result = await Notification.requestPermission();
    if (result === "granted" || result === "denied" || result === "default") {
      return result;
    }
    return getNotificationPermissionState();
  } catch {
    return getNotificationPermissionState();
  }
}

/**
 * Subscribes the browser's PushManager to the active notification relay key.
 * If an existing PushSubscription uses a different key, unsubscribes it cleanly first.
 */
export async function subscribeWebPush(
  vapidPublicKeyHex: string,
  options?: { skipPermissionPrompt?: boolean },
): Promise<PushDeviceTargetInput> {
  if (!isWebPushSupported()) {
    throw new Error("Background notifications are not supported in this browser.");
  }
  const applicationServerKey = parseVapidPublicKeyHex(vapidPublicKeyHex);
  const expectedKeyHex = vapidPublicKeyHex.trim().toLowerCase();

  let permission = getNotificationPermissionState();
  if (permission === "default" && !options?.skipPermissionPrompt) {
    permission = await requestNotificationPermissionFromGesture();
  }
  if (permission !== "granted") {
    throw new Error("Notification permission was not granted.");
  }

  const registration = await resolveServiceWorkerRegistration();
  if (!registration?.pushManager) {
    throw new Error("Background notification worker is not ready yet. Reload and try again.");
  }

  const existing = await registration.pushManager.getSubscription();
  if (existing) {
    const existingKeyHex = getSubscriptionApplicationServerKeyHex(existing);
    if (existingKeyHex === expectedKeyHex) {
      const target = extractPushDeviceTarget(existing);
      if (target) return target;
    }
    try {
      await existing.unsubscribe();
    } catch {
      // Proceed to replace stale subscription.
    }
  }

  const created = await registration.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey,
  });
  const target = extractPushDeviceTarget(created);
  if (!target) {
    throw new Error("Browser returned an incomplete push subscription.");
  }
  return target;
}

/**
 * Unsubscribes any active browser PushSubscription.
 */
export async function unsubscribeWebPush(): Promise<boolean> {
  if (!isWebPushSupported()) {
    return false;
  }
  const registration = await resolveServiceWorkerRegistration(3_000);
  if (!registration?.pushManager) {
    return false;
  }
  try {
    const existing = await registration.pushManager.getSubscription();
    if (!existing) return false;
    return await existing.unsubscribe();
  } catch {
    return false;
  }
}

export function resolveTargetRelayKeyHex(status: PushClientStatusInfo): string | null {
  if (status.activeAgentVapidPublicKeyHex && status.activeAgentVapidPublicKeyHex.length === 130) {
    return status.activeAgentVapidPublicKeyHex.toLowerCase();
  }
  if (!status.isCustomAgent && Array.isArray(status.directoryAgents)) {
    const first = status.directoryAgents.find(
      (agent) => typeof agent.vapidPublicKeyHex === "string" && agent.vapidPublicKeyHex.length === 130,
    );
    if (first) {
      return first.vapidPublicKeyHex.toLowerCase();
    }
  }
  return null;
}

const lastSyncedEndpointByNode = new Map<number, { endpoint: string; keyHex: string }>();

/**
 * Reconciles the browser's PushSubscription against the node's live PushClientStatusInfo
 * on foreground wake, visibility change, or `pushsubscriptionchange`.
 * Never triggers an unsolicited permission prompt.
 */
export async function reconcileWebPushOnForeground(
  bridge: HostBridge,
  nodeId: number,
  clientStatus: PushClientStatusInfo,
  options?: { isStillCurrent?: () => boolean },
): Promise<PushClientStatusInfo> {
  const isStillCurrent = options?.isStillCurrent ?? (() => true);
  if (bridge.kind !== "web" || !isWebPushSupported() || !isStillCurrent()) {
    return clientStatus;
  }

  if (!clientStatus.enabled) {
    lastSyncedEndpointByNode.delete(nodeId);
    if (!isStillCurrent()) {
      return clientStatus;
    }
    await unsubscribeWebPush();
    if (!isStillCurrent()) {
      return clientStatus;
    }
    if (clientStatus.hasDeviceSubscription) {
      try {
        return (
          await bridge.invoke<PushClientStatusInfo>("push_update_device_subscription", {
            nodeId,
            target: null,
          })
        ).result;
      } catch {
        return clientStatus;
      }
    }
    return clientStatus;
  }

  const permission = getNotificationPermissionState();
  if (permission !== "granted") {
    lastSyncedEndpointByNode.delete(nodeId);
    if (!isStillCurrent()) {
      return clientStatus;
    }
    if (clientStatus.hasDeviceSubscription) {
      try {
        return (
          await bridge.invoke<PushClientStatusInfo>("push_update_device_subscription", {
            nodeId,
            target: null,
          })
        ).result;
      } catch {
        return clientStatus;
      }
    }
    return clientStatus;
  }

  const targetKeyHex = resolveTargetRelayKeyHex(clientStatus);
  if (!targetKeyHex || !isStillCurrent()) {
    return clientStatus;
  }

  try {
    const target = await subscribeWebPush(targetKeyHex, { skipPermissionPrompt: true });
    if (!isStillCurrent()) {
      return clientStatus;
    }
    const prev = lastSyncedEndpointByNode.get(nodeId);
    const needsUpload =
      !clientStatus.hasDeviceSubscription ||
      clientStatus.registrationState !== "registered" ||
      !prev ||
      prev.endpoint !== target.endpoint ||
      prev.keyHex !== targetKeyHex;
    if (!needsUpload) {
      return clientStatus;
    }
    const updated = (
      await bridge.invoke<PushClientStatusInfo>("push_update_device_subscription", {
        nodeId,
        target,
      })
    ).result;
    if (isStillCurrent()) {
      lastSyncedEndpointByNode.set(nodeId, { endpoint: target.endpoint, keyHex: targetKeyHex });
    }
    return updated;
  } catch {
    return clientStatus;
  }
}

export function clearReconciledWebPushCache(nodeId?: number): void {
  if (nodeId === undefined) {
    lastSyncedEndpointByNode.clear();
  } else {
    lastSyncedEndpointByNode.delete(nodeId);
  }
}
