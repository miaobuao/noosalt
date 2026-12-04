import type {
  CallOptions,
  NotificationHintInput,
  NotificationHintResult,
  NotificationsHintServiceConnection,
  SpaceKernelApi,
} from "./types.ts";

export const CONTRACT_NOTIFICATIONS_HINT = "kernel.notifications.hint@1" as const;

export type NotificationHintClient =
  | Pick<SpaceKernelApi, "connect">
  | Pick<NotificationsHintServiceConnection, "call">;

function isServiceConnection(
  client: NotificationHintClient,
): client is Pick<NotificationsHintServiceConnection, "call"> {
  return typeof (client as { call?: unknown }).call === "function";
}

/**
 * Emits an end-to-end encrypted notification hint through the unified kernel `/srv` capability
 * (`kernel.notifications.hint@1`). Shared identically by built-in apps and third-party user apps.
 */
export async function sendNotificationHint(
  client: NotificationHintClient,
  input: NotificationHintInput,
  opts?: CallOptions,
): Promise<NotificationHintResult> {
  const payload: NotificationHintInput = {
    domainId: input.domainId,
    recipients: input.recipients,
    kind: input.kind,
    spaceTitle: input.spaceTitle,
    ...(input.channelTitle !== undefined ? { channelTitle: input.channelTitle } : {}),
    senderLabel: input.senderLabel,
    excerpt: input.excerpt,
    ...(input.routeRef !== undefined ? { routeRef: input.routeRef } : {}),
  };

  if (isServiceConnection(client)) {
    return client.call("send_hint", payload, opts);
  }

  const conn = await client.connect(CONTRACT_NOTIFICATIONS_HINT, "1", opts);
  try {
    return await conn.call("send_hint", payload, opts);
  } finally {
    await conn.close().catch(() => {});
  }
}
