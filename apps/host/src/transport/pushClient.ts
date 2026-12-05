import type {
  HostBridge,
  IssuedPushInviteInfo,
  PushAgentPublicStatusInfo,
  PushClientStatusInfo,
  PushDeviceTargetInput,
} from "./types.ts";

/**
 * Typed host-transport wrappers for the 9 push administration commands across
 * Web (WASM Worker), Tauri (Desktop/Mobile), and Remote bridges.
 */
export async function invokePushAgentPublicStatus(
  bridge: HostBridge,
  nodeId: number,
): Promise<PushAgentPublicStatusInfo> {
  return (await bridge.invoke<PushAgentPublicStatusInfo>("push_agent_public_status", { nodeId }))
    .result;
}

export async function invokePushIssueInviteUri(
  bridge: HostBridge,
  nodeId: number,
  label: string,
): Promise<IssuedPushInviteInfo> {
  return (await bridge.invoke<IssuedPushInviteInfo>("push_issue_invite_uri", { nodeId, label }))
    .result;
}

export async function invokePushGetClientStatus(
  bridge: HostBridge,
  nodeId: number,
): Promise<PushClientStatusInfo> {
  return (await bridge.invoke<PushClientStatusInfo>("push_get_client_status", { nodeId })).result;
}

export async function invokePushSetCustomAgent(
  bridge: HostBridge,
  nodeId: number,
  agentUri: string,
): Promise<PushClientStatusInfo> {
  return (
    await bridge.invoke<PushClientStatusInfo>("push_set_custom_agent", { nodeId, agentUri })
  ).result;
}

export async function invokePushClearCustomAgent(
  bridge: HostBridge,
  nodeId: number,
): Promise<PushClientStatusInfo> {
  return (await bridge.invoke<PushClientStatusInfo>("push_clear_custom_agent", { nodeId })).result;
}

export async function invokePushSetMutedDomain(
  bridge: HostBridge,
  nodeId: number,
  domainId: string,
  muted: boolean,
): Promise<PushClientStatusInfo> {
  return (
    await bridge.invoke<PushClientStatusInfo>("push_set_muted_domain", {
      nodeId,
      domainId,
      muted,
    })
  ).result;
}

export async function invokePushSetPreferences(
  bridge: HostBridge,
  nodeId: number,
  patch: {
    enabled?: boolean;
    previewEnabled?: boolean;
    includePersonalOnThirdParty?: boolean;
  },
): Promise<PushClientStatusInfo> {
  return (
    await bridge.invoke<PushClientStatusInfo>("push_set_preferences", {
      nodeId,
      ...(patch.enabled !== undefined ? { enabled: patch.enabled } : {}),
      ...(patch.previewEnabled !== undefined ? { previewEnabled: patch.previewEnabled } : {}),
      ...(patch.includePersonalOnThirdParty !== undefined
        ? { includePersonalOnThirdParty: patch.includePersonalOnThirdParty }
        : {}),
    })
  ).result;
}

export async function invokePushUpdateDeviceSubscription(
  bridge: HostBridge,
  nodeId: number,
  target: PushDeviceTargetInput | null,
): Promise<PushClientStatusInfo> {
  return (
    await bridge.invoke<PushClientStatusInfo>("push_update_device_subscription", {
      nodeId,
      target,
    })
  ).result;
}

export async function invokePushTriggerSync(
  bridge: HostBridge,
  nodeId: number,
): Promise<PushClientStatusInfo> {
  return (await bridge.invoke<PushClientStatusInfo>("push_trigger_sync", { nodeId })).result;
}
