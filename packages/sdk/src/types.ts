import type { LocalizedText } from "./localizedText.ts";
import type { SpaceKernelErrorCode } from "./errors.ts";

export type { SpaceKernelErrorCode };

export type GrantableRole = "Manager" | "Editor" | "Viewer";
export type MemberRole = "Owner" | GrantableRole;
export type DomainMemberRole = "owner" | "manager" | "editor" | "viewer";
export type LaunchType = "singleton" | "specified" | "multiton";
export type ProcessKind = "Gui" | "Service";
export type UnitKind = "Surface" | "Service" | "Oneshot";
export type UnitActivation = "Manual" | "OnDemand";
export type PackageInstallStatus =
  | "NotInstalled"
  | "Installed"
  | "UpdateAvailable";
export type FsNodeKind = "File" | "Directory" | "AppendLog";
export type FsLogReadDirection = "Forward" | "Backward";
export type FsMountMode = "ro" | "rw";
export type SpaceBinding =
  | { kind: "all" }
  | { kind: "selected"; spaceHexes: string[] };

export type KernelContract =
  | "kernel.domains.children.read@1"
  | "kernel.domains.children.manage@1"
  | "kernel.domains.read@1"
  | "kernel.domains.all.read@1"
  | "kernel.domains.governance@1"
  | "kernel.pubsub@1"
  | "kernel.stream@1"
  | "kernel.notifications.hint@1"
  | "kernel.pkg.read@1"
  | "kernel.pkg.manage@1"
  | "kernel.spaces.read@1"
  | "kernel.host.prefs.read@1"
  | "kernel.host.prefs.write@1"
  | "kernel.host.node@1"
  | "kernel.host.storage@1"
  | "kernel.host.assets.read@1"
  | "kernel.host.assets.write@1"
  | "kernel.wm@1"
  | "kernel.media@1"
  | "kernel.portal.open@1"
  | "kernel.portal.pick@1"
  | "kernel.portal.security.space@1"
  | "kernel.portal.security.account@1";

export type SpaceAppCapabilityGrant =
  | {
      id: "fs:mount";
      arguments?: {
        path?: string;
        mode?: FsMountMode;
      };
      reason?: LocalizedText;
    }
  | {
      id: "fs:local";
      reason: LocalizedText;
    }
  | {
      id: "srv:connect";
      arguments: { contracts: Array<KernelContract | string> };
      reason?: LocalizedText;
    }
  | {
      id: "io:http";
      arguments: { hosts: string[] };
      reason: LocalizedText;
    }
  | {
      id: "io:media";
      arguments?: { scope?: "microphone" };
      reason: LocalizedText;
    }
  | {
      id: "io:shell";
      reason: LocalizedText;
    };

export interface FsLogEventBase {
  subkeyOwnerHex: string;
  subkeyNonceHex: string;
  subkeyIdHex: string;
  authorUserHex: string;
  latestCausalHeight: number;
  latestRecordHex: string;
  activeRecordHexes: string[];
  hasConflict: boolean;
}

export type FsLogEvent =
  | (FsLogEventBase & { redacted: true; body?: undefined })
  | (FsLogEventBase & { redacted: false; body: Uint8Array });

export interface FsLogReadPage {
  events: FsLogEvent[];
  nextCursor: string | null;
}

export interface FsCreateLogOptions extends CallOptions {
  flags?: number;
  writePolicy?: FsWritePolicy;
}

export interface FsReadLogOptions extends CallOptions {
  cursor?: string | null;
  limit?: number;
  direction?: FsLogReadDirection;
}

export type FsLogMutationOp =
  | { kind: "Edit"; body: Uint8Array | string }
  | { kind: "Redact" };

export interface DomainMemberInfo {
  userHex: string;
  role: DomainMemberRole;
}

export interface DomainInfoEntry {
  domainHex: string;
  parentDomainHex: string | null;
  ownerHex: string;
  label: string | null;
  appTag: string | null;
  mountPoint: string | null;
  memberCount: number;
  members: DomainMemberInfo[];
  parentAccessBlocked: boolean;
  removedMembers: string[];
  cryptoReady: boolean;
}

export interface DomainInviteDeliveryResult {
  deliveredDirect: number;
  storedCustodians: number;
  deliveryStatus: "Pending" | "CustodianStored" | "Delivered";
}

export interface FsWatchOptions extends CallOptions {
  recursive?: boolean;
}

export interface FsWatchEvent {
  watchId: string;
  path: string;
  lagged: boolean;
}

export type EphemeralMode = "read" | "write";

export interface PubsubEphemeralEvent {
  kind: "ephemeral";
  subId: string;
  path: string;
  channel: string;
  mode: EphemeralMode;
  authorUserHex: string;
  authorDeviceHex: string;
  publishedAtMs: number;
}

export type DirectStreamMode = "read" | "write";

export type StreamEvent =
  | {
      kind: "stream.incoming";
      listenerId: string;
      streamId: string;
      path: string;
      channel: string;
      mode: DirectStreamMode;
      peerUserHex: string;
      peerDeviceHex: string;
      peerEndpointHex: string;
    }
  | {
      kind: "stream.data";
      streamId: string;
    }
  | {
      kind: "stream.closed";
      streamId: string;
      reason: string;
    };

export type BindingScope = "Global" | "Space";
export type BindingMatchKind = "Contract" | "Extension" | "MimeExact" | "MimeFamily";

export type InstanceId = string;
export type SurfaceId = string;
export type DomainId = string;
export type OperationId = string;

export type InstanceLifecycleState =
  | { state: "Running"; pid: number }
  | { state: "Dormant" };

export type InstanceCloseReason =
  | "user_closed"
  | "app_requested"
  | "domain_removed"
  | "permission_revoked"
  | "reapproval_required"
  | "crashed"
  | "session_ended";

export type LaunchOrigin =
  | { kind: "user_direct" }
  | {
      kind: "derived_open";
      sourceInstanceId: InstanceId;
      sourceSurfaceId: SurfaceId;
      operationId: OperationId;
    }
  | { kind: "host_action"; operationId: OperationId };

export interface WindowMeta {
  title?: string | null;
  subtitle?: string | null;
  dirty?: boolean;
}

export interface InstanceRecord {
  instanceId: InstanceId;
  surfaceId: SurfaceId;
  domainId: DomainId;
  domainKind?: string;
  appId: string;
  sourceSpaceHex?: string | null;
  unitId: string;
  name: LocalizedText;
  iconDataUrl?: string | null;
  launchType: LaunchType;
  role: "window" | "layer";
  lifecycle: InstanceLifecycleState;
  activeTarget: OpenTarget | null;
  launchOrigin?: LaunchOrigin | null;
  windowTitle?: string | null;
  windowSubtitle?: string | null;
  windowDirty?: boolean;
}

export interface SessionSnapshot {
  wmSeq: number;
  instances: InstanceRecord[];
}

export type InstanceWmEvent =
  | {
      seq: number;
      kind: "instance_created";
      instance: InstanceRecord;
      grantId?: string | null;
      controlEpoch?: number | null;
    }
  | {
      seq: number;
      kind: "instance_updated";
      instance: InstanceRecord;
      grantId?: string | null;
      controlEpoch?: number | null;
    }
  | {
      seq: number;
      kind: "instance_state_changed";
      instanceId: InstanceId;
      surfaceId: SurfaceId;
      lifecycle: InstanceLifecycleState;
    }
  | {
      seq: number;
      kind: "instance_meta_changed";
      instanceId: InstanceId;
      surfaceId: SurfaceId;
      windowTitle: string | null;
      windowSubtitle: string | null;
      windowDirty: boolean;
    }
  | {
      seq: number;
      kind: "instance_closed";
      instanceId: InstanceId;
      surfaceId: SurfaceId;
      reason: InstanceCloseReason;
    }
  | {
      seq: number;
      kind: "open_routed";
      instanceId: InstanceId;
      surfaceId: SurfaceId;
      domainId: DomainId;
      origin: LaunchOrigin;
      grantId?: string | null;
      controlEpoch?: number | null;
    }
  | {
      seq: number;
      kind: "session_reset";
      snapshot: SessionSnapshot;
    };

export interface CompositorRect {
  x: number;
  y: number;
  width: number;
  height: number;
}

export type ShellLayer = "bottom" | "overlay";
export type FocusPolicy = "on_demand" | "exclusive";
export type OverlaySessionKind = "menu" | "drag" | "modal";

export interface OverlaySession {
  sessionId: string;
  kind: OverlaySessionKind;
  restoreFocusOnEnd: boolean;
  grantId?: string | null;
}

export type FocusIntent =
  | { kind: "preserve" }
  | {
      kind: "activate";
      target: SurfaceId | "wm";
      grantId: string;
      controlEpoch: number;
    };

export type SurfaceElevation = "none" | "floating" | "raised";

export interface SurfaceVisualStyle {
  /** Uniform corner radius in CSS px (e.g. 0 for flat tiled pane, 12 for floating window). */
  borderRadius?: number;
  /** Declarative shadow elevation tier executed by Stage. */
  elevation?: SurfaceElevation;
  /** Surface opacity in [0, 1], default 1. */
  opacity?: number;
  /** Optional viewport-space clip rectangle. */
  clipRect?: CompositorRect;
}

export type SurfaceTransitionSpec =
  | { kind: "none" }
  | {
      kind: "flip";
      durationMs: number;
      easing?: string;
    }
  | {
      kind: "fade_scale";
      fromScale: number;
      durationMs: number;
      easing?: string;
      borderRadiusPx?: number;
    }
  | {
      kind: "arc";
      originRect: CompositorRect;
      arcLiftPx: number;
      durationMs: number;
      easing?: string;
      borderRadiusPx?: number;
      elevation?: boolean;
    };

export interface SurfaceFrameSpec {
  surfaceId: SurfaceId;
  rect: CompositorRect;
  visible: boolean;
  zOrder: number;
  style?: SurfaceVisualStyle;
  enterTransition?: SurfaceTransitionSpec;
  exitTransition?: SurfaceTransitionSpec;
  relayoutTransition?: SurfaceTransitionSpec;
  /**
   * When true, Stage places a transparent pointer-catcher over this surface while it is
   * unfocused so the first click notifies the active WM (`surface_interacted`) to raise/focus
   * it without leaking an accidental click into an occluded floating window.
   */
  interceptInactivePointer?: boolean;
}

export interface CompositorFrameCommit {
  controlEpoch: number;
  revision: number;
  viewportRevision: number;
  shellLayer: ShellLayer;
  focusPolicy: FocusPolicy;
  overlaySession?: OverlaySession | null;
  focusIntent: FocusIntent;
  surfaces: SurfaceFrameSpec[];
}

export interface CompositorFrameAck {
  accepted: boolean;
  controlEpoch: number;
  revision: number;
  activeTarget: SurfaceId | "wm" | "host" | null;
  seatInteractionEpoch: number;
}

export interface CompositorSafeArea {
  top: number;
  right: number;
  bottom: number;
  left: number;
}

export interface CompositorViewportInfo {
  width: number;
  height: number;
  safeArea: CompositorSafeArea;
  formFactor: "desktop" | "tablet" | "mobile";
  viewportRevision: number;
  controlEpoch: number;
}

export interface GlobalShortcutSpec {
  id: string;
  key: string;
  meta?: boolean;
  ctrl?: boolean;
  alt?: boolean;
  shift?: boolean;
}

export type OverlayEndReason =
  | "escape"
  | "back"
  | "backdrop"
  | "host_modal"
  | "lock"
  | "replaced";

export type CompositorEvent =
  | {
      kind: "viewport_changed";
      viewport: CompositorViewportInfo;
    }
  | {
      kind: "seat_focus_changed";
      activeTarget: SurfaceId | "wm" | "host" | null;
      controlEpoch: number;
      seatInteractionEpoch: number;
    }
  | {
      kind: "surface_interacted";
      surfaceId: SurfaceId;
      grantId: string;
      controlEpoch: number;
      seatInteractionEpoch: number;
    }
  | {
      kind: "overlay_session_ended";
      sessionId: string;
      reason: OverlayEndReason;
    }
  | {
      kind: "shortcut_triggered";
      shortcutId: string;
      grantId: string;
      controlEpoch: number;
    }
  | {
      kind: "system_back_triggered";
      grantId: string;
      controlEpoch: number;
    }
  | {
      kind: "surface_crashed";
      surfaceId: SurfaceId;
      instanceId?: InstanceId | null;
      pid?: number | null;
      reason: string;
      crashLoopTripped: boolean;
    };

export type DomainSyncPhase =
  | "idle"
  | "waitingPeer"
  | "waitingHost"
  | "connecting"
  | "syncingMetadata"
  | "syncingBodies";

export interface DomainSyncProgress {
  domainHex: string;
  phase: DomainSyncPhase;
  metaDone: number;
  metaTotal: number;
  filesDone: number;
  filesTotal: number;
  bytesDone: number;
  bytesTotal: number;
}

export type SysSpaceSyncState = "synced" | "syncing" | "offline" | "idle";

export type SysConnectivityState = "reachable" | "relay" | "known" | "unknown" | "offline";

export interface SpaceStatusSummary {
  spaceHex: string;
  domainHex?: string;
  rootResourceHex?: string;
  ownerHex?: string;
  name: string;
  role: MemberRole;
  canWrite: boolean;
  isPersonal: boolean;
  cryptoReady?: boolean;
  memberCount: number;
  syncState: SysSpaceSyncState;
  syncProgress?: DomainSyncProgress | null;
}

export type HostSecurityAction =
  | "create_space"
  | "join_space"
  | "remove_space"
  | "accounts"
  | "devices_pairing"
  | "export_recovery"
  | "rename_account"
  | "remove_account"
  | "safe_mode"
  | "blind_dedicated_nodes"
  | "blind_access_tokens"
  | "push_custom_agent"
  | "push_issue_invite";

export type HostKeySecurityTier =
  | "softwareMemory"
  | "fileProtected"
  | "browserSubtleCrypto"
  | "osKeychain"
  | "hardwareBacked";

export type HostStoragePersistence = "granted" | "denied" | "unsupported";

export type HostThemeMode = "system" | "light" | "dark";
export type HostLocalePref = "system" | "en_US" | "zh_CN";
export type HostUiScaleMode = "auto" | "manual";
export type HostWallpaperFit = "cover" | "contain" | "center";
export type HostAssetMediaKind = "image" | "video";

export interface HostAssetInfo {
  slot: string;
  revision: number;
  fileName: string;
  mime: string;
  kind: HostAssetMediaKind;
  sizeBytes: number;
}

export interface HostAssetSnapshot {
  asset: HostAssetInfo | null;
  mediaUrl: string | null;
}

export interface SafeImageBounds {
  maxBytes: number;
  maxWidth: number;
  maxHeight: number;
  maxFrames: number;
  maxTotalPixels: number;
}

export interface SafeRasterImage {
  bytes: Uint8Array;
  mime: string;
  digest: string;
  width: number;
  height: number;
  sizeBytes: number;
  frames: number;
  animated: boolean;
  creatorUserHex: string | null;
}

export interface HostDeviceSummary {
  deviceHex: string;
  isLocal: boolean;
  status: "active" | "management_host" | "retired";
}

export type HostPushAgentMode = "off" | "private" | "public";

export type HostPushRegistrationState =
  | "unconfigured"
  | "idle"
  | "registered"
  | "rejected"
  | "error";

export interface HostDirectoryPushAgentSummary {
  endpointHex: string;
  addrs: string[];
  vapidPublicKeyHex: string;
  label: string | null;
}

export interface HostPushClientStatus {
  enabled: boolean;
  previewEnabled: boolean;
  activeAgentEndpointHex: string | null;
  activeAgentLabel: string | null;
  activeAgentVapidPublicKeyHex: string | null;
  isCustomAgent: boolean;
  customAgentHasToken: boolean;
  hasDeviceSubscription: boolean;
  registrationState: HostPushRegistrationState;
  acceptedMailboxCount: number;
  truncatedCount: number;
  leaseExpiresAtWallMs: number | null;
  lastError: string | null;
  directoryAgentsCount: number;
  directoryAgents: HostDirectoryPushAgentSummary[];
  mutedDomainIds: string[];
  includePersonalOnThirdParty: boolean;
}

export interface HostPushAgentPublicStatus {
  mode: HostPushAgentMode;
  endpointHex: string;
  addrs: string[];
  vapidPublicKeyHex: string | null;
  publicUri: string | null;
  allowedRules: string[];
  maxMailboxesPerClient: number;
  allowPreviewForwarding: boolean;
  allowPrivateLanTargets: boolean;
  activeRegistrations: number;
  activeWatchedMailboxes: number;
  deliveredCount: number;
  vapidAuthRejectedCount: number;
  platformSupported: boolean;
}

export interface HostPushEnvironmentInfo {
  runtimeKind: "tauri" | "web" | "remote";
  webPushSupported: boolean;
  iosBrowserNotInstalledPwa: boolean;
  notificationPermission: "granted" | "denied" | "default" | "unsupported";
}

export interface HostPushStatusSnapshot {
  client: HostPushClientStatus;
  env: HostPushEnvironmentInfo;
}

export interface HostPushPreferencesPatch {
  enabled?: boolean;
  previewEnabled?: boolean;
  includePersonalOnThirdParty?: boolean;
}

export interface HostNetworkPreferences {
  useOfficialRelays: boolean;
  customRelayUrls: string[];
  enableLanDiscovery: boolean;
  assistOfflineSync: boolean;
  offlineSyncCacheMb: number;
  offlineSyncPerMailboxMb: number;
  blindFileCacheMb: number;
  perSourceFileCacheMb: number;
  blindCustodianWhitelistOnly: boolean;
  autoBlindFileMaxMb: number;
  blindDedicatedOnly: boolean;
  pushAgentMode?: HostPushAgentMode;
  pushAgentAllowedRules?: string[];
  pushAgentMaxMailboxesPerClient?: number;
  pushAgentAllowPreviewForwarding?: boolean;
  pushAgentAllowPrivateLanTargets?: boolean;
  pushAgentVapidSubject?: string;
  androidForegroundSyncEnabled?: boolean;
}

export interface HostNetworkPreferencesPatch {
  useOfficialRelays?: boolean;
  customRelayUrls?: string[];
  enableLanDiscovery?: boolean;
  assistOfflineSync?: boolean;
  offlineSyncCacheMb?: number;
  offlineSyncPerMailboxMb?: number;
  blindFileCacheMb?: number;
  perSourceFileCacheMb?: number;
  blindCustodianWhitelistOnly?: boolean;
  autoBlindFileMaxMb?: number;
  blindDedicatedOnly?: boolean;
  pushAgentMode?: HostPushAgentMode;
  pushAgentAllowedRules?: string[];
  pushAgentMaxMailboxesPerClient?: number;
  pushAgentAllowPreviewForwarding?: boolean;
  pushAgentAllowPrivateLanTargets?: boolean;
  pushAgentVapidSubject?: string;
  androidForegroundSyncEnabled?: boolean;
}

export type HostBlindCustodianMode = "off" | "active" | "draining";

export interface HostBlindCustodianStatus {
  mode: HostBlindCustodianMode;
  whitelistOnly: boolean;
  publicDhtActive: boolean;
  messagePoolUsedBytes: number;
  messagePoolCapBytes: number;
  messagePoolItemCount: number;
  filePoolUsedBytes: number;
  filePoolCapBytes: number;
  filePoolChunkCount: number;
  activeAccessTokenCount: number;
  selfConnectionUri: string;
}

export interface HostDedicatedBlindNodeSummary {
  endpointHex: string;
  addrs: string[];
  label: string | null;
  hasToken: boolean;
  tokenIdHex: string | null;
}

export interface HostBlindAccessTokenSummary {
  tokenIdHex: string;
  label: string;
  quotaMb: number | null;
  usedBytes: number;
  revoked: boolean;
  createdAtMs: number;
}

export interface HostPreferencesState {
  themeMode: HostThemeMode;
  locale: HostLocalePref;
  uiScaleMode: HostUiScaleMode;
  uiScalePct: number;
  effectiveUiScale: number;
  surfacePrefs: Record<string, string>;
  network: HostNetworkPreferences;
  viewportWidth?: number | null;
  viewportHeight?: number | null;
}

export interface HostNodeStatus {
  accountLabel: string | null;
  userHex: string | null;
  localAccountCount: number;
  online: boolean;
  syncing: boolean;
  connectivityState?: SysConnectivityState;
  relayConnected?: boolean;
  relayUrls?: string[];
  connectedPeers?: number;
  knownPeers?: number;
  syncProgress?: DomainSyncProgress[];
  dataDir: string;
  deviceHex: string | null;
  endpointHex: string | null;
  addrs: string[];
  devices: HostDeviceSummary[];
  pendingPairingsCount: number;
  keySecurityTier?: HostKeySecurityTier;
  hasSealedRoot?: boolean;
  recoveryBackupExportedAtMs?: number | null;
  canAssistOfflineSync?: boolean;
  storagePersistence?: HostStoragePersistence;
  blindCustodian?: HostBlindCustodianStatus | null;
  dedicatedBlindNodes?: HostDedicatedBlindNodeSummary[];
  blindAccessTokens?: HostBlindAccessTokenSummary[];
}

export interface DevMountsDoc {
  schemaVersion: number;
  mounts: Array<{
    mountPoint: string;
    writable?: boolean;
    readonly?: boolean;
    source: string;
  }>;
}

export interface SysSpaceEntry {
  spaceHex: string;
  domainHex: string;
  rootResourceHex: string;
  ownerHex: string;
  role: MemberRole | null;
  canWrite: boolean;
  isPersonal: boolean;
  cryptoReady: boolean;
  memberCount: number;
  syncState: SysSpaceSyncState;
  syncProgress?: DomainSyncProgress | null;
}

export interface SysSpacesDoc {
  schemaVersion: number;
  spaces: SysSpaceEntry[];
}

export interface SysNodeDoc {
  schemaVersion: number;
  accountLabel: string | null;
  localAccountCount: number;
  userHex: string | null;
  deviceHex: string | null;
  endpointHex: string;
  dataDir: string;
  online: boolean;
  syncing: boolean;
  connectivityState: SysConnectivityState;
  relayConnected: boolean;
  relayUrls: string[];
  connectedPeers: number;
  knownPeers: number;
  addrs: string[];
  syncProgress: DomainSyncProgress[];
  keySecurityTier: HostKeySecurityTier;
  hasSealedRoot: boolean;
  recoveryBackupExportedAtMs: number | null;
  canAssistOfflineSync: boolean;
  blindCustodian?: HostBlindCustodianStatus | null;
  dedicatedBlindNodes?: HostDedicatedBlindNodeSummary[];
  blindAccessTokens?: HostBlindAccessTokenSummary[];
}

export interface SysDeviceItem extends HostDeviceSummary {
  endpointHex: string;
}

export interface SysDevicesDoc {
  schemaVersion: number;
  pendingPairingsCount: number;
  devices: SysDeviceItem[];
}

export interface SysStorageDoc extends HostStorageOverview {
  schemaVersion: number;
}

export interface SysPackagesDoc {
  schemaVersion: number;
  packages: PackageSummary[];
}

export type HostStorageItemCategory = "file" | "app_data";

export interface HostLargeFile {
  spaceHex: string;
  path: string;
  fileName: string;
  sizeBytes: number;
  category: HostStorageItemCategory;
}

export interface HostSpaceStorage {
  spaceHex: string;
  isPersonal: boolean;
  canRemove: boolean;
  totalBytes: number;
  filesBytes: number;
  appDataBytes: number;
  otherBytes: number;
  largestFiles: HostLargeFile[];
}

export interface HostStorageOverview {
  totalUsedBytes: number;
  physicalBlobBytes: number;
  quotaBytes: number | null;
  availableDiskBytes: number | null;
  filesBytes: number;
  appDataBytes: number;
  historyBytes: number;
  reclaimableBytes: number;
  otherBytes: number;
  reclaimableChunkCount: number;
  reclaimBlockedPendingSync: boolean;
  truncated: boolean;
  largeFileThresholdBytes: number;
  spaces: HostSpaceStorage[];
  largestFiles: HostLargeFile[];
}

export interface HostStorageReclaimResult {
  freedBytes: number;
  freedChunks: number;
  remainingPhysicalBytes: number;
  abortedPendingDeps: boolean;
}

export interface HostPreferencesPatch {
  themeMode?: HostThemeMode;
  locale?: HostLocalePref;
  uiScaleMode?: HostUiScaleMode;
  uiScalePct?: number;
  surfacePrefs?: Record<string, string | null>;
  network?: HostNetworkPreferencesPatch;
}

export interface HostPreferencesSnapshot {
  themeMode: HostThemeMode;
  locale: HostLocalePref;
  uiScaleMode: HostUiScaleMode;
  uiScalePct: number;
  surfacePrefs: Record<string, string>;
  network: HostNetworkPreferences;
}

export interface CapturedAudioResult {
  name: string;
  mime: string;
  sampleRate: number;
  durationMs: number;
  bytes: Uint8Array;
}

export interface MediaCaptureLevelEvent {
  elapsedMs: number;
  level: number;
}

export interface WmLaunchOptions extends CallOptions {
  appId: string;
  domainHex?: string | null;
  sourceSpaceHex?: string | null;
  unitId?: string | null;
  targetPath?: string | null;
  focus?: boolean;
}

export interface WmLaunchResult {
  instance: InstanceRecord;
  reusedExisting: boolean;
  grantId?: string | null;
  controlEpoch?: number | null;
}

export interface ListInstalledOptions extends CallOptions {
  spaceHex?: string | null;
}

export interface CallOptions {
  signal?: AbortSignal;
}

export interface PackagesChangeEvent {
  event: "packages-changed";
  seq: number;
}

export interface AvailableSpaceSummary {
  spaceHex: string;
  name: string;
  role: MemberRole;
  canWrite: boolean;
  isPersonal: boolean;
}

export interface AppEnv {
  locale: string;
  isDark: boolean;
  pointer: "coarse" | "fine";
  compactHost?: boolean;
  uiScale?: number;
  uiScaleMode?: HostUiScaleMode;
  uiScalePct?: number;
  surfacePrefs?: Record<string, string>;
  hostAssets?: Record<string, HostAssetInfo | null>;
  viewportWidth?: number;
  viewportHeight?: number;
  personalSpaceHex?: string;
  spaceHex: string;
  spaceName: string;
  spaceRole: MemberRole;
  canWriteSpace: boolean;
  isPersonalSpace?: boolean;
  memberCount?: number;
  userHex?: string | null;
  activeSpace?: AvailableSpaceSummary | null;
  storagePersistence?: HostStoragePersistence;
}

export interface HttpRequest {
  url: string;
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD";
  headers?: Record<string, string>;
  body?: unknown;
}

export interface HttpStreamMeta {
  status: number;
  contentType: string;
}

export interface HttpFetchResponse {
  status: number;
  ok: boolean;
  contentType: string;
  body: Uint8Array;
  text: () => string;
  json: <T = unknown>() => T;
}

export interface FsMountInfo {
  mountPoint: string;
  writable: boolean;
  source: string;
}

export interface FileHandlerSpec {
  id: string;
  actions: string[];
  mimeTypes: string[];
  extensions: string[];
}

export interface ServiceSpec {
  id: string;
  entry: string;
  triggers: string[];
}

export interface UnitSummary {
  id: string;
  kind: UnitKind;
  activation: UnitActivation;
  launchType: LaunchType;
  exported?: boolean;
  provides: string[];
}

export interface OpenTarget {
  handleId: string;
  path: string;
  displayPath: string;
  name: string;
  mime: string;
  action: string;
  writable: boolean;
}

export interface PackageSummary {
  appId: string;
  sourceSpaceHex?: string | null;
  name: LocalizedText;
  version: string;
  entry: string;
  iconDataUrl?: string | null;
  description?: LocalizedText | null;
  uiKit: boolean;
  launchType: LaunchType;
  sourcePath: string;
  installStatus: PackageInstallStatus;
  installedHashHex?: string | null;
  sourceHashHex: string | null;
  permissionSetHashHex?: string | null;
  httpHosts?: string[];
  requestedCapabilities: string[];
  approvedCapabilities: string[];
  capabilityReasons?: Record<string, LocalizedText>;
  fileHandlers: FileHandlerSpec[];
  services: ServiceSpec[];
  provides: string[];
  units: UnitSummary[];
}

export type PackageInstallResult =
  | { status: "cancelled" }
  | { status: "installed" | "updated"; summary: PackageSummary; killedPids: number[] };

export type LaunchedProcessTransport =
  | { kind: "native"; launchUrl: string }
  | { kind: "web"; attachNonce: string };

export interface LaunchedProcessBase {
  pid: number;
  ppid: number | null;
  kind: ProcessKind;
  appId: string;
  sourceSpaceHex?: string | null;
  personalSpaceHex?: string;
  name: LocalizedText;
  iconDataUrl?: string | null;
  uiKit: boolean;
  launchType: LaunchType;
  treeHashHex: string;
  entryPath: string;
  mounts: FsMountInfo[];
  capabilities: string[];
  httpHosts?: string[];
}

export type LaunchedProcess = LaunchedProcessBase & {
  transport: LaunchedProcessTransport;
};

export type WmWindowOpenedEvent =
  | {
      kind: "window-opened";
      reusedExisting: true;
      process: { pid: number } & Partial<LaunchedProcessBase>;
      target: OpenTarget | null;
    }
  | {
      kind: "window-opened";
      reusedExisting: false;
      process: LaunchedProcess;
      target: OpenTarget | null;
    };

export interface WmTargetUpdatedEvent {
  kind: "target-updated";
  pid: number;
  target: OpenTarget;
}

export interface WmMountsUpdatedEvent {
  kind: "mounts-updated";
  pid: number;
  mounts: FsMountInfo[];
}

export interface WmNavigateBackEvent {
  kind: "navigate-back";
}

export type WmEvent =
  | WmWindowOpenedEvent
  | WmTargetUpdatedEvent
  | WmMountsUpdatedEvent
  | WmNavigateBackEvent;

export interface ProcessSummary {
  pid: number;
  ppid: number | null;
  kind: ProcessKind;
  appId: string;
  sourceSpaceHex?: string | null;
  name: string;
  spaceHex: string;
  activeTarget: OpenTarget | null;
}

export type FsWritePolicy =
  | "managers_only"
  | "author_only"
  | "domain_editors"
  | `group:${string}`;

export interface FsMkdirOptions extends CallOptions {
  writePolicy?: FsWritePolicy;
}

export interface FsWriteOptions extends CallOptions {
  writePolicy?: FsWritePolicy;
}

interface FsDirEntryBase {
  name: string;
  size: number;
  readonly: boolean;
  resourceHex?: string | null;
  entryHex?: string | null;
  writePolicy?: FsWritePolicy | null;
  creatorUserHex?: string | null;
}

export type FsDirEntry =
  | (FsDirEntryBase & { kind: "File" })
  | (FsDirEntryBase & { kind: "Directory" })
  | (FsDirEntryBase & { kind: "AppendLog" });

interface FsStatBase {
  path: string;
  size: number;
  readonly: boolean;
  resourceHex?: string | null;
  entryHex?: string | null;
  writePolicy?: FsWritePolicy | null;
  creatorUserHex?: string | null;
}

export type FsStat =
  | (FsStatBase & { kind: "File"; versionHex?: string | null })
  | (FsStatBase & { kind: "Directory" })
  | (FsStatBase & { kind: "AppendLog"; versionHex?: string | null });

export interface FsReadChunk {
  data: Uint8Array;
  totalSize: number;
  eof: boolean;
}

export interface FsFileTip {
  versionHex: string;
  size: number;
}

export interface FsBeginWriteOptions extends CallOptions {
  expectedVersionHex?: string | null;
  totalSize?: number | null;
}

export interface FsWriteSession {
  sessionId: string;
  maxChunkBytes: number;
  chunkBytesHint: number;
}

export interface FsWriteChunkAck {
  sessionId: string;
  receivedBytes: number;
}

export interface FileVersion {
  versionHex: string;
  authorUserHex: string;
  authorDeviceHex: string;
  totalLength: number;
  parentCount: number;
  parentVersionHexes?: string[];
}

export interface BindingEntry {
  scope: BindingScope;
  matchKind: BindingMatchKind;
  key: string;
  targetPackageId: string;
  targetSourceSpaceHex?: string | null;
  targetUnitId?: string | null;
}

export interface MemberAvatarInfo {
  digest: string;
  fileName: string;
  mime: string;
  width: number;
  height: number;
  sizeBytes: number;
  animated: boolean;
}

export interface MemberInfo {
  userHex: string;
  role: MemberRole;
  displayName?: string | null;
  profileName?: string | null;
  localAlias?: string | null;
  avatar?: MemberAvatarInfo | null;
}

export interface SelfProfileInfo {
  defaultDisplayName: string | null;
  defaultAvatar: MemberAvatarInfo | null;
  spaceDisplayName: string | null;
  spaceAvatar: MemberAvatarInfo | null;
}

export interface ProfilePatch {
  displayName?: string | null;
  avatarBytes?: Uint8Array | null;
}

export interface PickedHandle {
  handleId: string;
  kind: "file" | "directory";
  path: string;
  displayName: string;
  writable: boolean;
  persistent: boolean;
  spaceHex: string | null;
  size: number | null;
}

export type PortalPickIntent = "open" | "save";

export interface PortalPickOptions extends CallOptions {
  intent?: PortalPickIntent;
  kind?: "file" | "directory";
  writable?: boolean;
  persistent?: boolean;
  multiple?: boolean;
  source?: "device" | "space" | "any";
  initialSpaceHex?: string | null;
  suggestedName?: string | null;
}

export type PermissionTarget =
  | { kind: "capability"; key: string }
  | { kind: "httpEndpoint"; scheme?: "http" | "https"; host: string; port: number }
  | { kind: "handle"; handleId: string };

export type PermissionState = "granted" | "prompt" | "denied";
export type PermissionPersistence = "session" | "persistent";
export type HostPermissionDecision = "grant_persistent" | "prompt" | "deny";

export interface PermissionResult {
  state: PermissionState;
  persistence: PermissionPersistence | null;
  handle?: PickedHandle;
}

export interface SubjectGrantItem {
  target: PermissionTarget;
  state: PermissionState;
  persistence: PermissionPersistence | null;
  handle?: PickedHandle;
  spaceBinding?: SpaceBinding | null;
}

export interface SubjectPermissions {
  actorHex: string;
  packageRefKey: string;
  appId: string;
  sourceSpaceHex: string | null;
  unitId: string;
  appName: LocalizedText;
  iconDataUrl: string | null;
  entries: SubjectGrantItem[];
}

export interface SetPermissionByHostRequest {
  packageRefKey: string;
  unitId: string;
  target: PermissionTarget;
  decision: HostPermissionDecision;
  spaceBinding?: SpaceBinding;
}

export type SysOpenResult =
  | { status: "opened"; mime: string; targetName: string; url?: string }
  | { status: "no_handler"; mime: string; targetName: string }
  | { status: "cancelled" };

export interface FsCopyStreamOptions extends CallOptions {
  chunkBytes?: number;
  expectedVersionHex?: string | null;
  totalSize?: number | null;
  maxBytes?: number;
  rejectEmptyNonEof?: boolean;
  onProgress?: (transferredBytes: number, totalBytes: number | null) => void;
}

export interface FsCopyStreamResult {
  bytesCopied: number;
  versionHex: string | null;
}

export interface ShellExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  cwd: string;
}

export type ShellPtyStatus = "Idle" | "Exited";

export type ShellPtyPollResult =
  | { status: "Idle"; output: Uint8Array }
  | { status: "Exited"; exitCode: number; output: Uint8Array };

export type ShellPtyOpenResult =
  | { ptyId: number; status: "Idle"; output: Uint8Array }
  | { ptyId: number; status: "Exited"; exitCode: number; output: Uint8Array };

export interface ShellCommandRecord {
  command: string;
  output: string;
  outputTruncated: boolean;
  exitCode: number;
}

export type GrantAudienceKind = "targeted" | "open";
export type GrantLifecycle = "active" | "revoked" | "exhausted" | "expired";

export type GrantAudience =
  | { kind: "targeted"; targetUserHex: string }
  | { kind: "open"; maxUses: number | null };

export type GrantAudienceInput =
  | { kind: "targeted"; targetUserHex: string }
  | { kind: "open"; maxUses?: number | null };

export interface SpaceGrantInfo {
  grantIdHex: string;
  domainHex: string;
  spaceHex: string | null;
  issuerHex: string;
  role: GrantableRole;
  audience: GrantAudience;
  expiresAtUnixSecs: number | null;
  uses: number;
  lifecycle: GrantLifecycle;
  canShowCode?: boolean;
}

export type GrantRevokeResult =
  | { status: "cancelled" }
  | { status: "revoked"; controlHex: string };

export type MemberRoleUpdateResult =
  | { status: "cancelled" }
  | { status: "updated"; controlHex: string };

export type MemberRemoveResult =
  | { status: "cancelled" }
  | { status: "removed"; controlHex: string };

export type OwnershipTransferResult =
  | { status: "cancelled" }
  | { status: "transferred"; controlHex: string };

export type InviteCreateResult =
  | { status: "cancelled" }
  | {
      status: "created";
      invitationHex: string;
      domainHex: string;
      role: GrantableRole;
      restricted: boolean;
    };

export interface UnitTriggerMatchInfo {
  appId: string;
  sourceSpaceHex?: string | null;
  unitId: string;
  unitKind: UnitKind;
  activation: UnitActivation;
  trigger: Record<string, unknown>;
}

export interface ServiceEvent<TData = Record<string, unknown>> {
  connectionId: string;
  serviceId: string;
  appId?: string;
  channel?: string;
  senderUserHex?: string;
  senderDeviceHex?: string;
  payload: Uint8Array;
  raw: TData;
}

export type PubsubServiceEvent = ServiceEvent<PubsubEphemeralEvent>;
export type StreamServiceEvent = ServiceEvent<StreamEvent>;

export interface DomainsServiceMethods {
  listChildren: {
    params?: { spaceHex?: string | null };
    result: { domains: DomainInfoEntry[] };
  };
  createChild: {
    params: {
      label?: string | null;
      memberUserHexes?: string[];
      mount?: boolean;
      mountPoint?: string | null;
      spaceHex?: string | null;
    };
    result: DomainInfoEntry;
  };
  mountChild: {
    params: {
      domainHex: string;
      mountPoint?: string | null;
      writable?: boolean;
      spaceHex?: string | null;
    };
    result: { domainHex: string; mountPoint: string; writable: boolean };
  };
  unmountChild: {
    params: { mountPoint: string } | { domainHex: string };
    result: { unmounted: boolean };
  };
  inviteMembers: {
    params: {
      domainHex: string;
      role?: "manager" | "editor" | "viewer";
      memberUserHexes: string[];
      spaceHex?: string | null;
    };
    result: DomainInfoEntry;
  };
  removeMember: {
    params: { domainHex: string; userHex: string; spaceHex?: string | null };
    result: { removed: boolean };
  };
  advanceParentAnchor: {
    params: { domainHex: string; spaceHex?: string | null };
    result: { controlHex: string };
  };
  syncDomains: {
    params?: { spaceHex?: string | null };
    result: { domains: DomainInfoEntry[] };
  };
}

export interface PubsubPublishParams {
  path: string;
  channel: string;
  mode?: EphemeralMode;
  payload?: Uint8Array | unknown;
  payloadJson?: string;
}

export interface PubsubServiceMethods {
  subscribe: {
    params: { path: string; channel: string };
    result: { subId: string; path: string; channel: string };
  };
  unsubscribe: {
    params: { subId: string };
    result: { unsubscribed: boolean };
  };
  publish: {
    params: PubsubPublishParams;
    result: { published: boolean };
  };
}

export interface StreamServiceMethods {
  listen: {
    params: { path: string; channel: string };
    result: { listenerId: string; path: string; channel: string };
  };
  open: {
    params: {
      peerEndpointHex: string;
      path: string;
      channel: string;
      mode?: DirectStreamMode;
    };
    result: {
      streamId: string;
      path: string;
      channel: string;
      mode: DirectStreamMode;
      peerUserHex: string;
      peerDeviceHex: string;
      peerEndpointHex: string;
    };
  };
  send: {
    params: { streamId: string; payload?: Uint8Array; bytes?: Uint8Array };
    result: { sent: boolean };
  };
  ack: {
    params: { streamId: string; frames: number };
    result: { credited: number };
  };
  close: {
    params: { streamId?: string; listenerId?: string };
    result: { closed: boolean };
  };
}

export type NotificationHintKind =
  | "direct_message"
  | "group_message"
  | "mention"
  | "invite_or_control";

export interface NotificationHintInput {
  domainId: string;
  recipients: string[];
  kind: NotificationHintKind;
  spaceTitle: string;
  channelTitle?: string;
  senderLabel: string;
  excerpt: string;
  routeRef?: string;
}

export interface NotificationHintResult {
  sentCount: number;
  skippedSelf: boolean;
}

export interface NotificationsHintServiceMethods {
  send_hint: {
    params: NotificationHintInput;
    result: NotificationHintResult;
  };
}

export interface TypedServiceConnection<
  TMethods extends { [K in keyof TMethods]: { params?: unknown; result: unknown } },
  TEventData = Record<string, unknown>,
> {
  readonly serviceId: string;
  readonly connectionId: string;
  call<M extends keyof TMethods & string>(
    method: M,
    ...args: undefined extends TMethods[M]["params"]
      ? [params?: TMethods[M]["params"], opts?: CallOptions]
      : [params: TMethods[M]["params"], opts?: CallOptions]
  ): Promise<TMethods[M]["result"]>;
  onEvent(fn: (ev: ServiceEvent<TEventData>) => void): () => void;
  close(): Promise<void>;
}

export type DomainsServiceConnection = TypedServiceConnection<
  DomainsServiceMethods,
  Record<string, unknown>
>;

export type PubsubServiceConnection = TypedServiceConnection<
  PubsubServiceMethods,
  PubsubEphemeralEvent
>;

export type StreamServiceConnection = TypedServiceConnection<
  StreamServiceMethods,
  StreamEvent
>;

export type NotificationsHintServiceConnection = TypedServiceConnection<
  NotificationsHintServiceMethods,
  Record<string, unknown>
>;

export interface SpaceKernelServiceConnection {
  readonly serviceId: string;
  readonly connectionId: string;
  call<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    opts?: CallOptions,
  ): Promise<T>;
  onEvent(fn: (ev: ServiceEvent) => void): () => void;
  close(): Promise<void>;
}

export type SrvConnectTarget =
  | string
  | { kind: "contract"; contract: string; spaceHex?: string }
  | { kind: "instance"; instanceId: string; contract: string };

export type SrvHandleScope = "call" | "connection";

export interface SrvHandleInput {
  path: string;
  writable?: boolean;
  scope?: SrvHandleScope;
}

export interface SrvMountedHandle {
  handleId: string;
  path: string;
  displayName: string;
  kind: "file" | "directory";
  writable: boolean;
  scope?: SrvHandleScope;
}

export interface SrvCallerIdentity {
  pid: number;
  appId: string;
  sourceSpaceHex: string | null;
  packageRefKey: string;
  unitId: string;
  instanceId: string | null;
}

export interface SrvInstanceInfo {
  instanceId: string;
  pid: number;
  appId: string;
  sourceSpaceHex: string | null;
  unitId: string;
  unitKind: "surface" | "service" | "oneshot";
  contracts: string[];
}

export interface SrvCallOptions extends CallOptions {
  handles?: SrvHandleInput[];
  bytes?: Uint8Array;
}

export interface SrvCallChunk<T = unknown> {
  data?: T;
  bytes?: Uint8Array;
}

export interface SrvCallResult<T = unknown> {
  data?: T;
  bytes?: Uint8Array;
  handles: SrvMountedHandle[];
}

export interface SrvCallStream<TChunk = unknown, TReply = unknown>
  extends AsyncIterable<SrvCallChunk<TChunk>> {
  readonly callId: Promise<string>;
  readonly result: Promise<SrvCallResult<TReply>>;
  cancel(): Promise<void>;
}

export interface SrvConnection {
  readonly serviceId: string;
  readonly connectionId: string;
  readonly endpointKind: "kernel" | "userland";
  readonly providerPid?: number;
  readonly providerAppId?: string;
  call<T = unknown>(
    method: string,
    params?: Record<string, unknown>,
    opts?: SrvCallOptions,
  ): Promise<SrvCallResult<T>>;
  callStream<TChunk = unknown, TReply = unknown>(
    method: string,
    params?: Record<string, unknown>,
    opts?: SrvCallOptions,
  ): SrvCallStream<TChunk, TReply>;
  onEvent(fn: (ev: ServiceEvent) => void): () => void;
  disconnect(): Promise<void>;
  close(): Promise<void>;
}

export interface SrvConnectionContext {
  readonly connectionId: string;
  readonly contract: string;
  readonly caller: SrvCallerIdentity;
  emit(event: string, data?: unknown, bytes?: Uint8Array): Promise<void>;
}

export interface SrvCallRequest extends SrvConnectionContext {
  readonly callId: string;
  readonly method: string;
  readonly params: Record<string, unknown>;
  readonly bytes?: Uint8Array;
  readonly handles: SrvMountedHandle[];
  readonly callDepth: number;
  readonly signal: AbortSignal;
}

export interface SrvHandlerReply<T = unknown> {
  data?: T;
  bytes?: Uint8Array;
  handles?: SrvHandleInput[];
}

export interface SrvServeHandler {
  onConnect?: (ctx: SrvConnectionContext) => void | Promise<void>;
  onCall: (
    req: SrvCallRequest,
  ) =>
    | Promise<SrvHandlerReply | unknown>
    | AsyncGenerator<SrvCallChunk, SrvHandlerReply | void, unknown>
    | SrvHandlerReply
    | unknown;
  onDisconnect?: (ctx: SrvConnectionContext, reason: string) => void | Promise<void>;
}

export interface PartialSessionMeta {
  abiVersion?: 1;
  pid?: number;
  ppid?: number | null;
  appId?: string;
  sourceSpaceHex?: string | null;
  personalSpaceHex?: string;
  name?: string;
  iconDataUrl?: string | null;
  kind?: ProcessKind;
  mounts?: FsMountInfo[];
  capabilities?: string[];
  launchTarget?: OpenTarget | null;
  env?: Partial<AppEnv>;
  tokens?: Record<string, string>;
}

export interface SessionMeta {
  abiVersion: 1;
  pid?: number;
  ppid?: number | null;
  appId?: string;
  sourceSpaceHex?: string | null;
  personalSpaceHex?: string;
  name?: string;
  iconDataUrl?: string | null;
  kind?: ProcessKind;
  mounts: FsMountInfo[];
  capabilities: string[];
  launchTarget: OpenTarget | null;
  env: AppEnv;
  tokens: Record<string, string>;
}

export interface PackageCallOptions extends CallOptions {
  sourceSpaceHex?: string | null;
}

export interface SpawnProcessOptions extends CallOptions {
  sourceSpaceHex?: string | null;
}

export interface ShellExecOptions extends CallOptions {
  readOnly?: boolean;
  /**
   * Optional list of FS subtree roots visible to this shell invocation.
   * When provided, the kernel forks a strictly scoped child namespace containing
   * only mounts at or sliced beneath these roots; sibling paths outside these
   * roots do not exist in the shell namespace.
   */
  allowedRoots?: string[];
}

export interface SpaceKernelApi {
  abiVersion: 1;
  ready: () => Promise<SessionMeta>;
  info: () => SessionMeta;
  env: () => AppEnv;
  tokens: () => Record<string, string>;
  capabilities: () => string[];
  tokensToCss: (tokens: Record<string, string>, env?: Partial<AppEnv>) => string;
  onEnvChange: (fn: (meta: SessionMeta) => void) => () => void;
  onHostUpdate: (fn: (meta: SessionMeta) => void) => () => void;
  onOpenTarget: (fn: (target: OpenTarget) => void) => () => void;
  onPackagesChange: (fn: (ev: PackagesChangeEvent) => void) => () => void;
  connect: {
    (
      serviceId: "sys.domains@1",
      versionRange?: string,
      opts?: CallOptions,
    ): Promise<DomainsServiceConnection>;
    (
      serviceId: "sys.pubsub@1",
      versionRange?: string,
      opts?: CallOptions,
    ): Promise<PubsubServiceConnection>;
    (
      serviceId: "sys.stream@1",
      versionRange?: string,
      opts?: CallOptions,
    ): Promise<StreamServiceConnection>;
    (
      serviceId: "kernel.notifications.hint@1",
      versionRange?: string,
      opts?: CallOptions,
    ): Promise<NotificationsHintServiceConnection>;
    (
      serviceId: string,
      versionRange?: string,
      opts?: CallOptions,
    ): Promise<SpaceKernelServiceConnection>;
  };
  srv: {
    listInstances: (contract: string, opts?: CallOptions) => Promise<SrvInstanceInfo[]>;
    connect: (
      target: SrvConnectTarget,
      opts?: CallOptions & { versionRange?: string },
    ) => Promise<SrvConnection>;
    serve: (
      contract: string,
      handler: SrvServeHandler,
      opts?: CallOptions,
    ) => Promise<() => Promise<void>>;
  };
  fs: {
    stat: (path: string, opts?: CallOptions) => Promise<FsStat>;
    readdir: (path: string, opts?: CallOptions) => Promise<FsDirEntry[]>;
    readText: (path: string, opts?: CallOptions) => Promise<string>;
    readBytes: (path: string, opts?: CallOptions) => Promise<Uint8Array>;
    writeText: (path: string, text: string, opts?: FsWriteOptions) => Promise<void>;
    writeBytes: (
      path: string,
      bytes: Uint8Array,
      opts?: FsWriteOptions,
    ) => Promise<void>;
    open: (
      path: string,
      opts?: { writable?: boolean; signal?: AbortSignal },
    ) => Promise<number>;
    readRange: (
      handleId: number,
      offset: number,
      len: number,
      opts?: CallOptions,
    ) => Promise<FsReadChunk>;
    /**
     * Returns a host-local HTTP 206 streaming URL backed by an open read-only
     * `handleId` on Native hosts, or `null` on Web hosts (where streaming uses
     * `readRange`). Calling `fs.close(handleId)` immediately revokes the URL.
     */
    getReadUrl: (handleId: number, opts?: CallOptions) => Promise<string | null>;
    beginWrite: (path: string, opts?: FsBeginWriteOptions) => Promise<FsWriteSession>;
    writeChunk: (
      sessionId: string,
      offset: number,
      data: Uint8Array,
      opts?: CallOptions,
    ) => Promise<FsWriteChunkAck>;
    commitWrite: (sessionId: string, opts?: CallOptions) => Promise<string | null>;
    abortWrite: (sessionId: string, opts?: CallOptions) => Promise<void>;
    copyStream: (
      srcPath: string,
      dstPath: string,
      opts?: FsCopyStreamOptions,
    ) => Promise<FsCopyStreamResult>;
    close: (handleId: number, opts?: CallOptions) => Promise<void>;
    mkdir: (path: string, opts?: FsMkdirOptions) => Promise<void>;
    remove: (path: string, opts?: CallOptions) => Promise<void>;
    rename: (from: string, to: string, opts?: CallOptions) => Promise<void>;
    mounts: (opts?: CallOptions) => Promise<FsMountInfo[]>;
    watch: (
      path: string,
      onChange: (ev: FsWatchEvent) => void,
      opts?: FsWatchOptions,
    ) => Promise<() => Promise<void>>;
    versions: {
      list: (path: string, opts?: CallOptions) => Promise<FileVersion[]>;
      tips: (path: string, opts?: CallOptions) => Promise<FsFileTip[]>;
      readBytes: (
        path: string,
        versionHex: string,
        opts?: CallOptions,
      ) => Promise<Uint8Array>;
      readText: (
        path: string,
        versionHex: string,
        opts?: CallOptions,
      ) => Promise<string>;
      writeCas: (
        path: string,
        content: Uint8Array | string,
        expectedVersionHex: string | null,
        opts?: CallOptions,
      ) => Promise<string | null>;
      merge: (
        path: string,
        parentVersionHexes: string[],
        content: Uint8Array | string,
        opts?: CallOptions,
      ) => Promise<string | null>;
    };
    log: {
      create: (path: string, opts?: FsCreateLogOptions) => Promise<void>;
      append: (
        path: string,
        content: Uint8Array | string,
        opts?: CallOptions,
      ) => Promise<FsLogEvent>;
      mutate: (
        path: string,
        ownerHex: string,
        nonceHex: string,
        parentRecordHexes: string[],
        op: FsLogMutationOp,
        opts?: CallOptions,
      ) => Promise<string>;
      read: (path: string, opts?: FsReadLogOptions) => Promise<FsLogReadPage>;
    };
  };
  sys: {
    open: (
      target: string | { url: string },
      opts?: { action?: "view" | "edit"; forceChooser?: boolean; signal?: AbortSignal },
    ) => Promise<SysOpenResult>;
    launchTarget: () => OpenTarget | null;
  };
  portal: {
    pick: (opts?: PortalPickOptions) => Promise<PickedHandle[]>;
  };
  permissions: {
    query: (
      target: PermissionTarget,
      opts?: CallOptions,
    ) => Promise<PermissionResult>;
    request: (
      target: PermissionTarget,
      opts?: CallOptions & { reason?: string },
    ) => Promise<PermissionResult>;
    revoke: (
      target: PermissionTarget,
      opts?: CallOptions,
    ) => Promise<PermissionResult>;
    listForActor: (opts?: CallOptions) => Promise<SubjectPermissions[]>;
    setByHost: (
      req: SetPermissionByHostRequest,
      opts?: CallOptions,
    ) => Promise<PermissionResult>;
  };
  pkg: {
    listInstalled: (opts?: ListInstalledOptions) => Promise<PackageSummary[]>;
    inspectSource: (
      sourcePath: string,
      opts?: PackageCallOptions,
    ) => Promise<PackageSummary>;
    installFromSource: (
      sourcePath: string,
      opts?: PackageCallOptions,
    ) => Promise<PackageInstallResult>;
    updateIfNotExpanded: (
      sourcePath: string,
      opts?: PackageCallOptions,
    ) => Promise<PackageInstallResult>;
    uninstall: (
      appId: string,
      opts?: PackageCallOptions,
    ) => Promise<{ removed: boolean; killedPids: number[] }>;
  };
  bindings: {
    list: (opts?: CallOptions) => Promise<BindingEntry[]>;
    set: (
      input: {
        scope: BindingScope;
        matchKind: BindingMatchKind;
        key: string;
        targetPackageId: string;
        targetSourceSpaceHex?: string | null;
        targetUnitId?: string | null;
      },
      opts?: CallOptions,
    ) => Promise<void>;
    clear: (
      scope: BindingScope,
      matchKind: BindingMatchKind,
      key: string,
      opts?: CallOptions,
    ) => Promise<void>;
  };
  proc: {
    kill: (pid: number, opts?: CallOptions) => Promise<number[]>;
  };
  wm: {
    snapshot: (opts?: CallOptions) => Promise<SessionSnapshot>;
    launch: (opts: WmLaunchOptions) => Promise<WmLaunchResult>;
    close: (instanceId: InstanceId, opts?: CallOptions) => Promise<void>;
    resume: (instanceId: InstanceId, opts?: CallOptions) => Promise<InstanceRecord>;
    subscribe: (fn: (ev: InstanceWmEvent) => void) => () => void;
    setActiveWindow: (
      pid: number | null,
      opts?: { title?: string; subtitle?: string } & CallOptions,
    ) => Promise<void>;
    onWindowEvent: (fn: (ev: WmEvent) => void) => () => void;
  };
  compositor: {
    getViewport: (opts?: CallOptions) => Promise<CompositorViewportInfo>;
    commitFrame: (
      frame: CompositorFrameCommit,
      opts?: CallOptions,
    ) => Promise<CompositorFrameAck>;
    registerGlobalShortcuts: (
      shortcuts: GlobalShortcutSpec[],
      opts?: CallOptions,
    ) => Promise<void>;
    setCanHandleBack: (canHandle: boolean, opts?: CallOptions) => Promise<void>;
    subscribe: (fn: (ev: CompositorEvent) => void) => () => void;
  };
  spaces: {
    list: (opts?: CallOptions) => Promise<SpaceStatusSummary[]>;
    subscribe: (fn: (spaces: SpaceStatusSummary[]) => void) => () => void;
    touchHot: (spaceHex: string, opts?: CallOptions) => Promise<void>;
  };
  nav: {
    setCanGoBack: (canGoBack: boolean, opts?: CallOptions) => Promise<void>;
    onBack: (fn: () => void) => () => void;
  };
  window: {
    setMeta: (meta: WindowMeta, opts?: CallOptions) => Promise<void>;
  };
  host: {
    openSecurityAction: (
      action: HostSecurityAction,
      opts?: ({ spaceHex?: string } & CallOptions),
    ) => Promise<void>;
    getPreferences: (opts?: CallOptions) => Promise<HostPreferencesState>;
    setStorageQuota: (
      quotaBytes: number | null,
      opts?: CallOptions,
    ) => Promise<HostStorageOverview>;
    reclaimStorage: (opts?: CallOptions) => Promise<HostStorageReclaimResult>;
    updatePreferences: (
      patch: HostPreferencesPatch,
      opts?: CallOptions,
    ) => Promise<HostPreferencesSnapshot>;
    getAssetMeta: (slot: string, opts?: CallOptions) => Promise<HostAssetSnapshot>;
    readAssetRange: (
      slot: string,
      offset: number,
      len: number,
      opts?: CallOptions,
    ) => Promise<FsReadChunk>;
    setAssetBytes: (
      slot: string,
      fileName: string,
      bytes: Uint8Array,
      opts?: CallOptions,
    ) => Promise<HostAssetSnapshot>;
    commitAssetFromFs: (
      slot: string,
      path: string,
      opts?: CallOptions,
    ) => Promise<HostAssetSnapshot>;
    clearAsset: (slot: string, opts?: CallOptions) => Promise<void>;
    getPushStatus: (opts?: CallOptions) => Promise<HostPushStatusSnapshot>;
    getPushAgentStatus: (opts?: CallOptions) => Promise<HostPushAgentPublicStatus>;
    setPushPreferences: (
      patch: HostPushPreferencesPatch,
      opts?: CallOptions,
    ) => Promise<HostPushStatusSnapshot>;
    setPushMutedDomain: (
      domainId: string,
      muted: boolean,
      opts?: CallOptions,
    ) => Promise<HostPushStatusSnapshot>;
    triggerPushSync: (opts?: CallOptions) => Promise<HostPushStatusSnapshot>;
  };
  shell: {
    exec: (
      cwd: string | null | undefined,
      command: string,
      opts?: ShellExecOptions,
    ) => Promise<ShellExecResult>;
    ptyOpen: (
      opts?: { initialCwd?: string; rows?: number; cols?: number; signal?: AbortSignal },
    ) => Promise<ShellPtyOpenResult>;
    ptyWrite: (
      ptyId: number,
      input: Uint8Array,
      opts?: CallOptions,
    ) => Promise<ShellPtyPollResult>;
    ptyResize: (
      ptyId: number,
      rows: number,
      cols: number,
      opts?: CallOptions,
    ) => Promise<void>;
    ptyTranscript: (ptyId: number, opts?: CallOptions) => Promise<ShellCommandRecord[]>;
    ptyClose: (ptyId: number, opts?: CallOptions) => Promise<void>;
    reset: (opts?: CallOptions) => Promise<void>;
  };
  http: {
    fetch: (req: HttpRequest, opts?: CallOptions) => Promise<HttpFetchResponse>;
    stream: (
      req: HttpRequest,
      onChunk: (chunk: Uint8Array) => void,
      opts?: CallOptions,
    ) => Promise<HttpStreamMeta>;
  };
  media: {
    startAudioCapture: (opts?: CallOptions) => Promise<{ sampleRate: number }>;
    stopAudioCapture: (opts?: CallOptions) => Promise<CapturedAudioResult | null>;
    cancelAudioCapture: (opts?: CallOptions) => Promise<void>;
    onAudioCaptureLevel: (fn: (ev: MediaCaptureLevelEvent) => void) => () => void;
    sanitizeRaster: (
      bytes: Uint8Array,
      bounds?: Partial<SafeImageBounds>,
      opts?: CallOptions,
    ) => Promise<SafeRasterImage>;
    readSafeImage: (
      path: string,
      bounds?: Partial<SafeImageBounds>,
      opts?: CallOptions,
    ) => Promise<SafeRasterImage>;
  };
  members: {
    list: (opts?: CallOptions & { spaceHex?: string }) => Promise<MemberInfo[]>;
    getSelfProfile: (
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<SelfProfileInfo>;
    setSelfProfile: (
      patch: ProfilePatch,
      opts?: CallOptions,
    ) => Promise<SelfProfileInfo>;
    setSpaceProfile: (
      patch: ProfilePatch,
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<SelfProfileInfo>;
    createInvite: (opts: {
      role: GrantableRole;
      audience: GrantAudienceInput;
      expiresAtUnixSecs?: number | null;
      hintSpaceName?: string | null;
      spaceHex?: string;
      signal?: AbortSignal;
    }) => Promise<InviteCreateResult>;
    listGrants: (opts?: CallOptions & { spaceHex?: string }) => Promise<SpaceGrantInfo[]>;
    showInviteCode: (
      grantIdHex: string,
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<{ status: "shown" | "unavailable" }>;
    revokeGrant: (
      grantIdHex: string,
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<GrantRevokeResult>;
    setRole: (
      userHex: string,
      role: GrantableRole,
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<MemberRoleUpdateResult>;
    removeMember: (
      userHex: string,
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<MemberRemoveResult>;
    transferOwnership: (
      newOwnerHex: string,
      opts?: CallOptions & { spaceHex?: string },
    ) => Promise<OwnershipTransferResult>;
  };
}
