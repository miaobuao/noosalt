export type ClientErrorCode =
  | "InvalidInput"
  | "NotFound"
  | "AlreadyExists"
  | "DuplicateAccount"
  | "PermissionDenied"
  | "PermissionPromptRequired"
  | "ResourceExhausted"
  | "Timeout"
  | "WrongPassword"
  | "UnsupportedCardType"
  | "KeyHostUnavailable"
  | "StorageBusy"
  | "StorageCorrupt"
  | "StorageVersionTooNew"
  | "DiskFull"
  | "QuotaExceeded"
  | "IndeterminateCommit"
  | "StorageError"
  | "MissingObject"
  | "NetworkError"
  | "DeviceRetired"
  | "Conflict"
  | "ReadOnly"
  | "NotADirectory"
  | "IsADirectory"
  | "SessionInvalidated"
  | "StaleFocusGrant"
  | "Cancelled"
  | "Unsupported"
  | "Unavailable"
  | "Internal";

export class HostClientError extends Error {
  readonly code: ClientErrorCode;

  constructor(code: ClientErrorCode, message: string) {
    super(message);
    this.name = "HostClientError";
    this.code = code;
  }
}

export type ClientThemeMode = "system" | "light" | "dark";
export type ClientLocale = "system" | "enUs" | "zhCn";
export type ClientUiScaleMode = "auto" | "manual";
export type MemberRole = "Owner" | "Manager" | "Editor" | "Viewer";
export type GrantableRoleKind = "Manager" | "Editor" | "Viewer";
export type HostAssetMediaKind = "image" | "video";

export type PushAgentModeKind = "off" | "private" | "public";

export type PushRegistrationStateKind =
  | "unconfigured"
  | "idle"
  | "registered"
  | "rejected"
  | "error";

export interface DirectoryPushAgentSummary {
  endpointHex: string;
  addrs: string[];
  vapidPublicKeyHex: string;
  label: string | null;
}

export interface PushAgentPublicStatusInfo {
  mode: PushAgentModeKind;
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

export interface IssuedPushInviteInfo {
  tokenIdHex: string;
  label: string;
  inviteUri: string;
  vapidPublicKeyHex: string;
  createdAtMs: number;
}

export interface PushClientStatusInfo {
  enabled: boolean;
  previewEnabled: boolean;
  activeAgentEndpointHex: string | null;
  activeAgentLabel: string | null;
  activeAgentVapidPublicKeyHex: string | null;
  isCustomAgent: boolean;
  customAgentHasToken: boolean;
  hasDeviceSubscription: boolean;
  registrationState: PushRegistrationStateKind;
  acceptedMailboxCount: number;
  truncatedCount: number;
  leaseExpiresAtWallMs: number | null;
  lastError: string | null;
  directoryAgentsCount: number;
  directoryAgents: DirectoryPushAgentSummary[];
  mutedDomainIds: string[];
  includePersonalOnThirdParty: boolean;
}

export interface PushDeviceTargetInput {
  endpoint: string;
  p256dh: string;
  auth: string;
  useVapid?: boolean;
}

export interface PushEnvironmentInfo {
  runtimeKind: "tauri" | "web" | "remote";
  webPushSupported: boolean;
  iosBrowserNotInstalledPwa: boolean;
  notificationPermission: "granted" | "denied" | "default" | "unsupported";
}

export interface PushStatusSnapshot {
  client: PushClientStatusInfo;
  env: PushEnvironmentInfo;
}

export interface NetworkPreferences {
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
  pushAgentMode?: PushAgentModeKind;
  pushAgentAllowedRules?: string[];
  pushAgentMaxMailboxesPerClient?: number;
  pushAgentAllowPreviewForwarding?: boolean;
  pushAgentAllowPrivateLanTargets?: boolean;
  pushAgentVapidSubject?: string;
  androidForegroundSyncEnabled?: boolean;
}

export type BlindCustodianModeKind = "off" | "active" | "draining";

export interface BlindCustodianStatusInfo {
  mode: BlindCustodianModeKind;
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

export interface IssuedBlindAccessTokenInfo {
  tokenIdHex: string;
  label: string;
  quotaMb: number | null;
  connectionUri: string;
  createdAtMs: number;
}

export interface BlindAccessTokenSummary {
  tokenIdHex: string;
  label: string;
  quotaMb: number | null;
  usedBytes: number;
  revoked: boolean;
  createdAtMs: number;
}

export interface DedicatedBlindNodeSummary {
  endpointHex: string;
  addrs: string[];
  label: string | null;
  hasToken: boolean;
  tokenIdHex: string | null;
}

export interface DedicatedBlindNodesView {
  nodes: DedicatedBlindNodeSummary[];
  dedicatedOnly: boolean;
  autoBlindFileMaxMb: number;
}

export interface ClientPreferences {
  themeMode: ClientThemeMode;
  locale: ClientLocale;
  uiScaleMode: ClientUiScaleMode;
  uiScalePct: number;
  surfacePrefs: Record<string, string>;
  network: NetworkPreferences;
}

export interface HostAssetInfo {
  slot: string;
  revision: number;
  fileName: string;
  mime: string;
  kind: HostAssetMediaKind;
  sizeBytes: number;
}

export interface AccountIdentityInfo {
  userHex: string;
  deviceHex: string;
}

export type AccountNodeState =
  | { kind: "closed" }
  | { kind: "open"; nodeId: number }
  | { kind: "failed"; error: { code: ClientErrorCode; message: string } };

export interface AccountSessionInfo {
  accountId: string;
  label: string | null;
  identity: AccountIdentityInfo | null;
  nodeState: AccountNodeState;
  createdAtMs: number;
}

export interface AccountsWorkspace {
  rootDir: string;
  activeAccountId: string;
  accounts: AccountSessionInfo[];
  preferences: ClientPreferences;
}

export type NodeIdentityState =
  | { kind: "uninitialized" }
  | { kind: "locked" }
  | { kind: "unlocked"; userHex: string; deviceHex: string; personalSpaceHex: string };

export type KeySecurityTierKind =
  | "softwareMemory"
  | "fileProtected"
  | "browserSubtleCrypto"
  | "osKeychain"
  | "hardwareBacked";

export interface NodeInit {
  storeHex: string;
  userHex: string;
  deviceHex: string;
  endpointHex: string;
  personalSpaceHex: string;
  recoveryLabel: string | null;
  standalone: boolean;
}

export interface NodeStatus {
  nodeId: number;
  storeHex: string;
  identity: NodeIdentityState;
  endpointHex: string;
  addrs: string[];
  relayUrls?: string[];
  relayConnected?: boolean;
  connectedPeers?: number;
  knownPeers?: number;
  keySecurityTier?: KeySecurityTierKind;
  hasSealedRoot?: boolean;
  recoveryBackupExportedAtMs?: number | null;
  canAssistOfflineSync?: boolean;
}

export type DomainSyncPhaseKind =
  | "idle"
  | "waitingPeer"
  | "waitingHost"
  | "connecting"
  | "syncingMetadata"
  | "syncingBodies";

export interface DomainSyncProgressInfo {
  domainHex: string;
  phase: DomainSyncPhaseKind;
  metaDone: number;
  metaTotal: number;
  filesDone: number;
  filesTotal: number;
  bytesDone: number;
  bytesTotal: number;
}

export type InvitationClaimPhaseKind = "pendingHost" | "admitted" | "rejected";

export interface InvitationClaimedInfo {
  invitationHex: string;
  domainHex: string;
  phase: InvitationClaimPhaseKind;
  hintSpaceName: string | null;
}

export interface PendingInvitationInfo {
  invitationHex: string;
  domainHex: string;
  spaceHex: string | null;
  hintSpaceName: string | null;
  role: GrantableRoleKind;
  phase: InvitationClaimPhaseKind;
  expiresAtUnixSecs: number | null;
  inviterHex: string;
}

export interface KernelSpaceInfo {
  spaceHex: string;
  domainHex: string;
  rootResourceHex: string;
  ownerHex: string;
  role: MemberRole | null;
  memberCount: number;
  cryptoReady: boolean;
  isPersonal: boolean;
}

export interface SpaceInfo extends KernelSpaceInfo {
  name: string;
}

export interface StagedSpaceInfo {
  stagingId: string;
  spaceHex: string;
  domainHex: string;
  rootObjectHex: string;
}

export type HostSpaceFsTarget =
  | { kind: "staging"; stagingId: string }
  | { kind: "space"; spaceHex: string };

export interface InvitationBundlePreview {
  invitationHex: string;
  domainHex: string;
  spaceHex: string | null;
  role: GrantableRoleKind;
  inviterHex: string;
  expiresAtUnixSecs: number | null;
  hintSpaceName: string | null;
}

export interface ExportedRecoveryCard {
  userHex: string;
  cardIdHex: string;
  cardType: string;
  isEncrypted: boolean;
  hint: string | null;
  cardBytes: number[];
  cardArmor: string;
  exportedAtMs: number;
}

export interface StorageOverview {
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
  spaces: Array<{
    spaceHex: string;
    isPersonal: boolean;
    canRemove: boolean;
    totalBytes: number;
    filesBytes: number;
    appDataBytes: number;
    otherBytes: number;
  }>;
}

export interface StorageReclaimResult {
  freedBytes: number;
  freedChunks: number;
  remainingPhysicalBytes: number;
  abortedPendingDeps: boolean;
}

export interface FsMountInfo {
  mountPoint: string;
  readonly: boolean;
  source: string;
}

export interface AppBundleFileInfo {
  path: string;
  mime: string;
  bytes: number[];
}

export interface LaunchedProcessInfo {
  pid: number;
  ppid: number | null;
  kind: "gui" | "service";
  appId: string;
  sourceSpaceHex: string | null;
  personalSpaceHex: string;
  name: Record<string, string>;
  iconDataUrl: string | null;
  uiKit: boolean;
  launchType: "singleton" | "specified" | "multiton";
  treeHashHex: string;
  entryPath: string;
  entryHtml: string;
  appFiles: AppBundleFileInfo[];
  mounts: FsMountInfo[];
  capabilities: string[];
  httpHosts: string[];
}

export interface LaunchedProcessSummary {
  pid: number;
  ppid: number | null;
  kind: "gui" | "service";
  appId: string;
  sourceSpaceHex: string | null;
  personalSpaceHex: string;
  name: Record<string, string>;
  iconDataUrl: string | null;
  uiKit: boolean;
  launchType: "singleton" | "specified" | "multiton";
  treeHashHex: string;
  entryPath: string;
  mounts: FsMountInfo[];
  capabilities: string[];
  httpHosts: string[];
}

export interface NativeSpawnedSurface {
  process: LaunchedProcessSummary;
  launchUrl: string;
  origin: string;
  port: number;
}

export interface NativeSpawnedInstanceResult {
  launched: NativeSpawnedSurface | null;
  eventJson: string;
}

export interface NativeCommittedOpenResult {
  outcome:
    | { kind: "reusedExisting"; value: { pid: number } }
    | { kind: "spawnedNew"; value: NativeSpawnedSurface };
  target: OpenTargetInfo;
  instanceId: string;
  surfaceId: string;
}

export interface WatchEvent {
  kind:
    | "hostChanged"
    | "domainConverged"
    | "spaceChanged"
    | "resourceUpdated"
    | "outboxUpdated"
    | "pairingUpdated"
    | "invitationUpdated"
    | "localRetired"
    | "networkChanged";
  domainHex: string | null;
  spaceHex: string | null;
  resourceHex: string | null;
  ceremonyHex: string | null;
  invitationHex: string | null;
  seq: number;
}

export interface FsWatchEvent {
  pid: number;
  watchId: string;
  path: string;
  lagged: boolean;
}

export interface ServiceEvent {
  pid: number;
  connectionId: string;
  serviceId: string;
  eventJson: string;
  binaryPayload: Uint8Array | number[] | null;
}

export interface ServiceBusDirective {
  kind: "ensureProviderUnit" | "terminateIdleWorker";
  requestId?: string;
  contract?: string;
  appId?: string;
  sourceSpaceHex?: string | null;
  unitId?: string;
  unitKind?: "surface" | "service" | "oneshot";
  callerPid?: number;
  callerIsGui?: boolean;
  pid?: number;
  reason?: string;
}

export interface WatchBatch {
  events: WatchEvent[];
  fsWatchEvents?: FsWatchEvent[];
  serviceEvents: ServiceEvent[];
  serviceDirectives: ServiceBusDirective[];
  nextCursor: number;
  lagged: boolean;
  fault: { code: ClientErrorCode; message: string } | null;
}

export type PermissionTargetInput =
  | { kind: "capability"; key: string }
  | { kind: "httpEndpoint"; scheme: "http" | "https"; host: string; port: number }
  | { kind: "handle"; handleId: string };

export type PermissionDecisionKind = "grantSession" | "grantPersistent" | "prompt" | "deny";

export interface PermissionRequestOutcomeInfo {
  state: "granted" | "prompt" | "denied";
  persistence: "session" | "persistent" | null;
  approvalId: string | null;
  reason: string | null;
  handle: PickedHandleInfo | null;
}

export interface PickedHandleInfo {
  handleId: string;
  kind: "file" | "directory";
  path: string;
  displayName: string;
  writable: boolean;
  persistent: boolean;
  spaceHex: string | null;
  size: number | null;
}

export interface PermissionCommitInfo {
  state: "granted" | "prompt" | "denied";
  persistence: "session" | "persistent" | null;
  handle: PickedHandleInfo | null;
  updates: Array<{
    pid: number;
    mounts: FsMountInfo[];
    capabilities: string[];
  }>;
}

export interface HostInvokeResponse<T = unknown> {
  result: T;
  binary: Uint8Array | null;
}

export interface NativeUiRpcRequest {
  requestId: string;
  nodeId?: number;
  pid: number;
  method: string;
  params: Record<string, unknown>;
  connectionId?: string | null;
}

export interface HostVersionManifest {
  version?: string;
  buildId: string;
  workerScript: string;
  hostWasmJs: string;
  hostWasmBg: string;
  shellWasmJs?: string;
  shellWasmBg?: string;
  pushSwWasmBg?: string;
}

export type SpaceBindingInfo =
  | { kind: "all" }
  | { kind: "selected"; spaceHexes: string[] };

export interface SpaceMountBindingInput {
  capabilityKey: string;
  binding: SpaceBindingInfo;
}

export interface ServiceProviderCandidateInfo {
  appId: string;
  sourceSpaceHex: string | null;
  packageRefKey: string;
  unitId: string;
  unitKind: "surface" | "service" | "oneshot";
  name: Record<string, string>;
  iconDataUrl: string | null;
  isBound: boolean;
}

export interface OpenTargetInfo {
  handleId: string;
  path: string;
  displayPath: string;
  name: string;
  mime: string;
  action: "view" | "edit";
  writable: boolean;
}

export interface OpenHandlerCandidateInfo {
  appId: string;
  sourceSpaceHex: string | null;
  name: Record<string, string>;
  iconDataUrl: string | null;
  handlerId: string;
  tier: "exact" | "family" | "fallback";
  matchReason: string;
}

export interface OpenResolutionInfo {
  path: string;
  fileName: string;
  mime: string;
  extension: string;
  action: "view" | "edit";
  writable: boolean;
  decision:
    | { kind: "autoLaunch"; appId: string; sourceSpaceHex: string | null }
    | { kind: "choose" }
    | { kind: "noHandler" };
  activePref: {
    scope: "global" | "space";
    target: { appId: string; sourceSpaceHex: string | null };
  } | null;
  candidates: OpenHandlerCandidateInfo[];
}

export interface CommittedOpenInfo {
  outcome:
    | { kind: "reusedExisting"; value: { pid: number } }
    | { kind: "spawnedNew"; value: LaunchedProcessInfo };
  target: OpenTargetInfo;
  instanceId: string;
  surfaceId: string;
}

export interface SpacePickerEntryInfo {
  name: string;
  path: string;
  isDir: boolean;
  size: number;
}

export interface DeviceInfo {
  deviceHex: string;
  endpointHex: string;
  isLocal: boolean;
  status: "managementHost" | "active" | "retired";
}

export interface PairingCandidateInfo {
  userHex: string;
  deviceHex: string;
}

export type ApproverPairingStateInfo =
  | { kind: "offered" }
  | { kind: "verified"; candidate: PairingCandidateInfo }
  | { kind: "approved"; candidate: PairingCandidateInfo }
  | { kind: "rejected"; candidate: PairingCandidateInfo | null };

export interface ApproverPairingInfo {
  ceremonyHex: string;
  state: ApproverPairingStateInfo;
}

export interface EnrolleePairingInfo {
  ceremonyHex: string;
  phase: "approverVerified" | "enrolled" | "rejected";
  userHex: string;
  deviceHex: string;
}

export interface PairingOfferInfo {
  ceremonyHex: string;
  bundleHex: string;
}

export interface BundlePreview {
  kind: "pairing" | "invitation" | "recoveryAssist";
  idHex: string;
  userHex: string | null;
  addrs: string[];
}

export interface RecoveryCardPreview {
  cardType: string;
  isEncrypted: boolean;
  userHex: string;
  hint: string | null;
}

export interface PackageSummary {
  appId: string;
  sourceSpaceHex?: string | null;
  sourceSpaceName?: string | null;
  name: Record<string, string>;
  iconDataUrl?: string | null;
  requestedCapabilities: string[];
  grantedCapabilities?: string[];
  installStatus?: string;
  sourceHashHex?: string | null;
  installedHashHex?: string | null;
  fileHandlers?: unknown[];
  services?: unknown[];
  units?: unknown[];
}

export interface RemoteAuthStatus {
  authenticated: boolean;
  csrfToken?: string;
  rootDir?: string;
}

export interface RemoteAuthBridge {
  status(): Promise<RemoteAuthStatus>;
  login(secret: string): Promise<RemoteAuthStatus>;
  logout(): Promise<void>;
  onUnauthorized(fn: () => void): () => void;
}

export interface NativeSpawnedWorker {
  process: LaunchedProcessSummary;
  origin: string;
  bootUrl: string;
  preludeUrl: string;
  entryUrl: string;
  attachNonce: string;
}

export interface HostBridge {
  readonly kind: "tauri" | "web" | "remote";
  readonly remoteAuth?: RemoteAuthBridge;
  init(): Promise<void>;
  defaultRootDir(): Promise<string>;
  getManifest?(): HostVersionManifest;
  invoke<T = unknown>(
    command: string,
    params?: Record<string, unknown>,
    binary?: Uint8Array | null,
  ): Promise<HostInvokeResponse<T>>;
  subscribeEvents(
    nodeId: number,
    cursor: number,
    onBatch: (batch: WatchBatch) => void,
  ): Promise<() => void>;
  // Native-only LocalOriginServer & WebView controls (undefined on Web)
  spawnNativeWorkbench?(args: {
    nodeId: number;
    targetKind: "sessionGraphical" | "sessionRescue";
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeSpawnedSurface>;
  spawnNativeInstance?(args: {
    nodeId: number;
    callerPid: number;
    appId: string;
    sourceSpaceHex?: string | null;
    unitId?: string | null;
    domainHex?: string | null;
    launchOrigin?: string;
    instanceKey?: string | null;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeSpawnedInstanceResult>;
  spawnNativeWorker?(args: {
    nodeId: number;
    appId: string;
    sourceSpaceHex?: string | null;
    unitId: string;
    preludeJs: string;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeSpawnedWorker>;
  commitNativeOpen?(args: {
    nodeId: number;
    callerPid: number;
    desktopPid: number;
    path: string;
    action: "view" | "edit";
    targetAppId: string;
    targetSourceSpaceHex: string | null;
    saveBinding?: Record<string, unknown> | null;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<NativeCommittedOpenResult>;
  pickNativeOsHandles?(args: {
    nodeId: number;
    pid: number;
    kind: "file" | "directory";
    intent: "open" | "save";
    multiple: boolean;
    suggestedName?: string | null;
  }): Promise<{
    status: "granted" | "cancelled" | "unsupported";
    handles: PickedHandleInfo[];
    mounts: FsMountInfo[];
  }>;
  closeNativeSurface?(nodeId: number, pid: number): Promise<void>;
  pushNativeEvent?(
    nodeId: number,
    pid: number,
    eventName: string,
    payload: Record<string, unknown>,
  ): Promise<void>;
  updateNativeTokens?(args: {
    nodeId?: number;
    tokens: Record<string, string>;
    isDark: boolean;
    env: Record<string, unknown>;
  }): Promise<void>;
  clearOriginData?(origin: string): Promise<void>;
  openExternalUrl?(url: string): Promise<void>;
  getNativeUpdateEnv?(): Promise<{
    currentVersion: string;
    platform: "desktop" | "android" | "ios";
    updateConfigured: boolean;
    autoInstallConfigured: boolean;
    releasePageUrl: string | null;
  }>;
  checkNativeAppUpdate?(): Promise<{
    currentVersion: string;
    platform: "desktop" | "android" | "ios";
    manifest: unknown;
    changelog: unknown;
    autoInstallReady: boolean;
  }>;
  installDesktopUpdate?(): Promise<void>;
  onUpdateProgress?(
    handler: (progress: {
      phase: "downloading" | "installing";
      downloadedBytes?: number;
      totalBytes?: number | null;
    }) => void,
  ): Promise<() => void>;
  teardownForAccountSwitch?(): Promise<void>;
  replyNativeUiRpc?(args: {
    requestId: string;
    ok: boolean;
    result?: unknown;
    errorCode?: ClientErrorCode;
    errorMessage?: string;
  }): Promise<void>;
  onNativeSafeMode?(handler: () => void): Promise<() => void>;
  onNativeUiRpc?(handler: (req: NativeUiRpcRequest) => void): Promise<() => void>;
  onVersionMismatch?(handler: (latestBuildId: string) => void): () => void;
  releaseForHandover?(): void;
}
