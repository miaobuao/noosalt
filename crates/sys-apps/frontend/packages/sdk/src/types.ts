export type MemberRole = "Owner" | "Manager" | "Editor" | "Viewer";
export type LaunchMode = "single_instance" | "multi_instance";
export type ProcessKind = "Gui" | "Service";
export type UnitKind = "Surface" | "Service" | "Oneshot";
export type UnitActivation = "Manual" | "OnDemand" | "Eager";
export type PackageAvailabilityScope = "Global" | "SpaceScoped";
export type PackageInstallStatus =
  | "BuiltIn"
  | "NotInstalled"
  | "Installed"
  | "UpdateAvailable";
export type VfsNodeKind = "File" | "Directory" | "CrdtDoc";
export type BindingScope = "Global" | "Space";
export type BindingMatchKind = "Contract" | "Extension" | "MimeExact" | "MimeFamily";

export type NoosaltErrorCode =
  | "InvalidInput"
  | "NotFound"
  | "AlreadyExists"
  | "DuplicateAccount"
  | "PermissionDenied"
  | "KeyHostUnavailable"
  | "StorageBusy"
  | "StorageCorrupt"
  | "StorageError"
  | "MissingObject"
  | "NetworkError"
  | "DeviceRetired"
  | "Conflict"
  | "ReadOnly"
  | "NotADirectory"
  | "IsADirectory"
  | "SessionInvalidated"
  | "Cancelled"
  | "Unsupported"
  | "Internal";

export interface CallOptions {
  signal?: AbortSignal;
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
  pointer: "coarse" | "fine" | string;
  spaceHex: string;
  spaceName: string;
  spaceRole: MemberRole;
  canWriteSpace: boolean;
  isPersonalSpace?: boolean;
  memberCount?: number;
  userHex?: string | null;
  activeSpace?: AvailableSpaceSummary | null;
  availableSpaces?: AvailableSpaceSummary[];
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

export interface VfsMountInfo {
  mountPoint: string;
  writable: boolean;
  source: string;
}

export interface AppMountSpec {
  mountPoint: string;
  spaceSubpath: string;
  writable: boolean;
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
  launchMode: LaunchMode;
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
  name: string;
  version: string;
  entry: string;
  iconDataUrl?: string | null;
  accent?: string | null;
  description?: string | null;
  uiKit: boolean;
  launchMode: LaunchMode;
  builtIn: boolean;
  availability?: PackageAvailabilityScope;
  sourcePath: string;
  installStatus: PackageInstallStatus;
  installedHashHex?: string | null;
  sourceHashHex: string | null;
  requestedMounts: AppMountSpec[];
  approvedMounts: AppMountSpec[];
  requestedCapabilities: string[];
  approvedCapabilities: string[];
  fileHandlers: FileHandlerSpec[];
  services: ServiceSpec[];
  provides: string[];
  units: UnitSummary[];
}

export interface LaunchedProcess {
  pid: number;
  ppid: number | null;
  kind: ProcessKind;
  appId: string;
  sourceSpaceHex?: string | null;
  name: string;
  iconDataUrl?: string | null;
  accent?: string | null;
  uiKit: boolean;
  launchMode: LaunchMode;
  builtIn: boolean;
  treeHashHex: string;
  entryPath: string;
  mounts: VfsMountInfo[];
  capabilities: string[];
  launchUrl?: string | null;
  attachNonce?: string | null;
}

export interface WmWindowOpenedEvent {
  kind: "window-opened";
  reusedExisting: boolean;
  process: LaunchedProcess;
  target: OpenTarget | null;
}

export interface WmTargetUpdatedEvent {
  kind: "target-updated";
  pid: number;
  target: OpenTarget;
}

export interface WmMountsUpdatedEvent {
  kind: "mounts-updated";
  pid: number;
  mounts: VfsMountInfo[];
}

export type WmEvent =
  | WmWindowOpenedEvent
  | WmTargetUpdatedEvent
  | WmMountsUpdatedEvent;

export interface ProcessSummary {
  pid: number;
  ppid: number | null;
  kind: ProcessKind;
  appId: string;
  sourceSpaceHex?: string | null;
  name: string;
  spaceHex: string;
  builtIn: boolean;
  activeTarget: OpenTarget | null;
}

export type VfsWritePolicy =
  | "managers_only"
  | "author_only"
  | "domain_editors"
  | `group:${string}`;

export interface VfsMkdirOptions extends CallOptions {
  writePolicy?: VfsWritePolicy;
}

export interface VfsDirEntry {
  name: string;
  kind: VfsNodeKind;
  size: number;
  readonly: boolean;
  resourceHex?: string | null;
  entryHex?: string | null;
  writePolicy?: VfsWritePolicy | null;
  creatorUserHex?: string | null;
}

export interface VfsStat {
  path: string;
  kind: VfsNodeKind;
  size: number;
  readonly: boolean;
  versionHex?: string | null;
  resourceHex?: string | null;
  entryHex?: string | null;
  writePolicy?: VfsWritePolicy | null;
  creatorUserHex?: string | null;
}

export interface VfsReadChunk {
  data: Uint8Array;
  totalSize: number;
  eof: boolean;
}

export interface VfsFileTip {
  versionHex: string;
  size: number;
}

export interface VfsBeginWriteOptions extends CallOptions {
  expectedVersionHex?: string | null;
  totalSize?: number | null;
}

export interface VfsWriteSession {
  sessionId: string;
  maxChunkBytes: number;
  chunkBytesHint: number;
}

export interface VfsWriteChunkAck {
  sessionId: string;
  receivedBytes: number;
}

export interface FileVersion {
  versionHex: string;
  authorUserHex: string;
  authorDeviceHex: string;
  totalLength: number;
  parentCount: number;
}

export interface BindingEntry {
  scope: BindingScope;
  matchKind: BindingMatchKind;
  key: string;
  targetPackageId: string;
  targetSourceSpaceHex?: string | null;
  targetUnitId?: string | null;
}

export interface MemberInfo {
  userHex: string;
  role: MemberRole;
  isOwner: boolean;
}

export interface PickedFilePayload {
  name: string;
  bytes: Uint8Array;
}

export interface SysOpenResult {
  status: "opened" | "no_handler" | "cancelled";
  mime?: string | null;
  targetName?: string | null;
}

export interface BeginSaveAsOptions extends CallOptions {
  totalSize?: number | null;
}

export interface SaveAsStreamSession {
  sessionId: string;
  maxChunkBytes: number;
  chunkBytesHint: number;
}

export interface CrdtDocState {
  text: string;
  map: unknown;
  list: unknown;
  frontiers: string[];
  tips: string[];
  opCount: number;
}

export interface CrdtSnapshotExportResult {
  destPath: string;
  byteLen: number;
  state: CrdtDocState;
}

export interface ShellExecResult {
  stdout: string;
  stderr: string;
  exitCode: number;
  cwd: string;
}

export type ShellPtyStatus = "Idle" | "Exited";

export interface ShellPtyOpenResult {
  ptyId: number;
  status: ShellPtyStatus;
  exitCode: number | null;
  output: Uint8Array;
}

export interface ShellPtyPollResult {
  status: ShellPtyStatus;
  exitCode: number | null;
  output: Uint8Array;
}

export interface ShellCommandRecord {
  command: string;
  output: string;
  outputTruncated: boolean;
  exitCode: number;
}

export type GrantAudienceKind = "targeted" | "open";

export interface SpaceGrantInfo {
  grantIdHex: string;
  domainHex: string;
  spaceHex?: string | null;
  issuerHex: string;
  role: MemberRole;
  includeHistory: boolean;
  audienceKind: GrantAudienceKind;
  targetUserHex?: string | null;
  maxUses?: number | null;
  expiresAtUnixSecs?: number | null;
  uses: number;
  revoked: boolean;
  expired: boolean;
  exhausted: boolean;
}

export interface GrantRevokeResult {
  executed: boolean;
  controlHex?: string | null;
  operationHex?: string | null;
}

export interface InviteCreateResult {
  cancelled?: boolean;
  created?: boolean;
  invitationHex?: string;
  domainHex?: string;
  role?: string;
  restricted?: boolean;
}

export type ConversationKind = "SpaceChannel" | "Dm" | "PrivateGroup";
export type ConversationDeliveryStatus = "Pending" | "CustodianStored" | "Delivered";
export type EffectiveMessageDeliveryStatus = ConversationDeliveryStatus | "Read";

export interface ConversationReceiptWatermark {
  userHex: string;
  upToMessageId: string;
  upToSentAtMs: number;
}

export interface ConversationReceiptsResult {
  delivered: ConversationReceiptWatermark[];
  read: ConversationReceiptWatermark[];
}

export interface ConversationMarkReadResult {
  conversationId: string;
  upToMessageId: string;
  upToSentAtMs: number;
  deliveredDirect: number;
  storedCustodians: number;
  broadcast: boolean;
}

export interface RealtimeEventPayload {
  kind: "delta" | "presence";
  path: string;
  domainHex: string;
  resourceHex: string;
  senderUserHex: string;
  senderDeviceHex: string;
  cursor?: number;
  selectionEnd?: number;
  status?: string;
}

export interface EventBusEventPayload {
  topic: string;
  senderAppId: string;
  senderPid: number;
  spaceHex: string;
  publishedAtMs: number;
  payload: unknown;
}

export interface UnitTriggerMatchInfo {
  appId: string;
  sourceSpaceHex?: string | null;
  unitId: string;
  unitKind: UnitKind;
  activation: UnitActivation;
  trigger: Record<string, unknown>;
}

export interface ConversationSummary {
  conversationId: string;
  kind: ConversationKind;
  domainHex: string;
  parentSpaceHex: string;
  title: string;
  participantUserHexes: string[];
  createdAtMs: number;
  parentAccessBlocked: boolean;
  removedParticipantHexes: string[];
  inviteDeliveryStatus?: ConversationDeliveryStatus;
}

export interface ConversationAttachmentRef {
  name: string;
  resourceHex: string;
  size: number;
}

export interface ConversationAttachmentInput {
  resourceHex: string;
  name?: string | null;
}

export interface ConversationAttachmentUploadBeginParams {
  conversationId: string;
  name?: string | null;
  totalSize?: number | null;
}

export interface ConversationAttachmentUploadSession {
  uploadId: string;
  maxChunkBytes: number;
  chunkBytesHint: number;
}

export interface ConversationAttachmentUploadChunkParams {
  uploadId: string;
  offset: number;
  bytes: Uint8Array;
}

export interface ConversationAttachmentUploadChunkAck {
  uploadId: string;
  receivedBytes: number;
}

export interface ConversationAttachmentRangeParams {
  conversationId: string;
  resourceHex: string;
  offset: number;
  len: number;
}

export interface ConversationAttachmentRangeChunk {
  offset: number;
  totalSize: number;
  eof: boolean;
  data: Uint8Array;
}

export interface ListConversationMessagesParams {
  conversationId: string;
  limit?: number;
}

export interface ConversationMessage {
  messageId: string;
  resourceHex: string;
  authorUserHex: string;
  authorDeviceHex: string;
  body: string;
  sentAtMs: number;
  attachments: ConversationAttachmentRef[];
  deliveryStatus: ConversationDeliveryStatus;
}

export interface CreatePrivateConversationResult {
  conversation: ConversationSummary;
  inviteFilePath: string;
  inviteDeliveryStatus?: ConversationDeliveryStatus;
}

export interface SendConversationMessageResult {
  message: ConversationMessage;
  deduplicated: boolean;
}

export interface ServiceEvent {
  connectionId: string;
  serviceId: string;
  appId?: string;
  channel?: string;
  senderUserHex?: string;
  senderDeviceHex?: string;
  payload: Uint8Array;
  raw: Record<string, unknown>;
}

export interface NoosaltServiceConnection {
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

export interface SessionMeta {
  abiVersion: 1;
  pid?: number;
  ppid?: number | null;
  appId?: string;
  sourceSpaceHex?: string | null;
  name?: string;
  iconDataUrl?: string | null;
  accent?: string | null;
  kind?: ProcessKind;
  builtIn?: boolean;
  mounts?: VfsMountInfo[];
  capabilities?: string[];
  launchTarget?: OpenTarget | null;
  env?: AppEnv;
  tokens?: Record<string, string>;
}

export interface PackageCallOptions extends CallOptions {
  sourceSpaceHex?: string | null;
}

export interface ShellExecOptions extends CallOptions {
  readOnly?: boolean;
}

export interface NoosaltApi {
  abiVersion: 1;
  ready: () => Promise<SessionMeta>;
  info: () => SessionMeta;
  env: () => AppEnv;
  tokens: () => Record<string, string>;
  capabilities: () => string[];
  tokensToCss: (tokens: Record<string, string>, env?: Partial<AppEnv>) => string;
  onEnvChange: (fn: (meta: SessionMeta) => void) => () => void;
  onHostUpdate: (fn: (meta: SessionMeta) => void) => () => void;
  onSpaceChange: (fn: (msg: unknown) => void) => () => void;
  onOpenTarget: (fn: (target: OpenTarget) => void) => () => void;
  onPackagesChange: (fn: (msg: unknown) => void) => () => void;
  connect: (
    serviceId: string,
    versionRange?: string,
    opts?: CallOptions,
  ) => Promise<NoosaltServiceConnection>;
  vfs: {
    stat: (path: string, opts?: CallOptions) => Promise<VfsStat>;
    readdir: (path: string, opts?: CallOptions) => Promise<VfsDirEntry[]>;
    readText: (path: string, opts?: CallOptions) => Promise<string>;
    readBytes: (path: string, opts?: CallOptions) => Promise<Uint8Array>;
    writeText: (path: string, text: string, opts?: CallOptions) => Promise<void>;
    writeBytes: (
      path: string,
      bytes: Uint8Array,
      opts?: CallOptions,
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
    ) => Promise<VfsReadChunk>;
    writeCas: (
      path: string,
      content: Uint8Array | string,
      expectedVersionHex: string | null,
      opts?: CallOptions,
    ) => Promise<string | null>;
    beginWrite: (path: string, opts?: VfsBeginWriteOptions) => Promise<VfsWriteSession>;
    writeChunk: (
      sessionId: string,
      offset: number,
      data: Uint8Array,
      opts?: CallOptions,
    ) => Promise<VfsWriteChunkAck>;
    commitWrite: (sessionId: string, opts?: CallOptions) => Promise<string | null>;
    abortWrite: (sessionId: string, opts?: CallOptions) => Promise<void>;
    close: (handleId: number, opts?: CallOptions) => Promise<void>;
    readTips: (path: string, opts?: CallOptions) => Promise<VfsFileTip[]>;
    readVersionBytes: (
      path: string,
      versionHex: string,
      opts?: CallOptions,
    ) => Promise<Uint8Array>;
    readVersionText: (
      path: string,
      versionHex: string,
      opts?: CallOptions,
    ) => Promise<string>;
    mergeWrite: (
      path: string,
      parentVersionHexes: string[],
      content: Uint8Array | string,
      opts?: CallOptions,
    ) => Promise<string | null>;
    mkdir: (path: string, opts?: VfsMkdirOptions) => Promise<void>;
    remove: (path: string, opts?: CallOptions) => Promise<void>;
    rename: (from: string, to: string, opts?: CallOptions) => Promise<void>;
    mounts: (opts?: CallOptions) => Promise<VfsMountInfo[]>;
    history: (path: string, opts?: CallOptions) => Promise<FileVersion[]>;
  };
  crdt: {
    open: (path: string, opts?: CallOptions) => Promise<CrdtDocState>;
    edit: (path: string, edit: unknown, opts?: CallOptions) => Promise<CrdtDocState>;
    shallowSnapshot: (
      path: string,
      destPath: string,
      opts?: CallOptions,
    ) => Promise<CrdtSnapshotExportResult>;
    cleanSnapshot: (
      path: string,
      destPath: string,
      opts?: CallOptions,
    ) => Promise<CrdtSnapshotExportResult>;
  };
  sys: {
    open: (
      path: string,
      opts?: { action?: "view" | "edit"; forceChooser?: boolean; signal?: AbortSignal },
    ) => Promise<SysOpenResult>;
    saveAs: (
      suggestedName: string,
      content: string | Uint8Array | { text?: string; bytes?: Uint8Array },
      opts?: Record<string, unknown> & CallOptions,
    ) => Promise<OpenTarget | null>;
    beginSaveAs: (
      suggestedName: string,
      opts?: BeginSaveAsOptions,
    ) => Promise<SaveAsStreamSession | null>;
    writeSaveAsChunk: (
      sessionId: string,
      offset: number,
      data: Uint8Array,
      opts?: CallOptions,
    ) => Promise<VfsWriteChunkAck>;
    commitSaveAsStream: (sessionId: string, opts?: CallOptions) => Promise<OpenTarget>;
    abortSaveAs: (sessionId: string, opts?: CallOptions) => Promise<void>;
    requestMount: (
      mountPointOrOpts:
        | string
        | {
            mountPoint: string;
            spaceSubpath: string;
            writable: boolean;
            appName?: string;
            signal?: AbortSignal;
          },
      spaceSubpath?: string,
      writable?: boolean,
      appName?: string,
      opts?: CallOptions,
    ) => Promise<VfsMountInfo[]>;
    requestSpaceMount: (opts: {
      spaceHex: string;
      mountPoint: string;
      spaceSubpath?: string;
      writable?: boolean;
      signal?: AbortSignal;
    }) => Promise<VfsMountInfo[]>;
    revokeMount: (mountPoint: string, opts?: CallOptions) => Promise<VfsMountInfo[]>;
    pickFiles: (opts?: CallOptions) => Promise<PickedFilePayload[]>;
    launchTarget: () => OpenTarget | null;
  };
  pkg: {
    listInstalled: (opts?: CallOptions) => Promise<PackageSummary[]>;
    listCatalog: (opts?: CallOptions) => Promise<PackageSummary[]>;
    inspect: (appId: string, opts?: PackageCallOptions) => Promise<PackageSummary>;
    install: (
      appId: string,
      opts?: PackageCallOptions,
    ) => Promise<{ cancelled?: boolean; summary?: PackageSummary; killedPids?: number[] }>;
    update: (
      appId: string,
      opts?: PackageCallOptions,
    ) => Promise<{ cancelled?: boolean; summary?: PackageSummary; killedPids?: number[] }>;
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
    spawn: (
      appId: string,
      opts?: ({ sourceSpaceHex?: string | null } & Record<string, unknown>) & CallOptions,
    ) => Promise<LaunchedProcess>;
    list: (opts?: CallOptions) => Promise<ProcessSummary[]>;
    kill: (pid: number, opts?: CallOptions) => Promise<number[]>;
  };
  wm: {
    setActiveWindow: (pid: number | null, opts?: CallOptions) => Promise<void>;
    grantMount: (
      targetPid: number,
      opts?: {
        mountPoint?: string;
        spaceSubpath?: string;
        writable?: boolean;
        appName?: string;
        signal?: AbortSignal;
      },
    ) => Promise<VfsMountInfo[]>;
    onWindowEvent: (fn: (ev: WmEvent) => void) => () => void;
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
  members: {
    list: (opts?: CallOptions) => Promise<MemberInfo[]>;
    createInvite: (
      opts?: {
        role?: MemberRole;
        expectedUserHex?: string | null;
        maxUses?: number | null;
        expiresAtUnixSecs?: number | null;
        signal?: AbortSignal;
      },
    ) => Promise<InviteCreateResult>;
    listGrants: (opts?: CallOptions) => Promise<SpaceGrantInfo[]>;
    revokeGrant: (grantIdHex: string, opts?: CallOptions) => Promise<GrantRevokeResult>;
  };
}
