export const SPACEKERNEL_ERROR_CODES = [
  "InvalidInput",
  "NotFound",
  "AlreadyExists",
  "DuplicateAccount",
  "PermissionDenied",
  "PermissionPromptRequired",
  "ResourceExhausted",
  "Timeout",
  "Unavailable",
  "WrongPassword",
  "UnsupportedCardType",
  "KeyHostUnavailable",
  "StorageBusy",
  "StorageCorrupt",
  "StorageVersionTooNew",
  "DiskFull",
  "QuotaExceeded",
  "IndeterminateCommit",
  "StorageError",
  "MissingObject",
  "NetworkError",
  "DeviceRetired",
  "Conflict",
  "ReadOnly",
  "NotADirectory",
  "IsADirectory",
  "SessionInvalidated",
  "StaleFocusGrant",
  "Cancelled",
  "Unsupported",
  "Internal",
] as const;

export type SpaceKernelErrorCode = (typeof SPACEKERNEL_ERROR_CODES)[number];

export const VALID_ERROR_CODES: ReadonlySet<SpaceKernelErrorCode> =
  new Set<SpaceKernelErrorCode>(SPACEKERNEL_ERROR_CODES);

export function normalizeErrorCode(
  raw: unknown,
  fallback: SpaceKernelErrorCode = "Internal",
): SpaceKernelErrorCode {
  if (typeof raw === "string" && VALID_ERROR_CODES.has(raw as SpaceKernelErrorCode)) {
    return raw as SpaceKernelErrorCode;
  }
  return fallback;
}

export class SpaceKernelError extends Error {
  readonly code: SpaceKernelErrorCode;

  constructor(code: SpaceKernelErrorCode, message: string) {
    super(message);
    this.name = "SpaceKernelError";
    this.code = code;
  }

  static override [Symbol.hasInstance](instance: unknown): boolean {
    if (this !== SpaceKernelError) {
      return Function.prototype[Symbol.hasInstance].call(this, instance);
    }
    return (
      typeof instance === "object" &&
      instance !== null &&
      instance instanceof Error &&
      instance.name === "SpaceKernelError" &&
      typeof (instance as { code?: unknown }).code === "string"
    );
  }
}

export function isSpaceKernelError(
  err: unknown,
  code?: SpaceKernelErrorCode,
): err is SpaceKernelError {
  if (!(err instanceof SpaceKernelError)) return false;
  return code === undefined || err.code === code;
}

const ERROR_MESSAGES_EN: Record<SpaceKernelErrorCode, string> = {
  InvalidInput: "Invalid input.",
  NotFound: "Target item was not found.",
  AlreadyExists: "An item with that name already exists.",
  DuplicateAccount:
    "This identity is already registered in another account on this device.",
  PermissionDenied: "Permission denied.",
  PermissionPromptRequired: "Permission approval is required before continuing.",
  WrongPassword: "Incorrect recovery password.",
  UnsupportedCardType:
    "This recovery card format is not supported by this version.",
  KeyHostUnavailable: "System key storage is unavailable or locked.",
  StorageBusy: "Workspace storage is already open in another window.",
  StorageCorrupt: "Local storage integrity check failed.",
  StorageVersionTooNew:
    "Local workspace data was created by a newer version. Please update the app.",
  DiskFull: "Insufficient disk space. Free up space and try again.",
  QuotaExceeded:
    "Storage quota exceeded. Reclaim cached space or raise the storage limit.",
  IndeterminateCommit:
    "Storage write outcome was interrupted. Reloading state from disk.",
  StorageError: "Local storage operation failed.",
  MissingObject: "Encrypted file blocks are still syncing.",
  NetworkError: "Peer connection or transfer failed.",
  DeviceRetired: "This device has been retired.",
  Conflict: "A conflicting change occurred. Refresh and try again.",
  ReadOnly: "This location is read-only.",
  NotADirectory: "Path is not a directory.",
  IsADirectory: "Path is a directory.",
  SessionInvalidated: "App session was closed or invalidated.",
  StaleFocusGrant: "Window focus authorization expired.",
  Cancelled: "Operation was cancelled.",
  ResourceExhausted: "Service capacity limit reached. Please try again later.",
  Timeout: "The operation timed out.",
  Unavailable: "Service or resource is currently unavailable.",
  Unsupported: "This operation is not supported in this environment.",
  Internal: "Unexpected workspace error.",
};

const ERROR_MESSAGES_ZH: Record<SpaceKernelErrorCode, string> = {
  InvalidInput: "输入格式无效。",
  NotFound: "未找到目标项目。",
  AlreadyExists: "同名项目已存在。",
  DuplicateAccount: "该身份已添加到此设备上的其他账号。",
  PermissionDenied: "没有执行该操作的权限。",
  PermissionPromptRequired: "继续前需要先确认权限授权。",
  WrongPassword: "恢复密码不正确。",
  UnsupportedCardType: "当前版本不支持该恢复卡片类型。",
  KeyHostUnavailable: "系统密钥存储不可用或未解锁。",
  StorageBusy: "工作区存储正在被其他窗口或进程占用。",
  StorageCorrupt: "本地存储完整性校验失败。",
  StorageVersionTooNew: "本地工作区数据由更新版本创建，请升级应用后再试。",
  DiskFull: "磁盘空间不足，请清理空间后重试。",
  QuotaExceeded: "已超出本地存储配额，请回收缓存或调高存储上限。",
  IndeterminateCommit: "本地存储写入中断，正在从磁盘恢复一致状态。",
  StorageError: "本地存储操作失败。",
  MissingObject: "文件密文块仍在同步中，请稍候。",
  NetworkError: "对等网络连接或传输失败。",
  DeviceRetired: "当前设备已被注销。",
  Conflict: "检测到并发冲突，请刷新后重试。",
  ReadOnly: "该位置为只读，无法写入。",
  NotADirectory: "目标路径不是目录。",
  IsADirectory: "目标路径是目录。",
  SessionInvalidated: "应用会话已关闭或失效。",
  StaleFocusGrant: "窗口焦点授权已过期。",
  Cancelled: "操作已取消。",
  ResourceExhausted: "后台服务容量已达上限，请稍后重试。",
  Timeout: "操作已超时。",
  Unavailable: "服务或资源当前不可用。",
  Unsupported: "当前环境暂不支持此操作。",
  Internal: "工作区发生内部错误。",
};

const FETCH_NETWORK_RE =
  /^(?:failed to fetch|load failed|networkerror\b|fetch failed)/i;

function isZhLocale(locale: string): boolean {
  return String(locale || "").trim().toLowerCase().startsWith("zh");
}

function readSpaceKernelErrorCode(err: unknown): SpaceKernelErrorCode | null {
  if (
    typeof err === "object" &&
    err !== null &&
    err instanceof Error &&
    err.name === "SpaceKernelError"
  ) {
    const code = (err as { code?: unknown }).code;
    if (typeof code === "string" && VALID_ERROR_CODES.has(code as SpaceKernelErrorCode)) {
      return code as SpaceKernelErrorCode;
    }
  }
  return null;
}

export function localizeSpaceKernelErrorCode(
  code: SpaceKernelErrorCode,
  locale: string,
): string {
  const table = isZhLocale(locale) ? ERROR_MESSAGES_ZH : ERROR_MESSAGES_EN;
  return table[code] ?? table.Internal;
}

export function localizeError(
  err: unknown,
  locale: string,
  fallback?: string,
): string {
  const code = readSpaceKernelErrorCode(err);
  if (code) {
    return localizeSpaceKernelErrorCode(code, locale);
  }
  if (err instanceof Error) {
    if (err.name === "AbortError") {
      return localizeSpaceKernelErrorCode("Cancelled", locale);
    }
    const msg = err.message.trim();
    if (msg) {
      if (FETCH_NETWORK_RE.test(msg)) {
        return localizeSpaceKernelErrorCode("NetworkError", locale);
      }
      return msg;
    }
  } else if (typeof err === "string" && err.trim()) {
    return err.trim();
  }
  return fallback && fallback.trim()
    ? fallback
    : localizeSpaceKernelErrorCode("Internal", locale);
}
