import assert from "node:assert/strict";
import test from "node:test";
import {
  SpaceKernelError,
  localizeError,
  localizeSpaceKernelErrorCode,
} from "../src/index.ts";

test("localizeSpaceKernelErrorCode translates all kernel error codes to zh and en", () => {
  assert.equal(
    localizeSpaceKernelErrorCode("PermissionDenied", "zh-CN"),
    "没有执行该操作的权限。",
  );
  assert.equal(
    localizeSpaceKernelErrorCode("PermissionDenied", "en-US"),
    "Permission denied.",
  );
  assert.equal(
    localizeSpaceKernelErrorCode("MissingObject", "zh"),
    "文件密文块仍在同步中，请稍候。",
  );
  assert.equal(
    localizeSpaceKernelErrorCode("StaleFocusGrant", "zh"),
    "窗口焦点授权已过期。",
  );
  assert.equal(
    localizeSpaceKernelErrorCode("DiskFull", "zh"),
    "磁盘空间不足，请清理空间后重试。",
  );
  assert.equal(
    localizeSpaceKernelErrorCode("QuotaExceeded", "en"),
    "Storage quota exceeded. Reclaim cached space or raise the storage limit.",
  );
  assert.equal(
    localizeSpaceKernelErrorCode("IndeterminateCommit", "zh"),
    "本地存储写入中断，正在从磁盘恢复一致状态。",
  );
});

test("localizeError prioritizes SpaceKernelError code over raw English message", () => {
  const err = new SpaceKernelError(
    "PermissionDenied",
    "permission denied: sys:spaces:read required",
  );
  assert.equal(localizeError(err, "zh-CN", "操作失败"), "没有执行该操作的权限。");
  assert.equal(localizeError(err, "en", "Action failed"), "Permission denied.");
});

test("localizeError maps AbortError and fetch network errors", () => {
  const aborted = new Error("The user aborted a request.");
  aborted.name = "AbortError";
  assert.equal(localizeError(aborted, "zh"), "操作已取消。");

  const netErr = new TypeError("Failed to fetch");
  assert.equal(localizeError(netErr, "zh"), "对等网络连接或传输失败。");
});

test("localizeError uses fallback for empty or non-Error values", () => {
  assert.equal(localizeError(null, "zh", "默认失败"), "默认失败");
  assert.equal(localizeError(new Error(""), "zh", "默认失败"), "默认失败");
});
