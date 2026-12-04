import assert from "node:assert/strict";
import { test } from "node:test";
import { isUpdateInstallStatus, parsePackageSummary } from "./packageSummary.ts";

test("parsePackageSummary preserves kernel approvedCapabilities and recognizes Rust PascalCase UpdateAvailable", () => {
  const summary = parsePackageSummary({
    appId: "com.acme.notes",
    sourceSpaceHex: "a".repeat(64),
    name: { en: "Acme Notes", zh: "Acme 笔记" },
    installStatus: "UpdateAvailable",
    requestedCapabilities: [
      "fs:mount:rw:/data/Notes",
      "io:http:https://api.example.com",
    ],
    approvedCapabilities: ["fs:mount:rw:/data/Notes"],
    sourceHashHex: "1".repeat(64),
    installedHashHex: "2".repeat(64),
  });

  assert.deepEqual(summary.grantedCapabilities, ["fs:mount:rw:/data/Notes"]);
  assert.equal(summary.installStatus, "UpdateAvailable");
  assert.equal(isUpdateInstallStatus(summary.installStatus), true);
  assert.equal(isUpdateInstallStatus("updateAvailable"), true);
  assert.equal(isUpdateInstallStatus("update_available"), true);
  assert.equal(isUpdateInstallStatus("Installed"), false);
  assert.equal(isUpdateInstallStatus("NotInstalled"), false);
  assert.equal(isUpdateInstallStatus(undefined), false);
});
