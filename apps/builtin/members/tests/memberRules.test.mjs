import assert from "node:assert/strict";
import { test } from "node:test";
import {
  canGovernSpaceRole,
  canRevokeGrant,
  sortMembersForDisplay,
} from "../src/memberRules.ts";

test("canGovernSpaceRole allows only Owner and Manager when governance capability is held", () => {
  assert.equal(canGovernSpaceRole(true, "Owner"), true);
  assert.equal(canGovernSpaceRole(true, "Manager"), true);
  assert.equal(canGovernSpaceRole(true, "Editor"), false);
  assert.equal(canGovernSpaceRole(true, "Viewer"), false);
  assert.equal(canGovernSpaceRole(true, undefined), false);
  assert.equal(canGovernSpaceRole(false, "Owner"), false);
});

test("canRevokeGrant allows revoking only active invitations", () => {
  assert.equal(canRevokeGrant("active"), true);
  assert.equal(canRevokeGrant("revoked"), false);
  assert.equal(canRevokeGrant("expired"), false);
  assert.equal(canRevokeGrant("exhausted"), false);
});

test("sortMembersForDisplay orders by role, self first, then display name before userHex", () => {
  const selfHex = "ffff";
  const sorted = sortMembersForDisplay(
    [
      { userHex: "aaaa", role: "Editor", displayName: "Zoe" },
      { userHex: "zzzz", role: "Editor", displayName: "Alice" },
      { userHex: selfHex, role: "Editor", displayName: "Me" },
      { userHex: "bbbb", role: "Owner", displayName: "Boss" },
    ],
    selfHex,
  );
  assert.deepEqual(
    sorted.map((m) => m.displayName),
    ["Boss", "Me", "Alice", "Zoe"],
  );
});
