import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MEMBER_AVATAR_TONE_COUNT,
  hashMemberSeed,
  resolveMemberAvatarInitials,
  resolveMemberAvatarTone,
} from "../src/avatar.ts";

test("hashMemberSeed and resolveMemberAvatarTone are deterministic, case-insensitive, and bounded", () => {
  const lower = "a1b2c3d4".repeat(8);
  const upper = lower.toUpperCase();
  assert.equal(hashMemberSeed(lower), hashMemberSeed(`  ${upper}  `));
  const tone = resolveMemberAvatarTone(lower);
  assert.equal(tone, resolveMemberAvatarTone(upper));
  assert.ok(Number.isInteger(tone) && tone >= 0 && tone < MEMBER_AVATAR_TONE_COUNT);
  assert.equal(resolveMemberAvatarTone(""), 0);

  // Distinct identities spread across multiple palette tones
  const seenTones = new Set();
  for (let i = 0; i < 40; i += 1) {
    seenTones.add(resolveMemberAvatarTone(String(i).padStart(64, "a")));
  }
  assert.ok(seenTones.size >= 6, `Expected broad tone spread, got ${seenTones.size}`);
});

test("resolveMemberAvatarInitials formats multi-word Latin, CJK, single-word, and unnamed hex identities", () => {
  assert.deepEqual(resolveMemberAvatarInitials("Bob Chen", "bb".repeat(32)), {
    text: "BC",
    isHexFallback: false,
  });
  assert.deepEqual(resolveMemberAvatarInitials("alice", "aa".repeat(32)), {
    text: "A",
    isHexFallback: false,
  });
  assert.deepEqual(resolveMemberAvatarInitials("秋意", "cc".repeat(32)), {
    text: "秋",
    isHexFallback: false,
  });
  assert.deepEqual(resolveMemberAvatarInitials("", "deadbeef" + "00".repeat(28)), {
    text: "DE",
    isHexFallback: true,
  });
  assert.deepEqual(resolveMemberAvatarInitials(null, "0x9f8e7d"), {
    text: "9F",
    isHexFallback: true,
  });
  assert.deepEqual(resolveMemberAvatarInitials("", ""), {
    text: "?",
    isHexFallback: false,
  });
});
