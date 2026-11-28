import assert from "node:assert/strict";
import { test } from "node:test";
import {
  MEMBER_AVATAR_TONE_COUNT,
  hashMemberSeed,
  resolveMemberAvatarInitials,
  resolveMemberAvatarTone,
} from "../src/avatar.ts";
import {
  clampAvatarCropPan,
  inspectAvatarInputBytes,
} from "../src/avatarCodec.ts";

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

test("inspectAvatarInputBytes distinguishes static raster, animated GIF/WebP, APNG, and SVG", () => {
  const makePng = (extraChunk) => {
    const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    const chunk = (type, data) => {
      const out = new Uint8Array(12 + data.length);
      const dv = new DataView(out.buffer);
      dv.setUint32(0, data.length, false);
      for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
      out.set(data, 8);
      return out;
    };
    const ihdr = chunk("IHDR", new Uint8Array(13));
    const extra = extraChunk ? chunk(extraChunk, new Uint8Array(8)) : new Uint8Array(0);
    const iend = chunk("IEND", new Uint8Array(0));
    const out = new Uint8Array(sig.length + ihdr.length + extra.length + iend.length);
    let pos = 0;
    out.set(sig, pos);
    pos += sig.length;
    out.set(ihdr, pos);
    pos += ihdr.length;
    out.set(extra, pos);
    pos += extra.length;
    out.set(iend, pos);
    return out;
  };
  const makeGif = (frames) => {
    const bytes = [...new TextEncoder().encode("GIF89a"), 1, 0, 1, 0, 0, 0, 0];
    for (let i = 0; i < frames; i++) {
      bytes.push(0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 1, 0x44, 0);
    }
    bytes.push(0x3b);
    return new Uint8Array(bytes);
  };
  const makeWebp = (animated) => {
    const chunks = [];
    const vp8x = new Uint8Array(10);
    if (animated) vp8x[0] = 0x02;
    chunks.push(["VP8X", vp8x]);
    if (animated) chunks.push(["ANIM", new Uint8Array(6)]);
    let bodyLen = 4;
    for (const [, payload] of chunks) {
      bodyLen += 8 + payload.length + (payload.length & 1);
    }
    const out = new Uint8Array(8 + bodyLen);
    const dv = new DataView(out.buffer);
    out.set(new TextEncoder().encode("RIFF"), 0);
    dv.setUint32(4, bodyLen, true);
    out.set(new TextEncoder().encode("WEBP"), 8);
    let pos = 12;
    for (const [fourcc, payload] of chunks) {
      out.set(new TextEncoder().encode(fourcc), pos);
      dv.setUint32(pos + 4, payload.length, true);
      out.set(payload, pos + 8);
      pos += 8 + payload.length + (payload.length & 1);
    }
    return out;
  };

  assert.equal(
    inspectAvatarInputBytes(new TextEncoder().encode("<svg><script/></svg>")),
    "svg",
  );
  assert.equal(inspectAvatarInputBytes(makePng(null)), "static_raster");
  assert.equal(inspectAvatarInputBytes(makePng("acTL")), "apng");
  assert.equal(inspectAvatarInputBytes(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), "static_raster");
  assert.equal(inspectAvatarInputBytes(makeGif(1)), "static_raster");
  assert.equal(inspectAvatarInputBytes(makeGif(3)), "animated_gif");
  assert.equal(inspectAvatarInputBytes(makeWebp(false)), "static_raster");
  assert.equal(inspectAvatarInputBytes(makeWebp(true)), "animated_webp");
  assert.equal(inspectAvatarInputBytes(new Uint8Array([1, 2, 3, 4])), "unsupported");
});

test("clampAvatarCropPan bounds drag offset to cover the viewport", () => {
  assert.deepEqual(clampAvatarCropPan(500, 50, 480, 240, 240, 1), { x: 120, y: 0 });
  assert.deepEqual(clampAvatarCropPan(-500, -50, 480, 240, 240, 1), { x: -120, y: 0 });
  assert.deepEqual(clampAvatarCropPan(80, -200, 256, 256, 240, 2), { x: 80, y: -120 });
});
