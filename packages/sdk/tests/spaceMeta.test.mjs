import assert from "node:assert/strict";
import { test } from "node:test";
import {
  SPACE_DATA_DIR,
  SPACE_META_AVATARS_DIR,
  SPACE_META_DIR,
  SPACE_META_INFO_DIR,
  SPACE_META_INFO_PATH,
  SPACE_META_MEMBERS_DIR,
  SPACE_META_PROFILES_PATH,
  initializeSpaceVolume,
  normalizeSpaceName,
  parseSpaceMetaJson,
  readSpaceMetaFromFs,
  resolveSpaceDisplayName,
  serializeSpaceMetaJson,
  spaceInfoPath,
  writeSpaceMetaToFs,
} from "../src/spaceMeta.ts";
import { readSpaceProfilesFromFs } from "../src/memberProfiles.ts";

const ALICE = "11".repeat(32);
const SPACE_A = "aa".repeat(32);
const DIGEST_1 = `blake3:${"1a".repeat(32)}`;
const enc = new TextEncoder();
const dec = new TextDecoder();

function makeErr(code, message) {
  const err = new Error(message || code);
  err.code = code;
  return err;
}

function createMockVolumeFs(selfHex = ALICE) {
  const files = new Map();
  const dirs = new Map();
  const logs = new Map();
  const ops = [];
  let seq = 1;

  return {
    files,
    dirs,
    logs,
    ops,
    async stat(path) {
      const f = files.get(path);
      if (f) {
        return {
          path,
          kind: "File",
          size: f.bytes.byteLength,
          readonly: false,
          writePolicy: f.writePolicy ?? null,
          creatorUserHex: selfHex,
        };
      }
      if (dirs.has(path)) {
        return {
          path,
          kind: "Directory",
          size: 0,
          readonly: false,
          writePolicy: dirs.get(path) ?? null,
        };
      }
      if (logs.has(path)) {
        return {
          path,
          kind: "AppendLog",
          size: 0,
          readonly: false,
          writePolicy: logs.get(path).writePolicy ?? null,
        };
      }
      throw makeErr("NotFound", path);
    },
    async readdir(path) {
      const prefix = path.endsWith("/") ? path : `${path}/`;
      const out = [];
      for (const [k, v] of files.entries()) {
        if (!k.startsWith(prefix)) continue;
        const rest = k.slice(prefix.length);
        if (rest.includes("/")) continue;
        out.push({
          name: rest,
          kind: "File",
          size: v.bytes.byteLength,
          readonly: false,
          writePolicy: v.writePolicy ?? null,
          creatorUserHex: selfHex,
        });
      }
      return out;
    },
    async readBytes(path) {
      const f = files.get(path);
      if (!f) throw makeErr("NotFound", path);
      return new Uint8Array(f.bytes);
    },
    async readText(path) {
      const f = files.get(path);
      if (!f) throw makeErr("NotFound", path);
      return dec.decode(f.bytes);
    },
    async writeBytes(path, bytes, opts) {
      ops.push(["writeBytes", path, opts?.writePolicy ?? null]);
      files.set(path, {
        bytes: new Uint8Array(bytes),
        writePolicy: opts?.writePolicy ?? null,
      });
    },
    async writeText(path, text, opts) {
      ops.push(["writeText", path, opts?.writePolicy ?? null]);
      files.set(path, {
        bytes: enc.encode(text),
        writePolicy: opts?.writePolicy ?? null,
      });
    },
    async remove(path) {
      if (!files.delete(path)) throw makeErr("NotFound", path);
    },
    async mkdir(path, opts) {
      if (dirs.has(path)) throw makeErr("AlreadyExists", path);
      ops.push(["mkdir", path, opts?.writePolicy ?? null]);
      dirs.set(path, opts?.writePolicy ?? null);
    },
    log: {
      async create(path, opts) {
        if (logs.has(path)) throw makeErr("AlreadyExists", path);
        ops.push(["createLog", path, opts?.writePolicy ?? null]);
        logs.set(path, { writePolicy: opts?.writePolicy ?? null, events: [] });
      },
      async append(path, content) {
        const entry = logs.get(path);
        if (!entry) throw makeErr("NotFound", path);
        const recHex = `${(seq++).toString(16).padStart(64, "0")}`;
        const ev = {
          subkeyOwnerHex: selfHex,
          subkeyNonceHex: `${(seq++).toString(16).padStart(32, "0")}`,
          subkeyIdHex: recHex,
          authorUserHex: selfHex,
          latestCausalHeight: 1,
          latestRecordHex: recHex,
          activeRecordHexes: [recHex],
          hasConflict: false,
          redacted: false,
          body: content instanceof Uint8Array ? new Uint8Array(content) : enc.encode(String(content)),
        };
        entry.events.push(ev);
        return ev;
      },
      async mutate() {
        throw makeErr("Unsupported", "unused");
      },
      async read(path) {
        const entry = logs.get(path);
        if (!entry) throw makeErr("NotFound", path);
        return { events: entry.events.slice(), nextCursor: null };
      },
    },
  };
}

test("spaceMeta validates names, enforces strict v1 version gate, and preserves additive v1 fields", async () => {
  assert.equal(normalizeSpaceName("  Design Studio  "), "Design Studio");
  assert.throws(() => normalizeSpaceName("   "), /must not be empty/);
  assert.throws(() => normalizeSpaceName("bad\u202ename"), /control or bidirectional/);
  assert.throws(() => normalizeSpaceName("a".repeat(129)), /at most 128/);

  assert.equal(resolveSpaceDisplayName(SPACE_A, true, null), "Personal");
  assert.equal(resolveSpaceDisplayName(SPACE_A, false, null), SPACE_A.slice(0, 8));
  assert.equal(resolveSpaceDisplayName(SPACE_A, false, "  Team Alpha "), "Team Alpha");

  const parsed = parseSpaceMetaJson(
    JSON.stringify({ schema_version: 1, name: "Studio", extra_flag: true }),
  );
  assert.equal(parsed.meta.name, "Studio");
  assert.equal(parsed.unknownFields.extra_flag, true);

  const reserialized = serializeSpaceMetaJson({ name: "Studio v2" }, parsed.unknownFields);
  const reparsed = JSON.parse(reserialized);
  assert.equal(reparsed.schema_version, 1);
  assert.equal(reparsed.name, "Studio v2");
  assert.equal(reparsed.extra_flag, true);

  // Reject schema_version > 1 fail-closed
  assert.throws(
    () => parseSpaceMetaJson(JSON.stringify({ schema_version: 2, name: "Future" })),
    (err) => err && err.code === "StorageVersionTooNew",
  );

  // writeSpaceMetaToFs preserves unknown fields and refuses overwriting v2
  const fs = createMockVolumeFs();
  await fs.writeText(
    spaceInfoPath(SPACE_A),
    JSON.stringify({ schema_version: 1, name: "Old", future_note: "keep" }),
  );
  await writeSpaceMetaToFs(fs, { name: "Renamed" }, { spaceHex: SPACE_A });
  const stored = JSON.parse(await fs.readText(spaceInfoPath(SPACE_A)));
  assert.equal(stored.name, "Renamed");
  assert.equal(stored.future_note, "keep");
  assert.equal(fs.files.get(spaceInfoPath(SPACE_A)).writePolicy, "managers_only");

  const v2Raw = JSON.stringify({ schema_version: 2, name: "Future" });
  await fs.writeText(spaceInfoPath(SPACE_A), v2Raw);
  await assert.rejects(
    () => writeSpaceMetaToFs(fs, { name: "Overwrite" }, { spaceHex: SPACE_A }),
    (err) => err && err.code === "StorageVersionTooNew",
  );
  assert.equal(await fs.readText(spaceInfoPath(SPACE_A)), v2Raw);
});

test("initializeSpaceVolume provisions canonical policies, /.meta/space/info.json, and founder profile", async () => {
  const fs = createMockVolumeFs(ALICE);
  const avatarBytes = new Uint8Array([1, 2, 3, 4]);
  const meta = await initializeSpaceVolume(fs, {
    spaceName: "Engineering",
    founderHex: ALICE,
    founderDisplayName: "Alice",
    founderAvatar: {
      meta: {
        digest: DIGEST_1,
        mime: "image/png",
        width: 64,
        height: 64,
        size_bytes: 4,
        frames: 1,
        animated: false,
      },
      bytes: avatarBytes,
    },
    nowMs: 12345,
  });

  assert.equal(meta.name, "Engineering");
  assert.equal(fs.dirs.get(SPACE_DATA_DIR), "domain_editors");
  assert.equal(fs.dirs.get(SPACE_META_DIR), "managers_only");
  assert.equal(fs.dirs.get(SPACE_META_INFO_DIR), "managers_only");
  assert.equal(fs.dirs.get(SPACE_META_MEMBERS_DIR), "managers_only");
  assert.equal(fs.dirs.get(SPACE_META_AVATARS_DIR), "domain_editors");
  assert.equal(fs.logs.get(SPACE_META_PROFILES_PATH).writePolicy, "domain_editors");
  assert.equal(fs.files.get(SPACE_META_INFO_PATH).writePolicy, "managers_only");

  const readBack = await readSpaceMetaFromFs(fs);
  assert.deepEqual(readBack, { name: "Engineering" });

  const profiles = await readSpaceProfilesFromFs(fs, SPACE_META_MEMBERS_DIR);
  const alice = profiles.get(ALICE);
  assert.equal(alice.entry.displayName, "Alice");
  assert.equal(alice.entry.avatar?.digest, DIGEST_1);
});
