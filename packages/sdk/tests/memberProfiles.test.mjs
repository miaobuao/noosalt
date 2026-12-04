import assert from "node:assert/strict";
import { test } from "node:test";
import { AVATAR_SAFE_IMAGE_BOUNDS } from "../src/avatarLoader.ts";
import { personalConfigPath } from "../src/pathUtil.ts";
import {
  commitSelfProfileInMount,
  memberAliasesPath,
  memberAvatarFileName,
  normalizeMemberName,
  readMemberAliasesFile,
  readSelfProfileFromFs,
  reduceProfileEvents,
  resolveSpaceMembersFromFs,
  setSelfProfileFs,
  setSpaceMemberProfileFs,
  spaceMembersBasePath,
  writeMemberAliasFile,
} from "../src/memberProfiles.ts";

const ALICE = "11".repeat(32);
const BOB = "22".repeat(32);
const SPACE_A = "aa".repeat(32);
const SPACE_B = "bb".repeat(32);
const HOME_SPACE = "00".repeat(32);
const DIGEST_1 = `blake3:${"1a".repeat(32)}`;
const DIGEST_2 = `blake3:${"2b".repeat(32)}`;
const DIGEST_ORPHAN = `blake3:${"9f".repeat(32)}`;

const enc = new TextEncoder();
const dec = new TextDecoder();

function makeErr(code, message) {
  const e = new Error(message || code);
  e.code = code;
  return e;
}

function createInMemoryFs(selfHex = ALICE) {
  const files = new Map();
  const dirs = new Set([
    "/",
    `/spaces/${HOME_SPACE}/.meta/members`,
    `/spaces/${HOME_SPACE}/.meta/members/avatars`,
    `/spaces/${HOME_SPACE}/data/.config/members`,
  ]);
  const logs = new Map();
  const ops = [];
  let seq = 1;

  function makeEvent(authorHex, nonceHex, body, extra = {}) {
    const recHex = `${(seq++).toString(16).padStart(64, "0")}`;
    return {
      subkeyOwnerHex: extra.subkeyOwnerHex ?? authorHex,
      subkeyNonceHex: nonceHex,
      subkeyIdHex: `${authorHex.slice(0, 32)}${nonceHex.slice(0, 32)}`,
      authorUserHex: authorHex,
      latestCausalHeight: extra.latestCausalHeight ?? 1,
      latestRecordHex: extra.latestRecordHex ?? recHex,
      activeRecordHexes: extra.activeRecordHexes ?? [extra.latestRecordHex ?? recHex],
      hasConflict: Boolean(extra.hasConflict),
      redacted: false,
      body: body instanceof Uint8Array ? new Uint8Array(body) : enc.encode(String(body)),
    };
  }

  const fs = {
    files,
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
          creatorUserHex: f.creatorUserHex ?? selfHex,
        };
      }
      if (dirs.has(path)) {
        return { path, kind: "Directory", size: 0, readonly: false };
      }
      if (logs.has(path)) {
        return { path, kind: "AppendLog", size: 0, readonly: false };
      }
      throw makeErr("NotFound", `not found: ${path}`);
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
          creatorUserHex: v.creatorUserHex ?? selfHex,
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
        creatorUserHex: selfHex,
      });
    },
    async writeText(path, text, opts) {
      ops.push(["writeText", path, opts?.writePolicy ?? null]);
      files.set(path, {
        bytes: enc.encode(text),
        writePolicy: opts?.writePolicy ?? null,
        creatorUserHex: selfHex,
      });
    },
    async remove(path) {
      ops.push(["remove", path]);
      if (!files.delete(path)) throw makeErr("NotFound", path);
    },
    async mkdir(path) {
      dirs.add(path);
    },
    log: {
      async create(path) {
        if (!logs.has(path)) logs.set(path, []);
      },
      async append(path, content) {
        ops.push(["appendLog", path]);
        if (!logs.has(path)) throw makeErr("NotFound", path);
        const ev = makeEvent(selfHex, `${(seq++).toString(16).padStart(32, "0")}`, content);
        logs.get(path).push(ev);
        return ev;
      },
      async mutate(path, ownerHex, nonceHex, _parents, op) {
        ops.push(["mutateLog", path, op.kind, nonceHex]);
        const list = logs.get(path);
        if (!list) throw makeErr("NotFound", path);
        const idx = list.findIndex(
          (e) => e.subkeyOwnerHex === ownerHex && e.subkeyNonceHex === nonceHex,
        );
        if (idx < 0) throw makeErr("NotFound", nonceHex);
        const prev = list[idx];
        const nextRec = `${(seq++).toString(16).padStart(64, "0")}`;
        if (op.kind === "Redact") {
          list[idx] = {
            ...prev,
            latestCausalHeight: prev.latestCausalHeight + 1,
            latestRecordHex: nextRec,
            activeRecordHexes: [nextRec],
            redacted: true,
            body: undefined,
          };
        } else {
          list[idx] = {
            ...prev,
            latestCausalHeight: prev.latestCausalHeight + 1,
            latestRecordHex: nextRec,
            activeRecordHexes: [nextRec],
            redacted: false,
            body: op.body instanceof Uint8Array ? new Uint8Array(op.body) : enc.encode(op.body),
          };
        }
        return nextRec;
      },
      async read(path) {
        const list = logs.get(path);
        if (!list) throw makeErr("NotFound", path);
        return { events: list.slice(), nextCursor: null };
      },
    },
    seedLogEvent(path, authorHex, nonceHex, jsonObj, extra = {}) {
      if (!logs.has(path)) logs.set(path, []);
      const ev = makeEvent(authorHex, nonceHex, JSON.stringify(jsonObj), extra);
      logs.get(path).push(ev);
      return ev;
    },
  };
  return fs;
}

test("normalizeMemberName trims, normalizes empty to null, and rejects control/bidi/oversize input", () => {
  assert.equal(normalizeMemberName("  Alice  "), "Alice");
  assert.equal(normalizeMemberName("   "), null);
  assert.equal(normalizeMemberName(null), null);
  assert.throws(() => normalizeMemberName("bad\u202ename"), /control or bidirectional/);
  assert.throws(() => normalizeMemberName("bad\u0000name"), /control or bidirectional/);
  assert.throws(() => normalizeMemberName("a".repeat(65)), /at most 64/);
});

test("reduceProfileEvents enforces author-binding and arrival-order-independent deterministic ranking without wall-clock LWW", () => {
  const mk = (author, owner, rev, height, recHex, name, updatedAtMs, nonce) => ({
    subkeyOwnerHex: owner,
    subkeyNonceHex: nonce,
    subkeyIdHex: `${owner.slice(0, 32)}${nonce.slice(0, 32)}`,
    authorUserHex: author,
    latestCausalHeight: height,
    latestRecordHex: recHex,
    activeRecordHexes: [recHex],
    hasConflict: false,
    redacted: false,
    body: enc.encode(
      JSON.stringify({
        schema_version: 1,
        profile_rev: rev,
        display_name: name,
        updated_at_ms: updatedAtMs,
      }),
    ),
  });

  // Forged event: BOB tries to write a subkey owned by ALICE -> MUST be ignored.
  const forged = mk(BOB, ALICE, 99, 99, "ff".repeat(32), "Impostor", 9_999_999_999, "aa".repeat(16));
  // Lower profile_rev but MUCH higher wall-clock timestamp -> MUST lose to higher profile_rev.
  const olderRevFutureClock = mk(
    ALICE,
    ALICE,
    1,
    10,
    "ee".repeat(32),
    "Stale Clock Skew",
    9_999_999_999,
    "01".repeat(16),
  );
  // Higher profile_rev with older wall-clock timestamp -> MUST win deterministically.
  const newerRev = mk(
    ALICE,
    ALICE,
    2,
    1,
    "11".repeat(32),
    "Alice Canonical",
    1000,
    "02".repeat(16),
  );

  const forward = reduceProfileEvents([forged, olderRevFutureClock, newerRev]);
  const reversed = reduceProfileEvents([newerRev, olderRevFutureClock, forged]);

  assert.equal(forward.size, 1);
  assert.equal(forward.get(ALICE).entry.displayName, "Alice Canonical");
  assert.equal(forward.get(ALICE).entry.profileRev, 2);
  assert.equal(forward.get(ALICE).redundantSubkeys.length, 1);
  assert.equal(forward.get(ALICE).redundantSubkeys[0].subkeyNonceHex, "01".repeat(16));
  assert.deepEqual(
    forward.get(ALICE).entry.displayName,
    reversed.get(ALICE).entry.displayName,
  );
});

test("commitSelfProfileInMount writes author_only avatar before log, redacts redundant subkeys, and sweeps own orphans only when conflict-free", async () => {
  const fs = createInMemoryFs(ALICE);
  const base = spaceMembersBasePath(HOME_SPACE);
  const orphanOwn = memberAvatarFileName(ALICE, DIGEST_ORPHAN);
  const bobAvatar = memberAvatarFileName(BOB, DIGEST_1);
  fs.files.set(`${base}/avatars/${orphanOwn}`, {
    bytes: new Uint8Array([9, 9]),
    writePolicy: "author_only",
    creatorUserHex: ALICE,
  });
  fs.files.set(`${base}/avatars/${bobAvatar}`, {
    bytes: new Uint8Array([8, 8]),
    writePolicy: "author_only",
    creatorUserHex: BOB,
  });

  // Seed two competing Alice subkeys so one is redundant.
  fs.seedLogEvent(
    `${base}/profiles`,
    ALICE,
    "01".repeat(16),
    {
      schema_version: 1,
      profile_rev: 2,
      display_name: "Alice Old",
      avatar: {
        digest: DIGEST_1,
        mime: "image/png",
        width: 64,
        height: 64,
        size_bytes: 4,
        frames: 1,
        animated: false,
      },
      updated_at_ms: 100,
    },
  );
  fs.seedLogEvent(
    `${base}/profiles`,
    ALICE,
    "02".repeat(16),
    {
      schema_version: 1,
      profile_rev: 1,
      display_name: "Alice Redundant",
      updated_at_ms: 50,
    },
  );

  const saved = await commitSelfProfileInMount(
    fs,
    base,
    ALICE,
    {
      displayName: "Alice New",
      avatarMeta: {
        digest: DIGEST_2,
        mime: "image/png",
        width: 64,
        height: 64,
        size_bytes: 5,
        frames: 1,
        animated: false,
      },
      updatedAtMs: 200,
    },
    { digest: DIGEST_2, sizeBytes: 5, bytes: new Uint8Array([1, 2, 3, 4, 5]) },
  );

  assert.equal(saved.profile_rev, 3);
  // Avatar blob MUST be written with author_only BEFORE mutating the log.
  const writeIdx = fs.ops.findIndex(
    (op) => op[0] === "writeBytes" && op[1].includes(memberAvatarFileName(ALICE, DIGEST_2)),
  );
  const mutateIdx = fs.ops.findIndex((op) => op[0] === "mutateLog" && op[2] === "Edit");
  assert.ok(writeIdx >= 0 && mutateIdx > writeIdx, "avatar blob must be written before log mutation");
  assert.equal(fs.ops[writeIdx][2], "author_only");

  // Redundant subkey was redacted, own orphan was swept, Bob's avatar was NOT touched!
  assert.ok(fs.ops.some((op) => op[0] === "mutateLog" && op[2] === "Redact" && op[3] === "02".repeat(16)));
  assert.equal(fs.files.has(`${base}/avatars/${orphanOwn}`), false);
  assert.equal(fs.files.has(`${base}/avatars/${memberAvatarFileName(ALICE, DIGEST_2)}`), true);
  assert.equal(fs.files.has(`${base}/avatars/${bobAvatar}`), true);
});

test("setSelfProfileFs updates Personal Space only without cross-Space broadcast, and setSpaceMemberProfileFs stores exact Space facts", async () => {
  const fs = createInMemoryFs(ALICE);
  const api = {
    fs,
    env: () => ({ userHex: ALICE, personalSpaceHex: HOME_SPACE, spaceHex: HOME_SPACE }),
    info: () => ({
      personalSpaceHex: HOME_SPACE,
      mounts: [
        { mountPoint: `/spaces/${HOME_SPACE}/.meta/members`, writable: true },
        { mountPoint: `/spaces/${SPACE_A}/.meta/members`, writable: true },
        { mountPoint: `/spaces/${SPACE_B}/.meta/members`, writable: true },
      ],
      capabilities: ["fs:mount:rw:/.meta/members"],
    }),
    media: {
      async sanitizeRaster(bytes) {
        return {
          bytes,
          mime: "image/png",
          digest: DIGEST_1,
          width: 64,
          height: 64,
          sizeBytes: bytes.byteLength,
          frames: 1,
          animated: false,
          creatorUserHex: null,
        };
      },
    },
  };

  // 1. Set initial Personal Space default profile -> writes ONLY Personal Space (no cross-Space propagation).
  const homeSaved = await setSelfProfileFs(api, {
    displayName: "Alice Default",
    avatarBytes: new Uint8Array([1, 2, 3, 4]),
  });
  assert.equal(homeSaved.defaultDisplayName, "Alice Default");
  assert.equal(homeSaved.defaultAvatar?.digest, DIGEST_1);

  const profABefore = await readSelfProfileFromFs(api, { spaceHex: SPACE_A });
  assert.equal(profABefore.defaultDisplayName, "Alice Default");
  assert.equal(profABefore.spaceDisplayName, null);
  assert.equal(profABefore.spaceAvatar, null);

  // 2. Set independent Space profile in SPACE_A and SPACE_B
  const spASaved = await setSpaceMemberProfileFs(
    api,
    { displayName: "Alice Ops" },
    { spaceHex: SPACE_A },
  );
  assert.equal(spASaved.spaceDisplayName, "Alice Ops");
  assert.equal(spASaved.spaceAvatar, null);

  await setSpaceMemberProfileFs(
    api,
    { displayName: "Alice Team", avatarBytes: new Uint8Array([1, 2, 3, 4]) },
    { spaceHex: SPACE_B },
  );

  // 3. Updating Personal Space default profile NEVER mutates SPACE_A or SPACE_B
  await setSelfProfileFs(api, { displayName: "Alice Renamed" });
  const profA = await readSelfProfileFromFs(api, { spaceHex: SPACE_A });
  const profB = await readSelfProfileFromFs(api, { spaceHex: SPACE_B });
  assert.equal(profA.defaultDisplayName, "Alice Renamed");
  assert.equal(profA.spaceDisplayName, "Alice Ops");
  assert.equal(profB.spaceDisplayName, "Alice Team");
  assert.equal(profB.spaceAvatar?.digest, DIGEST_1);

  // 4. Clearing SPACE_A name sets it to null (pure fact, no fallback to Personal Space default)
  const clearedA = await setSpaceMemberProfileFs(
    api,
    { displayName: null },
    { spaceHex: SPACE_A },
  );
  assert.equal(clearedA.spaceDisplayName, null);
  assert.equal(clearedA.defaultDisplayName, "Alice Renamed");
});

test("private member aliases persist in personal /data/.config/members/aliases.json (v1), reject self-alias & v2, and override displayName in resolveSpaceMembersFromFs", async () => {
  const fs = createInMemoryFs(ALICE);
  await assert.rejects(
    () => writeMemberAliasFile(fs, HOME_SPACE, ALICE, ALICE, "Me"),
    /cannot set a local alias on your own identity/,
  );

  await writeMemberAliasFile(fs, HOME_SPACE, ALICE, BOB, "Bob Security", { nowMs: 1234 });
  const aliases = await readMemberAliasesFile(fs, HOME_SPACE);
  assert.deepEqual(aliases, { [BOB]: "Bob Security" });

  // Resolve combined roster: alias > profileName > null
  fs.seedLogEvent(`/spaces/${SPACE_A}/.meta/members/profiles`, BOB, "01".repeat(16), {
    schema_version: 1,
    profile_rev: 1,
    display_name: "Robert",
    updated_at_ms: 100,
  });
  // Seed a Personal Space profile for ALICE to verify resolveSpaceMembersFromFs does NOT fabricate
  // a self-fallback in SPACE_A when ALICE has no profile record in SPACE_A.
  fs.seedLogEvent(`/spaces/${HOME_SPACE}/.meta/members/profiles`, ALICE, "09".repeat(16), {
    schema_version: 1,
    profile_rev: 1,
    display_name: "Alice Personal Only",
    updated_at_ms: 100,
  });

  const members = await resolveSpaceMembersFromFs(
    {
      fs,
      env: () => ({ userHex: ALICE, personalSpaceHex: HOME_SPACE, spaceHex: HOME_SPACE }),
      info: () => ({
        personalSpaceHex: HOME_SPACE,
        mounts: [{ mountPoint: `/spaces/${SPACE_A}/.meta/members` }],
        capabilities: ["srv:connect:kernel.domains.all.read@1"],
      }),
      srv: {
        async connect(target) {
          assert.equal(target.contract, "kernel.domains.all.read@1");
          return {
            async call(method, params) {
              assert.equal(method, "listMembers");
              assert.equal(params.spaceHex, SPACE_A);
              return {
                data: {
                  members: [
                    { userHex: ALICE, role: "Owner" },
                    { userHex: BOB, role: "Editor" },
                  ],
                },
                handles: [],
              };
            },
            async close() {},
          };
        },
      },
    },
    { spaceHex: SPACE_A, aliases },
  );

  const alice = members.find((m) => m.userHex === ALICE);
  assert.equal(alice.profileName, null);
  assert.equal(alice.displayName, null);

  const bob = members.find((m) => m.userHex === BOB);
  assert.equal(bob.profileName, "Robert");
  assert.equal(bob.localAlias, "Bob Security");
  assert.equal(bob.displayName, "Bob Security");

  // Clear alias -> falls back to profileName
  await writeMemberAliasFile(fs, HOME_SPACE, ALICE, BOB, null);
  assert.deepEqual(await readMemberAliasesFile(fs, HOME_SPACE), {});

  // Fail closed on version > 1
  await fs.writeText(memberAliasesPath(HOME_SPACE), JSON.stringify({ version: 2, aliases: {} }));
  await assert.rejects(
    () => readMemberAliasesFile(fs, HOME_SPACE),
    /newer than supported version 1/,
  );

  // personalConfigPath normalizes space hex and rejects malformed inputs
  assert.equal(
    personalConfigPath(HOME_SPACE.toUpperCase(), "workbench", "prefs.json"),
    `/spaces/${HOME_SPACE}/data/.config/workbench/prefs.json`,
  );
  assert.equal(
    personalConfigPath(HOME_SPACE, "app-store"),
    `/spaces/${HOME_SPACE}/data/.config/app-store`,
  );
  assert.throws(() => personalConfigPath("not-hex", "workbench", "prefs.json"));
  assert.throws(() => personalConfigPath(HOME_SPACE, "../escape", "prefs.json"));
  assert.throws(() => personalConfigPath(HOME_SPACE, "workbench", "../escape.json"));
});

test("memberProfiles aligns avatar bounds with Rust SafeImageBounds::AVATAR_DEFAULT (512 KiB / 512px) and preserves unknown aliases.json v1 fields", async () => {
  assert.deepEqual(AVATAR_SAFE_IMAGE_BOUNDS, {
    maxBytes: 512 * 1024,
    maxWidth: 512,
    maxHeight: 512,
    maxFrames: 120,
    maxTotalPixels: 33_554_432,
  });

  // reduceProfileEvents MUST drop avatar metadata exceeding 512 KiB or 512px
  const makeEvent = (recordHex, avatar) => ({
    authorUserHex: ALICE,
    subkeyOwnerHex: ALICE,
    subkeyNonceHex: recordHex.slice(0, 32),
    subkeyIdHex: recordHex,
    latestRecordHex: recordHex,
    activeRecordHexes: [recordHex],
    redacted: false,
    hasConflict: false,
    body: enc.encode(
      JSON.stringify({
        schema_version: 1,
        profile_rev: 1,
        display_name: "Alice",
        avatar,
        updated_at_ms: 100,
      }),
    ),
  });

  const oversizedBytes = reduceProfileEvents([
    makeEvent("01".repeat(32), {
      digest: DIGEST_1,
      mime: "image/png",
      width: 256,
      height: 256,
      size_bytes: 512 * 1024 + 1,
      frames: 1,
      animated: false,
    }),
  ]);
  assert.equal(oversizedBytes.get(ALICE).entry.avatarMeta, null, "avatar > 512 KiB must be rejected");

  const oversizedDim = reduceProfileEvents([
    makeEvent("02".repeat(32), {
      digest: DIGEST_1,
      mime: "image/png",
      width: 513,
      height: 256,
      size_bytes: 4096,
      frames: 1,
      animated: false,
    }),
  ]);
  assert.equal(oversizedDim.get(ALICE).entry.avatarMeta, null, "avatar > 512px must be rejected");

  const validAtCap = reduceProfileEvents([
    makeEvent("03".repeat(32), {
      digest: DIGEST_1,
      mime: "image/png",
      width: 512,
      height: 512,
      size_bytes: 512 * 1024,
      frames: 1,
      animated: false,
    }),
  ]);
  assert.equal(validAtCap.get(ALICE).entry.avatarMeta?.digest, DIGEST_1);

  const fs = createInMemoryFs(ALICE);
  // Unknown additive v1 fields in aliases.json survive writeMemberAliasFile roundtrip
  const aliasesFilePath = memberAliasesPath(HOME_SPACE);
  await fs.writeText(
    aliasesFilePath,
    JSON.stringify({
      schema_version: 1,
      aliases: { [BOB]: { alias: "Bobby", updatedAtMs: 100 } },
      future_note: "keep-me",
    }),
  );
  await writeMemberAliasFile(fs, HOME_SPACE, ALICE, BOB, "Bob Updated", { nowMs: 200 });
  const persisted = JSON.parse(await fs.readText(aliasesFilePath));
  assert.equal(persisted.schema_version, 1);
  assert.equal(persisted.future_note, "keep-me");
  assert.equal(persisted.aliases[BOB].alias, "Bob Updated");

  // Writing over schema_version: 2 aliases.json MUST fail closed and never overwrite
  const v2Raw = JSON.stringify({ schema_version: 2, aliases: {} });
  await fs.writeText(aliasesFilePath, v2Raw);
  await assert.rejects(
    () => writeMemberAliasFile(fs, HOME_SPACE, ALICE, BOB, "Overwrite Attempt", { nowMs: 300 }),
    (err) => err && err.code === "StorageVersionTooNew",
  );
  assert.equal(await fs.readText(aliasesFilePath), v2Raw);
});

test("readSpaceProfilesFromFs reads backward and resolves late-edited profiles beyond 20,000 events without silent truncation", async () => {
  const TOTAL_EVENTS = 22_500;
  const lateMemberHex = "99".repeat(32);
  const earlyMemberHex = "88".repeat(32);
  const allEvents = [];

  for (let i = 0; i < TOTAL_EVENTS; i += 1) {
    const isFirst = i === 0;
    const isLast = i === TOTAL_EVENTS - 1;
    const author = isFirst
      ? earlyMemberHex
      : isLast
        ? lateMemberHex
        : i.toString(16).padStart(64, "0");
    const recHex = (i + 1).toString(16).padStart(64, "0");
    allEvents.push({
      subkeyOwnerHex: author,
      subkeyNonceHex: (i + 1).toString(16).padStart(32, "0"),
      subkeyIdHex: recHex,
      authorUserHex: author,
      latestCausalHeight: i + 1,
      latestRecordHex: recHex,
      activeRecordHexes: [recHex],
      hasConflict: false,
      redacted: false,
      body: enc.encode(
        JSON.stringify({
          schema_version: 1,
          profile_rev: isLast ? 5 : 1,
          display_name: isLast ? "Late Member" : isFirst ? "Early Member" : `User ${i}`,
          updated_at_ms: i,
        }),
      ),
    });
  }

  const directionsSeen = [];
  const paginatedFs = {
    log: {
      async read(_path, opts = {}) {
        directionsSeen.push(opts.direction);
        const limit = opts.limit ?? 200;
        const ordered = opts.direction === "Backward" ? [...allEvents].reverse() : allEvents;
        const start = opts.cursor ? Number(opts.cursor) : 0;
        const slice = ordered.slice(start, start + limit);
        const nextCursor = start + slice.length < ordered.length ? String(start + slice.length) : null;
        return { events: slice, nextCursor };
      },
    },
  };

  const { readSpaceProfilesFromFs } = await import("../src/memberProfiles.ts");
  const profiles = await readSpaceProfilesFromFs(paginatedFs, spaceMembersBasePath(SPACE_A));
  assert.ok(directionsSeen.length > 100, "must paginate past the old 100-page / 20k limit");
  assert.equal(directionsSeen[0], "Backward", "must read backward from latest");
  assert.equal(profiles.size, TOTAL_EVENTS);
  assert.equal(profiles.get(lateMemberHex)?.entry.displayName, "Late Member");
  assert.equal(profiles.get(lateMemberHex)?.entry.profileRev, 5);
  assert.equal(profiles.get(earlyMemberHex)?.entry.displayName, "Early Member");
});
