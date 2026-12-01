import assert from "node:assert/strict";
import { test } from "node:test";
import {
  JsonSchemaCorruptError,
  JsonVersionTooNewError,
  SUPPORTED_JSON_SCHEMA_VERSION,
  compareCodeUnits,
  isVersionTooNewError,
  mergeUnknownJsonFields,
  parseVersionedJson,
  serializeVersionedJson,
} from "../src/versionedJson.ts";
import { createJsonPrefsStore } from "../src/prefs.ts";

test("VersionedJson enforces schema_version === 1, preserves unknown v1 fields, strips proto keys, and rejects v2", () => {
  const knownKeys = new Set(["schema_version", "theme", "fontSize"]);
  const raw = JSON.stringify({
    schema_version: 1,
    theme: "dark",
    fontSize: 15,
    futureFlag: { nested: true },
    extraList: [1, 2, 3],
  });

  const env = parseVersionedJson(raw, {
    documentName: "demo prefs",
    knownKeys,
    validate: (obj) => ({
      schema_version: 1,
      theme: String(obj.theme),
      fontSize: Number(obj.fontSize),
    }),
  });
  assert.equal(env.schema_version, SUPPORTED_JSON_SCHEMA_VERSION);
  assert.deepEqual(env.data, { schema_version: 1, theme: "dark", fontSize: 15 });
  assert.deepEqual({ ...env.unknownFields }, {
    extraList: [1, 2, 3],
    futureFlag: { nested: true },
  });

  // Roundtrip preserves unknown fields while letting updated known fields win.
  const serialized = serializeVersionedJson(
    { schema_version: 1, theme: "light", fontSize: 16 },
    env.unknownFields,
  );
  const reparsed = JSON.parse(serialized);
  assert.equal(reparsed.schema_version, 1);
  assert.equal(reparsed.theme, "light");
  assert.equal(reparsed.fontSize, 16);
  assert.deepEqual(reparsed.futureFlag, { nested: true });
  assert.deepEqual(reparsed.extraList, [1, 2, 3]);

  // Reject schema_version > 1 (and future schemaVersion / version tags) as JsonVersionTooNewError
  for (const payload of [
    JSON.stringify({ schema_version: 2, theme: "dark" }),
    JSON.stringify({ schemaVersion: 2, theme: "dark" }),
    JSON.stringify({ version: 3, theme: "dark" }),
  ]) {
    assert.throws(
      () =>
        parseVersionedJson(payload, {
          documentName: "demo prefs",
          knownKeys,
          validate: (obj) => obj,
        }),
      (err) => err instanceof JsonVersionTooNewError && isVersionTooNewError(err),
    );
  }

  // Missing/invalid schema_version fails as JsonSchemaCorruptError
  assert.throws(
    () =>
      parseVersionedJson(JSON.stringify({ theme: "dark" }), {
        documentName: "demo prefs",
        knownKeys,
        validate: (obj) => obj,
      }),
    JsonSchemaCorruptError,
  );

  // Unknown-field merge strips prototype pollution keys deterministically
  const merged = mergeUnknownJsonFields([
    JSON.parse('{"__proto__":{"polluted":true},"a":1,"b":2}'),
    JSON.parse('{"constructor":{"bad":1},"b":3,"c":4}'),
  ]);
  assert.equal(merged.a, 1);
  assert.equal(merged.b, 3);
  assert.equal(merged.c, 4);
  assert.equal(Object.prototype.hasOwnProperty.call(merged, "__proto__"), false);
  assert.equal(Object.prototype.hasOwnProperty.call(merged, "constructor"), false);

  // compareCodeUnits is deterministic UTF-16 code-unit order
  assert.equal(compareCodeUnits("A", "a"), -1);
  assert.equal(compareCodeUnits("b", "a"), 1);
  assert.equal(compareCodeUnits("same", "same"), 0);
});

test("createJsonPrefsStore preserves unknown v1 fields and refuses overwrite on v2 or non-NotFound I/O error", async () => {
  const files = new Map();
  let writes = 0;
  let readErr = null;
  const api = {
    vfs: {
      async readText(path) {
        if (readErr) throw readErr;
        if (!files.has(path)) {
          const err = new Error(`NotFound: ${path}`);
          err.code = "NotFound";
          throw err;
        }
        return files.get(path);
      },
      async writeText(path, text) {
        writes += 1;
        files.set(path, text);
      },
    },
  };

  const makeStore = () =>
    createJsonPrefsStore({
      path: "/var/test-prefs.json",
      defaultValue: () => ({ schema_version: 1, mode: "grid" }),
      normalize: (raw) => {
        const obj = raw && typeof raw === "object" ? raw : {};
        return {
          schema_version: 1,
          mode: obj.mode === "list" ? "list" : "grid",
        };
      },
      delayMs: 5,
    });

  // 1. Unknown v1 fields survive load -> save roundtrip
  files.set(
    "/var/test-prefs.json",
    JSON.stringify({ schema_version: 1, mode: "list", v1_extra_sidebar: 280 }),
  );
  const store1 = makeStore();
  const loaded1 = await store1.load(api);
  assert.equal(loaded1.mode, "list");
  store1.scheduleSave(api, { schema_version: 1, mode: "grid" });
  await store1.flush(api);
  const saved1 = JSON.parse(files.get("/var/test-prefs.json"));
  assert.equal(saved1.schema_version, 1);
  assert.equal(saved1.mode, "grid");
  assert.equal(saved1.v1_extra_sidebar, 280);
  store1.dispose();

  // 2. Newer schema_version: 2 latches writeBlocked and MUST NEVER overwrite
  const v2Raw = JSON.stringify({ schema_version: 2, mode: "kanban", v2Only: true });
  files.set("/var/test-prefs.json", v2Raw);
  const writesBeforeV2 = writes;
  const store2 = makeStore();
  const loaded2 = await store2.load(api);
  assert.equal(loaded2.mode, "grid");
  store2.scheduleSave(api, { schema_version: 1, mode: "list" });
  await store2.flush(api);
  assert.equal(writes, writesBeforeV2, "must refuse overwrite when file is schema_version > 1");
  assert.equal(files.get("/var/test-prefs.json"), v2Raw);
  store2.dispose();

  // 3. Transient non-NotFound I/O error on load latches writeBlocked and MUST NEVER overwrite
  const validV1 = JSON.stringify({ schema_version: 1, mode: "list" });
  files.set("/var/test-prefs.json", validV1);
  readErr = Object.assign(new Error("StorageBusy"), { code: "StorageBusy" });
  const writesBeforeIoErr = writes;
  const store3 = makeStore();
  await store3.load(api);
  readErr = null;
  store3.scheduleSave(api, { schema_version: 1, mode: "grid" });
  await store3.flush(api);
  assert.equal(writes, writesBeforeIoErr, "must refuse overwrite after non-NotFound read error");
  assert.equal(files.get("/var/test-prefs.json"), validV1);
  store3.dispose();
});
