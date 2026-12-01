import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const repoRoot = fileURLToPath(new URL("../../../", import.meta.url));
const builtinAppsDir = join(repoRoot, "apps/builtin");

function listBuiltinAppDirs() {
  return readdirSync(builtinAppsDir, { withFileTypes: true })
    .filter((d) => d.isDirectory() && existsSync(join(builtinAppsDir, d.name, "package.json")))
    .map((d) => d.name)
    .sort();
}

test("built-in app manifests declare spaceApp.schemaVersion === 1 and bilingual displayName", () => {
  const dirs = listBuiltinAppDirs();
  assert.ok(dirs.length > 0, "expected built-in apps");
  for (const dirName of dirs) {
    const pkgPath = join(builtinAppsDir, dirName, "package.json");
    const pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
    assert.equal(pkg.spaceApp?.schemaVersion, 1, `${dirName}: spaceApp.schemaVersion must be 1`);
    assert.equal(
      typeof pkg.spaceApp?.displayName?.en,
      "string",
      `${dirName}: displayName.en required`,
    );
    assert.equal(
      typeof pkg.spaceApp?.displayName?.zh,
      "string",
      `${dirName}: displayName.zh required`,
    );
    assert.ok(
      pkg.spaceApp.displayName.en.trim().length > 0 &&
        pkg.spaceApp.displayName.zh.trim().length > 0,
      `${dirName}: displayName en/zh must be non-empty`,
    );
  }
});

test("built-in app locales/en.ts and locales/zh.ts export matching top-level keys", async () => {
  const dirs = listBuiltinAppDirs();
  for (const dirName of dirs) {
    const enPath = join(builtinAppsDir, dirName, "src/locales/en.ts");
    const zhPath = join(builtinAppsDir, dirName, "src/locales/zh.ts");
    assert.ok(existsSync(enPath), `${dirName}: missing src/locales/en.ts`);
    assert.ok(existsSync(zhPath), `${dirName}: missing src/locales/zh.ts`);

    const enMod = await import(pathToFileURL(enPath).href);
    const zhMod = await import(pathToFileURL(zhPath).href);
    const enDict = Object.values(enMod).find((v) => v && typeof v === "object" && !Array.isArray(v));
    const zhDict = Object.values(zhMod).find((v) => v && typeof v === "object" && !Array.isArray(v));
    assert.ok(enDict, `${dirName}: en.ts must export a locale dictionary object`);
    assert.ok(zhDict, `${dirName}: zh.ts must export a locale dictionary object`);

    const enKeys = Object.keys(enDict).sort();
    const zhKeys = Object.keys(zhDict).sort();
    assert.deepEqual(zhKeys, enKeys, `${dirName}: en.ts and zh.ts locale keys diverged`);
  }
});

test("Web host _headers enforces opaque sandbox and frame-ancestors CSP invariants", () => {
  const candidates = [
    join(repoRoot, "apps/host/public/_headers"),
    join(repoRoot, "apps/gui/web/_headers"),
  ].filter((p) => existsSync(p));
  assert.ok(candidates.length > 0, "expected Web host _headers file");

  for (const headersPath of candidates) {
    const lines = readFileSync(headersPath, "utf8")
      .split(/\r?\n/)
      .filter((line) => !line.trim().startsWith("#"))
      .join("\n");
    assert.ok(lines.includes("frame-src 'none'"), `${headersPath}: must enforce frame-src 'none'`);
    assert.ok(
      !lines.includes("child-src 'none'"),
      `${headersPath}: must NOT set child-src 'none' (breaks worker/sandbox)`,
    );
    assert.ok(
      lines.includes("frame-ancestors 'none'"),
      `${headersPath}: must enforce frame-ancestors 'none'`,
    );
    assert.ok(
      lines.includes("X-Content-Type-Options: nosniff"),
      `${headersPath}: must set X-Content-Type-Options: nosniff`,
    );
  }
});
