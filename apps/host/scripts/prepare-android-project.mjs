#!/usr/bin/env node
/**
 * Injects the tracked Android Keystore JNI bridge (`AndroidKeystoreHelper.kt`),
 * R8/ProGuard keep rules, and `MainActivity.onCreate` initialization into a
 * freshly generated Tauri v2 Android project (`apps/host/src-tauri/gen/android`).
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_TAURI_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src-tauri",
);
const PROGUARD_BEGIN = "# BEGIN spacekernel-android-proguard";
const PROGUARD_END = "# END spacekernel-android-proguard";
const KEYSTORE_INIT_CALL = "spacekernel.host.AndroidKeystoreHelper.ensureInitialized(this)";

function findFilesNamed(dir, targetName, results = []) {
  if (!fs.existsSync(dir)) return results;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      findFilesNamed(full, targetName, results);
    } else if (entry.isFile() && entry.name === targetName) {
      results.push(full);
    }
  }
  return results;
}

function ensureBundleImport(src) {
  if (/^\s*import\s+android\.os\.Bundle\b/m.test(src)) {
    return src;
  }
  const pkgMatch = src.match(/^(\s*package\s+[^\r\n]+\r?\n)/m);
  if (pkgMatch) {
    return src.replace(pkgMatch[1], `${pkgMatch[1]}\nimport android.os.Bundle\n`);
  }
  return `import android.os.Bundle\n${src}`;
}

export function patchMainActivitySource(src) {
  if (src.includes(KEYSTORE_INIT_CALL)) {
    return src;
  }

  // Case 1: Existing onCreate override — initialize Keystore bridge before super.onCreate(...)
  const superOnCreateRe = /^([ \t]*)(super\.onCreate\([^\r\n]*\))/m;
  if (/override\s+fun\s+onCreate\s*\(/.test(src) && superOnCreateRe.test(src)) {
    return src.replace(superOnCreateRe, `$1${KEYSTORE_INIT_CALL}\n$1$2`);
  }

  // Case 2: MainActivity has a body `{ ... }` without onCreate
  const classWithBodyRe = /(class\s+MainActivity\b[^{;\r\n]*\{)/;
  if (classWithBodyRe.test(src)) {
    const withImport = ensureBundleImport(src);
    return withImport.replace(
      classWithBodyRe,
      `$1\n  override fun onCreate(savedInstanceState: Bundle?) {\n    ${KEYSTORE_INIT_CALL}\n    super.onCreate(savedInstanceState)\n  }\n`,
    );
  }

  // Case 3: Empty `class MainActivity : TauriActivity()` declaration without `{}`
  const emptyClassRe = /(class\s+MainActivity\s*:\s*[A-Za-z0-9_.]+\s*\(\s*\))/;
  if (emptyClassRe.test(src)) {
    const withImport = ensureBundleImport(src);
    return withImport.replace(
      emptyClassRe,
      `$1 {\n  override fun onCreate(savedInstanceState: Bundle?) {\n    ${KEYSTORE_INIT_CALL}\n    super.onCreate(savedInstanceState)\n  }\n}`,
    );
  }

  throw new Error(
    "Unable to patch MainActivity.kt: unrecognized class declaration format.",
  );
}

export function mergeProguardRules(existingContent, trackedRules) {
  const block = `${PROGUARD_BEGIN}\n${trackedRules.trim()}\n${PROGUARD_END}\n`;
  const markerRe = new RegExp(
    `${PROGUARD_BEGIN}[\\s\\S]*?${PROGUARD_END}\\r?\\n?`,
    "m",
  );
  if (markerRe.test(existingContent)) {
    return existingContent.replace(markerRe, block);
  }
  const trimmed = existingContent.trimEnd();
  return trimmed.length > 0 ? `${trimmed}\n\n${block}` : block;
}

export function patchAndroidManifestSource(src) {
  const appTagRe = /<application\b([^>]*)>/;
  const match = src.match(appTagRe);
  if (!match) {
    throw new Error("Unable to patch AndroidManifest.xml: missing <application> tag.");
  }
  let attrs = match[1];
  if (/\bandroid:allowBackup\s*=/.test(attrs)) {
    attrs = attrs.replace(/\bandroid:allowBackup\s*=\s*"[^"]*"/, 'android:allowBackup="false"');
  } else {
    attrs = `${attrs} android:allowBackup="false"`;
  }
  if (/\bandroid:fullBackupContent\s*=/.test(attrs)) {
    attrs = attrs.replace(
      /\bandroid:fullBackupContent\s*=\s*"[^"]*"/,
      'android:fullBackupContent="false"',
    );
  } else {
    attrs = `${attrs} android:fullBackupContent="false"`;
  }
  return src.replace(appTagRe, `<application${attrs}>`);
}

export function prepareAndroidProject({
  tauriDir = DEFAULT_TAURI_DIR,
  logger = (line) => process.stdout.write(`${line}\n`),
} = {}) {
  const genAndroidDir = path.join(tauriDir, "gen", "android");
  const appDir = path.join(genAndroidDir, "app");
  if (!fs.existsSync(appDir)) {
    throw new Error(
      `Generated Android project not found at ${appDir}. Run 'tauri android init' first.`,
    );
  }

  const helperSrc = path.join(tauriDir, "android", "AndroidKeystoreHelper.kt");
  const proguardSrc = path.join(tauriDir, "android", "proguard-rules.pro");
  if (!fs.existsSync(helperSrc)) {
    throw new Error(`Missing tracked AndroidKeystoreHelper.kt at ${helperSrc}`);
  }
  if (!fs.existsSync(proguardSrc)) {
    throw new Error(`Missing tracked proguard-rules.pro at ${proguardSrc}`);
  }

  // 1. Copy AndroidKeystoreHelper.kt into package spacekernel.host
  const javaRoot = path.join(appDir, "src", "main", "java");
  const helperDst = path.join(javaRoot, "spacekernel", "host", "AndroidKeystoreHelper.kt");
  fs.mkdirSync(path.dirname(helperDst), { recursive: true });
  fs.copyFileSync(helperSrc, helperDst);
  logger(`installed ${path.relative(tauriDir, helperDst)}`);

  // 2. Merge R8/ProGuard keep rules into generated app/proguard-rules.pro
  const proguardDst = path.join(appDir, "proguard-rules.pro");
  const existingProguard = fs.existsSync(proguardDst)
    ? fs.readFileSync(proguardDst, "utf8")
    : "";
  const trackedRules = fs.readFileSync(proguardSrc, "utf8");
  const mergedProguard = mergeProguardRules(existingProguard, trackedRules);
  fs.writeFileSync(proguardDst, mergedProguard, "utf8");
  logger(`updated ${path.relative(tauriDir, proguardDst)}`);

  // 3. Patch generated MainActivity.kt to initialize the Android Keystore JNI bridge
  const activities = findFilesNamed(javaRoot, "MainActivity.kt");
  if (activities.length !== 1) {
    throw new Error(
      `Expected exactly 1 MainActivity.kt under ${javaRoot}, found ${activities.length}.`,
    );
  }
  const mainActivityPath = activities[0];
  const beforeActivity = fs.readFileSync(mainActivityPath, "utf8");
  const afterActivity = patchMainActivitySource(beforeActivity);
  if (afterActivity !== beforeActivity) {
    fs.writeFileSync(mainActivityPath, afterActivity, "utf8");
    logger(`patched ${path.relative(tauriDir, mainActivityPath)}`);
  }

  // 4. Patch AndroidManifest.xml to disable Android Auto Backup for encrypted device-bound stores
  const manifestPath = path.join(appDir, "src", "main", "AndroidManifest.xml");
  if (fs.existsSync(manifestPath)) {
    const beforeManifest = fs.readFileSync(manifestPath, "utf8");
    const afterManifest = patchAndroidManifestSource(beforeManifest);
    if (afterManifest !== beforeManifest) {
      fs.writeFileSync(manifestPath, afterManifest, "utf8");
      logger(`patched ${path.relative(tauriDir, manifestPath)}`);
    }
  }

  return {
    helperPath: helperDst,
    proguardPath: proguardDst,
    mainActivityPath,
    manifestPath,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const tauriDirArg = process.argv.find((a) => a.startsWith("--tauri-dir="));
  const tauriDir = tauriDirArg
    ? path.resolve(tauriDirArg.slice("--tauri-dir=".length))
    : DEFAULT_TAURI_DIR;
  prepareAndroidProject({ tauriDir });
}
