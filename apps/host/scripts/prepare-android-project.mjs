#!/usr/bin/env node
/**
 * Injects the tracked Android Keystore, UnifiedPush, and background sync Kotlin
 * bridges, R8/ProGuard keep rules, manifest permissions/components, Gradle
 * connector dependency, and `MainActivity.onCreate` hooks into a freshly
 * generated Tauri v2 Android project (`apps/host/src-tauri/gen/android`).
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
const MANIFEST_PUSH_BEGIN = "<!-- BEGIN spacekernel-android-push -->";
const MANIFEST_PUSH_END = "<!-- END spacekernel-android-push -->";
const GRADLE_DEPS_BEGIN = "// BEGIN spacekernel-android-deps";
const GRADLE_DEPS_END = "// END spacekernel-android-deps";

export const UNIFIEDPUSH_CONNECTOR_COORDINATE = "org.unifiedpush.android:connector:3.1.0";

const TRACKED_KOTLIN_FILES = [
  "AndroidKeystoreHelper.kt",
  "UnifiedPushHelper.kt",
  "BackgroundSyncService.kt",
];

const REQUIRED_MANIFEST_PERMISSIONS = [
  "android.permission.POST_NOTIFICATIONS",
  "android.permission.FOREGROUND_SERVICE",
  "android.permission.FOREGROUND_SERVICE_REMOTE_MESSAGING",
];

const KEYSTORE_INIT_CALL = "spacekernel.host.AndroidKeystoreHelper.ensureInitialized(this)";
const UNIFIED_PUSH_INIT_CALL =
  "spacekernel.host.UnifiedPushHelper.onMainActivityCreated(this, intent)";

function escapeRegExp(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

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
  const hasKeystore = src.includes(KEYSTORE_INIT_CALL);
  const hasUnifiedPush = src.includes(UNIFIED_PUSH_INIT_CALL);
  if (hasKeystore && hasUnifiedPush) {
    return src;
  }

  // Case 1: Existing onCreate override — ensure Keystore init runs before super.onCreate(...)
  // and UnifiedPush Activity wiring runs right after super.onCreate(...).
  const superOnCreateRe = /^([ \t]*)(super\.onCreate\([^\r\n]*\))/m;
  if (/override\s+fun\s+onCreate\s*\(/.test(src) && superOnCreateRe.test(src)) {
    return src.replace(superOnCreateRe, (_full, indent, superCall) => {
      const lines = [];
      if (!hasKeystore) {
        lines.push(`${indent}${KEYSTORE_INIT_CALL}`);
      }
      lines.push(`${indent}${superCall}`);
      if (!hasUnifiedPush) {
        lines.push(`${indent}${UNIFIED_PUSH_INIT_CALL}`);
      }
      return lines.join("\n");
    });
  }

  // Case 2: MainActivity has a body `{ ... }` without onCreate
  const classWithBodyRe = /(class\s+MainActivity\b[^{;\r\n]*\{)/;
  if (classWithBodyRe.test(src)) {
    const withImport = ensureBundleImport(src);
    return withImport.replace(
      classWithBodyRe,
      `$1\n  override fun onCreate(savedInstanceState: Bundle?) {\n    ${KEYSTORE_INIT_CALL}\n    super.onCreate(savedInstanceState)\n    ${UNIFIED_PUSH_INIT_CALL}\n  }\n`,
    );
  }

  // Case 3: Empty `class MainActivity : TauriActivity()` declaration without `{}`
  const emptyClassRe = /(class\s+MainActivity\s*:\s*[A-Za-z0-9_.]+\s*\(\s*\))/;
  if (emptyClassRe.test(src)) {
    const withImport = ensureBundleImport(src);
    return withImport.replace(
      emptyClassRe,
      `$1 {\n  override fun onCreate(savedInstanceState: Bundle?) {\n    ${KEYSTORE_INIT_CALL}\n    super.onCreate(savedInstanceState)\n    ${UNIFIED_PUSH_INIT_CALL}\n  }\n}`,
    );
  }

  throw new Error(
    "Unable to patch MainActivity.kt: unrecognized class declaration format.",
  );
}

export function mergeProguardRules(existingContent, trackedRules) {
  const block = `${PROGUARD_BEGIN}\n${trackedRules.trim()}\n${PROGUARD_END}\n`;
  const markerRe = new RegExp(
    `${escapeRegExp(PROGUARD_BEGIN)}[\\s\\S]*?${escapeRegExp(PROGUARD_END)}\\r?\\n?`,
    "m",
  );
  if (markerRe.test(existingContent)) {
    return existingContent.replace(markerRe, block);
  }
  const trimmed = existingContent.trimEnd();
  return trimmed.length > 0 ? `${trimmed}\n\n${block}` : block;
}

function buildManifestPushBlock(indent) {
  const inner = `${indent}  `;
  const inner2 = `${indent}    `;
  return [
    `${indent}${MANIFEST_PUSH_BEGIN}`,
    `${indent}<receiver`,
    `${inner}android:name="spacekernel.host.UnifiedPushReceiver"`,
    `${inner}android:enabled="true"`,
    `${inner}android:exported="true">`,
    `${inner}<intent-filter>`,
    `${inner2}<action android:name="org.unifiedpush.android.connector.MESSAGE" />`,
    `${inner2}<action android:name="org.unifiedpush.android.connector.UNREGISTERED" />`,
    `${inner2}<action android:name="org.unifiedpush.android.connector.NEW_ENDPOINT" />`,
    `${inner2}<action android:name="org.unifiedpush.android.connector.REGISTRATION_FAILED" />`,
    `${inner2}<action android:name="org.unifiedpush.android.connector.TEMP_UNAVAILABLE" />`,
    `${inner}</intent-filter>`,
    `${indent}</receiver>`,
    `${indent}<!-- Opt-in background connection service uses remoteMessaging for Android 15+ foreground service compliance. -->`,
    `${indent}<service`,
    `${inner}android:name="spacekernel.host.BackgroundSyncService"`,
    `${inner}android:exported="false"`,
    `${inner}android:foregroundServiceType="remoteMessaging" />`,
    `${indent}${MANIFEST_PUSH_END}`,
  ].join("\n");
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
  let out = src.replace(appTagRe, `<application${attrs}>`);

  // 1. Ensure required runtime/FGS permissions exist directly above <application> without duplication.
  const missingPermissions = REQUIRED_MANIFEST_PERMISSIONS.filter((perm) => {
    const permRe = new RegExp(
      `<uses-permission\\b[^>]*\\bandroid:name\\s*=\\s*"${escapeRegExp(perm)}"[^>]*(?:\\/>|>[\\s\\S]*?<\\/uses-permission>)`,
    );
    return !permRe.test(out);
  });
  if (missingPermissions.length > 0) {
    const appOpenIdx = out.indexOf("<application");
    const lineStart = out.lastIndexOf("\n", appOpenIdx) + 1;
    const prefix = out.slice(lineStart, appOpenIdx);
    const appIndent = /^[ \t]*$/.test(prefix) ? prefix : "  ";
    const permLines = missingPermissions
      .map((perm) => `${appIndent}<uses-permission android:name="${perm}" />`)
      .join("\n");
    if (/^[ \t]*$/.test(prefix)) {
      out = `${out.slice(0, lineStart)}${permLines}\n${out.slice(lineStart)}`;
    } else {
      out = `${out.slice(0, appOpenIdx)}\n${permLines}\n${out.slice(appOpenIdx)}`;
    }
  }

  // 2. Inject/update the bounded UnifiedPush receiver + remoteMessaging foreground service block inside <application>.
  const closeAppIdx = out.lastIndexOf("</application>");
  if (closeAppIdx === -1) {
    throw new Error("Unable to patch AndroidManifest.xml: missing </application> tag.");
  }

  const markerRe = new RegExp(
    `^[ \\t]*${escapeRegExp(MANIFEST_PUSH_BEGIN)}[\\s\\S]*?${escapeRegExp(MANIFEST_PUSH_END)}`,
    "m",
  );
  if (markerRe.test(out)) {
    const existingMatch = out.match(markerRe);
    const existingIndent = existingMatch?.[0].match(/^([ \t]*)/)?.[1] ?? "    ";
    out = out.replace(markerRe, buildManifestPushBlock(existingIndent));
  } else {
    const closeLineStart = out.lastIndexOf("\n", closeAppIdx) + 1;
    const closePrefix = out.slice(closeLineStart, closeAppIdx);
    const appIndent = /^[ \t]*$/.test(closePrefix) ? closePrefix : "  ";
    const componentIndent = `${appIndent}  `;
    const block = buildManifestPushBlock(componentIndent);
    if (/^[ \t]*$/.test(closePrefix)) {
      out = `${out.slice(0, closeLineStart)}${block}\n${out.slice(closeLineStart)}`;
    } else {
      out = `${out.slice(0, closeAppIdx)}\n${block}\n${out.slice(closeAppIdx)}`;
    }
  }

  return out;
}

function isGradleIdentChar(ch) {
  return Boolean(ch && /[A-Za-z0-9_$]/.test(ch));
}

function findMatchingBraceIndex(src, openBraceIdx) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTripleDouble = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = openBraceIdx; i < src.length; i += 1) {
    const ch = src[i];
    const next = src[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inTripleDouble) {
      if (ch === '"' && next === '"' && src[i + 2] === '"') {
        inTripleDouble = false;
        i += 2;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
      continue;
    }
    if (ch === '"' && next === '"' && src[i + 2] === '"') {
      inTripleDouble = true;
      i += 2;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }

    if (ch === "{") {
      depth += 1;
    } else if (ch === "}") {
      depth -= 1;
      if (depth === 0) {
        return i;
      }
    }
  }
  return -1;
}

function findTopLevelDependenciesBlock(src) {
  const keyword = "dependencies";
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTripleDouble = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = 0; i < src.length; i += 1) {
    const ch = src[i];
    const next = src[i + 1];

    if (inLineComment) {
      if (ch === "\n") inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === "*" && next === "/") {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inTripleDouble) {
      if (ch === '"' && next === '"' && src[i + 2] === '"') {
        inTripleDouble = false;
        i += 2;
      }
      continue;
    }
    if (inSingle) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === "'") {
        inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === "\\") {
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      }
      continue;
    }

    if (ch === "/" && next === "/") {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      inBlockComment = true;
      i += 1;
      continue;
    }
    if (ch === '"' && next === '"' && src[i + 2] === '"') {
      inTripleDouble = true;
      i += 2;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }

    if (ch === "{") {
      depth += 1;
      continue;
    }
    if (ch === "}") {
      depth = Math.max(0, depth - 1);
      continue;
    }

    if (
      depth === 0 &&
      src.startsWith(keyword, i) &&
      !isGradleIdentChar(src[i - 1]) &&
      src[i - 1] !== "." &&
      !isGradleIdentChar(src[i + keyword.length])
    ) {
      let j = i + keyword.length;
      while (j < src.length) {
        if (/\s/.test(src[j])) {
          j += 1;
        } else if (src[j] === "/" && src[j + 1] === "/") {
          j += 2;
          while (j < src.length && src[j] !== "\n") j += 1;
        } else if (src[j] === "/" && src[j + 1] === "*") {
          const endComment = src.indexOf("*/", j + 2);
          if (endComment === -1) {
            j = src.length;
          } else {
            j = endComment + 2;
          }
        } else {
          break;
        }
      }
      if (src[j] === "{") {
        return {
          keywordIdx: i,
          openBraceIdx: j,
        };
      }
    }
  }
  return null;
}

function buildGradleDepsBlock(indent, groovy) {
  const depLine = groovy
    ? `implementation '${UNIFIEDPUSH_CONNECTOR_COORDINATE}'`
    : `implementation("${UNIFIEDPUSH_CONNECTOR_COORDINATE}")`;
  return [
    `${indent}${GRADLE_DEPS_BEGIN}`,
    `${indent}${depLine}`,
    `${indent}${GRADLE_DEPS_END}`,
  ].join("\n");
}

export function patchAppBuildGradleSource(src, { groovy = false } = {}) {
  const markerRe = new RegExp(
    `^[ \\t]*${escapeRegExp(GRADLE_DEPS_BEGIN)}[\\s\\S]*?${escapeRegExp(GRADLE_DEPS_END)}`,
    "m",
  );
  if (markerRe.test(src)) {
    const existingMatch = src.match(markerRe);
    const existingIndent = existingMatch?.[0].match(/^([ \t]*)/)?.[1] ?? "    ";
    return src.replace(markerRe, buildGradleDepsBlock(existingIndent, groovy));
  }

  const topLevelDeps = findTopLevelDependenciesBlock(src);
  if (topLevelDeps) {
    const { keywordIdx, openBraceIdx } = topLevelDeps;
    const closeBraceIdx = findMatchingBraceIndex(src, openBraceIdx);
    if (closeBraceIdx === -1) {
      throw new Error("Unable to patch app build.gradle: unmatched dependencies { block.");
    }
    const depsLineStart = src.lastIndexOf("\n", keywordIdx) + 1;
    const depsIndent = src.slice(depsLineStart, keywordIdx).match(/^[ \t]*/)?.[0] ?? "";
    const entryIndent = `${depsIndent}    `;
    const block = buildGradleDepsBlock(entryIndent, groovy);

    const beforeClose = src.slice(0, closeBraceIdx);
    const afterClose = src.slice(closeBraceIdx);
    const closeLineStart = beforeClose.lastIndexOf("\n") + 1;
    const closePrefix = beforeClose.slice(closeLineStart);
    if (/^[ \t]*$/.test(closePrefix)) {
      return `${beforeClose.slice(0, closeLineStart)}${block}\n${closePrefix}${afterClose}`;
    }
    return `${beforeClose}\n${block}\n${depsIndent}${afterClose}`;
  }

  const trimmed = src.trimEnd();
  const depsSection = `dependencies {\n${buildGradleDepsBlock("    ", groovy)}\n}\n`;
  return trimmed.length > 0 ? `${trimmed}\n\n${depsSection}` : depsSection;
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

  const proguardSrc = path.join(tauriDir, "android", "proguard-rules.pro");
  if (!fs.existsSync(proguardSrc)) {
    throw new Error(`Missing tracked proguard-rules.pro at ${proguardSrc}`);
  }
  for (const ktFile of TRACKED_KOTLIN_FILES) {
    const srcPath = path.join(tauriDir, "android", ktFile);
    if (!fs.existsSync(srcPath)) {
      throw new Error(`Missing tracked ${ktFile} at ${srcPath}`);
    }
  }

  // 1. Copy Kotlin bridges into package spacekernel.host
  const javaRoot = path.join(appDir, "src", "main", "java");
  const packageDir = path.join(javaRoot, "spacekernel", "host");
  fs.mkdirSync(packageDir, { recursive: true });
  const installedKotlinPaths = {};
  for (const ktFile of TRACKED_KOTLIN_FILES) {
    const srcPath = path.join(tauriDir, "android", ktFile);
    const dstPath = path.join(packageDir, ktFile);
    fs.copyFileSync(srcPath, dstPath);
    installedKotlinPaths[ktFile] = dstPath;
    logger(`installed ${path.relative(tauriDir, dstPath)}`);
  }

  // 2. Merge R8/ProGuard keep rules into generated app/proguard-rules.pro
  const proguardDst = path.join(appDir, "proguard-rules.pro");
  const existingProguard = fs.existsSync(proguardDst)
    ? fs.readFileSync(proguardDst, "utf8")
    : "";
  const trackedRules = fs.readFileSync(proguardSrc, "utf8");
  const mergedProguard = mergeProguardRules(existingProguard, trackedRules);
  fs.writeFileSync(proguardDst, mergedProguard, "utf8");
  logger(`updated ${path.relative(tauriDir, proguardDst)}`);

  // 3. Patch generated MainActivity.kt to initialize Keystore JNI and UnifiedPush Activity hooks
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

  // 4. Patch AndroidManifest.xml (Auto Backup off, permissions, UnifiedPush receiver, remoteMessaging service)
  const manifestPath = path.join(appDir, "src", "main", "AndroidManifest.xml");
  if (fs.existsSync(manifestPath)) {
    const beforeManifest = fs.readFileSync(manifestPath, "utf8");
    const afterManifest = patchAndroidManifestSource(beforeManifest);
    if (afterManifest !== beforeManifest) {
      fs.writeFileSync(manifestPath, afterManifest, "utf8");
      logger(`patched ${path.relative(tauriDir, manifestPath)}`);
    }
  }

  // 5. Patch app/build.gradle.kts (or app/build.gradle) with UnifiedPush connector dependency
  const gradleKtsPath = path.join(appDir, "build.gradle.kts");
  const gradleGroovyPath = path.join(appDir, "build.gradle");
  let buildGradlePath = null;
  if (fs.existsSync(gradleKtsPath)) {
    buildGradlePath = gradleKtsPath;
    const beforeGradle = fs.readFileSync(gradleKtsPath, "utf8");
    const afterGradle = patchAppBuildGradleSource(beforeGradle, { groovy: false });
    if (afterGradle !== beforeGradle) {
      fs.writeFileSync(gradleKtsPath, afterGradle, "utf8");
      logger(`patched ${path.relative(tauriDir, gradleKtsPath)}`);
    }
  } else if (fs.existsSync(gradleGroovyPath)) {
    buildGradlePath = gradleGroovyPath;
    const beforeGradle = fs.readFileSync(gradleGroovyPath, "utf8");
    const afterGradle = patchAppBuildGradleSource(beforeGradle, { groovy: true });
    if (afterGradle !== beforeGradle) {
      fs.writeFileSync(gradleGroovyPath, afterGradle, "utf8");
      logger(`patched ${path.relative(tauriDir, gradleGroovyPath)}`);
    }
  }

  return {
    helperPath: installedKotlinPaths["AndroidKeystoreHelper.kt"],
    unifiedPushHelperPath: installedKotlinPaths["UnifiedPushHelper.kt"],
    backgroundSyncServicePath: installedKotlinPaths["BackgroundSyncService.kt"],
    proguardPath: proguardDst,
    mainActivityPath,
    manifestPath,
    buildGradlePath,
  };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const tauriDirArg = process.argv.find((a) => a.startsWith("--tauri-dir="));
  const tauriDir = tauriDirArg
    ? path.resolve(tauriDirArg.slice("--tauri-dir=".length))
    : DEFAULT_TAURI_DIR;
  prepareAndroidProject({ tauriDir });
}
