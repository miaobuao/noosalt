import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  UNIFIEDPUSH_CONNECTOR_COORDINATE,
  mergeProguardRules,
  patchAndroidManifestSource,
  patchAppBuildGradleSource,
  patchMainActivitySource,
  prepareAndroidProject,
} from "./prepare-android-project.mjs";

const TAURI_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../src-tauri",
);

test("patchMainActivitySource handles all three class shapes, legacy upgrades, and idempotency", () => {
  const minimal = "package com.example.app\n\nclass MainActivity : TauriActivity()\n";
  const patchedMinimal = patchMainActivitySource(minimal);
  assert.match(patchedMinimal, /import android\.os\.Bundle/);
  assert.match(
    patchedMinimal,
    /spacekernel\.host\.AndroidKeystoreHelper\.ensureInitialized\(this\)\s*\n\s*super\.onCreate\(savedInstanceState\)\s*\n\s*spacekernel\.host\.UnifiedPushHelper\.onMainActivityCreated\(this, intent\)/,
  );
  assert.equal(patchMainActivitySource(patchedMinimal), patchedMinimal);

  const edgeToEdge = `package com.example.app

import android.os.Bundle
import androidx.activity.enableEdgeToEdge

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    enableEdgeToEdge()
    super.onCreate(savedInstanceState)
  }
}
`;
  const patchedEdge = patchMainActivitySource(edgeToEdge);
  assert.match(
    patchedEdge,
    /enableEdgeToEdge\(\)\n    spacekernel\.host\.AndroidKeystoreHelper\.ensureInitialized\(this\)\n    super\.onCreate\(savedInstanceState\)\n    spacekernel\.host\.UnifiedPushHelper\.onMainActivityCreated\(this, intent\)/,
  );
  assert.equal(patchMainActivitySource(patchedEdge), patchedEdge);

  const bodyWithoutOnCreate = `package com.example.app

class MainActivity : TauriActivity() {
  private val marker = 1
}
`;
  const patchedBody = patchMainActivitySource(bodyWithoutOnCreate);
  assert.match(patchedBody, /import android\.os\.Bundle/);
  assert.match(patchedBody, /override fun onCreate\(savedInstanceState: Bundle\?\)/);
  assert.match(patchedBody, /AndroidKeystoreHelper\.ensureInitialized\(this\)/);
  assert.match(patchedBody, /UnifiedPushHelper\.onMainActivityCreated\(this, intent\)/);
  assert.match(patchedBody, /private val marker = 1/);
  assert.equal(patchMainActivitySource(patchedBody), patchedBody);

  // Upgrading a previously patched MainActivity that only had Keystore init adds UnifiedPush hook once.
  const legacyKeystoreOnly = `package com.example.app

import android.os.Bundle

class MainActivity : TauriActivity() {
  override fun onCreate(savedInstanceState: Bundle?) {
    spacekernel.host.AndroidKeystoreHelper.ensureInitialized(this)
    super.onCreate(savedInstanceState)
  }
}
`;
  const upgraded = patchMainActivitySource(legacyKeystoreOnly);
  assert.equal(
    upgraded.match(/AndroidKeystoreHelper\.ensureInitialized\(this\)/g)?.length,
    1,
  );
  assert.equal(
    upgraded.match(/UnifiedPushHelper\.onMainActivityCreated\(this, intent\)/g)?.length,
    1,
  );
  assert.equal(patchMainActivitySource(upgraded), upgraded);
});

test("mergeProguardRules is idempotent and preserves existing rules", () => {
  const existing = "-keep class foo.Bar { *; }\n";
  const tracked = fs.readFileSync(path.join(TAURI_DIR, "android", "proguard-rules.pro"), "utf8");
  const once = mergeProguardRules(existing, tracked);
  assert.match(once, /-keep class foo\.Bar/);
  assert.match(once, /-keep class spacekernel\.host\.AndroidKeystoreHelper/);
  assert.match(once, /-keep class spacekernel\.host\.UnifiedPushHelper/);
  assert.match(once, /-keep class spacekernel\.host\.UnifiedPushReceiver/);
  assert.match(once, /-keep class spacekernel\.host\.BackgroundSyncService/);
  const twice = mergeProguardRules(once, tracked);
  assert.equal(twice, once);
});

test("patchAndroidManifestSource disables Auto Backup, injects permissions, UnifiedPush receiver, and remoteMessaging FGS without dataSync", () => {
  const fresh = `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:label="App">
    <activity android:name=".MainActivity" />
  </application>
</manifest>
`;
  const patched = patchAndroidManifestSource(fresh);
  assert.match(patched, /android:allowBackup="false"/);
  assert.match(patched, /android:fullBackupContent="false"/);
  assert.match(
    patched,
    /<uses-permission android:name="android\.permission\.POST_NOTIFICATIONS" \/>/,
  );
  assert.match(
    patched,
    /<uses-permission android:name="android\.permission\.FOREGROUND_SERVICE" \/>/,
  );
  assert.match(
    patched,
    /<uses-permission android:name="android\.permission\.FOREGROUND_SERVICE_REMOTE_MESSAGING" \/>/,
  );
  assert.match(patched, /<!-- BEGIN spacekernel-android-push -->/);
  assert.match(patched, /<!-- END spacekernel-android-push -->/);
  assert.match(patched, /android:name="spacekernel\.host\.UnifiedPushReceiver"/);
  assert.match(patched, /org\.unifiedpush\.android\.connector\.MESSAGE/);
  assert.match(patched, /org\.unifiedpush\.android\.connector\.UNREGISTERED/);
  assert.match(patched, /org\.unifiedpush\.android\.connector\.NEW_ENDPOINT/);
  assert.match(patched, /org\.unifiedpush\.android\.connector\.REGISTRATION_FAILED/);
  assert.match(patched, /org\.unifiedpush\.android\.connector\.TEMP_UNAVAILABLE/);
  assert.match(patched, /android:name="spacekernel\.host\.BackgroundSyncService"/);
  assert.match(patched, /android:exported="false"/);
  assert.match(patched, /android:foregroundServiceType="remoteMessaging"/);
  assert.doesNotMatch(patched, /dataSync/);
  assert.equal(patchAndroidManifestSource(patched), patched);

  // Existing permissions and enabled backup attributes are respected / overridden without duplication.
  const preExisting = `<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
  <application android:allowBackup="true" android:fullBackupContent="true">
    <!-- BEGIN spacekernel-android-push -->
    <service android:name="stale.Service" />
    <!-- END spacekernel-android-push -->
  </application>
</manifest>
`;
  const overridden = patchAndroidManifestSource(preExisting);
  assert.match(overridden, /android:allowBackup="false"/);
  assert.match(overridden, /android:fullBackupContent="false"/);
  assert.doesNotMatch(overridden, /android:allowBackup="true"/);
  assert.doesNotMatch(overridden, /stale\.Service/);
  assert.doesNotMatch(overridden, /dataSync/);
  assert.equal(
    overridden.match(/android\.permission\.POST_NOTIFICATIONS/g)?.length,
    1,
  );
  assert.equal(
    overridden.match(/android\.permission\.FOREGROUND_SERVICE"/g)?.length,
    1,
  );
  assert.equal(
    overridden.match(/android\.permission\.FOREGROUND_SERVICE_REMOTE_MESSAGING/g)?.length,
    1,
  );
  assert.equal(patchAndroidManifestSource(overridden), overridden);
});

test("patchAppBuildGradleSource injects UnifiedPush connector dependency idempotently for Kotlin and Groovy DSL", () => {
  const kts = `plugins {
    id("com.android.application")
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1") {
        exclude(group = "org.example")
    }
    implementation("androidx.appcompat:appcompat:1.7.0")
}
`;
  const patchedKts = patchAppBuildGradleSource(kts, { groovy: false });
  assert.match(patchedKts, /\/\/ BEGIN spacekernel-android-deps/);
  assert.match(patchedKts, /\/\/ END spacekernel-android-deps/);
  assert.ok(
    patchedKts.includes(`implementation("${UNIFIEDPUSH_CONNECTOR_COORDINATE}")`),
  );
  assert.equal(patchAppBuildGradleSource(patchedKts, { groovy: false }), patchedKts);

  // Updating an older version inside markers replaces cleanly without duplicating.
  const staleKts = patchedKts.replace(
    UNIFIEDPUSH_CONNECTOR_COORDINATE,
    "org.unifiedpush.android:connector:2.4.0",
  );
  const refreshedKts = patchAppBuildGradleSource(staleKts, { groovy: false });
  assert.equal(refreshedKts, patchedKts);
  assert.doesNotMatch(refreshedKts, /2\.4\.0/);

  const groovy = `dependencies {
    implementation 'androidx.core:core-ktx:1.13.1'
}
`;
  const patchedGroovy = patchAppBuildGradleSource(groovy, { groovy: true });
  assert.ok(
    patchedGroovy.includes(`implementation '${UNIFIEDPUSH_CONNECTOR_COORDINATE}'`),
  );
  assert.equal(patchAppBuildGradleSource(patchedGroovy, { groovy: true }), patchedGroovy);

  // Nested buildscript { dependencies { ... } } and commented dependencies { must be skipped
  // in favor of the real top-level dependencies { ... } block.
  const withBuildscript = `buildscript {
    dependencies {
        classpath("com.android.tools.build:gradle:8.5.0")
    }
}

// dependencies {
//     implementation("org.commented:fake:1.0.0")
// }
/* dependencies { } */

dependencies {
    implementation("androidx.appcompat:appcompat:1.7.0")
}
`;
  const patchedWithBuildscript = patchAppBuildGradleSource(withBuildscript, { groovy: false });
  const buildscriptEnd = patchedWithBuildscript.indexOf("// dependencies {");
  assert.ok(buildscriptEnd > 0);
  const buildscriptPart = patchedWithBuildscript.slice(0, buildscriptEnd);
  const appDepsPart = patchedWithBuildscript.slice(buildscriptEnd);
  assert.doesNotMatch(buildscriptPart, /org\.unifiedpush\.android:connector/);
  assert.ok(appDepsPart.includes(`implementation("${UNIFIEDPUSH_CONNECTOR_COORDINATE}")`));
  assert.equal(
    patchAppBuildGradleSource(patchedWithBuildscript, { groovy: false }),
    patchedWithBuildscript,
  );

  // If ONLY buildscript { dependencies { ... } } exists, append a fresh top-level dependencies block.
  const onlyBuildscript = `buildscript {
    dependencies {
        classpath("com.android.tools.build:gradle:8.5.0")
    }
}
`;
  const patchedOnlyBuildscript = patchAppBuildGradleSource(onlyBuildscript, { groovy: false });
  assert.match(
    patchedOnlyBuildscript,
    /\}\n\ndependencies \{\n    \/\/ BEGIN spacekernel-android-deps/,
  );
  assert.equal(
    patchAppBuildGradleSource(patchedOnlyBuildscript, { groovy: false }),
    patchedOnlyBuildscript,
  );
});

test("prepareAndroidProject injects Kotlin helpers, manifest, Gradle deps, proguard rules, and MainActivity hooks idempotently", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "prepare-android-test-"));
  try {
    fs.mkdirSync(path.join(tmpDir, "android"), { recursive: true });
    for (const fileName of [
      "AndroidKeystoreHelper.kt",
      "UnifiedPushHelper.kt",
      "BackgroundSyncService.kt",
      "proguard-rules.pro",
    ]) {
      fs.copyFileSync(
        path.join(TAURI_DIR, "android", fileName),
        path.join(tmpDir, "android", fileName),
      );
    }

    const activityDir = path.join(
      tmpDir,
      "gen",
      "android",
      "app",
      "src",
      "main",
      "java",
      "com",
      "example",
      "app",
    );
    fs.mkdirSync(activityDir, { recursive: true });
    fs.writeFileSync(
      path.join(activityDir, "MainActivity.kt"),
      "package com.example.app\n\nclass MainActivity : TauriActivity()\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmpDir, "gen", "android", "app", "proguard-rules.pro"),
      "# Generated by Tauri\n",
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmpDir, "gen", "android", "app", "src", "main", "AndroidManifest.xml"),
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android">\n  <application android:label="App">\n  </application>\n</manifest>\n',
      "utf8",
    );
    fs.writeFileSync(
      path.join(tmpDir, "gen", "android", "app", "build.gradle.kts"),
      'dependencies {\n    implementation("androidx.appcompat:appcompat:1.7.0")\n}\n',
      "utf8",
    );

    const res = prepareAndroidProject({ tauriDir: tmpDir, logger: () => {} });
    assert.ok(fs.existsSync(res.helperPath));
    assert.ok(fs.existsSync(res.unifiedPushHelperPath));
    assert.ok(fs.existsSync(res.backgroundSyncServicePath));
    assert.ok(res.buildGradlePath && fs.existsSync(res.buildGradlePath));

    const manifestAfter = fs.readFileSync(res.manifestPath, "utf8");
    assert.match(manifestAfter, /android:allowBackup="false"/);
    assert.match(manifestAfter, /android:fullBackupContent="false"/);
    assert.match(manifestAfter, /android\.permission\.POST_NOTIFICATIONS/);
    assert.match(manifestAfter, /android\.permission\.FOREGROUND_SERVICE/);
    assert.match(manifestAfter, /android\.permission\.FOREGROUND_SERVICE_REMOTE_MESSAGING/);
    assert.match(manifestAfter, /spacekernel\.host\.UnifiedPushReceiver/);
    assert.match(manifestAfter, /spacekernel\.host\.BackgroundSyncService/);
    assert.match(manifestAfter, /android:foregroundServiceType="remoteMessaging"/);
    assert.doesNotMatch(manifestAfter, /dataSync/);

    assert.match(fs.readFileSync(res.helperPath, "utf8"), /object AndroidKeystoreHelper/);
    assert.match(
      fs.readFileSync(res.unifiedPushHelperPath, "utf8"),
      /class UnifiedPushReceiver : MessagingReceiver\(\)/,
    );
    assert.match(
      fs.readFileSync(res.backgroundSyncServicePath, "utf8"),
      /class BackgroundSyncService : Service\(\)/,
    );

    const proguardAfter = fs.readFileSync(res.proguardPath, "utf8");
    assert.match(proguardAfter, /-keep class spacekernel\.host\.AndroidKeystoreHelper/);
    assert.match(proguardAfter, /-keep class spacekernel\.host\.UnifiedPushHelper/);
    assert.match(proguardAfter, /-keep class spacekernel\.host\.UnifiedPushReceiver/);
    assert.match(proguardAfter, /-keep class spacekernel\.host\.BackgroundSyncService/);

    const mainActAfter = fs.readFileSync(res.mainActivityPath, "utf8");
    assert.match(
      mainActAfter,
      /spacekernel\.host\.AndroidKeystoreHelper\.ensureInitialized\(this\)/,
    );
    assert.match(
      mainActAfter,
      /spacekernel\.host\.UnifiedPushHelper\.onMainActivityCreated\(this, intent\)/,
    );

    const gradleAfter = fs.readFileSync(res.buildGradlePath, "utf8");
    assert.ok(gradleAfter.includes(`implementation("${UNIFIEDPUSH_CONNECTOR_COORDINATE}")`));

    // Running a second time is strictly byte-identical across every generated file.
    const snapshotBefore = {
      helper: fs.readFileSync(res.helperPath, "utf8"),
      unifiedPush: fs.readFileSync(res.unifiedPushHelperPath, "utf8"),
      bgSync: fs.readFileSync(res.backgroundSyncServicePath, "utf8"),
      proguard: proguardAfter,
      mainActivity: mainActAfter,
      manifest: manifestAfter,
      gradle: gradleAfter,
    };
    prepareAndroidProject({ tauriDir: tmpDir, logger: () => {} });
    assert.equal(fs.readFileSync(res.helperPath, "utf8"), snapshotBefore.helper);
    assert.equal(
      fs.readFileSync(res.unifiedPushHelperPath, "utf8"),
      snapshotBefore.unifiedPush,
    );
    assert.equal(
      fs.readFileSync(res.backgroundSyncServicePath, "utf8"),
      snapshotBefore.bgSync,
    );
    assert.equal(fs.readFileSync(res.proguardPath, "utf8"), snapshotBefore.proguard);
    assert.equal(
      fs.readFileSync(res.mainActivityPath, "utf8"),
      snapshotBefore.mainActivity,
    );
    assert.equal(fs.readFileSync(res.manifestPath, "utf8"), snapshotBefore.manifest);
    assert.equal(fs.readFileSync(res.buildGradlePath, "utf8"), snapshotBefore.gradle);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
