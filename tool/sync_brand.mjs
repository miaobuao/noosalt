#!/usr/bin/env node
/**
 * Synchronizes commercial brand metadata from `/brand.json` into generated
 * host shell configuration, l10n brand strings, Web PWA metadata, and native
 * platform packaging descriptors without modifying kernel, protocol, or SDK code.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const brandPath = path.join(root, "brand.json");
const brand = JSON.parse(fs.readFileSync(brandPath, "utf8"));
const org = brand.organization || brand.bundleId.macos.replace(/\.[^.]+$/, "");

function dartStringLiteral(value) {
  return `'${String(value).replace(/\\/g, "\\\\").replace(/'/g, "\\'").replace(/\$/g, "\\$")}'`;
}

function cStringEscape(value) {
  return String(value).replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function xmlEscape(value) {
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function updateFile(relPath, transform) {
  const full = path.join(root, relPath);
  if (!fs.existsSync(full)) return;
  const before = fs.readFileSync(full, "utf8");
  const after = transform(before);
  if (after !== before) {
    fs.writeFileSync(full, after, "utf8");
    process.stdout.write(`updated ${relPath}\n`);
  }
}

// 1. Generated Dart BrandConfig
const dartBrand = `// GENERATED FROM brand.json BY tool/sync_brand.mjs — DO NOT EDIT MANUALLY.
// To rebrand the application, edit brand.json and run \`mise run sync-brand\`.

abstract final class BrandConfig {
  static const String name = ${dartStringLiteral(brand.name)};
  static const String shortName = ${dartStringLiteral(brand.shortName)};
  static const String slug = ${dartStringLiteral(brand.slug)};
  static const String descriptionEn =
      ${dartStringLiteral(brand.description.en)};
  static const String descriptionZh =
      ${dartStringLiteral(brand.description.zh)};
}
`;
fs.writeFileSync(
  path.join(root, "apps/gui/lib/src/brand_config.g.dart"),
  dartBrand,
  "utf8",
);

// 2. Flutter ARB & generated localization brand strings
updateFile("apps/gui/lib/l10n/app_en.arb", (src) => {
  const json = JSON.parse(src);
  json.appTitle = brand.name;
  json.removeAccountBody = `${brand.name} is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.`;
  return `${JSON.stringify(json, null, 2)}\n`;
});

updateFile("apps/gui/lib/l10n/app_zh.arb", (src) => {
  const json = JSON.parse(src);
  json.appTitle = brand.name;
  json.removeAccountBody = `${brand.name} 是去中心化应用，没有云端服务器副本。移除该账号将永久删除其本地存储、身份密钥及该设备上已缓存的同步数据。`;
  return `${JSON.stringify(json, null, 2)}\n`;
});

updateFile("apps/gui/lib/l10n/app_localizations.dart", (src) =>
  src
    .replace(
      /(No description provided for @appTitle\.\n\s*\/\/\/\n\s*\/\/\/ In en, this message translates to:\n\s*\/\/\/ \*\*')[^']*('\*\*)/,
      `$1${brand.name}$2`,
    )
    .replace(
      /(No description provided for @removeAccountBody\.\n\s*\/\/\/\n\s*\/\/\/ In en, this message translates to:\n\s*\/\/\/ \*\*')[^']*('\*\*)/,
      `$1${brand.name} is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.$2`,
    ),
);

updateFile("apps/gui/lib/l10n/app_localizations_en.dart", (src) =>
  src
    .replace(
      /String get appTitle => '[^']*';/,
      `String get appTitle => ${dartStringLiteral(brand.name)};`,
    )
    .replace(
      /String get removeAccountBody =>\s*'[^']*';/,
      `String get removeAccountBody =>\n      ${dartStringLiteral(`${brand.name} is decentralized with no cloud backup. Removing this account permanently deletes its local database, store key, and cached workspace data from this device.`)};`,
    ),
);

updateFile("apps/gui/lib/l10n/app_localizations_zh.dart", (src) =>
  src
    .replace(
      /String get appTitle => '[^']*';/,
      `String get appTitle => ${dartStringLiteral(brand.name)};`,
    )
    .replace(
      /String get removeAccountBody =>\s*'[^']*';/,
      `String get removeAccountBody =>\n      ${dartStringLiteral(`${brand.name} 是去中心化应用，没有云端服务器副本。移除该账号将永久删除其本地存储、身份密钥及该设备上已缓存的同步数据。`)};`,
    ),
);

// 3. Flutter Web shell metadata
updateFile("apps/gui/web/index.html", (src) =>
  src
    .replace(
      /<meta name="description" content="[^"]*">/,
      `<meta name="description" content="${xmlEscape(brand.description.en)}">`,
    )
    .replace(
      /<meta name="apple-mobile-web-app-title" content="[^"]*">/,
      `<meta name="apple-mobile-web-app-title" content="${xmlEscape(brand.name)}">`,
    )
    .replace(/<title>[^<]*<\/title>/, `<title>${xmlEscape(brand.name)}</title>`),
);

updateFile("apps/gui/web/manifest.json", (src) => {
  const json = JSON.parse(src);
  json.name = brand.name;
  json.short_name = brand.shortName;
  json.description = brand.description.en;
  return `${JSON.stringify(json, null, 4)}\n`;
});

// 4. Android packaging metadata (Kotlin & JNI code live in neutral spacekernel.host)
updateFile("apps/gui/android/app/build.gradle.kts", (src) =>
  src
    .replace(/namespace = "[^"]+"/, `namespace = "${brand.bundleId.android}"`)
    .replace(
      /applicationId = "[^"]+"/,
      `applicationId = "${brand.bundleId.android}"`,
    ),
);
updateFile("apps/gui/android/app/src/main/AndroidManifest.xml", (src) =>
  src.replace(
    /android:label="[^"]+"/,
    `android:label="${xmlEscape(brand.name)}"`,
  ),
);

// 5. iOS / macOS packaging metadata
updateFile("apps/gui/ios/Runner/Info.plist", (src) =>
  src
    .replace(
      /(<key>CFBundleDisplayName<\/key>\s*<string>)[^<]*(<\/string>)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<key>CFBundleName<\/key>\s*<string>)[^<]*(<\/string>)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<key>NSLocalNetworkUsageDescription<\/key>\s*<string>)[^<]*(<\/string>)/,
      `$1${xmlEscape(`${brand.name} discovers and syncs encrypted Spaces directly with your nearby devices on the local network.`)}$2`,
    ),
);
updateFile("apps/gui/ios/Runner.xcodeproj/project.pbxproj", (src) =>
  src
    .replace(
      /PRODUCT_BUNDLE_IDENTIFIER = [^;]+(\.RunnerTests);/g,
      `PRODUCT_BUNDLE_IDENTIFIER = ${brand.bundleId.ios}$1;`,
    )
    .replace(
      /PRODUCT_BUNDLE_IDENTIFIER = (?!.*RunnerTests)[^;]+;/g,
      `PRODUCT_BUNDLE_IDENTIFIER = ${brand.bundleId.ios};`,
    ),
);
updateFile("apps/gui/macos/Runner/Configs/AppInfo.xcconfig", (src) =>
  src
    .replace(/PRODUCT_NAME = .*/, `PRODUCT_NAME = ${brand.name}`)
    .replace(
      /PRODUCT_BUNDLE_IDENTIFIER = .*/,
      `PRODUCT_BUNDLE_IDENTIFIER = ${brand.bundleId.macos}`,
    )
    .replace(
      /PRODUCT_COPYRIGHT = Copyright © (\d{4}) .*\. All rights reserved\./,
      `PRODUCT_COPYRIGHT = Copyright © $1 ${org}. All rights reserved.`,
    ),
);
updateFile("apps/gui/macos/Runner/Info.plist", (src) =>
  src.replace(
    /(<key>NSLocalNetworkUsageDescription<\/key>\s*<string>)[^<]*(<\/string>)/,
    `$1${xmlEscape(`${brand.name} discovers and syncs encrypted Spaces directly with your nearby devices on the local network.`)}$2`,
  ),
);
updateFile("apps/gui/macos/Runner/Base.lproj/MainMenu.xib", (src) =>
  src
    .replace(
      /(<menuItem title=")[^"]*(" id="1Xt-HY-uBw">)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<menu key="submenu" title=")[^"]*(" systemMenu="apple" id="uQy-DD-JDr">)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<menuItem title="About )[^"]*(" id="5kV-Vb-QxS">)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<menuItem title="Hide )[^"]*(" keyEquivalent="h" id="Olw-nP-bQN">)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<menuItem title="Quit )[^"]*(" keyEquivalent="q" id="4sb-4s-VLi">)/,
      `$1${xmlEscape(brand.name)}$2`,
    )
    .replace(
      /(<window title=")[^"]*(" allowsToolTipsWhenApplicationIsInactive=)/,
      `$1${xmlEscape(brand.name)}$2`,
    ),
);
updateFile("apps/gui/macos/Runner.xcodeproj/project.pbxproj", (src) =>
  src
    .replace(
      /(33CC10ED2044A3C60003C045 \/\* )[^*]+\.app( \*\/ = \{isa = PBXFileReference; explicitFileType = wrapper\.application; includeInIndex = 0; path = )[^;]+\.app(;)/,
      `$1${brand.name}.app$2${brand.name}.app$3`,
    )
    .replace(
      /(33CC10ED2044A3C60003C045 \/\* )[^*]+\.app( \*\/)/g,
      `$1${brand.name}.app$2`,
    )
    .replace(
      /PRODUCT_BUNDLE_IDENTIFIER = [^;]+(\.RunnerTests);/g,
      `PRODUCT_BUNDLE_IDENTIFIER = ${brand.bundleId.macos}$1;`,
    )
    .replace(
      /TEST_HOST = "\$\(BUILT_PRODUCTS_DIR\)\/[^/]+\.app\/\$\(BUNDLE_EXECUTABLE_FOLDER_PATH\)\/[^"]+";/g,
      `TEST_HOST = "$(BUILT_PRODUCTS_DIR)/${brand.name}.app/$(BUNDLE_EXECUTABLE_FOLDER_PATH)/${brand.name}";`,
    ),
);
updateFile(
  "apps/gui/macos/Runner.xcodeproj/xcshareddata/xcschemes/Runner.xcscheme",
  (src) =>
    src.replace(
      /BuildableName = "[^"]+\.app"/g,
      `BuildableName = "${xmlEscape(brand.name)}.app"`,
    ),
);

// 6. Linux / Windows desktop shell metadata
updateFile("apps/gui/linux/CMakeLists.txt", (src) =>
  src.replace(
    /set\(APPLICATION_ID "[^"]+"\)/,
    `set(APPLICATION_ID "${brand.bundleId.linux}")`,
  ),
);
updateFile("apps/gui/linux/runner/my_application.cc", (src) =>
  src
    .replace(
      /gtk_header_bar_set_title\(header_bar, "[^"]+"\);/,
      `gtk_header_bar_set_title(header_bar, "${cStringEscape(brand.name)}");`,
    )
    .replace(
      /gtk_window_set_title\(window, "[^"]+"\);/,
      `gtk_window_set_title(window, "${cStringEscape(brand.name)}");`,
    ),
);
updateFile("apps/gui/windows/runner/main.cpp", (src) =>
  src.replace(
    /window\.Create\(L"[^"]*", origin, size\)/,
    `window.Create(L"${cStringEscape(brand.name)}", origin, size)`,
  ),
);
updateFile("apps/gui/windows/runner/Runner.rc", (src) =>
  src
    .replace(
      /VALUE "CompanyName", "[^"]*" "\\0"/,
      `VALUE "CompanyName", "${cStringEscape(org)}" "\\0"`,
    )
    .replace(
      /VALUE "FileDescription", "[^"]*" "\\0"/,
      `VALUE "FileDescription", "${cStringEscape(brand.name)}" "\\0"`,
    )
    .replace(
      /VALUE "InternalName", "[^"]*" "\\0"/,
      `VALUE "InternalName", "${cStringEscape(brand.name)}" "\\0"`,
    )
    .replace(
      /VALUE "LegalCopyright", "Copyright \(C\) (\d{4}) [^"]*\. All rights reserved\." "\\0"/,
      `VALUE "LegalCopyright", "Copyright (C) $1 ${cStringEscape(org)}. All rights reserved." "\\0"`,
    )
    .replace(
      /VALUE "ProductName", "[^"]*" "\\0"/,
      `VALUE "ProductName", "${cStringEscape(brand.name)}" "\\0"`,
    ),
);

process.stdout.write(`sync-brand: ok (${brand.name})\n`);
