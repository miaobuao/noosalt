import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { buildWebAttachBootstrapHtml } from "../src/rpc/childHost.ts";
import { compareDisplayNames } from "../src/components/appSorting.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const childHostSource = fs.readFileSync(
  path.resolve(__dirname, "../src/rpc/childHost.ts"),
  "utf8",
);
const desktopAppSource = fs.readFileSync(
  path.resolve(__dirname, "../src/App.tsx"),
  "utf8",
);
const appHelpersSource = fs.readFileSync(
  path.resolve(__dirname, "../src/components/appHelpers.ts"),
  "utf8",
);

test("desktop shell eliminates proc.proxy, CHILD_RPC_ALLOWLIST, and htmlShell", () => {
  assert.equal(childHostSource.includes("CHILD_RPC_ALLOWLIST"), false);
  assert.equal(childHostSource.includes("proc.proxy"), false);
  assert.equal(childHostSource.includes("assembleSandboxedHtml"), false);
  assert.equal(desktopAppSource.includes("proc.proxy"), false);
  assert.equal(desktopAppSource.includes("noosalt.wm.grantMount"), true);
  assert.equal(desktopAppSource.includes("noosalt.wm.setActiveWindow"), true);
  assert.equal(desktopAppSource.includes("noosalt.wm.onWindowEvent"), true);
});

test("Web attach bootstrap stub contains strict CSP and nonce without app HTML", () => {
  const html = buildWebAttachBootstrapHtml("nonce-abc-</script><img src=x>");
  assert.ok(html.includes('http-equiv="Content-Security-Policy"'));
  assert.ok(html.includes("window.top.postMessage"));
  assert.ok(html.includes("noosalt:web-attach"));
  assert.equal(html.includes("</script><img"), false);
  assert.ok(html.includes("\\u003c/script>"));
});

test("desktop shell hides Members in Personal Space across sidebar, mobile bar, and quick switcher", () => {
  assert.equal(
    appHelpersSource.includes("export function filterSpaceInstalledPackages"),
    true,
  );
  assert.equal(appHelpersSource.includes("app.appId !== PKG_MEMBERS"), true);
  assert.equal(
    desktopAppSource.includes("filterSpaceInstalledPackages(installed(), Boolean(env().isPersonalSpace))"),
    true,
  );
  assert.equal(desktopAppSource.includes("installed={visibleInstalled()}"), true);
});

test("desktop shell uses a single AppIcon system and merges editor/space apps sorted by CJK Pinyin + Latin", () => {
  assert.equal(
    fs.existsSync(path.resolve(__dirname, "../src/components/ChannelGlyph.tsx")),
    false,
  );
  assert.equal(appHelpersSource.includes("globalTools"), false);
  assert.equal(appHelpersSource.includes("compareDisplayNames"), true);

  const sidebarSource = fs.readFileSync(
    path.resolve(__dirname, "../src/components/SpaceSidebar.tsx"),
    "utf8",
  );
  assert.equal(sidebarSource.includes("ChannelGlyph"), false);
  assert.equal(sidebarSource.includes("globalToolsSection"), false);

  const cjkSamples = ["终端", "白板", "啊", "文本编辑器", "笔记", "测试"];
  assert.deepEqual(cjkSamples.slice().sort(compareDisplayNames), [
    "啊",
    "白板",
    "笔记",
    "测试",
    "文本编辑器",
    "终端",
  ]);

  const mixedSamples = ["Whiteboard", "Text Editor", "Markdown", "Metrics"];
  assert.deepEqual(mixedSamples.slice().sort(compareDisplayNames), [
    "Markdown",
    "Metrics",
    "Text Editor",
    "Whiteboard",
  ]);
});
