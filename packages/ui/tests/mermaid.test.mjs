import assert from "node:assert/strict";
import test from "node:test";
import {
  clearMermaidCacheForTest,
  isMermaidLanguage,
  renderMermaidSvg,
  sanitizeSvgTree,
} from "../src/mermaid.ts";

test("isMermaidLanguage matches mermaid case-insensitively and rejects others", () => {
  assert.equal(isMermaidLanguage("mermaid"), true);
  assert.equal(isMermaidLanguage("  MERMAID  "), true);
  assert.equal(isMermaidLanguage("Mermaid"), true);
  assert.equal(isMermaidLanguage("rust"), false);
  assert.equal(isMermaidLanguage(""), false);
  assert.equal(isMermaidLanguage(undefined), false);
});

test("renderMermaidSvg lazily renders flowchart, sequence, and state diagrams to SVG and caches hits", async () => {
  clearMermaidCacheForTest();

  const flowchart = await renderMermaidSvg(
    "flowchart LR\n  A[Client] --> B[Kernel]\n  B --> C[Store]",
  );
  assert.equal(flowchart.ok, true);
  if (flowchart.ok) {
    assert.ok(flowchart.svg.startsWith("<svg"));
    assert.ok(flowchart.svg.includes("Client"));
    assert.ok(flowchart.svg.includes("Kernel"));
    assert.ok(flowchart.svg.includes("--pele-fg"));
  }

  // Repeated render hits cache deterministically.
  const cached = await renderMermaidSvg(
    "  flowchart LR\n  A[Client] --> B[Kernel]\n  B --> C[Store]  ",
  );
  assert.deepEqual(cached, flowchart);

  const sequence = await renderMermaidSvg(
    "sequenceDiagram\n  Alice->>Bob: Sync\n  Bob-->>Alice: Ack",
  );
  assert.equal(sequence.ok, true);
  if (sequence.ok) {
    assert.ok(sequence.svg.startsWith("<svg"));
    assert.ok(sequence.svg.includes("Alice"));
    assert.ok(sequence.svg.includes("Bob"));
  }

  const stateDiagram = await renderMermaidSvg(
    "stateDiagram-v2\n  [*] --> Ready\n  Ready --> Syncing",
  );
  assert.equal(stateDiagram.ok, true);
  if (stateDiagram.ok) {
    assert.ok(stateDiagram.svg.startsWith("<svg"));
    assert.ok(stateDiagram.svg.includes("Ready"));
  }
});

test("renderMermaidSvg fails closed without throwing on empty, invalid, or oversized diagrams", async () => {
  const empty = await renderMermaidSvg("   \n  ");
  assert.equal(empty.ok, false);

  const invalid = await renderMermaidSvg("not-a-valid-mermaid-header $$$");
  assert.equal(invalid.ok, false);

  const oversized = await renderMermaidSvg(`flowchart LR\n${"A-->B\n".repeat(12_000)}`);
  assert.equal(oversized.ok, false);
});

test("sanitizeSvgTree enforces strict SVG element and attribute allowlist", () => {
  const SVG_NS = "http://www.w3.org/2000/svg";
  function makeEl(tag, attrs = {}, children = [], ns = SVG_NS) {
    const attrMap = new Map(Object.entries(attrs));
    const childList = [...children];
    const node = {
      localName: tag,
      namespaceURI: ns,
      removed: false,
      get attributes() {
        return Array.from(attrMap.entries()).map(([name, value]) => ({ name, value }));
      },
      get children() {
        return childList.filter((c) => !c.removed);
      },
      removeAttribute(name) {
        attrMap.delete(name);
      },
      remove() {
        node.removed = true;
      },
      hasAttr(name) {
        return attrMap.has(name);
      },
      getAttr(name) {
        return attrMap.get(name);
      },
    };
    return node;
  }

  const styleTag = makeEl("style");
  const animateTag = makeEl("animate", { attributeName: "href", to: "https://evil.example" });
  const setTag = makeEl("set", { attributeName: "onclick" });
  const scriptTag = makeEl("script");
  const foreignTag = makeEl("foreignObject");
  const htmlDivTag = makeEl("div", {}, [], "http://www.w3.org/1999/xhtml");
  const useExternal = makeEl("use", { href: "https://evil.example/a.svg#x", "xlink:href": "http://evil.example/b" });
  const useLocal = makeEl("use", { href: "#node-1", "xlink:href": "#node-2" });
  const imageExternal = makeEl("image", { href: "https://tracker.example/pixel.png" });
  const imageLocal = makeEl("image", { href: "#embedded-symbol" });
  const feImageExternal = makeEl("feImage", { "xlink:href": "https://evil.example/img" });
  const feImageLocal = makeEl("feImage", { "xlink:href": "#local-filter" });
  const safeRect = makeEl("rect", {
    x: "0",
    y: "0",
    width: "100",
    height: "40",
    "data-id": "node-a",
    style: "rx:var(--_r);fill:var(--_s)",
    onclick: "alert(1)",
    fill: "url(#grad-1)",
  });
  const badStyleRect = makeEl("rect", {
    style: "background:url(https://evil.example/leak)",
    fill: "url(https://evil.example/grad#g)",
    href: "#should-not-be-on-rect",
  });

  const root = makeEl("svg", { viewBox: "0 0 100 100", onload: "evil()" }, [
    styleTag,
    animateTag,
    setTag,
    scriptTag,
    foreignTag,
    htmlDivTag,
    useExternal,
    useLocal,
    imageExternal,
    imageLocal,
    feImageExternal,
    feImageLocal,
    safeRect,
    badStyleRect,
  ]);

  sanitizeSvgTree(root);

  assert.equal(root.hasAttr("onload"), false);
  assert.equal(root.hasAttr("viewBox"), true);
  assert.equal(styleTag.removed, true, "<style> must be stripped");
  assert.equal(animateTag.removed, true, "SMIL <animate> must be stripped");
  assert.equal(setTag.removed, true, "SMIL <set> must be stripped");
  assert.equal(scriptTag.removed, true, "<script> must be stripped");
  assert.equal(foreignTag.removed, true, "<foreignObject> must be stripped");
  assert.equal(htmlDivTag.removed, true, "non-SVG namespace element must be stripped");

  assert.equal(useExternal.hasAttr("href"), false, "external https href must be stripped");
  assert.equal(useExternal.hasAttr("xlink:href"), false, "external http xlink:href must be stripped");
  assert.equal(useLocal.getAttr("href"), "#node-1", "local #id fragment ref allowed on <use>");
  assert.equal(useLocal.getAttr("xlink:href"), "#node-2");
  assert.equal(imageExternal.hasAttr("href"), false, "external href on <image> must be stripped");
  assert.equal(imageLocal.getAttr("href"), "#embedded-symbol");
  assert.equal(feImageExternal.hasAttr("xlink:href"), false);
  assert.equal(feImageLocal.getAttr("xlink:href"), "#local-filter");

  assert.equal(safeRect.hasAttr("onclick"), false);
  assert.equal(safeRect.getAttr("data-id"), "node-a");
  assert.equal(safeRect.getAttr("style"), "rx:var(--_r);fill:var(--_s)");
  assert.equal(safeRect.getAttr("fill"), "url(#grad-1)");

  assert.equal(badStyleRect.hasAttr("style"), false, "url() inside style must be stripped");
  assert.equal(badStyleRect.hasAttr("fill"), false, "external url() in fill must be stripped");
  assert.equal(badStyleRect.hasAttr("href"), false, "href on <rect> must be stripped");
});
