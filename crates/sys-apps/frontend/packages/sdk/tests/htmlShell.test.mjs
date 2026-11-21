import assert from "node:assert/strict";
import { test } from "node:test";
import { assembleSandboxedHtml } from "../src/htmlShell.ts";
import { dirOf, normalizeBundlePath, resolveInBundle } from "../src/pathUtil.ts";

test("CSP includes base-uri 'none' and form-action 'none'", () => {
  const html = assembleSandboxedHtml({
    entryHtml: "<!doctype html><html><head><title>App</title></head><body>ok</body></html>",
    tokensCss: ":root {}",
    sdkJs: "window.__sdk = true;",
  });
  assert.match(html, /Content-Security-Policy/);
  assert.match(html, /base-uri 'none';/);
  assert.match(html, /form-action 'none';/);
});

test("commented <!-- <head> --> followed by script cannot bypass CSP or SDK injection", () => {
  const html = assembleSandboxedHtml({
    entryHtml: "<!-- <head> --><script>evil()</script><head><title>Real</title></head><body>hi</body>",
    tokensCss: ":root {}",
    sdkJs: "window.__sdk = 1;",
  });

  const cspIdx = html.indexOf('http-equiv="Content-Security-Policy"');
  const sdkIdx = html.indexOf("window.__sdk = 1;");
  const evilIdx = html.indexOf("<script>evil()</script>");
  const commentIdx = html.indexOf("<!-- <head> -->");

  assert.ok(cspIdx !== -1, "CSP must be injected");
  assert.ok(sdkIdx !== -1, "SDK must be injected");
  assert.ok(evilIdx !== -1);
  assert.ok(cspIdx < commentIdx, "CSP must precede the spoofed comment");
  assert.ok(cspIdx < evilIdx, "CSP must precede adversarial script");
  assert.ok(sdkIdx < evilIdx, "SDK must precede adversarial script");
});

test("pre-<head> script inside html or after doctype cannot precede CSP or SDK", () => {
  for (const entryHtml of [
    "<script>evil()</script><head></head><body>x</body>",
    "<!doctype html><script>evil()</script><head></head><body>x</body>",
    "<!doctype html><html><!-- fake <head> --><script>evil()</script><head></head><body>x</body></html>",
  ]) {
    const html = assembleSandboxedHtml({
      entryHtml,
      tokensCss: ":root {}",
      sdkJs: "window.__sdk = 1;",
    });
    const cspIdx = html.indexOf('http-equiv="Content-Security-Policy"');
    const sdkIdx = html.indexOf("window.__sdk = 1;");
    const evilIdx = html.indexOf("<script>evil()</script>");
    assert.ok(cspIdx !== -1 && cspIdx < evilIdx, `CSP must precede script for: ${entryHtml}`);
    assert.ok(sdkIdx !== -1 && sdkIdx < evilIdx, `SDK must precede script for: ${entryHtml}`);
  }
});

test("valid <head> after leading comments receives CSP and SDK inside real head", () => {
  const html = assembleSandboxedHtml({
    entryHtml: "<!doctype html><!-- <head> --><html><!-- another <head> --><head lang=\"en\"><title>T</title></head><body></body></html>",
    tokensCss: ":root {}",
    sdkJs: "const marker = '$& $1';",
  });

  const realHeadIdx = html.indexOf('<head lang="en">');
  const cspIdx = html.indexOf('http-equiv="Content-Security-Policy"');
  const titleIdx = html.indexOf("<title>T</title>");

  assert.ok(realHeadIdx !== -1);
  assert.ok(cspIdx > realHeadIdx, "CSP should be inside real <head>");
  assert.ok(cspIdx < titleIdx, "CSP should be first inside real <head>");
  assert.ok(html.includes("const marker = '$& $1';"), "replacement patterns in sdkJs must not be corrupted");
});

test("escapes </script> breakout payloads inside sdkJs and loaderJs", () => {
  const html = assembleSandboxedHtml({
    entryHtml: "<!doctype html><html><head></head><body><script type=\"module\" src=\"./main.js\"></script></body></html>",
    appFiles: [
      { path: "main.js", mime: "text/javascript", base64: "Y29uc29sZS5sb2coMSk=" },
    ],
    tokensCss: ":root {} /* </style><script>bad()</script> */",
    sdkJs: 'const a = "</script><img src=x onerror=1>"; const b = "</ScRiPt>";',
    loaderJs: 'const c = "</SCRIPT><svg onload=1>";',
  });

  assert.equal(html.includes("</script><img"), false);
  assert.equal(html.includes("</ScRiPt>"), false);
  assert.equal(html.includes("</SCRIPT><svg"), false);
  assert.equal(html.includes("</style><script>bad"), false);
  assert.ok(html.includes("<\\/script><img"));
  assert.ok(html.includes("<\\/ScRiPt>"));
  assert.ok(html.includes("<\\/SCRIPT><svg"));
  assert.ok(html.includes("<\\/style><script>bad"));
});

test("HTML-attribute-escapes quotes and angle brackets in rewritten data-ns-src/data-ns-href", () => {
  const nastyCss = 'assets/a"onfocus="x<>.css';
  const nastyJs = "assets/b'onload=<script>.js";
  const nastyImg = 'assets/c"&<>.png';

  const html = assembleSandboxedHtml({
    entryHtml:
      "<!doctype html><html><head>" +
      `<link rel="stylesheet" href='${nastyCss}'>` +
      `<script type="module" src="${nastyJs}"></script>` +
      `</head><body><img src='${nastyImg}'></body></html>`,
    appFiles: [
      { path: nastyCss, mime: "text/css", base64: "" },
      { path: nastyJs, mime: "text/javascript", base64: "" },
      { path: nastyImg, mime: "image/png", base64: "" },
    ],
    tokensCss: ":root {}",
    sdkJs: "",
    loaderJs: "// loader",
  });

  assert.ok(
    html.includes('data-ns-href="assets/a&quot;onfocus=&quot;x&lt;&gt;.css"'),
    `unexpected css attr rewrite: ${html}`,
  );
  assert.ok(
    html.includes('data-ns-src="assets/b&#39;onload=&lt;script&gt;.js"'),
    `unexpected js attr rewrite: ${html}`,
  );
  assert.ok(
    html.includes('data-ns-src="assets/c&quot;&amp;&lt;&gt;.png"'),
    `unexpected img attr rewrite: ${html}`,
  );
});

test("pathUtil normalizes relative paths and blocks traversal or external schemes", () => {
  assert.equal(dirOf("assets/sub/main.js"), "assets/sub");
  assert.equal(dirOf("index.html"), "");
  assert.equal(normalizeBundlePath("assets/sub", "../style.css?v=1#top"), "assets/style.css");
  assert.equal(normalizeBundlePath("assets", "../../etc/passwd"), null);
  assert.equal(normalizeBundlePath("", "javascript:alert(1)"), null);
  assert.equal(normalizeBundlePath("", "https://evil.example/a.js"), null);
  assert.equal(
    resolveInBundle("assets", "./main.js", { "assets/main.js": true }),
    "assets/main.js",
  );
  assert.equal(
    resolveInBundle("assets", "./missing.js", { "assets/main.js": true }),
    null,
  );
});
