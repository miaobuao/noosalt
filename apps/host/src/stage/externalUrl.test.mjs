import assert from "node:assert/strict";
import { test } from "node:test";
import { validateExternalUrl } from "./externalUrl.ts";

test("validateExternalUrl accepts safe http, https, and mailto URLs", () => {
  assert.deepEqual(validateExternalUrl("https://example.com/docs?q=1&b=2#top"), {
    url: "https://example.com/docs?q=1&b=2#top",
    protocol: "https:",
    displayHost: "example.com",
  });
  assert.deepEqual(validateExternalUrl("  http://localhost:8080/status "), {
    url: "http://localhost:8080/status",
    protocol: "http:",
    displayHost: "localhost:8080",
  });
  assert.deepEqual(validateExternalUrl("mailto:team@example.org?subject=Hi"), {
    url: "mailto:team@example.org?subject=Hi",
    protocol: "mailto:",
    displayHost: "team@example.org",
  });
});

test("validateExternalUrl rejects unsafe schemes, credentials, control chars, and oversized URLs", () => {
  for (const bad of [
    "",
    "   ",
    "not-a-url",
    ["javascript", "alert(1)"].join(":"),
    "data:text/html,<script>alert(1)</script>",
    "file:///etc/passwd",
    "blob:https://example.com/123",
    "https://user:pass@example.com/secret",
    "https://example.com/foo\nbar",
    "mailto:",
    `https://example.com/${"a".repeat(4100)}`,
  ]) {
    assert.throws(
      () => validateExternalUrl(bad),
      (err) => err && err.code === "InvalidInput",
      `expected InvalidInput for ${bad.slice(0, 60)}`,
    );
  }
});
