import assert from "node:assert/strict";
import test from "node:test";
import {
  clearMermaidCacheForTest,
  isMermaidLanguage,
  renderMermaidSvg,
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
