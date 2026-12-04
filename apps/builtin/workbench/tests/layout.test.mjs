import assert from "node:assert/strict";
import test from "node:test";

import {
  DROP_PLACEHOLDER_SURFACE_ID,
  collectLeaves,
  compactPopBack,
  closeSurface,
  createEmptySpaceState,
  findLeafById,
  findLeafContainingSurface,
  focusSurface,
  moveSurfaceToDropZone,
  openInActiveLeaf,
  planOpen,
  previewMoveSurfaceToDropZone,
  projectDesktopLayout,
  resetLayoutCountersForTests,
} from "../src/layout/bspTree.ts";
import { resolveInstanceTitle } from "../src/layout/instanceTitle.ts";
import {
  buildPersistedSession,
  collectReferencedSurfaceIds,
  findReusableWindowInstance,
  groupInstalledPackagesByDomain,
  parsePersistedSession,
  remapPersistedSession,
  resolveRestoredWindowDomainHex,
} from "../src/storage/workbenchSession.ts";
import {
  computeActiveChain,
  resetNavCounterForTests,
} from "../src/layout/navStack.ts";
import {
  clampPinnedPaneWidth,
  createEmptyPinnedPane,
  focusPinnedSurface,
  isSurfacePinned,
  pinSurfaceToPane,
  prunePinnedPane,
  unpinSurfaceFromPane,
} from "../src/layout/pinnedPane.ts";
import { MAX_NAV_STACK_ENTRIES } from "../src/layout/types.ts";

function resetAll() {
  resetLayoutCountersForTests();
  resetNavCounterForTests();
}

function assertLeafInvariants(state) {
  for (const leaf of collectLeaves(state.root)) {
    assert.ok(leaf.tabs.length > 0, `leaf ${leaf.id} must be non-empty`);
    assert.ok(
      leaf.tabs.includes(leaf.activeTab),
      `leaf ${leaf.id} activeTab ${leaf.activeTab} must be in tabs ${JSON.stringify(leaf.tabs)}`,
    );
  }
}

test("planOpen 1/2/3/4 windows on laptop (1200x860): horizontal -> secondary vertical -> tab group", () => {
  resetAll();
  const rect = { x: 0, y: 0, width: 1200, height: 860 };
  let st = createEmptySpaceState("space-1");

  // 1st: Files fills whole canvas
  st = planOpen(st, null, "s-files", rect, false);
  assertLeafInvariants(st);
  const l1 = findLeafContainingSurface(st.root, "s-files");
  assert.ok(l1);

  // 2nd: Files -> notes.md triggers horizontal split (600x860 each) with unidirectional linkedTargetLeafId
  st = planOpen(st, l1.id, "s-notes", rect, false, st.activeNavEntryId ?? undefined);
  assertLeafInvariants(st);
  assert.equal(st.root?.kind, "split");
  assert.equal(st.root?.axis, "horizontal");
  const l1After = findLeafById(st.root, l1.id);
  const l2 = findLeafContainingSurface(st.root, "s-notes");
  assert.ok(l1After && l2);
  assert.equal(l1After.linkedTargetLeafId, l2.id);
  assert.equal(l2.linkedTargetLeafId, undefined, "linkedTargetLeafId MUST be unidirectional");

  // Consecutive derived open from Files converges into the second reading tab group!
  st = planOpen(st, l1.id, "s-readme", rect, false, st.navStack[0]?.entryId);
  assertLeafInvariants(st);
  assert.deepEqual(findLeafById(st.root, l2.id)?.tabs, ["s-notes", "s-readme"]);

  // 3rd: notes.md (in second leaf, 600x860 -> H >= 640, W < 840) -> spec.txt triggers vertical split on right pane!
  st = focusSurface(st, "s-notes");
  st = planOpen(st, l2.id, "s-spec", rect, false, st.activeNavEntryId ?? undefined);
  assertLeafInvariants(st);
  const l2After = findLeafById(st.root, l2.id);
  const l3 = findLeafContainingSurface(st.root, "s-spec");
  assert.ok(l2After && l3);
  assert.equal(l2After.id, l2.id, "first child must retain parent leaf id so Files still targets top-right");
  assert.equal(l2After.linkedTargetLeafId, l3.id);
  assert.equal(st.root?.kind, "split");
  assert.equal(st.root?.second.kind, "split");
  assert.equal(st.root?.second.axis, "vertical");

  // 4th: spec.txt (in third leaf, 600x430 -> below both thresholds) -> ref.json falls back to Tab in third leaf!
  st = planOpen(st, l3.id, "s-ref", rect, false, st.activeNavEntryId ?? undefined);
  assertLeafInvariants(st);
  assert.equal(collectLeaves(st.root).length, 3);
  assert.deepEqual(findLeafById(st.root, l3.id)?.tabs, ["s-spec", "s-ref"]);
});

test("planOpen vertical tablet (768x980) splits vertically and 4K ultrawide (2200x1040) splits 3 columns", () => {
  resetAll();
  const tablet = { x: 0, y: 0, width: 768, height: 980 };
  let st = createEmptySpaceState("space-tablet");
  st = planOpen(st, null, "s-files", tablet, false);
  const l1 = findLeafContainingSurface(st.root, "s-files");
  st = planOpen(st, l1.id, "s-notes", tablet, false);
  assert.equal(st.root?.kind, "split");
  assert.equal(st.root?.axis, "vertical");
  const l2 = findLeafContainingSurface(st.root, "s-notes");
  st = planOpen(st, l2.id, "s-spec", tablet, false);
  assert.equal(collectLeaves(st.root).length, 2);
  assert.deepEqual(findLeafById(st.root, l2.id)?.tabs, ["s-notes", "s-spec"]);

  resetAll();
  const ultra = { x: 0, y: 0, width: 2200, height: 1040 };
  let st4k = createEmptySpaceState("space-4k");
  st4k = planOpen(st4k, null, "s-1", ultra, false);
  const u1 = findLeafContainingSurface(st4k.root, "s-1");
  st4k = planOpen(st4k, u1.id, "s-2", ultra, false);
  const u2 = findLeafContainingSurface(st4k.root, "s-2");
  st4k = planOpen(st4k, u2.id, "s-3", ultra, false);
  assert.equal(collectLeaves(st4k.root).length, 3);
  assert.equal(st4k.root?.axis, "horizontal");
  assert.equal(st4k.root?.second.axis, "horizontal");
});

test("external pinned pane (sourceLeaf === null) handles empty tree and existing tree splits", () => {
  resetAll();
  const rect = { x: 0, y: 0, width: 1200, height: 860 };
  let st = createEmptySpaceState("space-ext");
  // Empty tree -> sole root leaf
  st = planOpen(st, null, "s-doc1", rect, false);
  assert.equal(collectLeaves(st.root).length, 1);
  // Existing tree -> splits anchor leaf without writing linkedTargetLeafId from external pane
  st = planOpen(st, null, "s-doc2", rect, false);
  assert.equal(collectLeaves(st.root).length, 2);
  const doc1Leaf = findLeafContainingSurface(st.root, "s-doc1");
  assert.equal(doc1Leaf?.linkedTargetLeafId, undefined);
});

test("lossless narrow fallback projects single focused leaf without mutating BspTree", () => {
  resetAll();
  const wide = { x: 0, y: 0, width: 1200, height: 860 };
  let st = createEmptySpaceState("space-narrow");
  st = planOpen(st, null, "s-a", wide, false);
  const la = findLeafContainingSurface(st.root, "s-a");
  st = planOpen(st, la.id, "s-b", wide, false);

  const narrow = { x: 0, y: 0, width: 500, height: 700 }; // each half < 300px wide!
  const projNarrow = projectDesktopLayout(st, narrow);
  assert.equal(projNarrow.narrowFallbackActive, true);
  assert.equal(projNarrow.visibleLeaves.length, 1);
  assert.equal(projNarrow.visibleLeaves[0]?.leaf.activeTab, "s-b");
  assert.equal(projNarrow.hiddenLeaves.length, 1);

  // Widening restores full 2-leaf split losslessly
  const projWide = projectDesktopLayout(st, wide);
  assert.equal(projWide.narrowFallbackActive, false);
  assert.equal(projWide.visibleLeaves.length, 2);
});

test("navStack: active-chain-protected eviction (Files -> 64 docs keeps Files), path compression, adjacent collapse, Back & Close", () => {
  resetAll();
  const rect = { x: 0, y: 0, width: 400, height: 800 };
  let st = createEmptySpaceState("space-nav");

  // 1. Files opens 64 distinct docs in compact mode -> active chain is [Files -> doc-64],
  //    so Files MUST remain protected as active parent even when > 64 entries are opened!
  st = planOpen(st, null, "s-files", rect, true);
  const filesEntryId = st.activeNavEntryId;
  for (let i = 1; i <= 70; i++) {
    st = planOpen(st, null, `s-doc-${i}`, rect, true, filesEntryId);
  }
  assert.ok(st.navStack.length <= MAX_NAV_STACK_ENTRIES);
  const chain = computeActiveChain(st.navStack, st.activeNavEntryId);
  assert.ok(chain.has(filesEntryId), "active-chain protection must keep Files parent alive");

  // 2. Path compression + adjacent duplicate collapse: Files -> Notes -> Files, deleting Notes
  //    MUST collapse Files -> Files into single Files entry (no no-op Back hop)!
  resetAll();
  let st2 = createEmptySpaceState("space-collapse");
  st2 = planOpen(st2, null, "s-files", rect, true);
  const e1 = st2.activeNavEntryId;
  st2 = planOpen(st2, null, "s-notes", rect, true, e1);
  const e2 = st2.activeNavEntryId;
  st2 = planOpen(st2, null, "s-files", rect, true, e2);
  assert.equal(st2.navStack.length, 3);

  const closed = closeSurface(st2, "s-notes", true);
  st2 = closed.state;
  assert.equal(st2.navStack.length, 1, "Files -> Notes -> Files minus Notes collapses to 1 entry");
  assert.equal(st2.navStack[0]?.surfaceId, "s-files");
  assert.equal(st2.activeNavEntryId, st2.navStack[0]?.entryId);

  // Back from root entry sets activeNavEntryId = null -> setCanHandleBack(false)!
  st2 = compactPopBack(st2);
  assert.equal(st2.activeNavEntryId, null);
  assert.equal(st2.navStack.length, 0);

  // 3. Desktop Close syncs activeNavEntryId via leafMru fallback (and Back followed by Close maintains leaf invariants)!
  resetAll();
  const deskRect = { x: 0, y: 0, width: 1200, height: 860 };
  let st3 = createEmptySpaceState("space-desk-close");
  st3 = openInActiveLeaf(st3, "s-a");
  const la = findLeafContainingSurface(st3.root, "s-a");
  st3 = planOpen(st3, la.id, "s-b", deskRect, false, st3.activeNavEntryId ?? undefined);
  assert.equal(
    st3.navStack.find((e) => e.entryId === st3.activeNavEntryId)?.surfaceId,
    "s-b",
  );
  const afterCloseB = closeSurface(st3, "s-b", false);
  assertLeafInvariants(afterCloseB.state);
  assert.equal(afterCloseB.fallbackSurface, "s-a");
  assert.equal(
    afterCloseB.state.navStack.find((e) => e.entryId === afterCloseB.state.activeNavEntryId)?.surfaceId,
    "s-a",
    "desktop Close must align activeNavEntryId with leafMru fallback s-a",
  );

  // Drag tab into right drop zone creates manual split and preserves invariants.
  let st4 = openInActiveLeaf(afterCloseB.state, "s-c");
  const soleLeaf = collectLeaves(st4.root)[0];
  st4 = moveSurfaceToDropZone(st4, "s-c", soleLeaf.id, "right", deskRect);
  assertLeafInvariants(st4);
  assert.equal(collectLeaves(st4.root).length, 2);
});

test("Global Pinned Pane pins/unpins arbitrary windows without polluting Space BspTree and clamps width", () => {
  let pane = createEmptyPinnedPane();
  assert.equal(pane.open, false);
  assert.deepEqual(pane.tabs, []);

  // Pinning Agent and Files opens pane and preserves insertion order without duplicates
  pane = pinSurfaceToPane(pane, "s-agent");
  pane = pinSurfaceToPane(pane, "s-files");
  pane = pinSurfaceToPane(pane, "s-agent");
  assert.equal(pane.open, true);
  assert.deepEqual(pane.tabs, ["s-agent", "s-files"]);
  assert.equal(pane.activeTab, "s-agent");
  assert.equal(isSurfacePinned(pane, "s-files"), true);

  // Focusing a tab switches activeTab cleanly
  pane = focusPinnedSurface(pane, "s-files");
  assert.equal(pane.activeTab, "s-files");

  // Unpinning returns focus to neighbor; unpinning last tab auto-closes pane
  pane = unpinSurfaceFromPane(pane, "s-files");
  assert.equal(pane.open, true);
  assert.equal(pane.activeTab, "s-agent");
  pane = unpinSurfaceFromPane(pane, "s-agent");
  assert.equal(pane.open, false);
  assert.equal(pane.activeTab, null);

  // Pruning stale surfaces from prior sessions removes dead tabs and closes empty pane
  pane = pinSurfaceToPane(pinSurfaceToPane(createEmptyPinnedPane(), "s-live"), "s-dead");
  pane = prunePinnedPane(pane, new Set(["s-live"]));
  assert.deepEqual(pane.tabs, ["s-live"]);
  assert.equal(pane.activeTab, "s-live");
  pane = prunePinnedPane(pane, new Set());
  assert.equal(pane.open, false);

  // Width clamping preserves main Space canvas across narrow and wide viewports
  assert.equal(clampPinnedPaneWidth(100, 1280), 280);
  assert.equal(clampPinnedPaneWidth(900, 1280), Math.floor(1280 * 0.55));
  assert.equal(clampPinnedPaneWidth(500, 768), 384);
});

test("previewMoveSurfaceToDropZone displaces existing panes with dashed placeholder across split and tab zones", () => {
  resetAll();
  const rect = { x: 0, y: 0, width: 1200, height: 860 };
  let st = createEmptySpaceState("global");
  st = openInActiveLeaf(st, "s-files");
  st = openInActiveLeaf(st, "s-agent");
  const leaf = collectLeaves(st.root)[0];
  assert.ok(leaf);

  // Dragging s-agent to top band displaces s-files below and puts placeholder on top
  const previewTop = previewMoveSurfaceToDropZone(st, "s-agent", leaf.id, "top", rect);
  assert.ok(previewTop);
  assert.equal(previewTop.root?.kind, "split");
  assert.equal(previewTop.root?.axis, "vertical");
  assert.equal(previewTop.root?.first.kind, "leaf");
  assert.equal(previewTop.root?.first.activeTab, DROP_PLACEHOLDER_SURFACE_ID);
  assert.equal(previewTop.root?.second.kind, "leaf");
  assert.deepEqual(previewTop.root?.second.tabs, ["s-files"]);

  // Dragging s-agent to right band displaces s-files left and puts placeholder on right
  const previewRight = previewMoveSurfaceToDropZone(st, "s-agent", leaf.id, "right", rect);
  assert.ok(previewRight);
  assert.equal(previewRight.root?.kind, "split");
  assert.equal(previewRight.root?.axis, "horizontal");
  assert.equal(previewRight.root?.second.kind, "leaf");
  assert.equal(previewRight.root?.second.activeTab, DROP_PLACEHOLDER_SURFACE_ID);

  // Sole tab in its own leaf cannot displace itself onto itself
  let single = createEmptySpaceState("global");
  single = openInActiveLeaf(single, "s-only");
  const soleLeaf = collectLeaves(single.root)[0];
  assert.equal(
    previewMoveSurfaceToDropZone(single, "s-only", soleLeaf.id, "left", rect),
    null,
  );
});

test("workbenchSession persists and remaps split tree, tab order, pinned pane, and active window across cold reload", () => {
  resetAll();
  const rect = { x: 0, y: 0, width: 1200, height: 860 };
  let ws = createEmptySpaceState("global");
  ws = openInActiveLeaf(ws, "old-files");
  const l1 = collectLeaves(ws.root)[0];
  ws = planOpen(ws, l1.id, "old-chat", rect, false);
  ws = openInActiveLeaf(ws, "old-members");
  const pinned = pinSurfaceToPane(createEmptyPinnedPane(), "old-agent");

  const instances = new Map([
    [
      "old-files",
      {
        instanceId: "i1",
        surfaceId: "old-files",
        appId: "sys.files",
        domainKind: "home",
        domainId: "home",
        role: "window",
        name: "Files",
        lifecycle: { state: "Running", pid: 1 },
      },
    ],
    [
      "old-chat",
      {
        instanceId: "i2",
        surfaceId: "old-chat",
        appId: "sys.chat",
        domainKind: "home",
        domainId: "home",
        role: "window",
        name: "Chat",
        lifecycle: { state: "Running", pid: 2 },
      },
    ],
    [
      "old-members",
      {
        instanceId: "i3",
        surfaceId: "old-members",
        appId: "sys.members",
        domainKind: "space",
        domainId: "abcd1234",
        role: "window",
        name: "Members",
        lifecycle: { state: "Running", pid: 3 },
      },
    ],
    [
      "old-agent",
      {
        instanceId: "i4",
        surfaceId: "old-agent",
        appId: "sys.agent",
        domainKind: "home",
        domainId: "home",
        role: "window",
        name: "Agent",
        lifecycle: { state: "Running", pid: 4 },
      },
    ],
  ]);

  const saved = buildPersistedSession(ws, pinned, instances, "old-chat");
  const parsed = parsePersistedSession(JSON.parse(JSON.stringify(saved)), 1280);
  assert.ok(parsed);
  assert.equal(parsed.schema_version, 1);
  assert.deepEqual(
    collectReferencedSurfaceIds(parsed.workspace, parsed.pinnedPane),
    ["old-files", "old-chat", "old-members", "old-agent"],
  );

  // Simulate cold restore where old-members failed to restore (e.g. removed space)
  const remap = new Map([
    ["old-files", "new-files"],
    ["old-chat", "new-chat"],
    ["old-agent", "new-agent"],
  ]);
  const restored = remapPersistedSession(parsed, remap, false);
  assertLeafInvariants(restored.workspace);
  assert.equal(restored.workspace.root?.kind, "split");
  assert.equal(restored.workspace.root?.axis, "horizontal");
  assert.deepEqual(
    collectLeaves(restored.workspace.root).map((l) => l.tabs),
    [["new-files"], ["new-chat"]],
  );
  assert.deepEqual(restored.pinnedPane.tabs, ["new-agent"]);
  assert.equal(restored.pinnedPane.open, true);
  assert.equal(restored.activeSurfaceId, "new-chat");
});

test("resolveInstanceTitle prioritizes live windowTitle, then activeTarget, then localized app name", () => {
  const base = {
    instanceId: "inst-1",
    surfaceId: "surf-1",
    domainId: "home",
    domainKind: "home",
    appId: "sys.markdown",
    unitId: "main",
    name: { en: "Markdown", zh: "Markdown" },
    launchType: "specified",
    role: "window",
    lifecycle: { state: "Running", pid: 7 },
    activeTarget: { path: "/space/notes.md", name: "notes.md", mime: "text/markdown", writable: true },
  };
  assert.equal(resolveInstanceTitle({ ...base, windowTitle: "draft.md" }, "zh"), "draft.md");
  assert.equal(resolveInstanceTitle({ ...base, windowTitle: "   " }, "zh"), "notes.md");
  assert.equal(
    resolveInstanceTitle({ ...base, windowTitle: null, activeTarget: null, name: { en: "Settings", zh: "设置" } }, "zh"),
    "设置",
  );
  assert.equal(
    resolveInstanceTitle({ ...base, windowTitle: null, activeTarget: null, name: { en: "Settings", zh: "设置" } }, "en"),
    "Settings",
  );
});

test("workbench package grouping, session domain restore, and Space-scoped instance reuse preserve Space context", () => {
  const personal = "0".repeat(64);
  const teamA = "a".repeat(64);
  const teamB = "b".repeat(64);

  const grouped = groupInstalledPackagesByDomain(
    [
      { appId: "sys.files", name: { en: "Files" }, sourceSpaceHex: null },
      { appId: "com.acme.tracker", name: { en: "Tracker A" }, sourceSpaceHex: teamA.toUpperCase() },
      { appId: "com.acme.tracker", name: { en: "Tracker B" }, sourceSpaceHex: teamB },
    ],
    personal,
  );
  assert.deepEqual(
    (grouped[personal] ?? []).map((p) => p.appId),
    ["sys.files"],
  );
  assert.deepEqual(
    (grouped[teamA] ?? []).map((p) => p.appId),
    ["com.acme.tracker"],
  );
  assert.deepEqual(
    (grouped[teamB] ?? []).map((p) => p.appId),
    ["com.acme.tracker"],
  );

  const joined = [
    { spaceHex: personal },
    { spaceHex: teamA },
  ];
  assert.equal(
    resolveRestoredWindowDomainHex(
      { appId: "sys.chat", domainKind: "space", domainId: teamA.toUpperCase() },
      joined,
      personal,
    ),
    teamA,
  );
  assert.equal(
    resolveRestoredWindowDomainHex(
      { appId: "sys.chat", domainKind: "space", domainId: teamB },
      joined,
      personal,
    ),
    personal,
  );

  const openInstances = [
    {
      instanceId: "i1",
      surfaceId: "s1",
      appId: "sys.files",
      domainKind: "space",
      domainId: teamA,
      role: "window",
      sourceSpaceHex: null,
    },
  ];
  assert.equal(
    findReusableWindowInstance(openInstances, "sys.files", teamB, null),
    undefined,
  );
  assert.equal(
    findReusableWindowInstance(openInstances, "sys.files", teamA, null)?.surfaceId,
    "s1",
  );
  assert.equal(
    findReusableWindowInstance(openInstances, "sys.files", null, null)?.surfaceId,
    "s1",
  );
});
