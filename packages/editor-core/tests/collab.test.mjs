import test from "node:test";
import assert from "node:assert/strict";
import {
  applyStringDiffToYText,
  createEditorCollabSession,
  createSeededYDoc,
  mergeTextCrdt,
} from "../src/collab.ts";

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await sleep(15);
  }
  throw new Error("waitFor timed out");
}

function createMockPubsubBus() {
  let nextSubSeq = 1;
  let nextConnSeq = 1;
  let partitioned = false;
  const subs = new Map();
  const publishedFrames = [];

  function createConnection(authorUserHex, authorDeviceHex) {
    const connectionId = `conn-${nextConnSeq++}`;
    const listeners = new Set();
    const mySubIds = new Set();

    return {
      serviceId: "sys.pubsub@1",
      connectionId,
      async call(method, params) {
        if (method === "subscribe") {
          const subId = `sub-${nextSubSeq++}`;
          const rec = {
            subId,
            connectionId,
            path: params.path,
            channel: params.channel,
            listeners,
          };
          subs.set(subId, rec);
          mySubIds.add(subId);
          return { subId, path: params.path, channel: params.channel };
        }
        if (method === "unsubscribe") {
          subs.delete(params.subId);
          mySubIds.delete(params.subId);
          return { unsubscribed: true };
        }
        if (method === "publish") {
          const bytes =
            params.payload instanceof Uint8Array
              ? params.payload.slice()
              : new Uint8Array(0);
          assert.ok(
            bytes.byteLength <= 16 * 1024,
            `ephemeral frame ${bytes.byteLength} exceeded 16 KiB kernel limit`,
          );
          publishedFrames.push({
            connectionId,
            path: params.path,
            channel: params.channel,
            mode: params.mode ?? "read",
            byteLength: bytes.byteLength,
          });
          if (partitioned) {
            return { published: true };
          }
          for (const rec of subs.values()) {
            if (
              rec.connectionId !== connectionId &&
              rec.path === params.path &&
              rec.channel === params.channel
            ) {
              const ev = {
                connectionId: rec.connectionId,
                serviceId: "sys.pubsub@1",
                channel: params.channel,
                senderUserHex: authorUserHex,
                senderDeviceHex: authorDeviceHex,
                payload: bytes.slice(),
                raw: {
                  kind: "ephemeral",
                  subId: rec.subId,
                  path: rec.path,
                  channel: params.channel,
                  mode: params.mode ?? "read",
                  authorUserHex,
                  authorDeviceHex,
                  publishedAtMs: Date.now(),
                },
              };
              for (const fn of rec.listeners) {
                fn(ev);
              }
            }
          }
          return { published: true };
        }
        throw new Error(`unexpected method: ${method}`);
      },
      onEvent(fn) {
        listeners.add(fn);
        return () => listeners.delete(fn);
      },
      async close() {
        for (const id of mySubIds) subs.delete(id);
        mySubIds.clear();
        listeners.clear();
      },
    };
  }

  return {
    createConnection,
    publishedFrames,
    setPartitioned(next) {
      partitioned = next;
    },
  };
}

test("mergeTextCrdt merges concurrent same-line CJK and English edits cleanly without mangling identifiers", () => {
  assert.equal(
    mergeTextCrdt(
      "我们实现 CRDT 了吗？",
      "我们实现了 CRDT 了吗？",
      "我们实现 Markdown CRDT 了吗？",
    ),
    "我们实现了 Markdown CRDT 了吗？",
  );

  assert.equal(
    mergeTextCrdt(
      "const count = 1;\nreturn count;\n",
      "const total = 1;\nreturn total;\n",
      "const count = 2;\nreturn count;\n",
    ),
    "const total = 2;\nreturn total;\n",
  );
});

test("mergeTextCrdt is strictly commutative when canonical tip keys are supplied", () => {
  const base = "Hello world";
  const a = "Hello Alice world";
  const b = "Hello Bob world";
  const ab = mergeTextCrdt(base, a, b, { oursKey: "aaa111", theirsKey: "bbb222" });
  const ba = mergeTextCrdt(base, b, a, { oursKey: "bbb222", theirsKey: "aaa111" });
  assert.equal(ab, ba);
  assert.ok(ab.includes("Alice") && ab.includes("Bob"));
});

test("createSeededYDoc produces zero duplicate text when two peers open the same snapshot and sync", async () => {
  const bus = createMockPubsubBus();
  const aliceConn = bus.createConnection("aaaa1111", "devA");
  const bobConn = bus.createConnection("bbbb2222", "devB");

  const baseText = "# Design Notes\nHello world\n";
  const alice = createEditorCollabSession({
    path: "/spaces/s1/data/notes.md",
    baseVersionHex: "ver-001",
    baseText,
    writable: true,
    identity: { userHex: "aaaa1111", displayName: "Alice" },
    pubsub: aliceConn,
  });
  const bob = createEditorCollabSession({
    path: "/spaces/s1/data/notes.md",
    baseVersionHex: "ver-001",
    baseText,
    writable: true,
    identity: { userHex: "bbbb2222", displayName: "Bob" },
    pubsub: bobConn,
  });

  try {
    await waitFor(() => alice.getPeers().length === 1 && bob.getPeers().length === 1);
    assert.equal(alice.getPeers()[0]?.name, "Bob");
    assert.equal(bob.getPeers()[0]?.name, "Alice");

    // Concurrent edits on the same line from both peers!
    alice.getBinding().doc.transact(() => {
      alice.getBinding().ytext.insert(15, "Markdown ");
    }, null);
    bob.getBinding().doc.transact(() => {
      bob.getBinding().ytext.insert(bob.getText().indexOf("\n", 15), "!");
    }, null);

    await waitFor(() => alice.getText() === bob.getText() && alice.getText().includes("Markdown") && alice.getText().includes("!"));
    assert.equal(alice.getText(), "# Design Notes\nMarkdown Hello world!\n");
    assert.equal(bob.getText(), "# Design Notes\nMarkdown Hello world!\n");
  } finally {
    bob.dispose();
    await waitFor(() => alice.getPeers().length === 0);
    alice.dispose();
  }
});

test("EditorCollabSession chunks large >20 KiB pastes cleanly below the 16 KiB kernel cap", async () => {
  const bus = createMockPubsubBus();
  const aliceConn = bus.createConnection("aaaa1111", "devA");
  const bobConn = bus.createConnection("bbbb2222", "devB");

  const alice = createEditorCollabSession({
    path: "/spaces/s1/data/chapter.md",
    baseVersionHex: "ver-100",
    baseText: "",
    writable: true,
    identity: { userHex: "aaaa1111", displayName: "Alice" },
    pubsub: aliceConn,
  });
  const bob = createEditorCollabSession({
    path: "/spaces/s1/data/chapter.md",
    baseVersionHex: "ver-100",
    baseText: "",
    writable: true,
    identity: { userHex: "bbbb2222", displayName: "Bob" },
    pubsub: bobConn,
  });

  try {
    await waitFor(() => alice.getPeers().length === 1 && bob.getPeers().length === 1);
    const largeChapter = "Line of collaborative markdown text for chunk verification.\n".repeat(450);
    assert.ok(largeChapter.length > 24_000);

    alice.getBinding().doc.transact(() => {
      alice.getBinding().ytext.insert(0, largeChapter);
    }, null);

    await waitFor(() => bob.getText() === largeChapter, 3000);
    assert.equal(bob.getText(), largeChapter);
    assert.ok(
      bus.publishedFrames.some((f) => f.byteLength > 1024 && f.byteLength <= 16 * 1024),
      "large paste should be split into bounded frames <= 16 KiB",
    );
  } finally {
    alice.dispose();
    bob.dispose();
  }
});

test("latecomer joining on a committed newer version seamlessly adopts active room epoch and read-only viewer never publishes write frames", async () => {
  const bus = createMockPubsubBus();
  const aliceConn = bus.createConnection("aaaa1111", "devA");
  const carolConn = bus.createConnection("cccc3333", "devC");

  let adoptedCount = 0;
  const alice = createEditorCollabSession({
    path: "/spaces/s1/data/spec.md",
    baseVersionHex: "ver-1",
    baseText: "Intro\n",
    writable: true,
    identity: { userHex: "aaaa1111", displayName: "Alice" },
    pubsub: aliceConn,
  });

  try {
    await sleep(20);
    alice.getBinding().doc.transact(() => {
      alice.getBinding().ytext.insert(6, "Section 1\n");
    }, null);
    // Alice commits v2 to disk while keeping her live epoch ver-1 open.
    alice.notifyCommitted("ver-2", "Intro\nSection 1\n");

    // Carol opens the file later as a read-only viewer starting at disk version ver-2.
    const carol = createEditorCollabSession({
      path: "/spaces/s1/data/spec.md",
      baseVersionHex: "ver-2",
      baseText: "Intro\nSection 1\n",
      writable: false,
      identity: { userHex: "cccc3333", displayName: "Carol" },
      pubsub: carolConn,
      onEpochAdopted: () => {
        adoptedCount++;
      },
    });

    try {
      await waitFor(() => adoptedCount === 1 && carol.getEpoch() === "ver-1");
      // Explicit departure of Carol's pre-adoption clientID prevents ghost duplicate avatars.
      await waitFor(() => alice.getPeers().length === 1 && carol.getPeers().length === 1);
      assert.equal(alice.getPeers().length, 1);
      // Alice types another live line -> Carol receives it immediately without duplication!
      alice.getBinding().doc.transact(() => {
        alice.getBinding().ytext.insert(alice.getText().length, "Live tail\n");
      }, null);
      await waitFor(() => carol.getText() === "Intro\nSection 1\nLive tail\n");
      assert.equal(carol.getText(), "Intro\nSection 1\nLive tail\n");

      const carolWriteFrames = bus.publishedFrames.filter(
        (f) => f.connectionId === carolConn.connectionId && f.mode === "write",
      );
      assert.equal(carolWriteFrames.length, 0, "read-only viewer must never publish write-mode frames");
    } finally {
      carol.dispose();
    }
  } finally {
    alice.dispose();
  }
});

test("reconcileExternalText merges external terminal/agent writes with unsaved local edits in-place", () => {
  const session = createEditorCollabSession({
    path: "/spaces/s1/data/readme.md",
    baseVersionHex: "v1",
    baseText: "Hello CRDT world\n",
    writable: true,
    identity: { userHex: "aaaa1111" },
  });
  try {
    // Local user adds exclamation while unsaved.
    session.getBinding().doc.transact(() => {
      session.getBinding().ytext.insert(16, "!");
    }, null);
    assert.equal(session.getText(), "Hello CRDT world!\n");

    // External terminal writes "Hello Markdown CRDT world\n" as v2.
    const res = session.reconcileExternalText(
      "v2",
      "Hello Markdown CRDT world\n",
      "Hello CRDT world\n",
    );
    assert.equal(res.hadLocalChanges, true);
    assert.equal(res.changed, true);
    assert.equal(res.mergedText, "Hello Markdown CRDT world!\n");
    assert.equal(session.getText(), "Hello Markdown CRDT world!\n");
  } finally {
    session.dispose();
  }
});

test("applyStringDiffToYText handles surrogate pairs and emoji safely", () => {
  const { doc, ytext } = createSeededYDoc("🚀 Launch plan");
  try {
    applyStringDiffToYText(ytext, "🚀 Launch plan", "🎉 Launch plan v2");
    assert.equal(ytext.toString(), "🎉 Launch plan v2");
  } finally {
    doc.destroy();
  }
});

test("delayed mesh NeighborUp + concurrent early typing converges across epochs with zero lost edits and zero ghost peers", async () => {
  const bus = createMockPubsubBus();
  const aliceConn = bus.createConnection("aaaa1111", "devA");
  const bobConn = bus.createConnection("bbbb2222", "devB");

  const alice = createEditorCollabSession({
    path: "/spaces/s1/data/relay.md",
    baseVersionHex: "v1",
    baseText: "Base line\n",
    writable: true,
    identity: { userHex: "aaaa1111", displayName: "Alice" },
    pubsub: aliceConn,
  });

  try {
    await sleep(20);
    alice.getBinding().doc.transact(() => {
      alice.getBinding().ytext.insert(alice.getText().length, "Saved v2\n");
    }, null);
    alice.notifyCommitted("v2", "Base line\nSaved v2\n");

    // Simulate P2P/Relay Object(oid) sub-topic still weaving via PeerQuery/PeerOffer:
    // Bob opens v2 while initial t=0 frames are dropped, AND both Alice & Bob type early.
    bus.setPartitioned(true);
    let bobAdopted = 0;
    const bob = createEditorCollabSession({
      path: "/spaces/s1/data/relay.md",
      baseVersionHex: "v2",
      baseText: "Base line\nSaved v2\n",
      writable: true,
      identity: { userHex: "bbbb2222", displayName: "Bob" },
      pubsub: bobConn,
      onEpochAdopted: () => {
        bobAdopted++;
      },
    });

    try {
      await sleep(50);
      alice.getBinding().doc.transact(() => {
        alice.getBinding().ytext.insert(0, "[A] ");
      }, null);
      bob.getBinding().doc.transact(() => {
        bob.getBinding().ytext.insert(bob.getText().length, "[B]\n");
      }, null);

      // Mesh NeighborUp completes at ~250ms; Bob's fast handshake burst should reconcile < 2s!
      await sleep(200);
      bus.setPartitioned(false);

      await waitFor(
        () =>
          bobAdopted === 1 &&
          bob.getEpoch() === "v1" &&
          alice.getText() === bob.getText() &&
          alice.getText().includes("[A]") &&
          alice.getText().includes("[B]"),
        3000,
      );
      await waitFor(() => alice.getPeers().length === 1 && bob.getPeers().length === 1, 2000);
      assert.equal(alice.getText(), "[A] Base line\nSaved v2\n[B]\n");
      assert.equal(bob.getText(), "[A] Base line\nSaved v2\n[B]\n");
      assert.equal(alice.getPeers().length, 1);
      assert.equal(bob.getPeers().length, 1);
    } finally {
      bob.dispose();
    }
  } finally {
    alice.dispose();
  }
});
