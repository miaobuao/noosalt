import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { installNoosaltRuntime } from "../src/runtime.ts";

function createProcessHarness(spaceHex, appId) {
  const parentWindow = { tag: `parent-${spaceHex}` };
  const otherWindow = { tag: "spoofed-window" };
  const listeners = new Map();

  const win = {
    parent: parentWindow,
    top: parentWindow,
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, new Set());
      listeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      listeners.get(type)?.delete(fn);
    },
    dispatch(type, event) {
      for (const fn of Array.from(listeners.get(type) || [])) {
        fn(event);
      }
    },
  };

  const doc = {
    documentElement: { dataset: {}, lang: "", appendChild() {} },
    head: { appendChild() {} },
    getElementById() {
      return null;
    },
    createElement(tag) {
      return { tagName: tag.toUpperCase(), id: "", textContent: "" };
    },
  };

  const api = installNoosaltRuntime({ globalTarget: {}, win, doc });
  return {
    api,
    win,
    parentWindow,
    otherWindow,
    spaceHex,
    appId,
    ports: [],
    currentMounts: new Set(),
    envUpdates: 0,
  };
}

function createHostPortPair(procHarness) {
  let closed = false;
  const hostSent = [];
  const runtimePort = {
    started: false,
    closed: false,
    onmessage: null,
    start() {
      this.started = true;
    },
    postMessage(data) {
      if (closed) return;
      hostSent.push(data);
    },
    close() {
      closed = true;
      this.closed = true;
    },
  };
  procHarness.ports.push(runtimePort);
  return {
    runtimePort,
    hostSent,
    deliverToChild(payload) {
      if (closed) return;
      runtimePort.onmessage?.({ data: payload });
    },
    closeFromHost() {
      closed = true;
      runtimePort.closed = true;
    },
  };
}

function parseTraces(filePath) {
  const lines = readFileSync(filePath, "utf8").trim().split("\n");
  const traces = [];
  let current = [];
  for (let i = 0; i < lines.length; i += 1) {
    const [evText, obsText] = lines[i].split("\t");
    const event = evText.split(",").map(Number);
    const observation = obsText.split(",").map(Number);
    if (event[0] === 0) {
      if (current.length > 0) traces.push(current);
      current = [{ line: i + 1, event, observation }];
    } else {
      current.push({ line: i + 1, event, observation });
    }
  }
  if (current.length > 0) traces.push(current);
  return traces;
}

async function replayOneTrace(trace) {
  const scenario = trace[0].event[1];
  const procState = [0, 0];
  const procSpace = [-1, -1];
  const harnesses = [null, null];
  const attachedChannels = [null, null];
  const mounts = [new Set(), new Set()];
  const revoked = [new Set(), new Set()];
  const activeHandles = [new Set(), new Set()];
  const pendingControllers = [null, null];
  let result = -1;

  function mask(set) {
    return (set.has(0) ? 1 : 0) + (set.has(1) ? 2 : 0);
  }

  function projection() {
    const pendingMask =
      (pendingControllers[0] ? 1 : 0) + 2 * (pendingControllers[1] ? 1 : 0);
    return [
      scenario,
      procState[0],
      procState[1],
      procSpace[0],
      procSpace[1],
      mask(mounts[0]),
      mask(mounts[1]),
      mask(revoked[0]),
      mask(revoked[1]),
      mask(activeHandles[0]),
      mask(activeHandles[1]),
      pendingMask,
      result,
    ];
  }

  assert.deepEqual(
    projection(),
    trace[0].observation,
    `TLC conformance mismatch at trace line ${trace[0].line}`,
  );

  let nextCallSeq = 1;
  for (const step of trace.slice(1)) {
    const [action, a1, a2, a3] = step.event;
    if (action === 1) {
      const p = a1;
      const h = createProcessHarness(`space${a2}`, `app${a3}`);
      h.api.onEnvChange(() => {
        h.envUpdates += 1;
      });
      harnesses[p] = h;
      procState[p] = 1;
      procSpace[p] = a2;
      result = 1;
    } else if (action === 2) {
      const p = a1;
      const h = harnesses[p];
      if (procState[p] === 3) {
        result = 5;
      } else {
        const ch = createHostPortPair(h);
        const beforeUpdates = h.envUpdates;
        h.win.dispatch("message", {
          source: a2 === 0 ? h.parentWindow : h.otherWindow,
          data: {
            type: "noosalt:init",
            meta: { abiVersion: 1, env: { spaceHex: h.spaceHex }, mounts: [] },
          },
          ports: [ch.runtimePort],
        });
        const accepted = ch.runtimePort.started && h.envUpdates === beforeUpdates + 1;
        if (a2 !== 0) {
          assert.equal(
            accepted,
            false,
            `TLC conformance mismatch at trace line ${step.line}: SDK accepted spoofed init message`,
          );
          result = 2;
        } else if (attachedChannels[p] !== null) {
          assert.equal(
            accepted,
            false,
            `TLC conformance mismatch at trace line ${step.line}: SDK overwrote one-shot hostPort`,
          );
          result = 3;
        } else {
          assert.equal(
            accepted,
            true,
            `TLC conformance mismatch at trace line ${step.line}: SDK rejected valid parent init message`,
          );
          attachedChannels[p] = ch;
          procState[p] = 2;
          result = 1;
        }
      }
    } else if (action === 3) {
      const p = a1;
      const dir = a2;
      mounts[p].add(dir);
      const list = [...mounts[p]].map((d) => ({
        mountPoint: `/d${d}`,
        writable: false,
        label: `d${d}`,
      }));
      attachedChannels[p].deliverToChild({
        event: "host-update",
        meta: { mounts: list },
      });
      result = 1;
    } else if (action === 4) {
      const p = a1;
      const dir = a2;
      mounts[p].delete(dir);
      activeHandles[p].delete(dir);
      revoked[p].add(dir);
      const list = [...mounts[p]].map((d) => ({
        mountPoint: `/d${d}`,
        writable: false,
        label: `d${d}`,
      }));
      attachedChannels[p].deliverToChild({
        event: "host-update",
        meta: { mounts: list },
      });
      result = 1;
    } else if (action === 5) {
      const p = a1;
      const space = a2;
      const dir = a3;
      const h = harnesses[p];
      if (procState[p] === 3) {
        result = 5;
      } else if (procState[p] !== 2 || attachedChannels[p] === null) {
        const ac = new AbortController();
        const raced = await Promise.race([
          h.api.vfs.stat(`/d${dir}/file.txt`, { signal: ac.signal }).then(
            () => "resolved",
            () => "rejected",
          ),
          Promise.resolve("pending"),
        ]);
        assert.equal(raced, "pending");
        ac.abort();
        result = 4;
      } else if (space !== procSpace[p]) {
        result = 6;
      } else if (revoked[p].has(dir)) {
        result = 7;
      } else if (!mounts[p].has(dir)) {
        result = 8;
      } else {
        if (pendingControllers[p]) {
          // Settle prior in-flight call cleanly so only one active AbortController per process is tracked, matching pendingCall[p].
          const prev = pendingControllers[p];
          attachedChannels[p].deliverToChild({ id: prev.id, ok: true, result: { size: 0 } });
          await prev.promise;
        }
        const ac = new AbortController();
        const idHint = nextCallSeq++;
        const ch = attachedChannels[p];
        const sentBefore = ch.hostSent.length;
        const callPromise = h.api.vfs.stat(`/d${dir}/file.txt`, { signal: ac.signal });
        // Yield a microtask for postMessage to flush onto mock hostPort.
        await Promise.resolve();
        assert.equal(ch.hostSent.length, sentBefore + 1);
        const sentMsg = ch.hostSent[ch.hostSent.length - 1];
        pendingControllers[p] = {
          ac,
          id: sentMsg.id ?? idHint,
          promise: callPromise,
        };
        activeHandles[p].add(dir);
        result = 1;
      }
    } else if (action === 6) {
      const p = a1;
      const pend = pendingControllers[p];
      assert.ok(pend, `missing in-flight SDK call for AbortCall at line ${step.line}`);
      pend.ac.abort();
      let caught = null;
      try {
        await pend.promise;
      } catch (err) {
        caught = err;
      }
      assert.ok(
        caught instanceof Error && caught.name === "NoosaltError" && caught.code === "Cancelled",
        `TLC conformance mismatch at trace line ${step.line}: AbortSignal did not reject with Cancelled`,
      );
      pendingControllers[p] = null;
      result = 9;
    } else if (action === 7) {
      const p = a1;
      if (pendingControllers[p]) {
        pendingControllers[p].ac.abort();
        try {
          await pendingControllers[p].promise;
        } catch {
          // Ignore cancellation on termination.
        }
        pendingControllers[p] = null;
      }
      if (attachedChannels[p]) {
        attachedChannels[p].closeFromHost();
        attachedChannels[p] = null;
      }
      procState[p] = 3;
      for (const d of mounts[p]) revoked[p].add(d);
      mounts[p].clear();
      activeHandles[p].clear();
      result = 1;
    }

    assert.deepEqual(
      projection(),
      step.observation,
      `TLC conformance mismatch at trace line ${step.line}`,
    );
  }

  for (const ch of attachedChannels) {
    ch?.closeFromHost();
  }
}

test("replays TLC ProcessManager traces against real @noosalt/sdk runtime", async (t) => {
  const tracePath = process.env.NOOSALT_PROCESS_MANAGER_TRACES;
  if (!tracePath) {
    t.skip("Set NOOSALT_PROCESS_MANAGER_TRACES to run formal conformance replay");
    return;
  }
  const traces = parseTraces(tracePath);
  let transitions = 0;
  for (const trace of traces) {
    await replayOneTrace(trace);
    transitions += trace.length - 1;
  }
  console.log(
    `Replayed ${traces.length} TLC traces and ${transitions} SDK process-manager transitions`,
  );
});
