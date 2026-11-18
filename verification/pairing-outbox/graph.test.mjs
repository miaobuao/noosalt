import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 1, 1, 1, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('pairing-outbox traces preserve rejected ceremonies and self-loops', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('2', '1, 1, 0, 0'),
    edge('0', '2', 'Handshake'),
    edge('2', '2', 'Handshake'),
  ]));
  assert.equal(replayTraces(graph).length, 4);
});

test('pairing-outbox parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'Handshake'],
    ['2, 2, 0, 0', 'Approve'],
    ['3, 1, 0, 0', 'Reject'],
    ['9, 0, 1, 0', 'Reopen'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '8, 0, 0, 0'), edge('0', '2', 'Reopen')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required pairing-outbox witness/);
});
