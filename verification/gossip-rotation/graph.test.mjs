import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('gossip-rotation traces preserve self-loops and deliver-hint arguments', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('2', '2, 1, 0, 1'),
    edge('0', '2', 'DeliverHint'),
    edge('2', '2', 'DeliverHint'),
  ]));
  assert.equal(replayTraces(graph).length, 4);
});

test('gossip-rotation parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 0, 0, 0', 'ReconcilePhase'],
    ['1, 4, 0, 0', 'ReconcilePhase'],
    ['2, 1, 2, 1', 'DeliverHint'],
    ['2, 1, 0, 0', 'DeliverHint'],
    ['2, 1, 0, 4', 'DeliverHint'],
    ['3, 0, 0, 0', 'ExpireDrain'],
    ['4, 4, 0, 0', 'LagEvent'],
    ['5, 1, 0, 0', 'ResetLock'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '3, 1, 0, 0'), edge('0', '2', 'LagEvent')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required gossip-rotation witness/);
});
