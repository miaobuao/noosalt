import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 1, 1, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1, 2].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('unified-policy traces preserve self-loops and action edges', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('3', '1, 0, 0, 0'),
    edge('0', '3', 'CheckRead'),
    edge('3', '3', 'CheckRead'),
  ]));
  assert.equal(replayTraces(graph).length, 5);
});

test('unified-policy parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'CheckRead'],
    ['2, 1, 0, 0', 'SetMemberViewer'],
    ['3, 1, 0, 0', 'RemoveFromGroup'],
    ['4, 1, 0, 0', 'ReaddToGroup'],
    ['5, 2, 0, 0', 'WriteGroupTarget'],
    ['6, 3, 0, 0', 'WriteOtherTarget'],
    ['7, 2, 0, 0', 'UseWriteGrant'],
    ['8, 1, 0, 0', 'RevokeGrant'],
    ['1, 0, 1, 0', 'CheckRead'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('3', event), edge('0', '3', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('3', '2, 0, 0, 0'), edge('0', '3', 'RevokeGrant')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required unified-policy witness/);
});
