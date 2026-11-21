import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 1, 1, 15, 1, 1, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1, 2].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('key-distribution traces preserve self-loops and action edges', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('3', '1, 1, 1, 0'),
    node('4', '8, 0, 0, 0'),
    edge('0', '3', 'EnrollDevice'),
    edge('3', '4', 'OpenSecret'),
    edge('4', '4', 'OpenSecret'),
  ]));
  assert.equal(replayTraces(graph).length, 6);
});

test('key-distribution parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 4, 1, 0', 'EnrollDevice'],
    ['1, 1, 0, 0', 'EnrollDevice'],
    ['2, 1, 2, 0', 'RetireDevice'],
    ['3, 4, 0, 0', 'GrantPhaseAccess'],
    ['4, 0, 0, 0', 'RemoveMember'],
    ['4, 1, 0, 0', 'RemoveMember'],
    ['5, 1, 0, 0', 'RotateSecret'],
    ['6, 0, 2, 0', 'InstallShard'],
    ['6, 0, 0, 3', 'InstallShard'],
    ['7, 0, 4, 0', 'PeerFetchShard'],
    ['8, 0, 2, 0', 'OpenSecret'],
    ['8, 0, 0, 1', 'OpenSecret'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('3', event), edge('0', '3', action)]))), /payload/);
  }
  assert.throws(
    () => parseGraph(dot([...roots, node('3', '6, 0, 0, 0'), edge('0', '3', 'PeerFetchShard')])),
    /label\/action mismatch/,
  );
  assert.throws(() => checkCoverage([]), /required key-distribution witness/);
});
