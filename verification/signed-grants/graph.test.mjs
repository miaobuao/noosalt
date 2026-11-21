import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 2, 0, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('signed-grants traces preserve self-loops and action edges', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('2', '1, 0, 0, 0'),
    edge('0', '2', 'RedeemTargeted'),
    edge('2', '2', 'RedeemTargeted'),
  ]));
  assert.equal(replayTraces(graph).length, 4);
});

test('signed-grants parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'RedeemTargeted'],
    ['2, 2, 0, 0', 'RedeemOpen'],
    ['3, 2, 0, 0', 'Revoke'],
    ['4, 2, 0, 0', 'DemoteOrRemoveIssuer'],
    ['5, 1, 0, 0', 'RecoverDomain'],
    ['1, 0, 1, 0', 'RedeemTargeted'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '3, 0, 0, 0'), edge('0', '2', 'RecoverDomain')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required signed-grants witness/);
});
