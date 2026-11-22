import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, obs = '0, 2, 0, 0, 0, 0, -1', initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<${obs}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const root = node('0', '0, 0, 0, 0', '0, 2, 0, 0, 0, 0, -1', true);

test('write-policy traces parse action labels and reject invalid payloads or labels', () => {
  const graph = parseGraph(dot([
    root,
    node('1', '1, 0, 0, 0', '1, 1, 0, 0, 0, 0, 1'),
    edge('0', '1', 'DemoteA'),
  ]));
  assert.equal(replayTraces(graph).length, 2);

  for (const [event, action] of [
    ['1, 1, 0, 0', 'DemoteA'],
    ['2, 3, 0, 0', 'WriteManagersOnly'],
    ['4, 1, 0, 0', 'CreateStickyEntry'],
    ['7, 0, 0, 0', 'WriteStalePhase'],
    ['2, 0, 1, 0', 'WriteManagersOnly'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([root, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([root, node('2', '1, 0, 0, 0'), edge('0', '2', 'WriteManagersOnly')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required write-policy witness/);
});
