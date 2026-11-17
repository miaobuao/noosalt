import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<1, 1, 1, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('custody-service traces preserve rejected offers and self-loops across scenarios', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('2', '4, 1, 0, 0'),
    edge('0', '2', 'Offer'),
    edge('2', '2', 'Offer'),
  ]));
  assert.equal(replayTraces(graph).length, 4);
});

test('custody-service parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'Approve'],
    ['5, 3, 0, 0', 'Supply'],
    ['6, 3, 0, 0', 'LiveCheck'],
    ['9, 0, 1, 0', 'Recover'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '8, 0, 0, 0'), edge('0', '2', 'Recover')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required custody-service witness/);
});
