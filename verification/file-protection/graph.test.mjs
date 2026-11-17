import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<1, 1, 1, 0, 0, 0, 0, 3, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1, 2].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('file-protection traces preserve rejected checks and loops across scenarios', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('3', '5, 2, 0, 0'),
    edge('0', '3', 'Receipt'),
    edge('3', '3', 'Receipt'),
  ]));
  assert.equal(replayTraces(graph).length, 5);
});

test('file-protection parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'Approve'],
    ['5, 3, 0, 0', 'Receipt'],
    ['7, 2, 0, 0', 'Step'],
    ['11, 0, 1, 0', 'Recover'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('3', event), edge('0', '3', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('3', '9, 0, 0, 0'), edge('0', '3', 'Finish')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required file-protection witness/);
});
