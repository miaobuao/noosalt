import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('anti-entropy-cursor traces preserve self-loops and stale-epoch argument', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('2', '7, 1, 1, 0'),
    edge('1', '2', 'CompleteSync'),
    edge('2', '2', 'CompleteSync'),
  ]));
  assert.equal(replayTraces(graph).length, 4);
});

test('anti-entropy-cursor parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'AppendEvent'],
    ['4, 2, 0, 0', 'ProbeCursor'],
    ['7, 0, 0, 0', 'CompleteSync'],
    ['7, 0, 4, 0', 'CompleteSync'],
    ['9, 0, 1, 0', 'Retire'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '8, 0, 0, 0'), edge('0', '2', 'Retire')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required anti-entropy-cursor witness/);
});
