import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<3, 3, 0, 0, 0, 0, -1, -1, 0, -1, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');
const roots = [node('0', '0, 0, 0, 0', true), node('1', '0, 1, 0, 0', true)];

test('lease traces keep both scenarios, rejected checks and cleanup loops', () => {
  const graph = parseGraph(dot([...roots, node('2', '2, 0, 0, 0'), node('3', '4, 0, 0, 0'),
    edge('0', '2', 'Drop'), edge('2', '3', 'Reap'), edge('3', '3', 'Reap')]));
  assert.equal(replayTraces(graph).length, 5);
});

test('lease parser rejects unknown slots, payloads and vacuous coverage', () => {
  for (const [event, action] of [['2, 3, 0, 0', 'Drop'], ['1, 1, 0, 0', 'Acquire'], ['4, 0, 1, 0', 'Reap'], ['7, 0, 0, 1', 'Recover']]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /slot|payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '2, 0, 0, 0'), edge('0', '2', 'Release')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required retention-lease witness/);
});
