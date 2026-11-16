import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<1, 0, 0, -1, -1, 0, 0, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');
const roots = [0, 1, 2].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('body-check traces preserve rejected reads and loops in every scenario', () => {
  const graph = parseGraph(dot([...roots, node('3', '1, 2, 0, 0'),
    edge('1', '3', 'Step'), edge('3', '3', 'Step')]));
  assert.equal(replayTraces(graph).length, 5);
});

test('body-check parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [['1, 3, 0, 0', 'Step'], ['2, 1, 0, 0', 'Finish'], ['7, 0, 1, 0', 'Recover']]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('3', event), edge('0', '3', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('3', '4, 0, 0, 0'), edge('0', '3', 'Cancel')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required body-check witness/);
});
