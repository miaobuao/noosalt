import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<1, 0, 0, -1, -1, 0, 0, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');
const roots = [0, 1, 2, 3].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('body-check traces preserve rejected reads and loops in every scenario', () => {
  const graph = parseGraph(dot([...roots, node('4', '1, 2, 0, 0'),
    edge('1', '4', 'Step'), edge('4', '4', 'Step')]));
  assert.equal(replayTraces(graph).length, 6);
});

test('body-check parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [['1, 3, 0, 0', 'Step'], ['2, 2, 0, 0', 'Finish'], ['7, 0, 1, 0', 'Recover']]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('4', event), edge('0', '4', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('4', '4, 0, 0, 0'), edge('0', '4', 'Cancel')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required body-check witness/);
});
