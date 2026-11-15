import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 0, 0, -1, -1, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');
const root = node('0', '0, 0, 0, 0', true);

test('fetch-schedule replay preserves empty selection, retries and complete edges', () => {
  const graph = parseGraph(dot([root, node('1', '2, 0, 0, 0'), node('2', '1, 2, 0, 0'),
    edge('0', '1', 'Select'), edge('1', '2', 'Request'), edge('2', '2', 'Request'), edge('2', '1', 'Select')]));
  assert.equal(replayTraces(graph).length, 5);
});

test('fetch-schedule parser rejects unknown actions, tasks, payloads, arity and vacuous coverage', () => {
  for (const [event, action] of [['6, 0, 0, 0', 'Select'], ['1, 3, 0, 0', 'Request'], ['2, 1, 0, 0', 'Select'], ['1, 0, 1, 0', 'Request']]) {
    assert.throws(() => replayTraces(parseGraph(dot([root, node('1', event), edge('0', '1', action)]))), /action|task|payload/);
  }
  assert.throws(() => parseGraph(dot([root, node('1', '1, 0, 0, 0'), edge('0', '1', 'Cancel')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([root]).replace('0, 0, 0, 0, 0, -1, -1, 0', '0, 0')), /observation/);
  assert.throws(() => checkCoverage([]), /required fetch-schedule witness/);
});
