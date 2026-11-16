import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './driver-graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<1, 0, 0, -1, 0, 0, 0, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {',
  'color="white";', ...lines, '}', '}'].join('\n');
const root = node('0', '0, 0, 0, 0', true);

test('fetch-driver graph retains scan observations, requests and every edge', () => {
  const graph = parseGraph(dot([root, node('1', '5, 0, 0, 0'), node('2', '1, 1, 0, 0'),
    edge('0', '1', 'Observe'), edge('1', '2', 'Request'),
    edge('2', '2', 'Request'), edge('2', '1', 'Observe')]));
  assert.equal(replayTraces(graph).length, 5);
});

test('fetch-driver graph rejects unknown events, mismatched labels and missing coverage', () => {
  for (const [event, action] of [
    ['9, 0, 0, 0', 'Observe'], ['1, 2, 0, 0', 'Request'],
    ['5, 1, 0, 0', 'Observe'], ['7, 0, 1, 0', 'Rescan'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([root, node('1', event),
      edge('0', '1', action)]))), /action|item|payload/);
  }
  assert.throws(() => parseGraph(dot([root, node('1', '8, 0, 0, 0'),
    edge('0', '1', 'Observe')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([root]).replace('1, 0, 0, -1, 0, 0, 0, 0', '1, 0')), /observation/);
  assert.throws(() => checkCoverage([]), /required fetch-driver witness/);
});
