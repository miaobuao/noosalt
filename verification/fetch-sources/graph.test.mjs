import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 0, -1, -1, -1, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');
const root = node('0', '0, 0, 0, 0', true);

test('fetch-sources graph retains empty selections, duplicate inserts and every edge', () => {
  const graph = parseGraph(dot([root, node('1', '5, 0, 0, 0'), node('2', '3, 1, 0, 0'),
    edge('0', '1', 'Select'), edge('1', '2', 'Insert'), edge('2', '2', 'Insert'), edge('2', '1', 'Select')]));
  assert.equal(replayTraces(graph).length, 5);
});

test('fetch-sources graph rejects unrecognized events and incomplete coverage', () => {
  for (const [event, action] of [['6, 0, 0, 0', 'Select'], ['1, 2, 0, 0', 'Request'], ['5, 1, 0, 0', 'Select'], ['3, 0, 1, 0', 'Insert']]) {
    assert.throws(() => replayTraces(parseGraph(dot([root, node('1', event), edge('0', '1', action)]))), /action|item|payload/);
  }
  assert.throws(() => parseGraph(dot([root, node('1', '3, 0, 0, 0'), edge('0', '1', 'Remove')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([root]).replace('0, 0, 0, 0, -1, -1, -1, 0', '0, 0')), /observation/);
  assert.throws(() => checkCoverage([]), /required fetch-sources witness/);
});
