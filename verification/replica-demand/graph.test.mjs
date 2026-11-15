import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<3, 0, 0, 0, -1, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('replica-demand replay keeps rejected competing claims and release loops', () => {
  const graph = parseGraph(dot([node('0', '0, 0, 0, 0', true), node('1', '1, 0, 0, 0'), node('2', '3, 0, 0, 0'),
    edge('0', '1', 'Claim'), edge('1', '1', 'Claim'), edge('1', '2', 'Release'), edge('2', '1', 'Claim')]));
  assert.equal(replayTraces(graph).length, 5);
});

test('replica-demand parser rejects labels, payloads and vacuous coverage', () => {
  for (const [event, action] of [['1, 2, 0, 0', 'Claim'], ['2, 0, 2, 0', 'Cancel'], ['4, 1, 0, 0', 'Recover'], ['3, 0, 0, 1', 'Release']]) {
    assert.throws(() => replayTraces(parseGraph(dot([node('0', '0, 0, 0, 0', true), node('1', event), edge('0', '1', action)]))), /consumer|payload/);
  }
  assert.throws(() => parseGraph(dot([node('0', '0, 0, 0, 0', true), node('1', '1, 0, 0, 0'), edge('0', '1', 'Cancel')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required replica-demand witness/);
});
