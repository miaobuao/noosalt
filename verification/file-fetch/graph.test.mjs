import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 2, 0, -1, -1, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');
const roots = [node('0', '0, 0, 0, 0', true), node('1', '0, 1, 0, 0', true)];

test('file-fetch replay preserves terminal retries and rejected early completion', () => {
  const graph = parseGraph(dot([...roots, node('2', '1, 0, 0, 0'), node('3', '5, 0, 0, 0'),
    edge('0', '2', 'Request'), edge('2', '2', 'Request'), edge('2', '3', 'Finish'), edge('3', '2', 'Request')]));
  assert.equal(replayTraces(graph).length, 6);
});

test('file-fetch parser rejects unknown actions, payloads, arity and vacuous coverage', () => {
  for (const [event, action] of [['9, 0, 0, 0', 'Finish'], ['1, 1, 0, 0', 'Request'], ['1, 0, 1, 0', 'Request']]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /action|scenario|payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '1, 0, 0, 0'), edge('0', '2', 'Cancel')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot(roots).replace('0, 0, 0, 2, 0, -1, -1, -1', '0, 0')), /observation/);
  assert.throws(() => checkCoverage([]), /required file-fetch witness/);
});
