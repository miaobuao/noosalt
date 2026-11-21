import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, -1, -1, 0, 0, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [0, 1].map((id) => node(`${id}`, `0, ${id}, 0, 0`, true));

test('process-manager traces preserve self-loops and action edges', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('2', '1, 0, 0, 0'),
    edge('0', '2', 'Spawn'),
    edge('2', '2', 'Spawn'),
  ]));
  assert.equal(replayTraces(graph).length, 4);
});

test('process-manager parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'Spawn'],
    ['2, 0, 2, 0', 'AttachPort'],
    ['3, 0, 2, 0', 'GrantMount'],
    ['4, 0, 0, 1', 'RevokeMount'],
    ['5, 0, 2, 0', 'AccessMount'],
    ['6, 0, 1, 0', 'AbortCall'],
    ['7, 2, 0, 0', 'Terminate'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('2', event), edge('0', '2', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('2', '3, 0, 0, 0'), edge('0', '2', 'Terminate')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required process-manager witness/);
});
