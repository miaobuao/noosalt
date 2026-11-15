import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './graph.mjs';

const observation = '1, 0, 0, 0, -1, 1, 0, 0, -1, -1, 0';
const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<${observation}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) =>
  node(String(100 + scenario), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('inventory graph retains requested prefixes and repeated response edges', () => {
  const traces = replayTraces(parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'), node('2', '2, 0, 6, 0'),
    edge('100', '1', 'Advance'), edge('1', '2', 'Supply'), edge('2', '2', 'Supply')])));
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event),
    [[0, 0, 0, 0], [1, 0, 0, 0], [2, 0, 6, 0], [2, 0, 6, 0]]);
});

test('inventory graph rejects unknown actions, prefixes, payloads and vacuous coverage', () => {
  for (const event of ['1, 1, 0, 0', '2, 3, 0, 0', '2, 0, 7, 0', '2, 0, 1, 1', '3, 0, 1, 0']) {
    const action = ['Initial', 'Advance', 'Supply', 'Read'][Number(event[0])];
    assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', event), edge('100', '1', action)]))), /argument|payload/);
  }
  assert.throws(() => replayTraces(parseGraph(dot([node('100', '0, 0, 0, 0', true), node('1', '1, 0, 0, 0'), edge('100', '1', 'Advance')]))));
  assert.throws(() => parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'), edge('100', '1', 'Supply')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required replica-inventory witness/);
});
