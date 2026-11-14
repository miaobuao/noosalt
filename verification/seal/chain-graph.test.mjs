import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './chain-graph.mjs';

const observation = '0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0';
const node = (id, event, initial = false) =>
  `${id} [label="/\\\\ event = <<${event}>>\\n/\\\\ observation = <<${observation}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) => node(String(scenario + 100), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('resource-chain edges retain executable retries and exact action labels', () => {
  const graph = parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    node('8', '3, 8, 0, 0'), edge('100', '7', 'Observe'), edge('7', '8', 'Validate'),
    edge('8', '8', 'Validate')]));
  const traces = replayTraces(graph);
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event[0]), [0, 1, 3, 3]);
});

test('resource-chain graph rejects missing scope, unknown payloads and vacuity', () => {
  assert.throws(() => replayTraces(parseGraph(dot([node('1', '0, 0, 0, 0', true),
    node('7', '1, 0, 0, 0'), edge('1', '7', 'Observe')]))));
  assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    node('8', '3, 9, 0, 0'), edge('100', '7', 'Observe'), edge('7', '8', 'Validate')]))), /argument/);
  assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    node('8', '3, 8, 1, 0'), edge('100', '7', 'Observe'), edge('7', '8', 'Validate')]))), /payload/);
  assert.throws(() => parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    edge('100', '7', 'Validate')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    edge('100', '7', 'Unknown')])), /unknown resource-chain action label/);
  assert.throws(() => checkCoverage([]), /required resource-chain witness/);
});
