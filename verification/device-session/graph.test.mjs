import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './graph.mjs';

const observation = '0, 0, 0, 0, 0, -1, -1, 0, -1, 0, 0';
const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<${observation}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) =>
  node(String(100 + scenario), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('device-session graph retains every edge including rejected retries', () => {
  const graph = parseGraph(dot([...roots(), node('1', '1, 1, 0, 0'), node('2', '1, 0, 0, 0'),
    edge('100', '1', 'Begin'), edge('1', '1', 'Begin'), edge('1', '2', 'Begin')]));
  const traces = replayTraces(graph);
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event[1]), [0, 1, 0]);
});

test('device-session graph fails closed on labels, payloads, missing scenarios and vacuity', () => {
  for (const event of ['1, 2, 0, 0', '2, 5, 0, 0', '3, 6, 0, 0', '4, 0, 1, 0', '7, 1, 0, 0']) {
    const action = ['Initial', 'Begin', 'Sign', 'Finish', 'Check', 'Disturb', 'Unlock', 'CloseSession'][Number(event[0])];
    assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', event),
      edge('100', '1', action)]))), /argument|payload/);
  }
  assert.throws(() => replayTraces(parseGraph(dot([node('100', '0, 0, 0, 0', true),
    node('1', '1, 0, 0, 0'), edge('100', '1', 'Begin')]))));
  assert.throws(() => parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'),
    edge('100', '1', 'Finish')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'),
    edge('100', '1', 'Unknown')])), /unknown device-session action label/);
  assert.throws(() => checkCoverage([]), /required device-session witness/);
});
