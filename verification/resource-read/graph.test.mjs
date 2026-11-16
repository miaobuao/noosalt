import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './graph.mjs';

const observation = '2, 3, 0, 0, 0, 1, 0, 0, -1, -1, 0';
const node = (id, event, initial = false) =>
  `${id} [label="/\\\\ event = <<${event}>>\\n/\\\\ observation = <<${observation}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) =>
  node(String(100 + scenario), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('resource-read replay preserves retries and binds labels to real events', () => {
  const graph = parseGraph(dot([...roots(), node('1', '6, 0, 0, 0'), node('2', '9, 0, 0, 0'),
    edge('100', '1', 'Open'), edge('1', '2', 'Fragment'), edge('2', '2', 'Fragment')]));
  const traces = replayTraces(graph);
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event[0]), [0, 6, 9, 9]);
});

test('current material receipt is a distinct exact replay action', () => {
  const graph = parseGraph(dot([...roots(), node('1', '14, 0, 0, 0'),
    edge('103', '1', 'CurrentMaterial')]));
  const traces = replayTraces(graph);
  assert.deepEqual(traces.at(-1).map(({ event }) => event[0]), [0, 14]);
  assert.throws(() => parseGraph(dot([...roots(), node('1', '3, 0, 0, 0'),
    edge('103', '1', 'CurrentMaterial')])), /label\/action mismatch/);
});

test('ancestor material receipt cannot alias current material or history grants', () => {
  const graph = parseGraph(dot([...roots(), node('1', '15, 0, 0, 0'),
    edge('103', '1', 'AncestorMaterial')]));
  assert.deepEqual(replayTraces(graph).at(-1).map(({ event }) => event[0]), [0, 15]);
  for (const action of [3, 14]) {
    assert.throws(() => parseGraph(dot([...roots(), node('1', `${action}, 0, 0, 0`),
      edge('103', '1', 'AncestorMaterial')])), /label\/action mismatch/);
  }
  assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', '15, 1, 0, 0'),
    edge('103', '1', 'AncestorMaterial')]))), /argument/);
});

test('resource-read graph fails closed on missing scenarios, unknown events and vacuity', () => {
  assert.throws(() => replayTraces(parseGraph(dot([node('100', '0, 0, 0, 0', true),
    node('1', '6, 0, 0, 0'), edge('100', '1', 'Open')]))));
  for (const event of ['6, 5, 0, 0', '9, 1, 0, 0', '6, 0, 1, 0', '13, 1, 0, 0', '14, 1, 0, 0']) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', event),
      edge('100', '1', event.startsWith('14') ? 'CurrentMaterial' : event.startsWith('13') ? 'Intake' : event.startsWith('9') ? 'Fragment' : 'Open')]))), /argument|payload/);
  }
  assert.throws(() => parseGraph(dot([...roots(), node('1', '6, 0, 0, 0'),
    edge('100', '1', 'History')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([...roots(), node('1', '6, 0, 0, 0'),
    edge('100', '1', 'Unknown')])), /unknown resource-read action label/);
  assert.throws(() => checkCoverage([]), /required resource-read witness/);
});
