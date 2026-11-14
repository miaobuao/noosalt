import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './graph.mjs';

const observation = '0, 0, 0, 0, 0, 0, 0, 0, -1, 0, 0';
const node = (id, event, initial = false) =>
  `${id} [label="/\\\\ event = <<${event}>>\\n/\\\\ observation = <<${observation}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action = 'Observe') => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) => node(String(scenario + 100), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('every seal edge including retries gets an executable prefix', () => {
  const graph = parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    node('8', '6, 0, 0, 0'), edge('100', '7'), edge('7', '8', 'Finish'), edge('8', '8', 'Finish')]));
  const traces = replayTraces(graph);
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event[0]), [0, 1, 6, 6]);
});

test('missing scenarios, unreachable nodes and vacuous coverage fail closed', () => {
  assert.throws(() => replayTraces(parseGraph(dot([node('1', '0, 0, 0, 0', true),
    node('7', '1, 0, 0, 0'), edge('1', '7')]))));
  assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    node('8', '1, 0, 0, 0'), edge('100', '7')]))), /unreachable/);
  assert.throws(() => checkCoverage([]), /required seal witness/);
  assert.throws(() => parseGraph(dot([...roots(), 'unknown dialect'])), /unrecognized/);
  assert.throws(() => parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    edge('100', '7', 'Finish')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    edge('100', '7', 'Unknown')])), /unknown seal action label/);
});

test('resource validation and evidence actions retain distinct strict labels', () => {
  const graph = parseGraph(dot([...roots(), node('7', '1, 0, 0, 0'),
    node('8', '7, 1, 0, 0'), node('9', '8, 0, 0, 0'), edge('100', '7'),
    edge('7', '8', 'ValidateResource'), edge('8', '9', 'CheckResourceEvidence')]));
  const traces = replayTraces(graph);
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event[0]), [0, 1, 7, 8]);
});
