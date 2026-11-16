import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 1, 0, 1, 0, 0, 0, -1, 0, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) =>
  node(String(100 + scenario), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('user-control graph preserves failed intake and repeated response edges', () => {
  const traces = replayTraces(parseGraph(dot([...roots(), node('1', '1, 3, 0, 0'),
    edge('103', '1', 'Supply'), edge('1', '1', 'Supply')])));
  assert.equal(traces.length, scenarioCount + 2);
  assert.deepEqual(traces.at(-1).map(({ event }) => event),
    [[0, 3, 0, 0], [1, 3, 0, 0], [1, 3, 0, 0]]);
});

test('user-control graph rejects unknown arguments, action labels and vacuous coverage', () => {
  for (const event of ['1, 10, 0, 0', '2, 1, 0, 0', '1, 0, 1, 0', '1, 0, 0, 1']) {
    const action = event[0] === '1' ? 'Supply' : 'Authenticate';
    assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', event),
      edge('103', '1', action)]))), /argument|payload/);
  }
  assert.throws(() => parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'),
    edge('103', '1', 'Recover')])), /label\/action mismatch/);
  assert.throws(() => replayTraces(parseGraph(dot([roots()[0]]))));
  assert.throws(() => checkCoverage([]), /required user-control witness/);
});
