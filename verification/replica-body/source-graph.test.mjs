import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './source-graph.mjs';

const node = (id, event, initial = false) => `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 1, -1, -1, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => Array.from({ length: scenarioCount }, (_, scenario) => node(String(100 + scenario), `0, ${scenario}, 0, 0`, true));
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('source graph retains Next, maximum hints and failed retry edges', () => {
  const traces = replayTraces(parseGraph(dot([...roots(), node('1', '1, -1, 0, 0'), node('2', '1, 6, 2, 0'),
    edge('100', '1', 'Read'), edge('1', '2', 'Read'), edge('2', '2', 'Read')])));
  assert.equal(traces.length, scenarioCount + 3);
  assert.deepEqual(traces.at(-1).map(({ event }) => event), [[0, 0, 0, 0], [1, -1, 0, 0], [1, 6, 2, 0], [1, 6, 2, 0]]);
});

test('source graph rejects unrecognized hints, faults, labels and incomplete roots', () => {
  for (const event of ['1, -2, 0, 0', '1, 2, 0, 0', '1, 7, 0, 0', '1, 0, 4, 0', '1, 0, 0, 1', '2, 1, 0, 0', '3, 0, 1, 0']) {
    const action = ['Initial', 'Read', 'Close', 'Namespace'][Number(event[0])];
    assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', event), edge('100', '1', action)]))), /hint|payload/);
  }
  assert.throws(() => parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'), edge('100', '1', 'Close')])), /label\/action mismatch/);
  assert.throws(() => parseGraph(dot([...roots(), node('1', '1, 0, 0, 0'), edge('100', '1', 'Unknown')])), /unknown replica-source/);
  assert.throws(() => replayTraces(parseGraph(dot([roots()[0]]))));
  assert.throws(() => checkCoverage([]), /required replica-source witness/);
});
