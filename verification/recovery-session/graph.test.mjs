import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 0, 0, 0, 0, -1, 0, 0, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () => [node('100', '0, 0, 0, 0', true), node('101', '0, 1, 0, 0', true)];
const dot = (lines) => ['strict digraph DiskGraph {', 'nodesep=0.35;',
  'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}'].join('\n');

test('recovery graph preserves rejected proofs and repeated reads', () => {
  const traces = replayTraces(parseGraph(dot([...roots(), node('1', '3, 1, 0, 0'),
    node('2', '6, 0, 0, 0'), edge('101', '1', 'Read'), edge('1', '1', 'Read'),
    edge('1', '2', 'Heads')])));
  assert.equal(traces.length, 5);
  assert.deepEqual(traces.at(-1).map(({ event }) => event),
    [[0, 1, 0, 0], [3, 1, 0, 0], [6, 0, 0, 0]]);
});

test('recovery graph rejects unknown inputs, mislabeled edges and missing coverage', () => {
  for (const event of ['2, 11, 0, 0', '2, 0, 1, 0', '2, 0, 0, 1']) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots(), node('1', event),
      edge('101', '1', 'Finish')]))), /argument|payload/);
  }
  assert.throws(() => parseGraph(dot([...roots(), node('1', '2, 0, 0, 0'),
    edge('101', '1', 'Read')])), /label\/action mismatch/);
  assert.throws(() => replayTraces(parseGraph(dot([roots()[0]]))));
  assert.throws(() => checkCoverage([]), /required recovery-session witness/);
});
