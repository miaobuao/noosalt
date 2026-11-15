import assert from 'node:assert/strict';
import { test } from 'node:test';
import { encodeTraces, parseGraph, replayTraces } from './graph.mjs';

const observation = '0, 1, 1, 0, 0, 0, 1, 0, 1, 1, 0';
const node = (id, event, initial = false) =>
  `${id} [label="/\\\\ event = <<${event}>>\\n/\\\\ observation = <<${observation}>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to) => `${from} -> ${to} [label="Next",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";',
  ...lines, '}', '}',
].join('\n');

test('all edges, not only the BFS tree, have executable replay prefixes', () => {
  const graph = parseGraph(dot([
    node('9007199254740993', '0, 0, 0, 0', true).slice(0, -1),
    node('-9007199254740993', '0, 2, 0, 0', true),
    node('3', '1, 0, 1, 0'), node('4', '2, 1, 0, 0'),
    edge('9007199254740993', '3'), edge('-9007199254740993', '3'),
    edge('3', '4'), edge('9007199254740993', '4'),
    '4 -> 4 [style="dashed"];',
  ]));
  const traces = replayTraces(graph);
  assert.equal(traces.length, 6);
  assert.equal(traces[4].length, 3);
  assert.equal(encodeTraces(traces).split('\n').length - 1, 11);
});

test('malformed or incomplete graph output is never silently accepted', () => {
  const root = node('1', '0, 0, 0, 0', true);
  assert.throws(() => parseGraph(dot([root, edge('1', '2')])), /unknown state/);
  assert.throws(() => parseGraph(dot([root, 'unexpected output'])), /unrecognized/);
  assert.throws(() => parseGraph(dot([root, '1 -> 2 [style="dashed"];'])), /non-stuttering/);
  assert.throws(() => parseGraph(dot([root, root])), /duplicate/);
  assert.throws(() => parseGraph(dot([root.replace(observation, '0, garbage'), edge('1', '1')])), /observation/);
  assert.throws(() => parseGraph(dot([root, edge('1', '2')]).slice(0, -2)), /truncated/);
});

test('model-specific observation widths remain exact instead of accepting variable tuples', () => {
  const text = dot([
    node('1', '0, 0, 0, 0', true).replace(observation, '0, 1, 2, 3, 4, 5'),
    node('2', '1, 0, 0, 0').replace(observation, '5, 4, 3, 2, 1, 0'), edge('1', '2'),
  ]);
  assert.equal(parseGraph(text, 6).nodes.get('1').observation.length, 6);
  assert.throws(() => parseGraph(text), /observation tuple length/);
  assert.throws(() => parseGraph(text, 5), /observation tuple length/);
  assert.throws(() => parseGraph(text, 7), /observation tuple length/);
  for (const shape of [0, -1, 1.5, NaN]) assert.throws(() => parseGraph(text, shape), /observation shape/);
});
