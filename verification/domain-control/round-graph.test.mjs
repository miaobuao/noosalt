import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces, scenarioCount } from './round-graph.mjs';

const node = (id, event, result = -1, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, -1, -1, 0, 12, 0, 0, ${result}, 0, 0>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) =>
  `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const roots = () =>
  Array.from({ length: scenarioCount }, (_, scenario) =>
    node(String(100 + scenario), `0, ${scenario}, 0, 0`, -1, true),
  );
const dot = (lines) =>
  [
    'strict digraph DiskGraph {',
    'nodesep=0.35;',
    'subgraph cluster_graph {',
    'color="white";',
    ...lines,
    '}',
    '}',
  ].join('\n');

test('domain-control-round graph preserves valid edges and rejects mismatched actions', () => {
  const traces = replayTraces(
    parseGraph(
      dot([
        ...roots(),
        node('1', '3, 0, 0, 0', 12),
        edge('100', '1', 'StartRound'),
      ]),
    ),
  );
  assert.equal(traces.length, scenarioCount + 1);
  assert.throws(
    () =>
      replayTraces(
        parseGraph(
          dot([
            ...roots(),
            node('1', '3, 0, 0, 0', 12),
            edge('100', '1', 'Advance'),
          ]),
        ),
      ),
    /label\/action mismatch/,
  );
  assert.throws(() => checkCoverage([]), /required domain-control-round witness/);
});
