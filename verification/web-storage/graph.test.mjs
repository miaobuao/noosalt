import assert from 'node:assert/strict';
import { test } from 'node:test';
import { checkCoverage, parseGraph, replayTraces } from './graph.mjs';

const node = (id, event, initial = false) =>
  `${id} [label="/\\ event = <<${event}>>\\n/\\ observation = <<0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -1>>"${initial ? ',style = filled' : ''}];`;
const edge = (from, to, action) => `${from} -> ${to} [label="${action}",color="black",fontcolor="black"];`;
const dot = (lines) => [
  'strict digraph DiskGraph {', 'nodesep=0.35;', 'subgraph cluster_graph {', 'color="white";', ...lines, '}', '}',
].join('\n');
const roots = [node('0', '0, 0, 0, 0', true)];

test('web-storage traces preserve self-loops and action edges', () => {
  const graph = parseGraph(dot([
    ...roots,
    node('1', '1, 0, 0, 0'),
    edge('0', '1', 'AcquireLock'),
    edge('1', '1', 'AcquireLock'),
  ]));
  assert.equal(replayTraces(graph).length, 3);
});

test('web-storage parser rejects unknown payloads, label mismatch and vacuous coverage', () => {
  for (const [event, action] of [
    ['1, 2, 0, 0', 'AcquireLock'],
    ['2, 0, 1, 0', 'BeginWrite'],
    ['3, 2, 0, 0', 'CommitOK'],
    ['4, 0, 2, 0', 'CommitOutcomeUnknown'],
    ['5, 0, 1, 0', 'ReleaseLock'],
    ['6, 0, 4, 0', 'StaleWriteAttempt'],
    ['7, 2, 0, 0', 'RecoverTab'],
  ]) {
    assert.throws(() => replayTraces(parseGraph(dot([...roots, node('1', event), edge('0', '1', action)]))), /payload/);
  }
  assert.throws(() => parseGraph(dot([...roots, node('1', '3, 0, 0, 0'), edge('0', '1', 'RecoverTab')])), /label\/action mismatch/);
  assert.throws(() => checkCoverage([]), /required web-storage witness/);
});
