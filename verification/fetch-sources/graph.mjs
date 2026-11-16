import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 1;
export const actions = ['initial', 'request', 'cancel', 'insert', 'remove', 'select'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Request', 'Cancel', 'Insert', 'Remove', 'Select'], 'fetch-sources', 8);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, item, extra, other]) => {
    assert(action >= 0 && action < actions.length, 'unknown fetch-sources action');
    assert(item >= 0 && item < ([1, 2, 3, 4].includes(action) ? 2 : 1), 'unknown fetch-sources item');
    assert(extra === 0 && other === 0, 'unknown fetch-sources payload');
  }, 'fetch-sources');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, i) => ({ from: trace[i], to })));
  const witness = (action, predicate) => edges.some(({ from, to }) => to.event[0] === action && predicate(from, to));
  const coverage = {
    emptyWishes: witness(5, (_, to) => to.observation[2] === 0 && to.observation[4] === 0),
    noSources: witness(5, (_, to) => to.observation[2] > 0 && to.observation[3] === 0 && to.observation[4] === 0),
    everyPair: [0, 1].every((task) => [0, 1].every((source) =>
      witness(5, (_, to) => to.observation[5] === task && to.observation[6] === source))),
    lateWish: witness(1, (from, to) => from.event[0] === 5 && from.observation[4] === 1
      && from.observation[2] === 1 && to.observation[2] === 2),
    duplicateSourceKeepsPosition: witness(3, (_, to) => to.observation[3] === 2 && to.observation[4] === 0),
    activeSourceRemoval: witness(4, (from, to) => from.event[0] === 5 && from.observation[6] === to.event[1]
      && from.observation[2] === 2 && to.observation[4] === 1),
    cancelDuringSweep: witness(2, (from, to) => from.event[0] === 5 && from.observation[2] === 2 && to.observation[2] === 1),
    sourceRejoins: witness(3, (from, to) => from.event[0] === 4 && from.event[1] === to.event[1]
      && to.observation[4] === 1),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required fetch-sources witness: ${name}`);
  return coverage;
}
