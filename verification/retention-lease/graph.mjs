import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 2;
export const actions = ['initial', 'acquire', 'drop', 'release', 'reap', 'plan', 'mark', 'recover', 'check'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Acquire', 'Drop', 'Release', 'Reap', 'Plan', 'Mark', 'Recover', 'Check'], 'retention-lease');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, slot, kind, extra]) => {
    assert(action >= 0 && action < actions.length, 'unknown retention-lease action');
    const count = action === 0 ? scenarioCount : [2, 3, 8].includes(action) ? 3 : 1;
    assert(slot >= 0 && slot < count, 'unknown retention-lease slot');
    assert(kind === 0 && extra === 0, 'unknown retention-lease payload');
  }, 'retention-lease');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[6] === result && predicate(from, to, scenario));
  const coverage = {
    dropIsDeferred: witness(2, 1, (from, to) => from.observation[1] !== 0 && to.observation[10] > 0 && to.observation[2] === 0),
    liveSiblingSurvivesReaping: witness(4, 1, (from, to) => from.observation[10] > 0 && to.observation[1] !== 0 && to.observation[2] === 0),
    allDroppedReadersCanBeReclaimed: witness(4, 1, (from, to, scenario) => scenario === 0 && from.observation[10] > 0 && to.observation[2] === 3),
    acquisitionReapsAbandonedReaders: witness(1, 1, (from, to) => from.observation[10] > 0 && to.observation[10] === 0),
    persistentLeafSurvives: witness(4, 1, (from, to, scenario) => scenario === 1 && from.observation[10] > 0 && to.observation[1] === 0 && to.observation[2] === 2),
    cleanupMakesOldPlansStale: witness(6, 0, (from) => from.observation[10] > 0 && from.observation[3] === from.observation[9]),
    emptyPlansStayHarmless: witness(6, 1, (from, to) => from.observation[8] === 0 && to.observation[7] === 0),
    deletionPreventsAcquisition: witness(1, 0, (from) => from.observation[5] !== 0),
    oldGuardsStayStale: witness(8, 0, (from) => from.observation[3] === 1),
    droppingOldGuardsCannotQueueIntoNewOwner: witness(2, 1, (from, to) => from.observation[3] === 1 && from.observation[1] === 0 && to.observation[10] === 0),
    oldPlansStayStale: witness(6, 0, (from) => from.observation[3] === 1 && from.observation[9] === 0),
    explicitReleaseIsNotReapedTwice: witness(4, 1, (from, to) => from.event[0] === 3 && to.observation[7] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required retention-lease witness: ${name}`);
  return coverage;
}
