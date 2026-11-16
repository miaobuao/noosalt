import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 4;
export const actions = ['initial', 'supply', 'authenticate', 'recover', 'restart', 'close', 'lock', 'unlock'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Supply', 'Authenticate', 'Recover', 'Restart', 'Close', 'Lock', 'Unlock'],
    'user-control');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, node, extra]) => {
    assert(action >= 0 && action < actions.length, 'unknown user-control action');
    assert(kind >= 0 && kind < (action === 0 ? scenarioCount : action === 1 ? 10 : 1),
      'unknown user-control argument');
    assert(node === 0 && extra === 0, 'unknown user-control payload');
  }, 'user-control');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index].observation, to: to.observation, event: to.event,
  })));
  const has = (scenario, action, kind, result, predicate = () => true) => edges.some((edge) =>
    edge.scenario === scenario && edge.event[0] === action && edge.event[1] === kind &&
    edge.to[8] === result && predicate(edge.from, edge.to));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    newExactCommitsAndInvalidates: has(0, 1, 0, 1, (from, to) => from[0] === 0 && to[0] === 1 && to[4] === 0),
    retainedRetryRequiresNewAuthentication: has(0, 1, 0, 7, (from) => from[0] === 1) &&
      has(0, 1, 0, 1, (from) => from[0] === 1 && from[4] === 1),
    bothCommitFaultsFenceAllInputs: [1, 2].every((scenario) =>
      has(scenario, 1, 0, 9) && has(scenario, 1, 0, 6)),
    recoveryRetriesUncommittedOriginal: has(1, 3, 0, 10, (from, to) => from[0] === 0 && to[0] === 1),
    recoveryKeepsCommittedOriginal: has(2, 3, 0, 10, (from, to) => from[0] === 1 && to[0] === 1),
    coldRestartDiscardsOnlyUncommittedOriginal: [1, 2].every((scenario) =>
      has(scenario, 4, 0, 10, (_, to) => to[0] === scenario - 1 && to[1] === 0 && to[4] === 0)),
    rejectedClaimsNeverWrite: [[2, 3], [3, 8], [4, 5], [5, 4], [6, 3], [7, 3], [9, 7]].every(([kind, result]) =>
      has(3, 1, kind, result, (from, to) => from[0] === 0 && to[0] === 0)),
    unavailableAndRetainedAnchorAreDistinct: has(3, 1, 1, 2) && has(3, 1, 8, 1, (_, to) => to[0] === 0),
    closureFencesEvenRetainedRetries: has(3, 1, 0, 7, (from) => from[0] === 1 && from[5] === 1),
    unlockDoesNotReviveCredential: has(3, 7, 0, 10, (_, to) => to[3] === 0 && to[4] === 0) &&
      has(3, 1, 8, 7, (from) => from[3] === 1),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required user-control witness: ${name}`);
  }
  return coverage;
}
