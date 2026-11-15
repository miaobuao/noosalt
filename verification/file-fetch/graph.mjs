import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 2;
export const actions = ['initial', 'request', 'conflict', 'begin', 'validate', 'finish', 'cancel', 'drop', 'recover'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Request', 'Conflict', 'Begin', 'Validate', 'Finish', 'Cancel', 'Drop', 'Recover'], 'file-fetch', 8);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, scenario, extra, other]) => {
    assert(action >= 0 && action < actions.length, 'unknown file-fetch action');
    assert(scenario >= 0 && scenario < (action === 0 ? scenarioCount : 1), 'unknown file-fetch scenario');
    assert(extra === 0 && other === 0, 'unknown file-fetch payload');
  }, 'file-fetch');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, i) => ({
    scenario: trace[0].event[1], from: trace[i], to,
    recovered: trace.slice(0, i + 1).some((node) => node.event[0] === 8),
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario, recovered }) =>
    to.event[0] === action && to.observation[5] === result && predicate(from, to, scenario, recovered));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    offlineWishPinsNothing: witness(1, 1, (from, to) => from.observation[0] === 0 && to.observation[3] === 2),
    conflictPreservesOriginal: witness(2, 0, (from, to) => from.observation[0] === 1 && to.observation[4] === from.observation[4]),
    earlyFinishCannotComplete: witness(5, 0, (from, to) => from.observation[0] === 1 && from.observation[7] === 1 && to.observation[0] === 1),
    dropPreservesPendingWish: witness(7, 1, (from, to) => from.observation[0] === 1 && to.observation[0] === 1 && to.observation[3] === 2),
    bothSelectionsAcquire: [0, 1].every((scenario) => witness(5, 1, (_, to, s) => s === scenario && to.observation[0] === 2 && to.observation[3] === 2)),
    emptySelectionsNeverLease: witness(3, 1, (_, to, scenario) => scenario === 1 && to.observation[3] === 2),
    cancellationDoesNotWithdrawLiveReader: witness(6, 1, (from, to, scenario) => scenario === 0 && from.observation[7] === 1 && to.observation[3] === 0 && to.observation[0] === 3),
    cancelledRoundCannotOverwriteResult: witness(5, 1, (from, to) => from.observation[0] === 3 && to.observation[0] === 3 && from.observation[4] === to.observation[4]),
    acquiredResultCannotBecomeCancelled: witness(6, 1, (from, to) => from.observation[0] === 2 && to.observation[0] === 2 && from.observation[4] === to.observation[4]),
    recoveryInvalidatesCompletedRound: witness(8, 1, (from, to) => from.event[0] === 4 && from.observation[7] === 1 && to.observation[7] === 0 && to.observation[3] === 2),
    stalePendingRoundCannotFinish: witness(5, 0, (from) => from.observation[0] === 1 && from.observation[7] === 0),
    freshRoundAfterRecoveryCanFinish: witness(5, 1, (from, to, scenario, recovered) => recovered && from.observation[7] === 1 && from.observation[0] === 1),
    terminalRequestRetriesDoNotCommit: [2, 3].every((phase) => witness(1, 1, (from, to) => from.observation[0] === phase && from.observation[4] === to.observation[4])),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required file-fetch witness: ${name}`);
  return coverage;
}
