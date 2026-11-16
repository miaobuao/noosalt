import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 14;
const selectedCount = (scenario) => scenario === 11 ? 3 : scenario >= 12 ? 0 : scenario === 1 ? 1 : 2;
export const actions = ['initial', 'advance', 'supply', 'close', 'cold-probe', 'recover',
  'cold-restart', 'fresh-round', 'old-round'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Advance', 'Supply', 'Close', 'ColdProbe', 'Recover',
    'ColdRestart', 'FreshRound', 'OldRound'], 'replica-body', 12);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    const [action, kind, object, extra] = event;
    assert(action >= 0 && action < actions.length, 'unknown replica-body action');
    const count = action === 0 ? scenarioCount : [1, 2, 8].includes(action) ? 2 : 1;
    assert(kind >= 0 && kind < count, 'unknown replica-body argument');
    assert(extra === 0 && (action === 2 ? object >= 0 && object < 3 : object === 0),
      'unknown replica-body payload');
  }, 'replica-body');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  const outcome = (scenario, action, kind, result, predicate = () => true) => edges.some((edge) =>
    edge.scenario === scenario && edge.to.event[0] === action && edge.to.event[1] === kind &&
    edge.to.observation[8] === result && predicate(edge.from, edge.to));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    exactRootAndChunkAreRequested: [0, 1].every((id) => outcome(0, 1, 0, 1, (_, to) => to.observation[9] === id)),
    duplicateRequestsHaveNoTransaction: outcome(0, 1, 0, 1, (from, to) => from.event[0] === 1 &&
      from.observation[8] === 1 && from.observation[9] === to.observation[9] && from.observation[10] === to.observation[10]),
    lastStagedObjectCannotComplete: outcome(1, 2, 0, 3, (_, to) => to.observation[0] === 0 &&
      to.observation[1] === 0 && to.observation[6] === 0 && to.observation[7] === 0 && to.observation[10] === 0),
    stagedCiphertextHasNoPositionRequest: outcome(0, 2, 0, 3, (_, to) => to.observation[11] === -1),
    cachedPrefixDerivesNextAuthenticationPosition: outcome(2, 1, 0, 1,
      (_, to) => to.observation[9] === 1 && to.observation[11] === 1),
    pendingRetriesAreNotReceipts: outcome(0, 2, 0, 3, (from, to) => from.event[0] === 2 &&
      from.observation[8] === 3 && from.observation[10] === to.observation[10]),
    latestRetainedRetriesDoNotCommit: outcome(0, 2, 0, 2, (from, to) => from.event[0] === 1 &&
      from.observation[8] === 2 && from.observation[10] === to.observation[10]),
    olderRetainedResponseIsRejected: outcome(0, 2, 0, 0, (from, to) => from.observation[0] === 3 && to.event[2] === 0),
    wrongAndUnsolicitedObjectsAreRejected: outcome(0, 2, 1, 0) && outcome(0, 2, 0, 0, (from) => from.initial),
    cachedRootSkipsNetworkAndPublication: outcome(2, 1, 0, 2, (from, to) => from.initial &&
      to.observation[9] === 0 && to.observation[10] === 0),
    physicalLeftoversStillRequireFetch: outcome(3, 1, 0, 1, (from, to) => from.initial && to.observation[9] === 0),
    objectPublicationFailureCanRetryWithoutKernelRecovery: outcome(4, 1, 1, 6) &&
      outcome(4, 1, 0, 2, (from) => from.observation[4] === 1 && from.observation[5] === 0),
    bothIndexFailuresBlockReceipts: [5, 6].every((scenario) => outcome(scenario, 1, 1, scenario + 2) &&
      [1, 2].every((action) => outcome(scenario, action, 0, 9))),
    coldProbeDistinguishesIndexCommitSides: [5, 6].every((scenario) => outcome(scenario, 4, 0, 5,
      (from, to) => from.observation[2] === 1 && to.observation[9] === (scenario === 5 ? 4 : 5))),
    recoveryReconcilesButInvalidatesTheRound: [5, 6].every((scenario) => outcome(scenario, 5, 0, 5,
      (_, to) => to.observation[0] >= 1 && to.observation[3] === 0)),
    coldRestartMayDiscardUnpublishedCiphertext: outcome(8, 6, 0, 5, (from, to) => from.observation[7] >= 0 && to.observation[0] === 0),
    closureFencesCompletedRounds: outcome(7, 3, 0, 5, (from) => from.observation[6] === 1) && outcome(7, 1, 0, 10),
    publicationCallbackCannotAcknowledge: outcome(9, 1, 1, 10, (_, to) => to.observation[0] === 0 && to.observation[1] === 0 && to.observation[10] === 0),
    committedCallbackStillHasNoReceipt: outcome(10, 1, 1, 10, (_, to) => to.observation[0] === 1 && to.observation[1] === 0 && to.observation[10] === 1),
    newAuthenticationCannotReviveOldAdvanceOrSupply: [5, 6, 7, 8, 9, 10].every((scenario) =>
      [0, 1].every((kind) => outcome(scenario, 8, kind, 10))),
    nestedRangeCompletesOnlyItsSelectedObjects: outcome(11, 1, 0, 4,
      (_, to) => to.observation[0] === 7 && to.observation[10] === 3),
    emptyIntervalsCompleteWithoutIndexing: [12, 13].every((scenario) => outcome(scenario, 1, 0, 4,
      (_, to) => to.observation[0] === 0 && to.observation[10] === 0)),
    emptyCompletedIntervalStillChecksSessionClosure: outcome(13, 3, 0, 5, (from) => from.observation[6] === 1) &&
      outcome(13, 1, 0, 10) && [0, 1].every((kind) => outcome(13, 8, kind, 10)),
    allWorkloadsReachOnlySelectedIndexedCompletion: Array.from({ length: scenarioCount }, (_, scenario) => outcome(scenario, 1, 0, 4,
      (_, to) => to.observation[0] === (1 << selectedCount(scenario)) - 1 && to.observation[7] === -1)),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required replica-body witness: ${name}`);
  return coverage;
}
