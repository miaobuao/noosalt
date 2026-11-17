import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 3;
export const actions = [
  'initial', 'approve', 'revoke', 'retire', 'prepare', 'receipt',
  'begin', 'step', 'finish', 'drop', 'fail', 'recover',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'Approve', 'Revoke', 'Retire', 'Prepare', 'Receipt',
    'Begin', 'Step', 'Finish', 'Drop', 'Fail', 'Recover',
  ], 'file-protection', 10);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, extra, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown file-protection action');
    const kinds = [scenarioCount, 2, 1, 1, 1, 3, 1, 2, 1, 1, 1, 1];
    assert(kind >= 0 && kind < kinds[action], 'unknown file-protection payload');
    assert(extra === 0 && reserved === 0, 'unknown file-protection payload');
  }, 'file-protection');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[9] === result && predicate(from, to, scenario));
  const coverage = {
    nonDurableApprovalRejected: witness(1, 0, (from, to, scenario) =>
      scenario === 0 && to.event[1] === 1 && from.observation[0] === 0 && to.observation[0] === 0),
    selfPeerApprovalRejected: witness(1, 0, (from, to, scenario) =>
      scenario === 1 && to.event[1] === 1),
    prepareWithoutActiveTargetRejected: witness(4, 0, (from, to) =>
      from.observation[1] === 0 && from.observation[2] === 0 && to.observation[2] === 0),
    prepareAdvancesLocalOnlyToProtecting: witness(4, 1, (from, to) =>
      from.observation[2] === 0 && to.observation[2] === 1 && to.observation[7] === 3),
    receiptKeepsVersionInProtecting: witness(5, 1, (from, to) =>
      from.observation[3] === 0 && to.observation[3] === 1 && to.observation[2] === 1),
    nonDurableOrLocalStoreReceiptRejected: witness(5, 0, (from, to) =>
      to.event[1] === 2 && from.observation[2] === 1),
    incompleteCheckCannotVerifyReplica: witness(8, 0, (from, to, scenario) =>
      from.observation[1] === 1 && from.observation[6] < (scenario === 1 ? 3 : 2)),
    corruptedReplicaInputDoesNotAdvance: witness(7, 0, (from, to) =>
      to.event[1] === 1 && from.observation[1] === 1 && to.observation[6] === from.observation[6]),
    custodianReplicaCheckReachesExtraReplicaVerified: witness(8, 1, (from, to, scenario) =>
      scenario === 0 && to.observation[2] === 2 && to.observation[3] === 2),
    peerReplicaCheckReachesExtraReplicaVerified: witness(8, 1, (from, to, scenario) =>
      scenario === 1 && to.observation[2] === 2 && to.observation[3] === 2),
    checkFailureSurfacesNeedsAttention: witness(10, 1, (from, to) =>
      from.observation[2] === 2 && to.observation[2] === 3 && to.observation[3] === 3),
    receiptReplayCannotClearCheckFailure: witness(5, 1, (from, to) =>
      from.observation[3] === 3 && to.observation[3] === 3 && to.observation[2] === 3),
    freshReplicaCheckRepairsCheckFailure: witness(8, 1, (from, to) =>
      from.observation[3] === 3 && to.observation[3] === 2 && to.observation[2] === 2),
    storeMigrationResetsVerifiedReplicaToProtecting: witness(5, 1, (from, to, scenario) =>
      scenario === 2 && to.event[1] === 1 && from.observation[3] === 2
      && to.observation[3] === 1 && to.observation[4] === 1 && to.observation[2] === 1),
    targetRevocationSurfacesNeedsAttentionPreservingRoots: witness(2, 1, (from, to) =>
      from.observation[2] === 2 && to.observation[2] === 3 && to.observation[7] === 3),
    peerRetirementSurfacesNeedsAttentionWithoutRevoke: witness(3, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[2] === 2 && to.observation[0] === 1
      && to.observation[1] === 0 && to.observation[2] === 3 && to.observation[7] === 3),
    peerRetirementMidCheckPreventsFinish: witness(8, 0, (from, to, scenario) =>
      scenario === 1 && from.observation[6] === 3 && from.observation[1] === 0),
    coldReopenPreservesVerifiedProtectionAndRoots: witness(11, 1, (from, to) =>
      from.observation[2] === 2 && to.observation[2] === 2
      && to.observation[7] === 3 && to.observation[5] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required file-protection witness: ${name}`);
  }
  return coverage;
}
