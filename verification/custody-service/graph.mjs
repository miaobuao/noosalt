import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 2;
export const actions = [
  'initial', 'approve', 'revoke', 'retire', 'offer',
  'supply', 'live_check', 'cold_fetch', 'lose_object', 'recover',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'Approve', 'Revoke', 'Retire', 'Offer',
    'Supply', 'LiveCheck', 'ColdFetch', 'LoseObject', 'Recover',
  ], 'custody-service', 9);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, extra, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown custody-service action');
    const kinds = [scenarioCount, 2, 1, 1, 2, 3, 3, 3, 1, 1];
    assert(kind >= 0 && kind < kinds[action], 'unknown custody-service payload');
    assert(extra === 0 && reserved === 0, 'unknown custody-service payload');
  }, 'custody-service');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[8] === result && predicate(from, to, scenario));
  const coverage = {
    nonDurableCustodyApprovalRejected: witness(1, 0, (from, to, scenario) =>
      scenario === 0 && to.event[1] === 1 && from.observation[0] === 0 && to.observation[0] === 0),
    unapprovedOfferRejectedWithoutAccepting: witness(4, 0, (from, to, scenario) =>
      scenario === 0 && from.observation[0] === 0 && to.observation[3] === 0),
    offerAcceptsBundleAndRequestsMissingBody: witness(4, 2, (from, to, scenario) =>
      scenario === 0 && from.observation[3] === 0 && to.observation[3] === 1 && to.observation[6] === 1),
    conflictingOfferRejectedPreservingHeldBackup: witness(4, 0, (from, to) =>
      to.event[1] === 1 && from.observation[3] === 1 && to.observation[3] === 1),
    outOfClosureBodyObjectRejected: witness(5, 0, (from, to) =>
      to.event[1] === 2 && from.observation[3] === 1 && to.observation[4] === from.observation[4]),
    completeClosureIssuesSignedCustodianReceipt: witness(5, 3, (from, to, scenario) =>
      scenario === 0 && from.observation[5] === 0 && to.observation[5] === 1 && to.observation[4] === 3),
    peerDeviceCustodyIssuesSignedDeviceReceipt: witness(5, 3, (from, to, scenario) =>
      scenario === 1 && from.observation[5] === 0 && to.observation[5] === 1 && to.observation[4] === 1),
    physicalLossMakesLiveAndColdBodyCheckUnavailable: witness(8, 1, (from, to, scenario) =>
      scenario === 0 && from.observation[4] === 3 && to.observation[4] === 1 && to.observation[6] === 1),
    offerDetectsPhysicalLossAndRequestsMissingObject: witness(4, 2, (from, to, scenario) =>
      scenario === 0 && from.observation[5] === 1 && from.observation[4] === 1),
    resupplyRepairsPhysicalLossAndReturnsReceipt: witness(5, 3, (from, to, scenario) =>
      scenario === 0 && from.observation[5] === 1 && from.observation[4] === 1 && to.observation[4] === 3),
    revocationStopsLiveCustodyPreservingProtectionRoot: witness(2, 1, (from, to) =>
      from.observation[3] === 1 && to.observation[0] === 2 && to.observation[1] === 0 && to.observation[6] === 1),
    revokedCustodianStillServesColdRecoverySession: witness(7, 1, (from, to) =>
      from.observation[0] === 2 && to.event[1] === 1 && to.observation[6] === 1),
    retiredUploaderBlockedOnLiveStreamButColdRecoverable: witness(7, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[2] === 0 && to.event[1] === 2),
    coldReopenPreservesCustodyIndexAndProtectionRoot: witness(9, 1, (from, to, scenario) =>
      scenario === 0 && from.observation[5] === 1 && to.observation[5] === 1 && to.observation[6] === 1),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required custody-service witness: ${name}`);
  }
  return coverage;
}
