import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 2;
export const actions = [
  'initial', 'handshake', 'approve', 'reject', 'host_advance',
  'submit', 'sync_rebase', 'retire_approver', 'poll', 'reopen',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'Handshake', 'Approve', 'Reject', 'HostAdvance',
    'Submit', 'SyncRebase', 'RetireApprover', 'Poll', 'Reopen',
  ], 'pairing-outbox', 12);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, extra, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown pairing-outbox action');
    const kinds = [scenarioCount, 2, 2, 1, 1, 1, 1, 1, 1, 1];
    assert(kind >= 0 && kind < kinds[action], 'unknown pairing-outbox payload');
    assert(extra === 0 && reserved === 0, 'unknown pairing-outbox payload');
  }, 'pairing-outbox');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[11] === result && predicate(from, to, scenario));
  const coverage = {
    tamperedCeremonySecretHandshakeRejected: witness(1, 0, (_from, to) =>
      to.event[1] === 1 && to.observation[1] === 0),
    unhandshakedApprovalRejected: witness(2, 0, (from, to) =>
      from.observation[1] === 0 && to.observation[2] === 0),
    directHostApprovesAndEnrollsWithoutOutbox: witness(2, 1, (_from, to, scenario) =>
      scenario === 0 && to.observation[6] === 3 && to.observation[7] === 1 && to.observation[8] === 1),
    nonHostApprovesIntoOutbox: witness(2, 1, (_from, to, scenario) =>
      scenario === 1 && to.observation[6] === 1 && to.observation[7] === 0),
    staleOutboxSubmitMarksNeedsResync: witness(5, 2, (from, to, scenario) =>
      scenario === 1 && from.observation[6] === 1 && to.observation[6] === 2),
    syncAndRebaseRecoversStaleOutbox: witness(6, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[6] === 2 && to.observation[6] === 1),
    rebasedOutboxAcceptedAndRefreshesSpace: witness(5, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[6] === 1 && to.observation[6] === 3 && to.observation[7] === 1 && to.observation[8] === 1),
    retiredApproverFailsOutboxClosedNeverEnrolling: witness(5, 0, (from, to, scenario) =>
      scenario === 1 && from.observation[3] === 0 && to.observation[6] === 4 && to.observation[7] === 0),
    enrolleePollUnlocksZeroMnemonicSpaceAccess: witness(8, 1, (_from, to) =>
      to.observation[9] === 1 && to.observation[10] === 1),
    rejectedCeremonyPollReturnsRejected: witness(8, 3, (from) =>
      from.observation[2] === 2 || from.observation[6] === 4
        || (from.observation[3] === 0 && from.observation[4] === from.observation[5])),
    reopenPreservesOutboxAndEnrollmentAcrossCrash: witness(9, 1, (from, to) =>
      from.observation[6] === to.observation[6] && from.observation[7] === to.observation[7]),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required pairing-outbox witness: ${name}`);
  }
  return coverage;
}
