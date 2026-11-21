import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 2;
export const observationFields = 10;
export const actions = [
  'initial',
  'redeem_targeted',
  'redeem_open',
  'revoke',
  'demote_or_remove_issuer',
  'recover_domain',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'RedeemTargeted',
    'RedeemOpen',
    'Revoke',
    'DemoteOrRemoveIssuer',
    'RecoverDomain',
  ], 'signed-grants', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown signed-grants action');
    const arg1Max = [scenarioCount, 2, 2, 2, 2, 1];
    assert(arg1 >= 0 && arg1 < arg1Max[action], 'unknown signed-grants payload');
    assert(arg2 === 0 && reserved === 0, 'unknown signed-grants payload');
  }, 'signed-grants');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[9] === result && predicate(from, to, scenario));

  const coverage = {
    redeemTargetedAccepted: witness(1, 1, (_from, to) => to.event[1] === 0),
    redeemOpenAccepted: witness(2, 1),
    revokeAccepted: witness(3, 1),
    demoteIssuerAccepted: witness(4, 1, (_from, to) => to.event[1] === 1 && to.observation[2] === 1),
    removeIssuerAccepted: witness(4, 1, (_from, to) => to.event[1] === 0 && to.observation[2] === 0),
    recoverSettled: witness(5, 1, (_from, _to, scenario) => scenario === 0),
    recoverPendingPreservesRevoked: witness(5, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[1] === 1 && to.observation[1] === 0
      && (to.observation[7] === 1 || to.observation[8] === 1)),
    recoverPendingPreservesUses: witness(5, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[1] === 1 && to.observation[1] === 0
      && to.observation[3] === 0 && to.observation[4] === 0
      && (to.observation[5] > 0 || to.observation[6] > 0)),
    wrongTargetRejected: witness(1, 2, (_from, to) => to.event[1] === 1),
    cascadeRejectedAfterDemote: witness(2, 3, (from) =>
      from.observation[2] === 1 && from.observation[8] === 0),
    cascadeRejectedAfterRemove: witness(1, 3, (from, to) =>
      to.event[1] === 0 && from.observation[2] === 0 && from.observation[7] === 0),
    revokedTargetedRejected: witness(1, 3, (from, to) =>
      to.event[1] === 0 && from.observation[2] === 2 && from.observation[7] === 1),
    revokedOpenRejected: witness(2, 3, (from) =>
      from.observation[2] === 2 && from.observation[8] === 1),
    alreadyMemberRejected: witness(2, 4, (from, to) =>
      to.event[1] === 0 && from.observation[2] === 2 && from.observation[8] === 0
      && from.observation[3] === 1 && from.observation[6] < 2),
    targetedMaxUsesRejected: witness(1, 4, (from, to, scenario) =>
      scenario === 1 && to.event[1] === 0 && from.observation[1] === 0
      && from.observation[2] === 2 && from.observation[3] === 0
      && from.observation[5] === 1 && from.observation[7] === 0),
    openMaxUsesRejected: witness(2, 4, (from, _to, scenario) =>
      scenario === 1 && from.observation[1] === 0 && from.observation[2] === 2
      && from.observation[3] === 0 && from.observation[4] === 0
      && from.observation[6] === 2 && from.observation[8] === 0),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required signed-grants witness: ${name}`);
  }
  return coverage;
}
