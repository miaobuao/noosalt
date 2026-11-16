import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 3;
export const actions = [
  'initial',
  'openView',
  'queryHead',
  'queryOriginal',
  'proposeRotate',
  'finishSeal',
  'removePeer',
  'forkDomain',
  'recoverDomain',
  'suspendMgmt',
  'updateOtherMember',
  'closeSession',
  'lock',
  'unlock',
  'reauthenticate',
  'faultStorage',
  'recoverStorage',
];

const actionNames = [
  'OpenView',
  'QueryHead',
  'QueryOriginal',
  'ProposeRotate',
  'FinishSeal',
  'RemovePeer',
  'ForkDomain',
  'RecoverDomain',
  'SuspendMgmt',
  'UpdateOtherMember',
  'CloseSession',
  'Lock',
  'Unlock',
  'Reauthenticate',
  'FaultStorage',
  'RecoverStorage',
];

export function parseGraph(text) {
  return parseActionGraph(text, actionNames, 'domain-control');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, node, extra]) => {
    assert(action >= 0 && action < actions.length, 'unknown domain-control action');
    const maxKind = action === 0 ? scenarioCount : action === 3 ? 8 : 1;
    const minKind = action === 3 ? 1 : 0;
    assert(kind >= minKind && kind < maxKind, 'unknown domain-control argument');
    assert(node === 0 && extra === 0, 'unknown domain-control payload');
  }, 'domain-control');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1],
    from: trace[index].observation,
    to: to.observation,
    event: to.event,
  })));
  const has = (scenario, action, kind, result, predicate = () => true) => edges.some((edge) =>
    edge.scenario === scenario
    && edge.event[0] === action
    && edge.event[1] === kind
    && edge.to[9] === result
    && predicate(edge.from, edge.to));

  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    openViewSucceedsForAdmittedSettledPeer: has(0, 1, 0, 1, (from, to) => from[8] === 0 && to[8] === 1),
    pendingPeerDeniedUntilSealedThenAdmitted:
      has(1, 1, 0, 0, (from) => from[3] === 0 && from[0] === 1)
      && has(1, 5, 0, 1, (_, to) => to[0] === 0 && to[3] === 1)
      && has(1, 1, 0, 1, (from, to) => from[3] === 1 && to[8] === 1)
      && has(1, 2, 0, 1, (_, to) => to[1] === 2),
    localNonMemberDenied: has(2, 1, 0, 0, (from, to) => from[2] === 0 && to[8] === 0),
    waitingSealDisclosesHeadAndOriginalToAdmittedPeer:
      has(0, 4, 0, 1, (_, to) => to[0] === 1 && to[1] === 3)
      && has(0, 1, 0, 1, (from, to) => from[0] === 1 && to[8] === 1)
      && has(0, 2, 0, 1, (from, to) => from[0] === 1 && to[1] === 3 && to[10] === 0)
      && has(0, 3, 3, 1, (from, to) => from[0] === 1 && to[10] === 1),
    unsealedRemovalImmediatelyRevokesOpenViewAndBlocksReopen:
      has(0, 6, 0, 1, (from, to) => from[8] === 1 && to[0] === 1 && to[3] === 0 && to[8] === 2)
      && has(0, 1, 0, 0, (from) => from[3] === 0 && from[0] === 1)
      && has(0, 2, 0, 0, (from, to) => from[8] === 2 && from[3] === 0 && to[10] === 0),
    forkBlocksUntilDomainRecoveryThenDisclosesRecovery:
      has(0, 7, 0, 1, (from, to) => from[8] === 1 && to[0] === 2 && to[8] === 2)
      && has(0, 8, 0, 1, (_, to) => to[0] === 0 && to[1] === 5)
      && has(0, 3, 5, 1, (_, to) => to[10] === 1),
    managementSuspensionInvalidatesViewAndBlocksOpen:
      has(0, 9, 0, 1, (from, to) => from[8] === 1 && to[4] === 1 && to[8] === 2)
      && has(0, 1, 0, 0, (from) => from[4] === 1),
    otherMemberIdentityInvalidatesViewWithoutKillingSession:
      has(0, 10, 0, 1, (from, to) => from[8] === 1 && to[7] === 1 && to[8] === 2)
      && has(0, 1, 0, 1, (from, to) => from[8] === 2 && from[7] === 1 && to[8] === 1),
    unavailableZeroIoDistinctFromErrors:
      [6, 7].every((k) => has(0, 3, k, 2, (_, to) => to[10] === 0))
      && has(0, 3, 6, 0, (from, to) => from[8] === 2 && to[10] === 0)
      && has(0, 3, 1, 0, (from, to) => from[8] === 2 && to[10] === 0),
    lockUnlockAndReauthKeepOldViewStale:
      has(0, 12, 0, 1, (from, to) => from[8] === 1 && to[5] === 1 && to[7] === 0 && to[8] === 2)
      && has(0, 13, 0, 1, (from, to) => from[5] === 1 && to[5] === 0 && to[7] === 0 && to[8] === 2)
      && has(0, 14, 0, 1, (from, to) => from[8] === 2 && to[7] === 1 && to[8] === 2),
    storageUncertaintyAndRecoveryInvalidateAndRecoverCleanly:
      has(0, 15, 0, 1, (from, to) => from[8] === 1 && to[6] === 1 && to[8] === 2)
      && has(0, 3, 1, 0, (from, to) => from[6] === 1 && to[10] === 0)
      && has(0, 16, 0, 1, (from, to) => from[6] === 1 && to[6] === 0 && to[7] === 0 && to[8] === 2),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required domain-control witness: ${name}`);
  }
  return coverage;
}
