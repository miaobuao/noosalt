import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 4;
export const actions = [
  'initial',
  'openView',
  'queryUserHeads',
  'queryUserOriginal',
  'forkCarol',
  'recoverCarol',
  'lockServer',
  'unlockServer',
  'faultStorageServer',
  'recoverStorageServer',
  'openDiscovery',
  'startRound',
  'advanceRound',
  'supplyOriginal',
  'tryAnchorReplacement',
  'tryOpenIntake',
  'externalBootstrapCarol',
  'closeSession',
];

const actionNames = [
  'OpenView',
  'QueryUserHeads',
  'QueryUserOriginal',
  'ForkCarol',
  'RecoverCarol',
  'LockServer',
  'UnlockServer',
  'FaultStorageServer',
  'RecoverStorageServer',
  'OpenDiscovery',
  'StartRound',
  'AdvanceRound',
  'SupplyOriginal',
  'TryAnchorReplacement',
  'TryOpenIntake',
  'ExternalBootstrapCarol',
  'CloseSession',
];

export function parseGraph(text) {
  return parseActionGraph(text, actionNames, 'domain-user-control');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, arg3]) => {
    assert(action >= 0 && action < actions.length, 'unknown domain-user-control action');
    assert(arg3 === 0, 'unknown extra payload');
    if (action === 0) assert(arg1 >= 0 && arg1 < scenarioCount && arg2 === 0);
    else if (action === 2) assert(arg1 >= 1 && arg1 <= 4 && arg2 === 0);
    else if (action === 3) assert(arg1 >= 1 && arg1 <= 4 && arg2 >= 1 && arg2 <= 5);
    else if (action === 10) assert((arg1 === 1 || arg1 === 2) && arg2 === 0);
    else if (action === 11) assert((arg1 === 2 || arg1 === 4) && arg2 === 0);
    else if (action === 13) assert(arg1 >= 1 && arg1 <= 4 && arg2 >= 0 && arg2 <= 3);
    else assert(arg1 === 0 && arg2 === 0);
  }, 'domain-user-control');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1],
    from: trace[index].observation,
    to: to.observation,
    event: to.event,
  })));
  const has = (scenario, action, arg1, arg2, result, predicate = () => true) => edges.some((edge) =>
    edge.scenario === scenario
    && edge.event[0] === action
    && edge.event[1] === arg1
    && edge.event[2] === arg2
    && edge.to[9] === result
    && predicate(edge.from, edge.to));

  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    forkAndMergedCarolServed:
      has(0, 2, 1, 0, 1, (_, to) => to[1] === 1)
      && has(0, 4, 0, 0, 1, (from, to) => from[0] === 1 && to[0] === 2 && to[1] === 2)
      && has(0, 2, 1, 0, 1, (_, to) => to[1] === 2)
      && has(0, 3, 1, 2, 1, (_, to) => to[10] === 1)
      && has(0, 5, 0, 0, 1, (_, to) => to[1] === 3 && to[0] === 2)
      && has(0, 3, 1, 4, 1, (_, to) => to[10] === 1),
    removedHistoricalAuthorServed:
      has(0, 2, 2, 0, 1)
      && has(0, 3, 2, 1, 1, (_, to) => to[10] === 1),
    unsyncedParticipantAndOtherSpaceUserReturnUnavailableZeroIo:
      has(0, 2, 3, 0, 2, (_, to) => to[10] === 0)
      && has(0, 3, 3, 1, 2, (_, to) => to[10] === 0)
      && has(0, 2, 4, 0, 2, (_, to) => to[10] === 0)
      && has(0, 3, 4, 1, 2, (_, to) => to[10] === 0)
      && has(0, 3, 1, 5, 2, (_, to) => to[10] === 0),
    barriersFailClosedInsteadOfUnavailable:
      has(0, 2, 4, 0, 0, (from, to) => (from[6] & 1) === 1 && to[10] === 0)
      && has(0, 3, 4, 1, 0, (from, to) => (from[6] & 2) === 2 && to[10] === 0),
    foreignBootstrapOnOnboardedStorePreservesSessionAndRejectsReplacement:
      has(1, 13, 2, 1, 2)
      && has(1, 13, 1, 2, 0)
      && has(1, 13, 1, 0, 1, (_, to) => to[3] === 3)
      && has(1, 12, 0, 0, 1, (from, to) => from[3] === 3 && to[5] === 1 && (to[6] & 4) === 4)
      && has(1, 13, 1, 3, 1)
      && has(1, 12, 0, 0, 1, (_, to) => to[3] === 4)
      && has(1, 14, 0, 0, 0)
      && has(1, 15, 0, 0, 1),
    peerParticipantCommitFinishesRoundThenRetiresNewSessionOpen:
      has(2, 12, 0, 0, 1, (_, to) => to[2] === 2)
      && has(2, 12, 0, 0, 1, (_, to) => to[3] === 4 && to[2] === 2)
      && has(2, 15, 0, 0, 0),
    disturbedDiscoveryAndRoundFailStale:
      has(3, 11, 2, 0, 0, (from) => from[8] === 3)
      && has(3, 12, 0, 0, 0, (from) => from[8] === 4),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required domain-user-control witness: ${name}`);
  }
  return coverage;
}
