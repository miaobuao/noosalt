import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 4;
export const actions = [
  'initial',
  'advance',
  'supply',
  'startRound',
  'syncParticipant',
  'retireHost',
  'recover',
  'restart',
  'reopenRound',
  'closeSession',
  'lock',
  'unlock',
  'externalMutate',
];

const actionNames = [
  'Advance',
  'Supply',
  'StartRound',
  'SyncParticipant',
  'RetireHost',
  'Recover',
  'Restart',
  'ReopenRound',
  'CloseSession',
  'Lock',
  'Unlock',
  'ExternalMutate',
];

export function parseGraph(text) {
  return parseActionGraph(text, actionNames, 'domain-control-round');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, arg3]) => {
    assert(action >= 0 && action < actions.length, 'unknown domain-control-round action');
    assert(arg3 === 0, 'unknown extra payload');
    if (action === 0) assert(arg1 >= 0 && arg1 < scenarioCount && arg2 === 0);
    else if (action === 1) assert(arg1 >= 0 && arg1 <= 2 && arg2 === 0);
    else if (action === 2) assert(arg1 >= 0 && arg1 <= 2 && arg2 >= 0 && arg2 <= 4);
    else if (action === 3) assert(arg1 >= 0 && arg1 <= 5 && arg2 === 0);
    else if (action === 4) assert((arg1 === 0 || arg1 === 1) && arg2 === 0);
    else assert(arg1 === 0 && arg2 === 0);
  }, 'domain-control-round');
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
    && edge.to[8] === result
    && predicate(edge.from, edge.to));

  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    bootstrapWithThirdPartyPausePreservesSession:
      has(0, 3, 0, 0, 12)
      && has(0, 1, 0, 0, 6, (_, to) => to[3] === 0 && to[0] === 0)
      && has(0, 4, 0, 0, 12, (_, to) => (to[6] & 1) === 1 && (to[5] & 4) === 4)
      && has(0, 1, 0, 0, 3, (_, to) => to[0] === 1 && (to[5] & 4) === 4)
      && has(0, 1, 0, 0, 4, (_, to) => to[0] === 15 && (to[7] & 8) === 8 && (to[5] & 4) === 4),
    duplicateStagedAndRetainedReplies:
      has(0, 2, 0, 3, 2, (from) => from[2] === -1)
      && has(0, 2, 0, 0, 3, (from) => from[2] === -1 && (from[0] & 1) === 1),
    diamondRecoverySettlesEmptySelectedOnly:
      has(1, 3, 0, 0, 12)
      && has(1, 1, 0, 0, 7, (_, to) => (to[1] & 2) === 2 && (to[1] & 4) === 0 && (to[1] & 8) === 0)
      && has(1, 1, 0, 0, 4, (_, to) => to[0] === 31 && to[1] === 19),
    nonEmptyPendingSelectedFailsWaitingSeal:
      has(1, 3, 1, 0, 12)
      && has(1, 1, 0, 0, 0, (from, to) => from[9] === 1 && to[0] === 1 && to[1] === 1),
    phaseTwoFaultsRecoverVsColdRestart:
      has(2, 1, 1, 0, 11, (_, to) => to[0] === 1 && (to[5] & 2) === 2)
      && has(2, 1, 2, 0, 11, (_, to) => to[0] === 3 && (to[5] & 2) === 2)
      && has(2, 6, 0, 0, 12, (_, to) => to[0] === 3 && (to[5] & 8) === 0)
      && has(2, 7, 0, 0, 12, (from, to) => from[0] === 1 && to[0] === 1 && (to[5] & 8) === 0)
      && has(2, 8, 0, 0, 12)
      && has(2, 1, 0, 0, 4, (_, to) => to[0] === 7),
    anchorAndNonParticipantAndForgedProvenanceRejections:
      has(3, 3, 5, 0, 8, (_, to) => to[0] === 1)
      && has(3, 2, 0, 3, 0, (from, to) => from[9] === 0 && to[0] === 1)
      && has(3, 1, 0, 0, 0, (from, to) => from[9] === 1 && to[0] === 1)
      && has(3, 1, 0, 0, 0, (from, to) => from[9] === 2 && from[3] === -1 && to[0] === 1),
    hostRetirementSuspendsObserveOnRepreview:
      has(3, 3, 3, 0, 12)
      && has(3, 1, 0, 0, 6, (_, to) => to[3] === 1)
      && has(3, 5, 0, 0, 12, (_, to) => (to[6] & 8) === 8)
      && has(3, 4, 1, 0, 12, (_, to) => (to[6] & 2) === 2)
      && has(3, 1, 0, 0, 0, (from, to) => from[9] === 3 && (from[6] & 8) === 8 && to[0] === 1),
    wireAndLifecycleBarriersFailClosed:
      has(3, 2, 1, 1, 5)
      && has(3, 2, 2, 1, 0)
      && has(3, 9, 0, 0, 12)
      && has(3, 10, 0, 0, 12)
      && has(3, 11, 0, 0, 12, (_, to) => (to[5] & 8) === 0 && (to[7] & 2) === 0)
      && has(3, 12, 0, 0, 12, (_, to) => (to[7] & 4) === 4 && (to[5] & 8) === 0),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required domain-control-round witness: ${name}`);
  }
  return coverage;
}
