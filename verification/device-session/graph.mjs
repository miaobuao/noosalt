import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 10;
export const actions = ['initial', 'begin', 'sign', 'finish', 'check', 'disturb', 'unlock', 'close-session'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Begin', 'Sign', 'Finish', 'Check', 'Disturb', 'Unlock', 'CloseSession'], 'device-session');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    const [action, argument, ...payload] = event;
    assert(action >= 0 && action < actions.length, 'unknown device-session action');
    assert.deepEqual(payload, [0, 0], 'unknown device-session payload');
    const count = [scenarioCount, 2, 5, 6, 2, 1, 1, 1][action];
    assert(argument >= 0 && argument < count, 'unknown device-session argument');
  }, 'device-session');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index].observation, event: to.event, to: to.observation,
  })));
  const outcome = (scenario, action, kind, success, predicate = () => true) =>
    edges.some((edge) => edge.scenario === scenario && edge.event[0] === action &&
      edge.event[1] === kind && edge.to[8] === success && predicate(edge.from, edge.to));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    bothRolesAuthenticate: [0, 1].every((s) => outcome(s, 3, 0, 1)),
    bothRolesCheckLiveSession: [0, 1].every((s) => outcome(s, 4, 0, 1)),
    closedSessionsAreNotLive: outcome(0, 4, 0, 0, (from) => from[3] === 1 && from[10] === 0),
    freshAuthenticationCanReplaceClosedSession: outcome(0, 3, 0, 1, (from) => from[3] === 1 && from[10] === 0),
    entropyFailureDoesNotIssueChallenge: outcome(0, 1, 1, 0, (from, to) => from[1] === to[1]),
    everyMalformedHelloRejected: [1, 2, 3, 4].every((kind) => outcome(2, 2, kind, 0, (from) => from[2] === 0)),
    everyMalformedProofRejected: [1, 2, 3, 4, 5].every((kind) => outcome(2, 3, kind, 0, (from) => from[2] === 0)),
    failedSigningConsumesChallenge: outcome(2, 2, 4, 0, (_, to) => to[0] === 0),
    failedCompletionConsumesPending: outcome(2, 3, 1, 0, (_, to) => to[0] === 0),
    failedCompletionPreservesEstablishedSession: outcome(2, 3, 1, 0, (from, to) => from[4] === 1 && to[4] === 1 && from[6] === to[6]),
    reconnectCannotUseSession: outcome(0, 4, 1, 0, (from) => from[4] === 1),
    disturbancesAtAllStages: [2, 3, 4, 5, 6, 7, 8, 9].every((s) =>
      [0, 1, 2].every((stage) => outcome(s, 5, 0, 1, (from) => from[0] === stage))),
    relevantChangesInvalidateSession: [2, 3, 5, 6, 7, 8, 9].every((s) =>
      outcome(s, 4, 0, 0, (from) => from[2] === 1 && from[10] === 1 && from[3] === 1 && from[6] === 0)),
    relevantChangesInvalidateEveryPendingStage: [2, 3, 5, 6, 7, 8, 9].every((s) =>
      [2, 3].every((action) => outcome(s, action, 0, 0, (from) => from[2] === 1 && from[5] === 0))),
    unrelatedIdentityDoesNotInvalidate: outcome(4, 4, 0, 1, (from) => from[2] === 1 && from[6] === 0),
    reauthenticateAfterIdentityUpdateOrKernelReplacement: [2, 3, 8].every((s) =>
      outcome(s, 3, 0, 1, (from) => from[2] === 1 && from[5] === 1)),
    retiredPeersCannotStart: [5, 6].every((s) => outcome(s, 1, 0, 0, (from) => from[2] === 1)),
    closedConnectionCannotRestart: outcome(9, 1, 0, 0, (from) => from[2] === 1),
    unlockDoesNotReviveOldSession: outcome(7, 4, 0, 0, (from) => from[2] === 2 && from[10] === 1 && from[3] === 1 && from[6] === 0),
    unlockedFreshHandshakeWorks: outcome(7, 3, 0, 1, (from) => from[2] === 2 && from[5] === 2),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required device-session witness: ${name}`);
  return coverage;
}
