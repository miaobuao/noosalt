import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 8;
export const actions = ['initial', 'advance', 'supply', 'close', 'cold-probe', 'recover',
  'cold-restart', 'fresh-round', 'old-round', 'retain-elsewhere'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Advance', 'Supply', 'Close', 'ColdProbe', 'Recover',
    'ColdRestart', 'FreshRound', 'OldRound', 'RetainElsewhere'], 'replica-metadata');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    const [action, kind, fact, extra] = event;
    assert(action >= 0 && action < actions.length, 'unknown replica-metadata action');
    const count = action === 0 ? scenarioCount : action === 2 ? 3 : [1, 8].includes(action) ? 2 : 1;
    assert(kind >= 0 && kind < count, 'unknown replica-metadata argument');
    assert(extra === 0 && (action === 2 ? fact >= 0 && fact < 3 : fact === 0),
      'unknown replica-metadata payload');
  }, 'replica-metadata');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  const outcome = (scenario, action, kind, result, predicate = () => true) =>
    edges.some((edge) => edge.scenario === scenario && edge.to.event[0] === action &&
      edge.to.event[1] === kind && edge.to.observation[8] === result && predicate(edge.from, edge.to));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    headOnlySeedRequestsHead: outcome(0, 1, 0, 1, (from, to) => from.initial && to.observation[9] === 2),
    bufferingIsNotDurable: outcome(0, 2, 0, 3, (from, to) =>
      to.event[2] === 2 && to.observation[0] === 0 && to.observation[1] === 0 &&
      from.observation[10] === to.observation[10]),
    nestedDependenciesAreFetched: [0, 1].every((fact) => outcome(0, 1, 0, 1,
      (_, to) => to.observation[9] === fact)),
    bufferedOriginalsAreRetried: [1, 2].every((fact) => outcome(0, 1, 0, 2,
      (_, to) => to.observation[9] === fact)),
    noResponseRepeatsSameRequest: outcome(0, 1, 0, 1, (from, to) =>
      from.event[0] === 1 && from.observation[8] === 1 &&
      from.observation[9] === to.observation[9] && from.observation[10] === to.observation[10]),
    bufferedDuplicateDoesNotCommit: outcome(0, 2, 0, 3, (from, to) =>
      from.event[0] === 2 && from.event[2] === to.event[2] && from.observation[8] === 3 &&
      from.observation[10] === to.observation[10]),
    retainedDuplicateDoesNotCommit: outcome(0, 2, 0, 2, (from, to) =>
      from.event[0] === 2 && from.event[2] === to.event[2] && from.observation[8] === 2 &&
      from.observation[10] === to.observation[10]),
    unsolicitedResponsesAreRejected: [0, 1, 2].every((fact) => outcome(0, 2, 0, 0,
      (from, to) => from.initial && to.event[2] === fact)),
    wrongOriginalIsRejectedForRequestedAndRetainedIds: [1, 2].every((previous) =>
      outcome(0, 2, 1, 0, (from) => from.observation[8] === previous &&
        from.event[0] === (previous === 1 ? 1 : 2))),
    completionNeedsAllThreeMetadataFacts: outcome(0, 1, 0, 4,
      (_, to) => to.observation[0] === 7 && to.observation[10] === 3),
    closedBufferedAndCompletedRoundsAreRejected: [3, 4].every((previous) =>
      outcome(1, 3, 0, 5, (from) => from.observation[8] === previous)) &&
      outcome(1, 1, 0, 7, (from) => from.observation[3] === 0),
    failuresCoverSupplyAndBufferedRetry: [2, 3].every((scenario) =>
      outcome(scenario, 1, 1, scenario + 6) && outcome(scenario, 2, 2, scenario + 6)),
    uncertainSessionCannotServe: [2, 3].every((scenario) =>
      [1, 2].every((action) => outcome(scenario, action, 0, 6, (from) => from.observation[2] === 1))),
    coldProbeDistinguishesCommitSides: [2, 3].every((scenario) => outcome(scenario, 4, 0, 5,
      (from, to) => from.observation[2] === 1 && to.observation[9] === (scenario === 2 ? 0 : 1))),
    recoveryReconcilesAndInvalidates: [2, 3].every((scenario) => outcome(scenario, 5, 0, 5,
      (_, to) => to.observation[0] === 1 && to.observation[3] === 0)),
    coldRestartCanDiscardBufferedCiphertext: outcome(4, 6, 0, 5,
      (from, to) => from.event[0] === 2 && from.observation[8] === 3 && to.observation[0] === 0),
    freshRoundNeverRevivesOldOne: [1, 2, 3, 4].every((scenario) =>
      [0, 1].every((kind) => outcome(scenario, 8, kind, 7))),
    freshRoundsFinishAfterEveryInterruption: [1, 2, 3, 4].every((scenario) =>
      outcome(scenario, 1, 0, 4, (_, to) => to.observation[5] === 1 && to.observation[0] === 7)),
    retainedAncestorIsNeverFetchedAgain: outcome(5, 1, 0, 4,
      (_, to) => to.observation[0] === 7 && to.observation[10] === 2) &&
      !edges.some(({ scenario, to }) => scenario === 5 && to.event[0] === 1 &&
        to.observation[8] === 1 && to.observation[9] === 0),
    concurrentArrivalNeedsNoRedundantResponse: outcome(6, 1, 0, 2, (from, to) =>
      from.event[0] === 9 && to.observation[9] === 0 && from.observation[10] === to.observation[10]),
    queuedArrivalYieldsBeforeCompletion: outcome(7, 1, 0, 2, (from, to) =>
      from.event[0] === 9 && to.observation[9] === 2 &&
      from.observation[10] === to.observation[10]),
    yieldedSeedCompletesWithoutAnotherCommit: outcome(7, 1, 0, 4, (from, to) =>
      from.event[0] === 1 && from.observation[8] === 2 && from.observation[9] === 2 &&
      from.observation[10] === to.observation[10]),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required replica-metadata witness: ${name}`);
  }
  return coverage;
}
