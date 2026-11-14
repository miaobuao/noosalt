import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from './trace-graph.mjs';

export { encodeTraces } from './trace-graph.mjs';
export const scenarioCount = 7;

export function parseGraph(text) {
  return parseActionGraph(text, ['Observe', 'Prove', 'Authenticate', 'Retain', 'Plan', 'Finish',
    'ValidateResource', 'CheckResourceEvidence'], 'seal');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    assert(event[0] >= 0 && event[0] <= 8, 'unknown seal action');
    assert.deepEqual(event.slice(2), [0, 0], 'unknown seal action payload');
  }, 'seal');
}

export function checkCoverage(traces) {
  const needed = [7, 7, 1, 7, 13, 7, 5];
  const deliveries = [[0, 1, 2], [0, 1, 2], [0], [0, 1, 2], [0, 2, 3], [1, 2], [2]];
  const transitions = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  function witness(predicate) { return transitions.some(predicate); }
  const exactFinishRejected = (scenario) => witness(({ scenario: s, from, to }) =>
    s === scenario && to.event.join(',') === '6,0,0,0' &&
    to.observation[8] === 0 && from.observation[2] === needed[scenario]);
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    allActionsPerScenario: deliveries.every((facts, scenario) =>
      [[1, [0]], [2, [0, 1]], [3, [0, 1, 2]], [4, facts], [5, [0, 1, 2]], [6, [0, 1, 2]],
        [7, [0, 1]], [8, [0, 1]]]
        .every(([action, args]) => args.every((arg) => witness(({ scenario: s, to }) =>
          s === scenario && to.event[0] === action && to.event[1] === arg)))),
    proofWithoutMetadata: witness(({ from, to }) => to.event[0] === 2 &&
      from.observation[2] === 0 && to.observation[3] === 0),
    authenticatedWithoutMetadata: witness(({ from, to }) => to.event.join(',') === '3,0,0,0' &&
      to.observation[1] === 1 && from.observation[2] === 0 && to.observation[3] === 0),
    missingMetadata: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 0 && to.event[0] === 6 && to.event[1] === 0 && to.observation[8] === 0),
    oneResourceCannotFinishDomain: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 3 && to.event.join(',') === '6,0,0,0' && to.observation[8] === 0),
    resourceSubstitution: exactFinishRejected(1),
    duplicatePartition: exactFinishRejected(2),
    causalGap: exactFinishRejected(3),
    conflictingGenesis: exactFinishRejected(4),
    publicMatchStillInvalid: witness(({ scenario, from, to }) => [3, 4].includes(scenario) &&
      from.observation[1] === 1 && from.observation[2] === needed[scenario] &&
      to.event.join(',') === '6,0,0,0' && to.observation[8] === 0),
    duplicateOriginalsRejected: witness(({ to }) => to.event.join(',') === '3,2,0,0' && to.observation[8] === 0),
    planDoesNotComplete: witness(({ from, to }) => from.observation[3] === 0 &&
      to.event.join(',') === '5,0,0,0' && to.observation[8] === 1 && to.observation[3] === 0),
    directCandidateCompletion: witness(({ from, to }) => from.observation[1] === 0 &&
      from.observation[3] === 0 && to.event.join(',') === '6,0,0,0' && to.observation[3] === 1),
    fullNonemptyCompletion: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[3] === 0 && to.event.join(',') === '6,0,0,0' && to.observation[4] === 7),
    incrementalBasis: witness(({ scenario, from, to }) => scenario === 5 &&
      from.observation[4] === 1 && to.event.join(',') === '6,0,0,0' && to.observation[4] === 7),
    rejectedNonemptySubset: witness(({ from, to }) => from.observation[3] === 0 &&
      to.event.join(',') === '6,1,0,0' && to.observation[8] === 0),
    rejectedWrongDomain: witness(({ from, to }) => from.observation[3] === 0 &&
      to.event.join(',') === '6,2,0,0' && to.observation[8] === 0),
    successfulRetry: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '6,0,0,0' && to.observation[8] === 1 &&
      to.observation[4] === from.observation[4] && to.observation[7] === from.observation[7]),
    completedWrongCandidateIsNoop: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '6,2,0,0' && to.observation[8] === 1 &&
      to.observation[4] === from.observation[4] && to.observation[7] === from.observation[7]),
    completedEvidenceIsEmpty: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '3,1,0,0' && to.observation[8] === 1),
    resourceEvidenceBeforeMetadata: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 0 && to.event.join(',') === '8,0,0,0' && to.observation[8] === 1),
    resourceEvidenceRejectsMispartition: witness(({ scenario, from, to }) => scenario === 1 &&
      from.observation[2] === 0 && to.event.join(',') === '8,0,0,0' && to.observation[8] === 0),
    resourceEvidenceDoesNotValidateMetadata: witness(({ scenario, from, to }) => scenario === 3 &&
      from.observation[2] === 7 && to.event.join(',') === '8,0,0,0' && to.observation[8] === 1 &&
      to.observation[9] === 0),
    localMetadataMissing: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 0 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localSuccessWithOtherMetadataMissing: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 3 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 &&
      to.observation[3] === 0 && to.observation[4] === 0 && to.observation[6] === 0 &&
      to.observation[9] === 0),
    localResourceSubstitution: witness(({ scenario, from, to }) => scenario === 1 &&
      from.observation[2] === 7 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localSuccessWithOtherLeafInvalid: witness(({ scenario, from, to }) => scenario === 2 &&
      from.observation[2] === 1 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 &&
      to.observation[9] === 0),
    localDuplicateMispartitionRejected: witness(({ scenario, from, to }) => scenario === 2 &&
      from.observation[2] === 1 && to.event.join(',') === '7,1,0,0' && to.observation[8] === 0),
    localCausalGap: witness(({ scenario, from, to }) => scenario === 3 &&
      from.observation[2] === 7 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localGenesisConflict: witness(({ scenario, from, to }) => scenario === 4 &&
      from.observation[2] === 13 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    localConfirmedParentMayBeOmitted: witness(({ scenario, from, to }) => scenario === 5 &&
      from.observation[2] === 3 && to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 &&
      to.observation[4] === 1 && to.observation[9] === 0),
    absencePreservesConfirmedBasis: witness(({ scenario, from, to }) => scenario === 6 &&
      from.observation[2] === 1 && from.observation[4] === 1 &&
      to.event.join(',') === '7,0,0,0' && to.observation[8] === 1 && to.observation[4] === 1 &&
      to.observation[3] === 0 && to.observation[6] === 0),
    fullPlanAfterLocalValidation: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[3] === 0 && from.observation[2] === 7 &&
      to.event.join(',') === '7,1,0,0' && to.observation[8] === 1 && to.observation[9] === 1),
    completedLocalValidationRejected: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '7,0,0,0' && to.observation[8] === 0),
    completedResourceEvidenceRejected: witness(({ from, to }) => from.observation[3] === 1 &&
      to.event.join(',') === '8,0,0,0' && to.observation[8] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required seal witness: ${name}`);
  }
  return coverage;
}
