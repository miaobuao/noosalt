import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from './trace-graph.mjs';

export { encodeTraces } from './trace-graph.mjs';
export const scenarioCount = 9;
export const actions = ['initial', 'observe', 'retain', 'validate-chain', 'finish-first', 'recover'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Observe', 'Retain', 'Validate', 'FinishFirst', 'Recover'], 'resource-chain');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    const [action, argument, ...payload] = event;
    assert(action >= 0 && action < actions.length, 'unknown resource-chain action');
    assert.deepEqual(payload, [0, 0], 'unknown resource-chain action payload');
    const count = action === 0 ? scenarioCount : action === 2 ? 4 : action === 3 ? 9 : 1;
    assert(argument >= 0 && argument < count, 'unknown resource-chain argument');
  }, 'resource-chain');
}

export function checkCoverage(traces) {
  const deliveries = [[0, 1, 2], [0, 2], [0, 1, 2], [0, 2, 3], [0, 2, 3],
    [0, 1, 2], [1, 2], [2], [0, 1, 2]];
  const transitions = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  const witness = (predicate) => transitions.some(predicate);
  const validation = (kind, success, scenario, retained) => witness(({ scenario: s, from, to }) =>
    (scenario === undefined || s === scenario) &&
    (retained === undefined || from.observation[1] === retained) &&
    to.event[0] === 3 && to.event[1] === kind && to.observation[7] === Number(success));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    allActionsPerScenario: deliveries.every((facts, scenario) =>
      [[1, [0]], [2, facts], [3, [0, 1, 2, 3, 4, 6, 7, 8, ...(scenario === 8 ? [5] : [])]],
        [4, [0]], ...(scenario === 7 ? [] : [[5, [0]]])]
        .every(([action, arguments_]) => arguments_.every((argument) => witness(({ scenario: s, to }) =>
          s === scenario && to.event[0] === action && to.event[1] === argument)))),
    missingMetadata: validation(0, false, 0, 0),
    causalPrefixWithOtherResourceMissing: validation(0, true, 0, 3),
    absenceCannotBlessOldFact: validation(0, false, 1, 5),
    repeatedOldPrefixAllowed: validation(0, true, 2, 3),
    unvalidatedOldChildRejected: validation(0, false, 3, 13),
    crossStepGenesisConflictRejected: validation(0, false, 4, 13),
    omittedCausalBasisRejected: validation(0, false, 5, 7),
    confirmedBasisSurvivesAbsence: validation(0, true, 6, 3),
    readyRecoveryIsNewAnchor: validation(0, true, 7, 0),
    skippedAbsenceRejected: validation(1, false, 7, 0),
    emptyPathRejected: validation(4, false, 0, 3),
    reorderedPathRejected: validation(2, false, 0, 3),
    repeatedBoundaryRejected: validation(3, false, 0, 3),
    primaryPathAllowedDuringFork: validation(0, true, 8, 3),
    forkSpliceRejected: validation(5, false, 8, 3),
    wrongResourceRejectedBeforeMetadata: validation(6, false, 0, 0),
    alteredProofRejectedBeforeMetadata: validation(7, false, 0, 0),
    firstOnlyCanValidate: validation(8, true, 0, 1),
    previousCallIsNotLedger: witness(({ scenario, from, to }) => scenario === 0 &&
      from.event[0] === 3 && from.event[1] === 8 && from.observation[7] === 1 &&
      to.event[0] === 3 && to.event[1] === 1 && to.observation[7] === 0 &&
      to.observation[2] === 0),
    fullSuccessDoesNotCompleteOrAdmit: witness(({ scenario, from, to }) => scenario === 0 &&
      to.event[0] === 3 && to.event[1] === 0 && to.observation[7] === 1 &&
      to.observation[2] === 0 && to.observation[4] === 0 && to.observation[5] === 0 &&
      to.observation[6] === from.observation[6] && to.observation[9] === 1 && to.observation[10] === 1),
    successfulValidationRetry: witness(({ scenario, from, to }) => scenario === 0 &&
      from.event[0] === 3 && from.event[1] === 0 && from.observation[7] === 1 &&
      to.event[0] === 3 && to.event[1] === 0 && to.observation[7] === 1),
    fullCompletionStillNeedsOtherResource: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[1] === 3 && to.event[0] === 4 && to.observation[7] === 0),
    fullCompletionStillAvailable: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[1] === 7 && to.event[0] === 4 && to.observation[7] === 1 &&
      to.observation[2] === 1 && to.observation[4] === 5),
    completedIntermediateCannotBeTraversed: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 1 && to.event[0] === 3 && to.event[1] === 0 && to.observation[7] === 0),
    completedFirstBecomesNewAnchor: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[2] === 1 && to.event[0] === 3 && to.event[1] === 1 && to.observation[7] === 1 &&
      to.observation[10] === 1),
    recoveryClosesValidatedOldPath: witness(({ scenario, from, to }) => scenario === 0 &&
      from.observation[3] === 1 && from.observation[1] === 3 &&
      to.event[0] === 3 && to.event[1] === 0 && to.observation[7] === 0 &&
      to.observation[9] === 0 && to.observation[10] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required resource-chain witness: ${name}`);
  }
  return coverage;
}
