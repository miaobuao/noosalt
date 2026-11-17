import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 4;
export const actions = ['initial', 'step', 'finish', 'cancel', 'drop', 'reap', 'revoke', 'recover'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Step', 'Finish', 'Cancel', 'Drop', 'Reap', 'Revoke', 'Recover'], 'body-check', 8);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, extra, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown body-check action');
    const kinds = [scenarioCount, 3, 4, 1, 1, 1, 1, 1];
    assert(kind >= 0 && kind < kinds[action], 'unknown body-check payload');
    assert(extra === 0 && reserved === 0, 'unknown body-check payload');
  }, 'body-check');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[3] === result && predicate(from, to, scenario));
  const coverage = {
    emptyBodyNeedsActualRoot: witness(2, 0, (from, to, scenario) => scenario === 0 && from.observation[1] === 0 && from.observation[7] === 0),
    emptyRootCompletes: witness(2, 1, (from, to, scenario) => scenario === 0 && to.observation[6] === 1),
    sharedChunkCompletes: witness(2, 1, (from, to, scenario) => scenario === 1 && to.observation[6] === 3),
    contentFinishBindsFactsAndBody: witness(2, 1, (from, to, scenario) => scenario === 1 && to.event[1] === 1 && to.observation[6] === 3),
    materialFinishBindsFactsAndKeys: witness(2, 1, (from, to, scenario) => scenario === 1 && to.event[1] === 2 && to.observation[6] === 3),
    closureFinishBindsControlsAndMaterial: witness(2, 1, (from, to, scenario) => scenario === 1 && to.event[1] === 3 && to.observation[6] === 3),
    privateAncestorPreventsMaterialExport: witness(2, 0, (from, to, scenario) => scenario === 3 && to.event[1] === 2 && from.observation[1] === 2 && from.observation[7] === 0),
    privateAncestorPreventsClosureExport: witness(2, 0, (from, to, scenario) => scenario === 3 && to.event[1] === 3 && from.observation[1] === 2 && from.observation[7] === 0),
    privateAncestorDoesNotBlockBody: witness(2, 1, (from, to, scenario) => scenario === 3 && to.event[1] === 0),
    privateAncestorPreventsContentExport: witness(2, 0, (from, to, scenario) => scenario === 3 && to.event[1] === 1 && from.observation[1] === 2 && from.observation[7] === 0),
    deniedContentExportReleasesLease: witness(2, 0, (from, to, scenario) => scenario === 3 && to.event[1] === 1 && from.observation[2] === 0 && to.observation[2] === 3),
    wrongPrivateKeyNeverCompletes: witness(2, 0, (from, to, scenario) => scenario === 2 && from.observation[1] === 2 && from.observation[7] === 0),
    unavailableReadDoesNotAdvance: witness(1, 0, (from, to) => to.event[1] === 1 && to.observation[5] === 1 && from.observation[1] === to.observation[1]),
    corruptedReadDoesNotAdvance: witness(1, 0, (from, to) => to.event[1] === 2 && to.observation[5] === 1 && from.observation[1] === to.observation[1]),
    validRetryAfterFailure: witness(1, 1, (from, to) => from.event[0] === 1 && from.observation[3] === 0 && to.observation[1] > from.observation[1]),
    completedStepHasNoIo: witness(1, 1, (from, to) => to.observation[4] === -1 && to.observation[5] === 0),
    revokeBeforeReadHasNoIo: witness(1, 0, (from, to) => from.observation[7] === 1 && to.observation[5] === 0),
    revokeAfterTraversalPreventsEvidence: witness(2, 0, (from, to, scenario) => scenario === 1 && from.observation[1] === 2 && from.observation[7] === 1),
    recoveryInvalidatesOriginalCheck: witness(1, 0, (from, to) => from.observation[7] === 2 && to.observation[5] === 0),
    recoveryAfterTraversalPreventsEvidence: witness(2, 0, (from, to, scenario) => scenario === 1 && from.observation[1] === 2 && from.observation[7] === 2),
    rejectedFinishReleasesLease: witness(2, 0, (from, to) => from.observation[2] === 0 && to.observation[2] !== 0),
    cancelReleasesLease: witness(3, 1, (from, to) => from.observation[2] === 0 && to.observation[2] !== 0),
    dropDefersCleanup: witness(4, 1, (from, to) => to.observation[0] === 0 && to.observation[2] === 0),
    reapReleasesDroppedLease: witness(5, 1, (from, to) => from.observation[0] === 0 && from.observation[2] === 0 && to.observation[2] !== 0),
    staleCancelCannotReachNewOwner: witness(3, 0, (from, to) => from.observation[7] === 2 && to.observation[2] !== 0),
    pastEvidenceSurvivesRecoveryWithoutAuthority: witness(7, 1, (from, to) => from.observation[6] !== 0 && to.observation[6] === from.observation[6] && to.observation[0] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required body-check witness: ${name}`);
  return coverage;
}
