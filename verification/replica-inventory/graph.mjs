import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 8;
export const actions = ['initial', 'advance', 'supply', 'read', 'close', 'invalidate', 'arrive'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Advance', 'Supply', 'Read', 'Close', 'Invalidate', 'Arrive'], 'replica-inventory');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    const [action, kind, node, extra] = event;
    assert(action >= 0 && action < actions.length, 'unknown replica-inventory action');
    const count = action === 0 ? scenarioCount : action === 2 ? 3 : 1;
    assert(kind >= 0 && kind < count, 'unknown replica-inventory argument');
    assert(extra === 0 && (action === 2 ? node >= 0 && node < 7 : node === 0),
      'unknown replica-inventory payload');
  }, 'replica-inventory');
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
    sparseComparisonCompletes: outcome(0, 1, 0, 4, (_, to) => to.observation[4] === 14),
    equalityAndEmptySetsNeedNoProbe: [1, 3].every((scenario) => outcome(scenario, 1, 0, 4, (from) => from.initial)),
    localSupersetProducesNoFalseHint: outcome(2, 1, 0, 4, (_, to) => to.observation[4] === 0) && outcome(2, 2, 0, 2),
    emptyReceiverFindsEveryId: outcome(4, 1, 0, 4, (_, to) => to.observation[4] === 15),
    waitingRepeatsTheSameRequest: outcome(0, 1, 0, 1, (from, to) => from.event[0] === 1 &&
      from.observation[8] === 1 && from.observation[9] === to.observation[9]),
    allRemoteMissingLeavesAreExpanded: [4, 5, 6].every((node) => outcome(0, 2, 0, 2, (_, to) => to.event[2] === node)),
    latestResponseIsIdempotent: outcome(0, 2, 0, 3, (from, to) => from.event[0] === 2 && from.event[2] === to.event[2]),
    olderResponseIsRejected: outcome(0, 2, 0, 0, (from, to) => from.observation[3] === 1 && to.event[2] === 0),
    unsolicitedResponsesFailBeforeAnyRequest: outcome(0, 2, 0, 0, (from) => from.initial),
    badRootAndWrongPrefixFailWhileWaiting: [1, 2].every((kind) => outcome(0, 2, kind, 0,
      (from, to) => from.event[0] === 1 && from.observation[8] === 1 && from.observation[9] === to.event[2])),
    resultsAreNotVisibleBeforeCompletion: outcome(0, 3, 0, 5) && outcome(0, 3, 0, 6, (_, to) => to.observation[9] === 14),
    completedRoundsStillCheckClosure: [1, 4].every((action) => outcome(5, action, 0, action === 4 ? 8 : 7,
      (from) => from.observation[3] === 1)),
    recoveredKernelCannotReviveRound: [1, 2, 3].every((action) => outcome(6, action, 0, 7, (from) => from.observation[1] === 1)),
    ordinaryArrivalDoesNotRewritePinnedSet: outcome(7, 1, 0, 4, (_, to) => to.observation[2] === 1 &&
      to.observation[4] === 14 && to.observation[5] === 2),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required replica-inventory witness: ${name}`);
  }
  return coverage;
}
