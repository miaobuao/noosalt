import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 6;
export const actions = ['initial', 'read', 'close', 'namespace'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Read', 'Close', 'Namespace'], 'replica-source', 6);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, hint, fault, extra]) => {
    assert(action >= 0 && action < actions.length, 'unknown replica-source action');
    assert(action === 0 ? hint >= 0 && hint < scenarioCount
      : action === 1 ? [-1, 0, 1, 6].includes(hint) : hint === 0, 'unknown replica-source hint');
    assert((action === 1 ? fault >= 0 && fault <= 3 : fault === 0) && extra === 0,
      'unknown replica-source payload');
  }, 'replica-source');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  const outcome = (scenario, result, predicate = () => true) => edges.some((edge) =>
    edge.scenario === scenario && edge.to.event[0] === 1 &&
    edge.to.observation[3] === result && predicate(edge.from, edge.to));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    nextAndExactHintsShareTheWalk: [-1, 0].every((hint) => outcome(0, 2,
      (from, to) => from.observation[0] === 0 && to.event[1] === hint && to.observation[4] === 0)),
    forwardHintYieldsAfterExactlyOneRead: outcome(1, 1, (from, to) =>
      to.event[1] === 6 && to.observation[0] === from.observation[0] + 1 && to.observation[5] === 1),
    backwardsHintDoesNotRead: outcome(0, 4, (_, to) => to.observation[5] === 0),
    failuresPreserveSkippedPrefix: [1, 2, 3].every((fault) => outcome(1, fault + 4,
      (from, to) => to.event[1] === 6 && to.event[2] === fault &&
        from.observation[0] === to.observation[0] && to.observation[5] === 1)),
    repeatedRangeCountsOccurrences: outcome(3, 2, (_, to) =>
      to.observation[0] === 4 && to.observation[4] === 3),
    fullDeduplicatesPrivateContexts: outcome(1, 3, (_, to) => to.observation[0] === 5),
    emptyIntervalNeverReads: outcome(4, 3, (_, to) => to.observation[5] === 0),
    emptyFileAuthenticatesItsRoot: outcome(5, 1, (from, to) =>
      from.observation[0] === 0 && to.observation[0] === 1 && to.observation[5] === 1),
    beyondEndCompletesWithoutExtraRead: outcome(0, 3, (_, to) =>
      to.event[1] === 6 && to.observation[0] === 2 && to.observation[5] === 0),
    completedAndEmptySelectionsRemainQualified: [0, 4].every((scenario) =>
      [7, 8].every((result) => outcome(scenario, result, (_, to) =>
        to.observation[0] === (scenario === 0 ? 2 : 0) && to.observation[5] === 0))),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required replica-source witness: ${name}`);
  return coverage;
}
