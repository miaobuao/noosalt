import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 2;
export const actions = ['initial', 'begin', 'finish', 'read', 'invalidate', 'unlock', 'heads'];
const counts = [scenarioCount, 1, 11, 4, 6, 1, 2];

export function parseGraph(text) {
  return parseActionGraph(text, ['Begin', 'Finish', 'Read', 'Invalidate', 'Unlock', 'Heads'], 'recovery-session');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, kind, node, extra]) => {
    assert(action >= 0 && action < actions.length, 'unknown recovery-session action');
    assert(kind >= 0 && kind < counts[action], 'unknown recovery-session argument');
    assert(node === 0 && extra === 0, 'unknown recovery-session payload');
  }, 'recovery-session');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index].observation, to: to.observation, event: to.event,
  })));
  const has = (scenario, action, kind, result, predicate = () => true) => edges.some((edge) =>
    edge.scenario === scenario && edge.event[0] === action && edge.event[1] === kind &&
    edge.to[7] === result && predicate(edge.from, edge.to));
  const coverage = {
    bothScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    healthyAndForkedRootQualify: [0, 1].every((scenario) => has(scenario, 2, 0, 1)),
    allSubstitutionsConsumeAttempt: Array.from({ length: 10 }, (_, index) => index + 1)
      .every((kind) => has(1, 2, kind, 0, (_, to) => to[0] === 3 && to[6] === 1)),
    ownOriginalOnly: [0, 1].every((scenario) =>
      has(scenario, 3, 0, 1) && [1, 2, 3].every((kind) => has(scenario, 3, kind, 0))),
    allOwnersInvalidatePendingAndCompleted: Array.from({ length: 6 }, (_, kind) => kind)
      .every((kind) => [1, 2].every((stage) =>
        has(1, 4, kind, 1, (from, to) => from[0] === stage && to[6] === 1 && to[4] === 0))),
    stalePendingCannotQualify: [2, 3, 4, 5, 6].every((disturbed) =>
      has(1, 2, 0, 0, (from) => from[3] === disturbed)),
    staleSessionCannotRead: [2, 3, 4, 5, 6].every((disturbed) =>
      has(1, 3, 0, 0, (from) => from[3] === disturbed)),
    healthyAndForkedHeadsMatch: has(0, 6, 0, 1, (_, to) => to[8] === 1) &&
      has(1, 6, 0, 1, (_, to) => to[8] === 2) &&
      [0, 1].every((scenario) => has(scenario, 6, 1, 0, (_, to) => to[8] === 0)),
    staleSessionCannotQueryHeads: [2, 3, 4, 5, 6].every((disturbed) =>
      has(1, 6, 0, 0, (from, to) => from[3] === disturbed && to[8] === 0)),
    unlockDoesNotRevive: has(1, 5, 0, 1, (_, to) => to[2] === 0 && to[1] === 0 && to[6] === 1),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required recovery-session witness: ${name}`);
  }
  return coverage;
}
