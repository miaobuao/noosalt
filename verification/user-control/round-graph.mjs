import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 6;
export const actions = [
  'initial',
  'advance',
  'supply',
  'start-round',
  'set-user-setup',
  'recover',
  'restart',
  'authenticate',
  'fresh-round',
  'close',
  'lock',
  'unlock',
];

export function parseGraph(text) {
  return parseActionGraph(
    text,
    [
      'Advance',
      'Supply',
      'StartRound',
      'SetUserSetup',
      'Recover',
      'Restart',
      'Authenticate',
      'FreshRound',
      'Close',
      'Lock',
      'Unlock',
    ],
    'user-control-round',
  );
}

export function replayTraces(graph) {
  return edgeCoveringTraces(
    graph,
    scenarioCount,
    ([action, kind, node, extra]) => {
      assert(action >= 0 && action < actions.length, 'unknown user-control-round action');
      assert(extra === 0, 'unknown user-control-round payload');
      const maxKind = action === 0 ? scenarioCount : [1, 2, 3].includes(action) ? 3 : action === 4 ? 2 : 1;
      assert(kind >= 0 && kind < maxKind, 'unknown user-control-round argument');
      const maxNode = action === 2 ? 4 : 1;
      assert(node >= 0 && node < maxNode, 'unknown user-control-round node');
    },
    'user-control-round',
  );
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) =>
    trace.slice(1).map((to, index) => ({
      scenario: trace[0].event[1],
      from: trace[index].observation,
      to: to.observation,
      event: to.event,
    })),
  );
  const has = (scenario, action, kind, result, predicate = () => true) =>
    edges.some(
      (edge) =>
        edge.scenario === scenario &&
        edge.event[0] === action &&
        edge.event[1] === kind &&
        edge.to[8] === result &&
        predicate(edge.from, edge.to, edge.event),
    );
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    phaseOneNeverCommits:
      has(0, 2, 0, 2, (from, to) => from[0] === 1 && to[0] === 1 && to[3] === 0),
    deviceCommitEndsSessionButCompletesRound:
      has(0, 1, 0, 3, (from, to) => from[0] === 1 && to[0] === 3 && to[6] === 0 && to[7] === 1) &&
      has(0, 1, 0, 4, (_, to) => to[0] === 7 && to[9] === 1),
    bootstrapCommitsAnchorFirstThroughDiamond:
      [1, 3, 7, 15].every((mask) => has(1, 1, 0, 3, (_, to) => to[0] === mask)) &&
      has(1, 1, 0, 4, (_, to) => to[0] === 15 && to[9] === 1),
    bootstrapHandlesUnavailableAndWrongScope:
      has(1, 2, 1, 5) && has(1, 2, 2, 6, (from, to) => from[0] === to[0]),
    commitFaultDistinguishesRecoverAndColdRestart:
      [1, 2].every((faultKind) => has(2, 1, faultKind, 11)) &&
      has(2, 5, 0, 12, (_, to) => to[0] === 3 && to[7] === 0) &&
      traces.some(
        (trace) =>
          trace[0].event[1] === 2 &&
          trace.some(
            (step) => step.event[0] === 6 && step.observation[0] === 1 && step.observation[7] === 0,
          ),
      ) &&
      traces.some(
        (trace) =>
          trace[0].event[1] === 2 &&
          trace.some(
            (step) => step.event[0] === 6 && step.observation[0] === 3 && step.observation[7] === 0,
          ),
      ) &&
      has(2, 1, 0, 4, (_, to) => to[0] === 7 && to[9] === 1),
    adversarialWireAndDuplicates:
      has(3, 2, 1, 5) &&
      has(3, 2, 2, 6) &&
      has(3, 2, 0, 2, (from, to, ev) => ev[2] === 2 && from[2] === 1 && to[3] === 0) &&
      has(3, 2, 0, 3, (from, to, ev) => ev[2] === 1 && from[0] === 3 && to[0] === 3),
    lifecycleBarriersEndRoundWithoutRevival:
      has(3, 9, 0, 12, (_, to) => to[7] === 0) &&
      has(3, 10, 0, 12, (_, to) => to[7] === 0) &&
      has(3, 11, 0, 12, (_, to) => to[7] === 0 && (to[10] & 2) === 0) &&
      has(3, 1, 0, 9, (from) => from[7] === 0),
    bootstrapConflictsAndWrongKeyGenesis:
      has(4, 3, 0, 8, (from) => (from[10] & 1) === 1) &&
      has(4, 4, 1, 12, (_, to) => to[7] === 0 && to[0] === 1) &&
      has(4, 1, 0, 9, (from) => from[7] === 0) &&
      has(4, 2, 0, 6, (_, to) => (to[10] >>> 3) === 1 && to[0] === 0),
    cryptographicRejectionsFailAtomically:
      [0, 1, 2].every((targetKind) =>
        has(5, 2, 0, 7, (from, to) => (to[10] >>> 3) === targetKind && from[0] === to[0]),
      ),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required user-control-round witness: ${name}`);
  }
  return coverage;
}
