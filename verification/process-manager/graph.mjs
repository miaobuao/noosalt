import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 2;
export const observationFields = 13;
export const actions = [
  'initial',
  'spawn',
  'attach_port',
  'grant_mount',
  'revoke_mount',
  'access_mount',
  'abort_call',
  'terminate',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'Spawn',
    'AttachPort',
    'GrantMount',
    'RevokeMount',
    'AccessMount',
    'AbortCall',
    'Terminate',
  ], 'process-manager', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, arg3]) => {
    assert(action >= 0 && action < actions.length, 'unknown process-manager action');
    if (action === 0) {
      assert(arg1 >= 0 && arg1 < scenarioCount && arg2 === 0 && arg3 === 0, 'unknown process-manager payload');
    } else if (action === 1) {
      assert(arg1 >= 0 && arg1 < 2 && arg2 >= 0 && arg2 < 2 && arg3 >= 0 && arg3 < 2, 'unknown process-manager payload');
    } else if (action === 2) {
      assert(arg1 >= 0 && arg1 < 2 && arg2 >= 0 && arg2 < 2 && arg3 === 0, 'unknown process-manager payload');
    } else if (action === 3 || action === 4) {
      assert(arg1 >= 0 && arg1 < 2 && arg2 >= 0 && arg2 < 2 && arg3 === 0, 'unknown process-manager payload');
    } else if (action === 5) {
      assert(arg1 >= 0 && arg1 < 2 && arg2 >= 0 && arg2 < 2 && arg3 >= 0 && arg3 < 2, 'unknown process-manager payload');
    } else {
      assert(arg1 >= 0 && arg1 < 2 && arg2 === 0 && arg3 === 0, 'unknown process-manager payload');
    }
  }, 'process-manager');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[12] === result && predicate(from, to, scenario));

  const coverage = {
    spawnCrossSpace: witness(1, 1, (_from, to, scenario) => scenario === 0 && to.event[1] === 1 && to.event[2] === 1),
    spawnSameSpaceCrossApp: witness(1, 1, (_from, to, scenario) => scenario === 1 && to.event[1] === 1 && to.event[2] === 0 && to.event[3] === 1),
    attachParentPortAccepted: witness(2, 1, (_from, to) => to.event[2] === 0),
    attachSpoofedSourceRejected: witness(2, 2, (_from, to) => to.event[2] === 1),
    attachDuplicatePortRejected: witness(2, 3, (from, to) => to.event[2] === 0 && from.observation[1 + to.event[1]] === 2),
    grantMountAccepted: witness(3, 1),
    revokeMountClearsActiveHandle: witness(4, 1, (from, to) => {
      const p = to.event[1];
      return from.observation[9 + p] !== 0 && to.observation[9 + p] === 0;
    }),
    accessGrantedMountAccepted: witness(5, 1),
    accessBeforePortRejected: witness(5, 4),
    accessCrossSpaceRejected: witness(5, 6, (_from, _to, scenario) => scenario === 0),
    accessRevokedMountRejected: witness(5, 7),
    accessUngrantedSameSpaceRejected: witness(5, 8, (from, to, scenario) =>
      scenario === 1 && from.observation[5] !== 0 && to.event[1] === 1 && to.event[2] === 0),
    accessTerminatedRejected: witness(5, 5),
    abortCallClearsPendingWithoutLeak: witness(6, 9, (from, to) => {
      const p = to.event[1];
      const bit = p === 0 ? 1 : 2;
      return (from.observation[11] & bit) !== 0
        && (to.observation[11] & bit) === 0
        && from.observation[5 + p] === to.observation[5 + p];
    }),
    terminateRevokesMountsAndHandles: witness(7, 1, (from, to) => {
      const p = to.event[1];
      return from.observation[5 + p] !== 0
        && from.observation[9 + p] !== 0
        && to.observation[1 + p] === 3
        && to.observation[5 + p] === 0
        && to.observation[9 + p] === 0;
    }),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required process-manager witness: ${name}`);
  }
  return coverage;
}
