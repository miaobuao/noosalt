import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 2;
export const observationFields = 8;
export const actions = [
  'initial',
  'reconcile_phase',
  'deliver_hint',
  'expire_drain',
  'lag_event',
  'reset_lock',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'ReconcilePhase',
    'DeliverHint',
    'ExpireDrain',
    'LagEvent',
    'ResetLock',
  ], 'gossip-rotation', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, arg3]) => {
    assert(action >= 0 && action < actions.length, 'unknown gossip-rotation action');
    if (action === 0) {
      assert(arg1 >= 0 && arg1 < scenarioCount && arg2 === 0 && arg3 === 0, 'unknown gossip-rotation payload');
    } else if (action === 1 || action === 3 || action === 4) {
      assert(arg1 >= 1 && arg1 <= 3 && arg2 === 0 && arg3 === 0, 'unknown gossip-rotation payload');
    } else if (action === 2) {
      assert(arg1 >= 1 && arg1 <= 3 && arg2 >= 0 && arg2 <= 1 && arg3 >= 1 && arg3 <= 3, 'unknown gossip-rotation payload');
    } else if (action === 5) {
      assert(arg1 === 0 && arg2 === 0 && arg3 === 0, 'unknown gossip-rotation payload');
    }
  }, 'gossip-rotation');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[7] === result && predicate(from, to, scenario));

  const coverage = {
    reconcileRotatesIntoDrain: witness(1, 1, (from, to) =>
      from.observation[1] > 0 && to.observation[1] !== from.observation[1] && to.observation[2] !== 0),
    concurrentTwoDrainingPhases: witness(1, 1, (_from, to, scenario) =>
      scenario === 0 && to.observation[1] === 3 && to.observation[2] === 3),
    reactivateDrainingPhaseClearsDrain: witness(1, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[1] === 2 && (from.observation[2] & 1) !== 0
      && to.observation[1] === 1 && (to.observation[2] & 1) === 0),
    deliverOnActiveAccepted: witness(2, 1, (from, to) =>
      from.observation[1] === to.event[1] && to.observation[6] === 1),
    deliverOnDrainingAccepted: witness(2, 1, (from, to) =>
      from.observation[1] !== to.event[1] && (from.observation[2] & (1 << (to.event[1] - 1))) !== 0),
    replayRejected: witness(2, 0, (from, to) => {
      const open = from.observation[1] === to.event[1] || (from.observation[2] & (1 << (to.event[1] - 1))) !== 0;
      const last = from.observation[3 + to.event[2]];
      return open && last > 0 && to.event[3] === last;
    }),
    staleSeqRejected: witness(2, 0, (from, to) => {
      const open = from.observation[1] === to.event[1] || (from.observation[2] & (1 << (to.event[1] - 1))) !== 0;
      const last = from.observation[3 + to.event[2]];
      return open && to.event[3] < last;
    }),
    closedOrExpiredTopicHintRejected: witness(2, 0, (from, to) =>
      from.observation[1] !== to.event[1] && (from.observation[2] & (1 << (to.event[1] - 1))) === 0),
    multiSenderIndependentWatermarks: witness(2, 1, (from, to, scenario) =>
      scenario === 1 && to.event[2] === 1 && to.event[3] === 1 && from.observation[3] >= 2 && from.observation[4] === 0),
    expireDrainClosesTopic: witness(3, 1, (from, to) =>
      (from.observation[2] & (1 << (to.event[1] - 1))) !== 0
      && (to.observation[2] & (1 << (to.event[1] - 1))) === 0),
    lagOnActiveSetsFullDirty: witness(4, 1, (from, to) =>
      from.observation[1] === to.event[1] && to.observation[5] === 1 && to.observation[6] === 1),
    lagOnDrainingSetsFullDirty: witness(4, 1, (from, to) =>
      from.observation[1] !== to.event[1] && (from.observation[2] & (1 << (to.event[1] - 1))) !== 0
      && to.observation[5] === 1 && to.observation[6] === 1),
    lagOnClosedTopicIgnored: witness(4, 0, (from, to) =>
      from.observation[1] !== to.event[1] && (from.observation[2] & (1 << (to.event[1] - 1))) === 0
      && to.observation[5] === from.observation[5] && to.observation[6] === from.observation[6]),
    resetLockClearsAllState: witness(5, 1, (from, to) =>
      from.observation[1] > 0 && from.observation[2] > 0 && (from.observation[3] > 0 || from.observation[4] > 0)
      && to.observation[1] === 0 && to.observation[2] === 0 && to.observation[3] === 0
      && to.observation[4] === 0 && to.observation[5] === 0 && to.observation[6] === 0),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required gossip-rotation witness: ${name}`);
  }
  return coverage;
}
