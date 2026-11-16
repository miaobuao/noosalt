import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 1;
export const actions = ['initial', 'request', 'cancel', 'insert', 'remove',
  'observe', 'abandon', 'rescan', 'cancelObservation'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Request', 'Cancel', 'Insert', 'Remove',
    'Observe', 'Abandon', 'Rescan', 'CancelObservation'], 'fetch-driver', 8);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, item, extra, other]) => {
    assert(action >= 0 && action < actions.length, 'unknown fetch-driver action');
    assert(item >= 0 && item < ([1, 2, 6].includes(action) ? 2 : 1), 'unknown fetch-driver item');
    assert(extra === 0 && other === 0, 'unknown fetch-driver payload');
  }, 'fetch-driver');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, i) => ({ from: trace[i], to })));
  const witness = (action, predicate) => edges.some(({ from, to }) =>
    to.event[0] === action && predicate(from.observation, to.observation, to.event));
  const deferredNotification = new Set();
  for (const trace of traces) {
    let lastObserve = -1;
    let notified = false;
    for (let i = 1; i < trace.length; i++) {
      const from = trace[i - 1];
      const to = trace[i];
      if ([1, 2].includes(to.event[0]) && from.observation[6] !== to.observation[6]) {
        notified = true;
      }
      if (to.event[0] === 5) {
        if (lastObserve === 3 && notified) deferredNotification.add(to.observation[4]);
        lastObserve = to.observation[4];
        notified = false;
      }
    }
  }
  const coverage = {
    firstRequest: witness(1, (from, to) => from[6] === 0 && to[6] === 1),
    secondRequest: witness(1, (from, to) => from[6] === 1 && to[6] === 2),
    requestWithOwner: witness(1, (from, to) => from[2] === 1 && from[3] === 1 && from[6] === 1 && to[6] === 2),
    exactRequest: witness(1, (from, to) => from[6] > 0 && from[6] === to[6]),
    unknownCancel: witness(2, (_, to) => to[4] === 0),
    cancelPendingOwner: witness(2, (from, to) => from[3] > 0 && to[6] < from[6]),
    insertSource: witness(3, (_, to) => to[4] === 1),
    duplicateSource: witness(3, (_, to) => to[4] === 0),
    removeOwners: witness(4, (from, to) => from[3] > 0 && to[3] === 0),
    duplicateRemoval: witness(4, (_, to) => to[4] === 0),
    emptyScan: witness(5, (_, to) => to[4] === 1 && to[2] === 0),
    scanAdmitsOne: witness(5, (from, to) => to[4] === 1 && to[3] === from[3] + 1),
    occupiedScan: witness(5, (from, to) => to[4] === 1 && from[3] > 0 && to[3] === from[3]),
    bothAdmitted: witness(5, (_, to) => to[3] === 2),
    readyWishes: [0, 1].every((w) => witness(5, (_, to) => to[4] === 2 && to[5] === w)),
    changedForTwoWishes: witness(5, (_, to) => to[4] === 3 && to[6] === 2),
    changedWithOwners: witness(5, (from, to) => from[3] > 0 && to[4] === 3),
    changedReleasesEnded: witness(5, (from, to) => to[4] === 3 && to[3] < from[3]),
    notificationYieldsToScan: deferredNotification.has(1),
    notificationYieldsToReady: deferredNotification.has(2),
    idlePending: witness(5, (_, to) => to[4] === 0),
    abandonKeepsWish: witness(6, (from, to) => to[4] === 1 && to[6] === from[6]),
    explicitRescan: witness(7, (from, to) => to[6] > 0 && to[6] === from[6]),
    cancelledPendingObservation: witness(8, (_, to) => to[4] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required fetch-driver witness: ${name}`);
  }
  return coverage;
}
