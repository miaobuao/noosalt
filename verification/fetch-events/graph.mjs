import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 1;
export const actions = ['initial', 'begin', 'fire', 'cancel', 'rearm', 'cleanup',
  'observe', 'abandon', 'cancelObservation'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Begin', 'Fire', 'Cancel', 'Rearm', 'Cleanup',
    'Observe', 'Abandon', 'CancelObservation'], 'fetch-events', 8);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, item, extra, other]) => {
    assert(action >= 0 && action < actions.length, 'unknown fetch-events action');
    assert(item >= 0 && item < (action === 1 ? 2 : 1), 'unknown fetch-events item');
    assert(extra === 0 && other === 0, 'unknown fetch-events payload');
  }, 'fetch-events');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, i) => ({ from: trace[i], to })));
  const witness = (action, predicate) => edges.some(({ from, to }) =>
    to.event[0] === action && predicate(from.observation, to.observation, to.event));
  const coverage = {
    beginLocal: witness(1, (_, to, event) => event[1] === 0 && to[3] === 1),
    beginDelayed: witness(1, (_, to, event) => event[1] === 1 && to[3] === 1),
    duplicatePending: witness(1, (from, to) => from[0] === 1 && from[1] !== 0 && to[3] === 0),
    duplicateCancelled: witness(1, (from, to) => from[0] === 2 && from[1] !== 0 && to[3] === 0),
    rejectedCancelled: witness(1, (_, to) => to[3] === -1),
    timerReady: witness(2, (from, to) => from[1] === 2 && to[1] === 3),
    emptyPending: witness(6, (from, to) => from[1] === 0 && from[2] === 0 && to[3] === 0),
    delayedPending: witness(6, (from, to) => from[1] === 2 && from[2] === 0 && to[3] === 0),
    localReady: witness(6, (from, to) => from[1] === 1 && from[2] === 0 && to[3] === 1),
    timerObserved: witness(6, (from, to) => from[1] === 3 && from[2] === 0 && to[1] === 1 && to[3] === 1),
    notificationBeforeLocal: witness(6, (from, to) => from[1] === 1 && from[2] === 1 && to[3] === 2),
    notificationBeforeTimer: witness(6, (from, to) => from[1] === 3 && from[2] === 1 && to[3] === 2),
    oneShotStaysReady: witness(6, (from, to) => from[2] === 1 && to[2] === 1),
    rearmedAfterChange: witness(4, (from, to) => from[2] === 1 && to[2] === 0),
    pendingCleanup: witness(5, (from, to) => from[0] === 1 && from[1] !== 0 && to[1] === from[1] && to[3] === 0),
    cancelledCleanup: [1, 2, 3].every((owner) =>
      witness(5, (from, to) => from[0] === 2 && from[1] === owner && to[1] === 0 && to[3] === 1)),
    abandonKeepsWish: witness(7, (from, to) => from[0] === 1 && from[1] !== 0 && to[0] === 1 && to[1] === 0),
    cancelledEmptyObservation: witness(8, (from, to) => from[1] === 0 && to[1] === 0),
    cancelledDelayedObservation: witness(8, (from, to) => from[1] === 2 && to[1] === 2),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required fetch-events witness: ${name}`);
  }
  return coverage;
}
