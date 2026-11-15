import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 1;
export const actions = ['initial', 'claim', 'cancel', 'release', 'recover', 'probe'];

export function parseGraph(text) {
  return parseActionGraph(text, ['Claim', 'Cancel', 'Release', 'Recover', 'Probe'], 'replica-demand', 6);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, consumer, kind, extra]) => {
    assert(action >= 0 && action < actions.length, 'unknown replica-demand action');
    assert(consumer >= 0 && consumer < ([1, 2, 3].includes(action) ? 2 : 1), 'unknown replica-demand consumer');
    assert(kind >= 0 && kind < (action === 2 ? 2 : 1) && extra === 0, 'unknown replica-demand payload');
  }, 'replica-demand');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({ from: trace[index], to })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to }) =>
    to.event[0] === action && to.observation[4] === result && predicate(from, to));
  const coverage = {
    eachConsumerCanClaim: [0, 1].every((consumer) => witness(1, 1, (_, to) => to.event[1] === consumer)),
    competingClaimJoinsExistingWork: witness(1, 2, (from, to) => from.observation[1] === to.observation[1]),
    cancellingTheLeaderKeepsTheWaiter: witness(2, 3, (from, to) => from.observation[0] === 3 &&
      from.observation[1] === 1 << to.event[1] && to.observation[3] !== 0),
    droppingOneConsumerKeepsTheOther: witness(2, 3, (from, to) => to.event[2] === 1 && from.observation[0] === 3 &&
      to.observation[0] !== 0 && to.observation[3] !== 0),
    noConsumerMeansNoNetworkDemand: witness(2, 3, (_, to) => to.observation[0] === 0 &&
      to.observation[1] !== 0 && to.observation[3] === 0),
    releasedTransferCanRetry: witness(1, 1, (from) => from.event[0] === 3),
    recoveryInvalidatesAnExistingTransfer: witness(4, 3, (from, to) => from.observation[3] !== 0 && to.observation[3] === 0),
    oldRoundsCannotClaimAfterRecovery: witness(1, 0, (from) => from.observation[2] === 1),
    probesObserveBothActiveAndExpiredWork: [false, true].every((needed) => witness(5, 3,
      (_, to) => (to.observation[5] !== 0) === needed)),
  };
  for (const [name, covered] of Object.entries(coverage)) assert(covered, `model lost required replica-demand witness: ${name}`);
  return coverage;
}
