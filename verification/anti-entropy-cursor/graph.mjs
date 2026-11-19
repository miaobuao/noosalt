import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 2;
export const actions = [
  'initial',
  'append_event',
  'advance_all_reader',
  'advance_domain_reader',
  'probe_cursor',
  'request_sync',
  'begin_next_sync',
  'complete_sync',
  'bump_epoch',
  'retire',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'AppendEvent',
    'AdvanceAllReader',
    'AdvanceDomainReader',
    'ProbeCursor',
    'RequestSync',
    'BeginNextSync',
    'CompleteSync',
    'BumpEpoch',
    'Retire',
  ], 'anti-entropy-cursor', 12);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown anti-entropy-cursor action');
    const arg1Max = [scenarioCount, 2, 1, 1, 2, 2, 1, 2, 1, 1];
    assert(arg1 >= 0 && arg1 < arg1Max[action], 'unknown anti-entropy-cursor payload');
    if (action === 7) {
      assert(arg2 >= 1 && arg2 <= 3, 'unknown anti-entropy-cursor payload');
    } else {
      assert(arg2 === 0, 'unknown anti-entropy-cursor payload');
    }
    assert(reserved === 0, 'unknown anti-entropy-cursor payload');
  }, 'anti-entropy-cursor');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[11] === result && predicate(from, to, scenario));
  const coverage = {
    eventLogBoundaryExactNoLag: witness(2, 1, (from, to, scenario) =>
      scenario === 0 && from.observation[1] === 5 && from.observation[3] === 2 && to.observation[3] === 4),
    eventLogDetectsEvictionLagAndResumesWatermark: witness(2, 2, (from, to, scenario) =>
      scenario === 0 && from.observation[3] + 1 < from.observation[1] - from.observation[2]
        && to.observation[3] === from.observation[1] - from.observation[2] - 1),
    domainFilterCountsMatchingEvents: witness(3, 1, (_from, to, scenario) =>
      scenario === 0 && to.observation[5] > 0),
    aheadOfHeadProbeReturnsLaggedWatermark: witness(4, 2, (from, to, scenario) =>
      scenario === 0 && to.event[1] === 1 && to.observation[10] === from.observation[1] - 1),
    singleFlightPreventsDuplicatePeerLaunch: witness(6, 0, (from, _to, scenario) =>
      scenario === 1 && from.observation[8] !== 0 && from.observation[9] !== 0),
    deterministicPeerOrderAndComplete: witness(7, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[8] !== to.observation[8]),
    staleEpochReleasedOnCompletion: witness(7, 2, (from, to, scenario) =>
      scenario === 1 && from.observation[8] !== to.observation[8] && to.event[2] < to.observation[6]),
    wrongEpochCompleteIgnored: witness(7, 0, (from, to, scenario) =>
      scenario === 1 && from.observation[8] !== 0 && to.observation[8] === from.observation[8]),
    bumpEpochRetainsInFlight: witness(8, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[8] !== 0 && to.observation[8] === from.observation[8]),
    retireAbsorbsAndClearsCoordinatorState: witness(9, 1, (_from, to, scenario) =>
      scenario === 1 && to.observation[7] === 1 && to.observation[8] === 0 && to.observation[9] === 0),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required anti-entropy-cursor witness: ${name}`);
  }
  return coverage;
}
