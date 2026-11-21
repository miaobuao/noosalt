import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 1;
export const observationFields = 13;
export const actions = [
  'initial',
  'acquire_lock',
  'begin_write',
  'commit_ok',
  'commit_outcome_unknown',
  'release_lock',
  'stale_write_attempt',
  'recover_tab',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'AcquireLock',
    'BeginWrite',
    'CommitOK',
    'CommitOutcomeUnknown',
    'ReleaseLock',
    'StaleWriteAttempt',
    'RecoverTab',
  ], 'web-storage', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, arg3]) => {
    assert(action >= 0 && action < actions.length, 'unknown web-storage action');
    if (action === 0) {
      assert(arg1 === 0 && arg2 === 0 && arg3 === 0, 'unknown web-storage payload');
    } else if (action === 4) {
      assert(arg1 >= 0 && arg1 < 2 && arg2 >= 0 && arg2 < 2 && arg3 === 0, 'unknown web-storage payload');
    } else if (action === 6) {
      assert(arg1 >= 0 && arg1 < 2 && arg2 >= 0 && arg2 <= 3 && arg3 === 0, 'unknown web-storage payload');
    } else {
      assert(arg1 >= 0 && arg1 < 2 && arg2 === 0 && arg3 === 0, 'unknown web-storage payload');
    }
  }, 'web-storage');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[12] === result && predicate(from, to, scenario));

  const coverage = {
    acquireLockAccepted: witness(1, 1, (from, to) => to.observation[1] === from.observation[1] + 1),
    acquireLockContendedBusy: witness(1, 2, (from) => from.observation[0] !== 0),
    beginWriteAccepted: witness(2, 1),
    beginWriteBlockedRejected: witness(2, 3, (from, to) => from.observation[4 + to.event[1]] === 2),
    beginWriteNoLockRejected: witness(2, 4),
    commitOkAdvancesRevision: witness(3, 1, (from, to) => to.observation[8] === from.observation[8] + 1),
    commitUnknownAbortedBlocksTab: witness(4, 6, (from, to) =>
      to.event[2] === 0 && to.observation[8] === from.observation[8] && to.observation[4 + to.event[1]] === 2),
    commitUnknownPersistedBlocksTab: witness(4, 6, (from, to) =>
      to.event[2] === 1 && to.observation[8] === from.observation[8] + 1 && to.observation[4 + to.event[1]] === 2),
    releaseLockClearsHolder: witness(5, 1, (from, to) => from.observation[0] !== 0 && to.observation[0] === 0),
    staleWriteBlockedRejected: witness(6, 3),
    staleWriteNoLockRejected: witness(6, 4),
    staleWriteEpochFencedRejected: witness(6, 5, (from, to) => to.event[2] < from.observation[1]),
    recoverTabReconcilesPersistedRev: witness(7, 1, (from, to) => {
      const tab = to.event[1];
      return from.observation[4 + tab] === 2
        && from.observation[6 + tab] < from.observation[8]
        && to.observation[4 + tab] === 0
        && to.observation[6 + tab] === to.observation[8];
    }),
    secondTabTakesOverAndCommits: witness(3, 1, (_from, to) => to.event[1] === 1 && to.observation[1] >= 2),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required web-storage witness: ${name}`);
  }
  return coverage;
}
