import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 1;
export const observationFields = 7;
export const actions = [
  'initial',
  'demote_a',
  'write_managers_only',
  'write_author_file',
  'create_sticky_entry',
  'remove_sticky_entry',
  'write_domain_editors',
  'write_stale_phase',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'DemoteA',
    'WriteManagersOnly',
    'WriteAuthorFile',
    'CreateStickyEntry',
    'RemoveStickyEntry',
    'WriteDomainEditors',
    'WriteStalePhase',
  ], 'write-policy', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown write-policy action');
    const actorBound = [1, 1, 3, 3, 3, 3, 3, 2];
    assert(arg1 >= 0 && arg1 < actorBound[action], 'unknown write-policy payload');
    if (action === 4) assert.equal(arg1, 2, 'unknown write-policy sticky entry payload');
    if (action === 7) assert.equal(arg1, 1, 'unknown write-policy stale phase payload');
    assert(arg2 === 0 && reserved === 0, 'unknown write-policy payload');
  }, 'write-policy');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to,
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to }) =>
    to.event[0] === action && to.observation[6] === result && predicate(from, to));

  const coverage = {
    demoteAccepted: witness(1, 1, (from, to) => from.observation[0] === 0 && to.observation[0] === 1 && to.observation[1] === 1),
    managersOnlyOwnerAccepted: witness(2, 1, (_from, to) => to.event[1] === 0),
    managersOnlyManagerAccepted: witness(2, 1, (from, to) => to.event[1] === 1 && from.observation[1] === 2),
    managersOnlyDemotedRejected: witness(2, 2, (from, to) => to.event[1] === 1 && from.observation[1] === 1),
    managersOnlyEditorRejected: witness(2, 2, (_from, to) => to.event[1] === 2),
    authorFileCreatorAccepted: witness(3, 1, (_from, to) => to.event[1] === 1),
    authorFileOwnerAccepted: witness(3, 1, (_from, to) => to.event[1] === 0),
    authorFileOtherEditorRejected: witness(3, 2, (_from, to) => to.event[1] === 2),
    stickyCreateAccepted: witness(4, 1),
    stickyRemoveCreatorAccepted: witness(5, 1, (_from, to) => to.event[1] === 2),
    stickyRemoveManagerAccepted: witness(5, 1, (from, to) => to.event[1] === 1 && from.observation[1] === 2),
    stickyRemoveDemotedRejected: witness(5, 2, (from, to) => to.event[1] === 1 && from.observation[1] === 1),
    domainEditorsAllActorsAccepted: [0, 1, 2].every((actor) => witness(6, 1, (_from, to) => to.event[1] === actor)),
    staleControlRejected: witness(7, 3, (from) => from.observation[0] === 1),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required write-policy witness: ${name}`);
  }
  return coverage;
}
