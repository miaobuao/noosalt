import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 3;
export const observationFields = 9;
export const actions = [
  'initial',
  'check_read',
  'set_member_viewer',
  'remove_from_g1',
  'readd_to_g1',
  'write_group_g1',
  'write_other_target',
  'use_write_grant',
  'revoke_grant',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'CheckRead',
    'SetMemberViewer',
    'RemoveFromGroup',
    'ReaddToGroup',
    'WriteGroupTarget',
    'WriteOtherTarget',
    'UseWriteGrant',
    'RevokeGrant',
  ], 'unified-policy', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, reserved]) => {
    assert(action >= 0 && action < actions.length, 'unknown unified-policy action');
    const arg1Max = [scenarioCount, 2, 1, 1, 1, 2, 3, 2, 1];
    assert(arg1 >= 0 && arg1 < arg1Max[action], 'unknown unified-policy payload');
    assert(arg2 === 0 && reserved === 0, 'unknown unified-policy payload');
  }, 'unified-policy');
}

export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[8] === result && predicate(from, to, scenario));

  const coverage = {
    publicReadOutsiderAccepted: witness(1, 1, (_from, to, scenario) => scenario === 0 && to.event[1] === 0),
    privateReadOutsiderRejected: witness(1, 3, (_from, to, scenario) => scenario !== 0 && to.event[1] === 0),
    privateReadMemberAccepted: witness(1, 1, (_from, to, scenario) => scenario !== 0 && to.event[1] === 1),
    publicReadViewerRejected: witness(2, 2, (_from, _to, scenario) => scenario === 0),
    privateReadViewerAccepted: witness(2, 1, (_from, _to, scenario) => scenario === 2),
    removeFromG1Accepted: witness(3, 1, (from, to) => from.observation[2] === 1 && to.observation[2] === 1 && to.observation[5] === 1 && to.observation[6] === 0),
    readdToG1Accepted: witness(4, 1, (from, to) => from.observation[2] === 1 && to.observation[2] === 1 && to.observation[4] === 1 && to.observation[5] === 1 && to.observation[6] === 0),
    writeG1MemberAccepted: witness(5, 1, (_from, to) => to.event[1] === 0),
    writeG1NonMemberRejected: witness(5, 3, (from, to) => to.event[1] === 0 && from.observation[4] === 0),
    writeG1StaleBarrierRejected: witness(5, 4, (from, to) => to.event[1] === 1 && from.observation[4] === 1 && from.observation[5] === 1),
    writeG2OfflineAccepted: witness(6, 1, (from, to, scenario) => scenario === 1 && to.event[1] === 0 && from.observation[5] >= 1 && to.observation[6] === 0),
    writeAuthorOnlyNoPhaseBump: witness(6, 1, (from, to) => to.event[1] === 1 && to.observation[2] === from.observation[2]),
    writeDomainEditorsNoPhaseBump: witness(6, 1, (_from, to, scenario) => scenario === 1 && to.event[1] === 2),
    useWriteGrantTargetAAccepted: witness(7, 1, (_from, to) => to.event[1] === 0),
    useWriteGrantWrongTargetRejected: witness(7, 3, (_from, to) => to.event[1] === 1),
    useWriteGrantAfterRevokeRejected: witness(7, 3, (from, to) => to.event[1] === 0 && from.observation[7] === 1),
    revokeWriteGrantNoPhaseBump: witness(8, 1, (from, to) => to.observation[2] === from.observation[2] && to.observation[7] === 1),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required unified-policy witness: ${name}`);
  }
  return coverage;
}
