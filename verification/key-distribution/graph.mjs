import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';

export const scenarioCount = 3;
export const observationFields = 11;
export const actions = [
  'initial',
  'enroll_device',
  'retire_device',
  'grant_phase_access',
  'remove_member',
  'rotate_secret',
  'install_shard',
  'peer_fetch_shard',
  'open_secret',
];

export function parseGraph(text) {
  return parseActionGraph(text, [
    'EnrollDevice',
    'RetireDevice',
    'GrantPhaseAccess',
    'RemoveMember',
    'RotateSecret',
    'InstallShard',
    'PeerFetchShard',
    'OpenSecret',
  ], 'key-distribution', observationFields);
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, ([action, arg1, arg2, arg3]) => {
    assert(action >= 0 && action < actions.length, 'unknown key-distribution action');
    switch (action) {
      case 0:
        assert(arg1 >= 0 && arg1 < scenarioCount && arg2 === 0 && arg3 === 0, 'unknown key-distribution payload');
        break;
      case 1: // EnrollDevice(user, dev=1)
        assert(arg1 >= 0 && arg1 < 4 && arg2 === 1 && arg3 === 0, 'unknown key-distribution payload');
        break;
      case 2: // RetireDevice(user, dev)
        assert(arg1 >= 0 && arg1 < 4 && (arg2 === 0 || arg2 === 1) && arg3 === 0, 'unknown key-distribution payload');
        break;
      case 3: // GrantPhaseAccess(user)
        assert(arg1 >= 0 && arg1 < 4 && arg2 === 0 && arg3 === 0, 'unknown key-distribution payload');
        break;
      case 4: // RemoveMember(user in {2, 3})
        assert((arg1 === 2 || arg1 === 3) && arg2 === 0 && arg3 === 0, 'unknown key-distribution payload');
        break;
      case 5: // RotateSecret
        assert(arg1 === 0 && arg2 === 0 && arg3 === 0, 'unknown key-distribution payload');
        break;
      case 6: // InstallShard(actor, shardIdx, proofKind)
        assert(arg1 >= 0 && arg1 < 4 && (arg2 === 0 || arg2 === 1) && arg3 >= 0 && arg3 <= 2,
          'unknown key-distribution payload');
        break;
      case 7: // PeerFetchShard(requester, target)
        assert(arg1 >= 0 && arg1 < 4 && arg2 >= 0 && arg2 < 4 && arg3 === 0,
          'unknown key-distribution payload');
        break;
      case 8: // OpenSecret(actor, dev)
        assert(arg1 >= 0 && arg1 < 4 && (arg2 === 0 || arg2 === 1) && arg3 === 0,
          'unknown key-distribution payload');
        break;
      default:
        assert.fail('unknown key-distribution action');
    }
  }, 'key-distribution');
}

// Observation layout:
// [0] scenario
// [1] phase (1..2)
// [2] keysActive (0..1)
// [3] memberMask (bit0=Owner, bit1=A, bit2=B, bit3=C)
// [4] activeDevMaskA (bit0=d0, bit1=d1)
// [5] activeDevMaskB (bit0=d0, bit1=d1)
// [6] retiredDevMaskA (bit0=d0, bit1=d1)
// [7] installedMask (bit0=Shard0, bit1=Shard1)
// [8] grantMask (bit0=A granted, bit1=B granted)
// [9] staleFlag (0..1)
// [10] result (-1=Init, 1=Ok, 2=WaitingKeys, 3=NotAuthorized, 4=StaleGeneration, 5=RecipientsMismatch, 6=DeviceRetired)
export function checkCoverage(traces) {
  const edges = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    from: trace[index], to, scenario: trace[0].event[1],
  })));
  const witness = (action, result, predicate = () => true) => edges.some(({ from, to, scenario }) =>
    to.event[0] === action && to.observation[10] === result && predicate(from, to, scenario));

  const coverage = {
    enrollDeviceShard0Accepted: witness(1, 1, (_from, to) => to.event[1] === 1 && to.observation[4] === 3),
    enrollDeviceShard1Accepted: witness(1, 1, (_from, to) => to.event[1] === 2 && to.observation[5] === 3),
    openSecretWaitingKeysBeforeShard: witness(8, 2, (from, to) =>
      from.observation[2] === 1 && (from.observation[7] & (to.event[1] < 2 ? 1 : 2)) === 0),
    installShardValidShard0: witness(6, 1, (from, to) =>
      to.event[2] === 0 && to.event[3] === 0 && (from.observation[7] & 1) === 0 && (to.observation[7] & 1) === 1),
    installShardValidShard1: witness(6, 1, (from, to) =>
      to.event[2] === 1 && to.event[3] === 0 && (from.observation[7] & 2) === 0 && (to.observation[7] & 2) === 2),
    installShardWrongRootRejected: witness(6, 5, (_from, to) => to.event[3] === 1),
    installShardWrongRangeRejected: witness(6, 5, (_from, to) => to.event[3] === 2),
    peerFetchSelfScopedAccepted: witness(7, 1, (_from, to) => to.event[1] === to.event[2]),
    peerFetchCrossUserSameShardRejected: witness(7, 3, (_from, to) =>
      to.event[1] !== to.event[2] && (to.event[1] < 2) === (to.event[2] < 2)),
    peerFetchCrossUserOtherShardRejected: witness(7, 3, (_from, to) =>
      to.event[1] !== to.event[2] && (to.event[1] < 2) !== (to.event[2] < 2)),
    openSecretExistingSameUserNotStalled: witness(8, 1, (from, to, scenario) =>
      scenario === 0 && to.event[1] === 1 && to.event[2] === 0
      && from.observation[4] === 3 && (from.observation[8] & 1) === 0),
    openSecretExistingSameShardPeerNotStalled: witness(8, 1, (from, to, scenario) =>
      scenario === 0 && to.event[1] === 0 && to.event[2] === 0
      && from.observation[4] === 3 && (from.observation[8] & 1) === 0),
    openSecretExistingOtherShardPeerNotStalled: witness(8, 1, (from, to, scenario) =>
      scenario === 0 && to.event[1] === 2 && to.event[2] === 0
      && from.observation[4] === 3 && from.observation[5] === 3),
    openSecretUncoveredNewDeviceNotAuthorized: witness(8, 3, (from, to) =>
      to.event[1] === 1 && to.event[2] === 1 && from.observation[4] === 3
      && (from.observation[7] & 1) === 1 && (from.observation[8] & 1) === 0),
    grantPhaseAccessPreservesPhase: witness(3, 1, (from, to) =>
      to.event[1] === 1 && from.observation[1] === 1 && to.observation[1] === 1
      && (from.observation[8] & 1) === 0 && (to.observation[8] & 1) === 1),
    openSecretNewDeviceViaGrantAccepted: witness(8, 1, (from, to) =>
      to.event[1] === 1 && to.event[2] === 1 && from.observation[1] === 1
      && (from.observation[8] & 1) === 1),
    retireShardDeviceTriggersStaleGeneration: witness(8, 4, (from, to, scenario) =>
      scenario === 1 && to.event[1] === 0 && to.event[2] === 0
      && from.observation[6] === 1 && (from.observation[7] & 1) === 1
      && (from.observation[8] & 1) === 0),
    retireGrantDeviceTriggersStaleGeneration: witness(8, 4, (from, to, scenario) =>
      scenario === 1 && to.event[1] === 0 && to.event[2] === 0
      && from.observation[6] === 2 && (from.observation[7] & 1) === 1
      && (from.observation[8] & 1) === 1),
    retiredDeviceSelfOpenRejected: witness(8, 6, (_from, to, scenario) =>
      scenario === 1 && to.event[1] === 1),
    rotateSecretAfterRetirementConverges: witness(5, 1, (from, to, scenario) =>
      scenario === 1 && from.observation[1] === 1 && to.observation[1] === 2
      && to.observation[2] === 1 && to.observation[9] === 0),
    removeMemberBClearsActiveKeys: witness(4, 1, (from, to, scenario) =>
      scenario === 2 && to.event[1] === 2 && from.observation[2] === 1
      && to.observation[2] === 0 && to.observation[3] === 11 && to.observation[7] === 0),
    removeMemberCClearsActiveKeys: witness(4, 1, (from, to, scenario) =>
      scenario === 2 && to.event[1] === 3 && from.observation[2] === 1
      && to.observation[2] === 0 && to.observation[3] === 7 && to.observation[7] === 0),
    removedMemberOpenDeniedAfterRotate: witness(8, 3, (from, to, scenario) =>
      scenario === 2 && from.observation[1] === 2 && from.observation[2] === 1
      && ((to.event[1] === 2 && from.observation[3] === 11)
        || (to.event[1] === 3 && from.observation[3] === 7))),
    removedMemberFetchDenied: witness(7, 3, (from, to, scenario) =>
      scenario === 2 && to.event[1] === to.event[2]
      && ((to.event[1] === 2 && from.observation[3] === 11)
        || (to.event[1] === 3 && from.observation[3] === 7))),
    activeMemberWaitingKeysAfterRemove: witness(8, 2, (from, to, scenario) =>
      scenario === 2 && from.observation[2] === 0 && to.event[1] === 0),
    remainingShard1MemberOpensAfterRotate: witness(8, 1, (from, to, scenario) =>
      scenario === 2 && from.observation[1] === 2 && from.observation[2] === 1
      && ((to.event[1] === 3 && from.observation[3] === 11)
        || (to.event[1] === 2 && from.observation[3] === 7))),
  };

  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required key-distribution witness: ${name}`);
  }
  return coverage;
}
