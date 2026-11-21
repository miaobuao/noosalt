import assert from 'node:assert/strict';
import { edgeCoveringTraces, parseActionGraph } from '../seal/trace-graph.mjs';

export { encodeTraces } from '../seal/trace-graph.mjs';
export const scenarioCount = 16;
export const actions = ['initial', 'retain-b', 'advance', 'cache-material', 'finish-first',
  'finish-second', 'open', 'fact', 'history', 'fragment', 'disturb', 'unlock', 'secret', 'intake',
  'current-material', 'ancestor-material'];

export function parseGraph(text) {
  return parseActionGraph(text, ['RetainB', 'Advance', 'CacheMaterial', 'FinishFirst',
    'FinishSecond', 'Open', 'Fact', 'History', 'Fragment', 'Disturb', 'Unlock', 'Secret', 'Intake',
    'CurrentMaterial', 'AncestorMaterial'],
  'resource-read');
}

export function replayTraces(graph) {
  return edgeCoveringTraces(graph, scenarioCount, (event) => {
    const [action, argument, ...payload] = event;
    assert(action >= 0 && action < actions.length, 'unknown resource-read action');
    assert.deepEqual(payload, [0, 0], 'unknown resource-read payload');
    const count = action === 0 ? scenarioCount : [6, 7, 8].includes(action) ? 5 : 1;
    assert(argument >= 0 && argument < count, 'unknown resource-read argument');
  }, 'resource-read');
}

export function checkCoverage(traces) {
  const transitions = traces.flatMap((trace) => trace.slice(1).map((to, index) => ({
    scenario: trace[0].event[1], from: trace[index], to,
  })));
  const witness = (predicate) => transitions.some(predicate);
  const outcome = (scenario, action, kind, result, before = () => true) =>
    witness(({ scenario: s, from, to }) => s === scenario && to.event[0] === action &&
      to.event[1] === kind && to.observation[8] === result && before(from.observation, to.observation));
  const coverage = {
    allScenarios: new Set(traces.map((trace) => trace[0].event[1])).size === scenarioCount,
    allProofKindsAtEveryMainGate: [0, 1, 2, 3, 4].every((scenario) =>
      [6, 7, 8].every((action) => [0, 1, 2, 3, 4].every((kind) =>
        witness(({ scenario: s, to }) => s === scenario && to.event[0] === action && to.event[1] === kind)))),
    partialReadWithOtherResourceMissing: outcome(0, 6, 0, 1, (o) => o[1] === 3 && o[2] === 0),
    scopeDoesNotDiscloseOldSource: outcome(1, 7, 0, 2, (o) => o[2] === 0),
    cachedMaterialDoesNotDisclose: outcome(1, 6, 0, 0, (o) => o[3] === 1 && o[2] === 0),
    pendingMemberIsNotAdmitted: outcome(2, 7, 0, 0, (o) => o[2] === 0 && o[5] === 0),
    completedMemberStillNeedsOldSource: outcome(2, 7, 0, 2, (o) => o[2] === 3 && o[5] === 1),
    originalSourceNeedsNoPendingGrant: outcome(4, 7, 0, 3, (o) => o[2] === 0),
    wholeHistoryCannotFilterPrivateFacts: outcome(4, 8, 0, 0, (o) => o[2] === 0),
    completedSelectedGrantDiscloses: outcome(1, 7, 0, 3, (o) => o[2] === 1),
    currentPhaseUnsealedFactReads: outcome(3, 6, 0, 1, (o) => o[0] === 1 && o[2] === 0),
    finalTipClosesUnsealedFact: outcome(3, 7, 0, 2, (o) => o[0] === 2 && o[2] === 0),
    finalHistoryExcludesClosedCandidate: outcome(3, 8, 0, 1, (o, to) => o[0] === 2 && to[9] === 3),
    emptyEvidenceWaits: outcome(0, 6, 1, 0, (o) => o[2] === 0),
    staleTipRejected: outcome(0, 6, 2, 0),
    missingAbsenceRejected: outcome(0, 6, 4, 0, (o) => o[2] === 0),
    wrongResourceRejected: outcome(0, 6, 3, 0),
    completedPredecessorReanchorsSuffix: outcome(0, 6, 4, 1, (o) => o[2] === 1),
    settledReadsNeedNoProofs: outcome(0, 6, 1, 1, (o) => o[2] === 3),
    openingActuallyProducesFragments: outcome(0, 9, 0, 1),
    completionInvalidatesCachedHandle: outcome(0, 9, 0, 0, (o) => o[6] === 1 && o[2] > 0),
    failedFullCompletionIsAtomic: outcome(0, 4, 0, 0, (o, to) => o[1] === 3 && to[2] === o[2] && to[10] === o[10]),
    fullCompletionRemainsAvailable: outcome(0, 5, 0, 1, (o, to) => o[1] === 7 && to[2] === 3),
    noNewSecretFromPartialRead: outcome(0, 12, 0, 0, (o) => o[2] === 0 && o[6] === 1),
    intakeDoesNotRequireFullSeal: outcome(0, 13, 0, 3, (o) => o[2] === 0 && o[1] === 3),
    intakeRequiresOriginalSource: outcome(1, 13, 0, 2, (o) => o[2] === 0),
    cachedMaterialDoesNotAuthorizeIntake: outcome(1, 13, 0, 2, (o) => o[3] === 1 && o[2] === 0),
    currentMaterialBeforeFullSeal: outcome(3, 14, 0, 1, (o, to) => o[2] === 0 && to[3] === 1),
    currentMaterialDoesNotOpenSecret: outcome(3, 12, 0, 0, (o) => o[2] === 0 && o[3] === 1),
    currentMaterialDoesNotSurviveMissingDistribution: outcome(3, 14, 0, 0, (o) => o[0] === 2 && o[3] === 1),
    cachedCurrentMaterialDoesNotBypassRecipientChanges: [14, 15].every((scenario) =>
      outcome(scenario, 14, 0, 0, (o) => o[4] === 1 && o[3] === 1)),
    ancestorMaterialAfterHeadDistributionCleared: outcome(3, 15, 0, 1, (o) => o[0] === 2 && o[2] === 0),
    ancestorMaterialDoesNotRestoreOutput: outcome(3, 12, 0, 0, (o) => o[0] === 2 && o[3] === 1),
    ancestorMaterialDoesNotAdmitRejoinedMember: outcome(12, 15, 0, 1, (o, to) =>
      o[4] === 1 && to[5] === 0 && to[3] === 1),
    cachedAncestorMaterialStillChecksSourceAndRecipients: [6, 7, 8, 14, 15].every((scenario) =>
      outcome(scenario, 15, 0, 0, (o) => o[4] === 1 && o[3] === 1)),
    additiveEnrollmentPreservesAncestorMaterial: outcome(9, 15, 0, 1, (o) => o[4] === 1 && o[3] === 1),
    intakeRequiresAdmittedMember: outcome(2, 13, 0, 0, (o) => o[2] === 0),
    intakeCanPreserveClosedCandidate: outcome(3, 13, 0, 3, (o) => o[0] === 2),
    completedSourceGrantAuthorizesIntake: outcome(1, 13, 0, 3, (o) => o[2] === 1),
    intakeCannotReuseRemovedAdmission: outcome(12, 13, 0, 0, (o) => o[4] === 1),
    currentUnconfirmedAuthorReads: outcome(14, 7, 0, 3, (o) => o[4] === 0),
    retiredUnconfirmedAuthorCannotReopen: outcome(14, 7, 0, 2, (o) => o[4] === 1),
    retiredCandidateRemainsRetained: outcome(14, 13, 0, 3, (o) => o[4] === 1 && o[1] === 11),
    retiredCandidateExcludedFromHistory: outcome(14, 8, 0, 1, (o, to) => o[4] === 1 && to[9] === 3),
    verifiedRetiredAuthorStillReads: outcome(15, 7, 0, 3, (o) => o[4] === 1),
    verifiedRetiredAuthorStillContributesToHistory: outcome(15, 8, 0, 1, (o, to) => o[4] === 1 && to[9] === 11),
    everyDisturbanceInvalidatesOldFragments: Array.from({ length: 9 }, (_, i) => i + 5)
      .every((scenario) => outcome(scenario, 9, 0, 0, (o) => o[4] === 1 && o[6] === 1)),
    oldProofsDoNotFollowNewTip: outcome(5, 6, 0, 0, (o) => o[4] === 1),
    forkBlocksReopening: outcome(6, 6, 0, 0, (o) => o[4] === 1),
    recoveryDoesNotPromoteAbandonedFact: outcome(7, 6, 0, 0, (o) => o[4] === 1),
    freezeBlocksReopening: outcome(8, 6, 0, 0, (o) => o[4] === 1),
    identityChangeRequiresFreshHandle: outcome(9, 6, 0, 1, (o, to) => o[4] === 1 && to[7] === 1),
    unlockDoesNotReviveOldHandle: outcome(10, 9, 0, 0, (o) => o[4] === 2 && o[6] === 1),
    unlockedFreshHandleWorks: outcome(10, 6, 0, 1, (o, to) => o[4] === 2 && to[7] === 1),
    competingGenesisRequiresRequalification: outcome(11, 6, 0, 1, (o, to) => o[4] === 1 && to[7] === 1),
    removalAndRejoinCannotReuseAdmission: outcome(12, 6, 0, 0, (o) => o[4] === 1 && o[5] === 0),
    foreignKernelRequiresNewHandle: outcome(13, 6, 0, 1, (o, to) => o[4] === 1 && to[7] === 1),
  };
  for (const [name, covered] of Object.entries(coverage)) {
    assert(covered, `model lost required resource-read witness: ${name}`);
  }
  return coverage;
}
