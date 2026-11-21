export { replaceOnce } from '../mutation.mjs';

const lockViolation = /Invariant SingleLockHolder is violated\./;
const epochViolation = /Invariant MonotonicEpochFencing is violated\./;
const blockedViolation = /(Invariant (NoWriteWhenBlocked|LinearRevisionHistory)|Action property StorageSafetyTransitions) is violated\./;
const revisionViolation = /(Invariant LinearRevisionHistory|Action property StorageSafetyTransitions) is violated\./;
const livenessViolation = /Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'allow-concurrent-lock-holders',
    before: '    /\\ LET outcome == IF holders = {} THEN 1 ELSE 2',
    after: '    /\\ LET outcome == 1',
    violation: lockViolation,
  },
  {
    name: 'skip-epoch-increment-on-acquire',
    before: '                 /\\ writerEpoch\' = writerEpoch + 1\n                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]',
    after: '                 /\\ writerEpoch\' = writerEpoch\n                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch]',
    violation: epochViolation,
  },
  {
    name: 'allow-stale-epoch-write',
    before: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF usedEpoch < writerEpoch \\/ usedEpoch < persistedEpoch \\/ usedEpoch = 0 THEN 5\n               ELSE 1',
    after: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF FALSE THEN 5\n               ELSE 1',
    violation: epochViolation,
  },
  {
    name: 'allow-write-without-lock',
    before: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF usedEpoch < writerEpoch \\/ usedEpoch < persistedEpoch \\/ usedEpoch = 0 THEN 5',
    after: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF FALSE THEN 4\n               ELSE IF usedEpoch < writerEpoch \\/ usedEpoch < persistedEpoch \\/ usedEpoch = 0 THEN 5',
    violation: epochViolation,
  },
  {
    name: 'allow-write-when-blocked',
    before: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF tabEpoch[tab] < writerEpoch \\/ tabEpoch[tab] < persistedEpoch \\/ tabEpoch[tab] = 0 THEN 5',
    after: '    /\\ LET outcome ==\n               IF FALSE THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF tabEpoch[tab] < writerEpoch \\/ tabEpoch[tab] < persistedEpoch \\/ tabEpoch[tab] = 0 THEN 5',
    violation: blockedViolation,
  },
  {
    name: 'recover-skips-revision-reconcile',
    before: 'RecoverTab(tab) ==\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2\n    /\\ (holders = {} \\/ tab \\in holders)\n    /\\ tabPhase\' = [tabPhase EXCEPT ![tab] = 0]\n    /\\ tabViewRev\' = [tabViewRev EXCEPT ![tab] = persistedRev]',
    after: 'RecoverTab(tab) ==\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2\n    /\\ (holders = {} \\/ tab \\in holders)\n    /\\ tabPhase\' = [tabPhase EXCEPT ![tab] = 0]\n    /\\ tabViewRev\' = tabViewRev',
    violation: revisionViolation,
  },
  {
    name: 'acquire-skips-idb-hydration',
    before: '                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]\n                 /\\ tabViewRev\' = [tabViewRev EXCEPT ![tab] = persistedRev]',
    after: '                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]\n                 /\\ tabViewRev\' = tabViewRev',
    violation: revisionViolation,
  },
  {
    name: 'recover-never-runs',
    before: 'RecoverTab(tab) ==\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2',
    after: 'RecoverTab(tab) ==\n    /\\ FALSE\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2',
    violation: livenessViolation,
  },
];
