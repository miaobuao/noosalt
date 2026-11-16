const violation =
  /(Action property (QualificationRequiredForStep|PhaseOneNeverCommits|RejectedInputIsAtomic|BootstrapRequiresExpectedGenesis|NonParticipantNeverBootstraps|UnauthorizedControlNeverQueriesParticipant|WaitingSealNeverCommitsOrSettles|HostRetirementSuspendsPendingObserve|DomainCommitPreservesDeviceSession|OldRoundNeverRevives|RecoveryPreservesPendingUpdate|RestartUsesOnlyDurableState)|Invariant (TypeOK|SettledSubsetDurable|TopologicalCommitAndSettlement|CompletionRequiresTargets)) is violated( by the initial state)?[:.]/;

export const modelMutations = [
  {
    name: 'domain-round-ignore-usable-guard',
    before: '             ELSE IF ~Usable THEN\n                 /\\ result\' = 9',
    after: '             ELSE IF FALSE THEN\n                 /\\ result\' = 9',
    violation,
  },
  {
    name: 'domain-round-allow-empty-genesis-anchor',
    before: '    /\\ IF kind = 5 THEN\n           /\\ ~noAnchorTried\n           /\\ noAnchorTried\' = TRUE\n           /\\ result\' = 8\n           /\\ UNCHANGED <<phase, targetKind, stack, roundLive>>',
    after: '    /\\ IF kind = 5 THEN\n           /\\ ~noAnchorTried\n           /\\ noAnchorTried\' = TRUE\n           /\\ result\' = 12\n           /\\ UNCHANGED <<phase, targetKind, stack, roundLive>>',
    violation,
  },
  {
    name: 'domain-round-accept-wrong-genesis-anchor',
    before: '       ELSE IF scenario = 3 /\\ targetKind = 0 /\\ node = 3 THEN\n           /\\ result\' = 0',
    after: '       ELSE IF FALSE /\\ scenario = 3 /\\ targetKind = 0 /\\ node = 3 THEN\n           /\\ result\' = 0',
    violation,
  },
  {
    name: 'domain-round-skip-participant-check',
    before: '                 \\/ (scenario = 3 /\\ targetKind \\in {1, 2})',
    after: '                 \\/ (scenario = 3 /\\ targetKind \\in {2})',
    violation,
  },
  {
    name: 'domain-round-query-user-before-provenance',
    before: '           willNeedCarol == enteringPreview /\\ scenario = 0 /\\ ~carolRetained',
    after: '           willNeedCarol == enteringPreview /\\ ((scenario = 0 /\\ ~carolRetained) \\/ (scenario = 3 /\\ targetKind = 2))',
    violation,
  },
  {
    name: 'domain-round-commit-kills-device-session',
    before: '                        /\\ commitCalls\' = commitCalls + (IF item \\in durable THEN 0 ELSE 1)\n                        /\\ result\' = 3\n                        /\\ UNCHANGED <<phase, pending, blocked, live, roundLive, suspended, asked,',
    after: '                        /\\ commitCalls\' = commitCalls + (IF item \\in durable THEN 0 ELSE 1)\n                        /\\ live\' = FALSE\n                        /\\ result\' = 3\n                        /\\ UNCHANGED <<phase, pending, blocked, roundLive, suspended, asked,',
    violation,
  },
  {
    name: 'domain-round-skip-empty-recovery-settlement',
    before: '    IF scenario = 1 /\\ targetKind = 0 /\\ 1 \\in readySet THEN <<1, 2, 3, 6, 4>>',
    after: '    IF scenario = 1 /\\ targetKind = 0 /\\ 1 \\in readySet THEN <<1, 2, 3, 4>>',
    violation,
  },
  {
    name: 'domain-round-auto-settle-non-empty-seal',
    before: '           willFailPreview == enteringPreview /\\\n               ( (scenario = 1 /\\ targetKind = 1)',
    after: '           willFailPreview == enteringPreview /\\\n               ( (scenario = 1 /\\ targetKind = 1 /\\ FALSE)',
    violation,
  },
  {
    name: 'domain-round-skip-repreview-after-host-retirement',
    before: '                 \\/ (scenario = 3 /\\ targetKind = 3 /\\ suspended) )',
    after: '                 \\/ FALSE )',
    violation,
  },
  {
    name: 'domain-round-unlock-revives-round',
    before: 'Unlock ==\n    /\\ scenario = 3 /\\ locked\n    /\\ locked\' = FALSE /\\ result\' = 12\n    /\\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,\n                   roundLive,',
    after: 'Unlock ==\n    /\\ scenario = 3 /\\ locked\n    /\\ locked\' = FALSE /\\ roundLive\' = TRUE /\\ result\' = 12\n    /\\ UNCHANGED <<scenario, phase, targetKind, durable, settled, established, pending, blocked, live,',
    violation,
  },
  {
    name: 'domain-round-unavailable-clears-requested',
    before: '           IF requested = node THEN\n               /\\ result\' = 5\n               /\\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, requested, bootstrapAnchor, roundLive>>',
    after: '           IF requested = node THEN\n               /\\ requested\' = -1\n               /\\ result\' = 5\n               /\\ UNCHANGED <<activeSet, readySet, stagedOrder, stack, bootstrapAnchor, roundLive>>',
    violation,
  },
  {
    name: 'domain-round-skip-missing-ancestors',
    before: 'MissingParentsReversed(n, rSet) ==\n    LET ps == Parents(n)',
    after: 'MissingParentsReversed(n, rSet) ==\n    IF TRUE THEN <<>> ELSE LET ps == Parents(n)',
    violation,
  },
  {
    name: 'domain-round-recovery-forgets-pending',
    before: '    /\\ durable\' = (IF pending # -1 THEN durable \\cup {pending} ELSE durable)',
    after: '    /\\ durable\' = durable',
    violation,
  },
  {
    name: 'domain-round-restart-promotes-pending',
    before: 'Restart ==\n    /\\ blocked /\\ scenario = 2\n    /\\ pending\' = -1 /\\ blocked\' = FALSE /\\ live\' = FALSE /\\ roundLive\' = FALSE /\\ result\' = 12\n    /\\ UNCHANGED <<scenario, phase, targetKind, durable,',
    after: 'Restart ==\n    /\\ blocked /\\ scenario = 2\n    /\\ durable\' = (IF pending # -1 THEN durable \\cup {pending} ELSE durable)\n    /\\ pending\' = -1 /\\ blocked\' = FALSE /\\ live\' = FALSE /\\ roundLive\' = FALSE /\\ result\' = 12\n    /\\ UNCHANGED <<scenario, phase, targetKind,',
    violation,
  },
  {
    name: 'domain-round-external-mutation-keeps-round',
    before: '    /\\ externalMut\' = TRUE /\\ roundLive\' = FALSE /\\ commitCalls\' = commitCalls + 1',
    after: '    /\\ externalMut\' = TRUE /\\ roundLive\' = TRUE /\\ commitCalls\' = commitCalls + 1',
    violation,
  },
];
