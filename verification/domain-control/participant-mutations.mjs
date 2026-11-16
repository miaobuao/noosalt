const violation = /(Invariant (ViewBarriersFailClosed|ThirdPartyCommitPreservesDeviceSession)|Action property (NoNonParticipantOracle|UnsyncedParticipantIsUnavailableZeroIo|RemovedHistoricalAuthorServed|StaleViewNeverDiscloses|CurrentMemberUpdateInvalidatesViewKeepingSession|WrongProfileGenesisRejected|EstablishedIdentityRejectsAnchorReplacement|PeerAdvanceRetiresNewDeviceIntake|DisturbedRoundRejectsProgress)) is violated\./;

export const modelMutations = [
  {
    name: 'leak-other-space-user',
    before: 'IsDomainParticipant(u) == u \\in {1, 2, 3}',
    after: 'IsDomainParticipant(u) == u \\in {1, 2, 3, 4}',
    violation,
  },
  {
    name: 'drop-removed-historical-participant',
    before: 'IsDomainParticipant(u) == u \\in {1, 2, 3}',
    after: 'IsDomainParticipant(u) == u \\in {1, 3}',
    violation,
  },
  {
    name: 'read-before-participant-check',
    before: '           found == ok /\\ IsDomainParticipant(u) /\\ HasRetainedIdentity(u) /\\ ParticipantRetained(u, node)',
    after: '           found == ok /\\ HasRetainedIdentity(u) /\\ ParticipantRetained(u, node)',
    violation,
  },
  {
    name: 'unsynced-returns-error-oracle',
    before: '    /\\ result\' = (IF ~ViewCanServe THEN 0\n                  ELSE IF IsDomainParticipant(u) /\\ HasRetainedIdentity(u) THEN 1\n                  ELSE 2)',
    after: '    /\\ result\' = (IF ~ViewCanServe THEN 0\n                  ELSE IF u = 3 THEN 0\n                  ELSE IF IsDomainParticipant(u) /\\ HasRetainedIdentity(u) THEN 1\n                  ELSE 2)',
    violation,
  },
  {
    name: 'locked-degrades-to-unavailable',
    before: '    /\\ result\' = (IF ~ViewCanServe THEN 0\n                  ELSE IF IsDomainParticipant(u) /\\ HasRetainedIdentity(u) THEN 1\n                  ELSE 2)',
    after: '    /\\ result\' = (IF locked THEN 2\n                  ELSE IF ~ViewCanServe THEN 0\n                  ELSE IF IsDomainParticipant(u) /\\ HasRetainedIdentity(u) THEN 1\n                  ELSE 2)',
    violation,
  },
  {
    name: 'storage-uncertain-degrades-to-unavailable',
    before: '       IN /\\ result\' = (IF ~ok THEN 0 ELSE IF found THEN 1 ELSE 2)',
    after: '       IN /\\ result\' = (IF storageUncertain THEN 2 ELSE IF ~ok THEN 0 ELSE IF found THEN 1 ELSE 2)',
    violation,
  },
  {
    name: 'carol-update-keeps-old-view',
    before: 'ForkCarol ==\n    /\\ scenario = 0 /\\ disturbance = 0 /\\ carolState = 1 /\\ view = 1\n    /\\ ~locked /\\ ~storageUncertain\n    /\\ carolState\' = 2\n    /\\ view\' = StaleIfOpen(view)',
    after: 'ForkCarol ==\n    /\\ scenario = 0 /\\ disturbance = 0 /\\ carolState = 1 /\\ view = 1\n    /\\ ~locked /\\ ~storageUncertain\n    /\\ carolState\' = 2\n    /\\ view\' = view',
    violation,
  },
  {
    name: 'stale-view-serves-heads',
    before: 'ViewCanServe == ViewCanOpen /\\ view = 1',
    after: 'ViewCanServe == ViewCanOpen /\\ view # 0',
    violation,
  },
  {
    name: 'accept-wrong-profile-genesis',
    before: '       \\/ /\\ scenario = 1 /\\ kind = 2 /\\ phase = 2 /\\ node = 1 /\\ requested = 1 /\\ ~triedBadProf\n          /\\ triedBadProf\' = TRUE\n          /\\ result\' = 0',
    after: '       \\/ /\\ scenario = 1 /\\ kind = 2 /\\ phase = 2 /\\ node = 1 /\\ requested = 1 /\\ ~triedBadProf\n          /\\ triedBadProf\' = TRUE\n          /\\ result\' = 1',
    violation,
  },
  {
    name: 'foreign-commit-kills-session',
    before: '                   \\* Foreign commit preserves DeviceSession!\n                   /\\ UNCHANGED <<phase, requested, bobGen, stagedMask, sessionLive, roundValid>>',
    after: '                   /\\ sessionLive\' = FALSE\n                   /\\ UNCHANGED <<phase, requested, bobGen, stagedMask, roundValid>>',
    violation,
  },
  {
    name: 'allow-established-anchor-replacement',
    before: '    /\\ LET accepted == (carolState = 0)',
    after: '    /\\ LET accepted == TRUE',
    violation,
  },
  {
    name: 'peer-update-allows-new-intake',
    before: '    /\\ LET ok == sessionLive /\\ ~locked /\\ ~storageUncertain /\\ bobGen = 0',
    after: '    /\\ LET ok == sessionLive /\\ ~locked /\\ ~storageUncertain',
    violation,
  },
  {
    name: 'disturbed-round-allows-start',
    before: '    /\\ (scenario # 3 \\/ carolState = 0)',
    after: '    /\\ TRUE',
    violation,
  },
  {
    name: 'round-ignores-session-close',
    before: 'RoundHealthy ==\n    /\\ roundValid\n    /\\ ~locked\n    /\\ ~storageUncertain\n    /\\ sessionLive',
    after: 'RoundHealthy ==\n    /\\ roundValid\n    /\\ ~locked\n    /\\ ~storageUncertain',
    violation,
  },
];
