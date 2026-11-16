const violation = /(Invariant (NoPendingMemberBootstrap|NoLocalNonMemberView|NoDisclosureDuringForkOrSuspension|NoDisclosureWithoutLiveSession)|Action property (NoUnauthorizedView|ImmediateRemovalRevokesReader|StaleViewNeverDisclosesOrRevives|UnavailableRequiresValidReadyViewAndZeroIo|OtherMemberUpdateInvalidatesViewKeepingSession|StorageUncertaintyFailsClosed|ReadActionsPreserveDomainState)) is violated\./;

export const modelMutations = [
  {
    name: 'view-ignore-session',
    before: 'ViewCanOpen ==\n    /\\ ~locked\n    /\\ ~storageUncertain\n    /\\ sessionLive',
    after: 'ViewCanOpen ==\n    /\\ ~locked\n    /\\ ~storageUncertain',
    violation,
  },
  {
    name: 'open-pending-peer',
    before: '    /\\ localAdmitted\n    /\\ peerAdmitted',
    after: '    /\\ localAdmitted',
    violation,
  },
  {
    name: 'open-nonmember-local',
    before: '    /\\ localAdmitted\n    /\\ peerAdmitted',
    after: '    /\\ peerAdmitted',
    violation,
  },
  {
    name: 'allow-fork-head',
    before: '    /\\ status \\in {0, 1}',
    after: '    /\\ status \\in {0, 1, 2}',
    violation,
  },
  {
    name: 'allow-suspended-mgmt',
    before: '    /\\ ~mgmtSuspended',
    after: '    /\\ TRUE',
    violation,
  },
  {
    name: 'removal-waits-for-seal',
    before: '    /\\ peerAdmitted\' = FALSE',
    after: '    /\\ UNCHANGED peerAdmitted',
    violation,
  },
  {
    name: 'other-domain-io-or-disclose',
    before: '    \\/ (k = 5 /\\ hasRec)',
    after: '    \\/ (k = 5 /\\ hasRec)\n    \\/ k = 6',
    violation,
  },
  {
    name: 'storage-uncertain-is-unavailable',
    before: '       IN /\\ result\' = (IF ~ok THEN 0 ELSE IF found THEN 1 ELSE 2)',
    after: '       IN /\\ result\' = (IF storageUncertain THEN 2 ELSE IF ~ok THEN 0 ELSE IF found THEN 1 ELSE 2)',
    violation,
  },
  {
    name: 'unlock-revives-view',
    before: 'Unlock ==\n    /\\ locked\n    /\\ locked\' = FALSE\n    /\\ result\' = 1 /\\ didRead\' = 0\n    /\\ UNCHANGED <<\n        scenario, status, head, hasRot, hasRem, hasRec,\n        localAdmitted, peerAdmitted, mgmtSuspended, storageUncertain,\n        sessionLive, view, disturbance\n       >>',
    after: 'Unlock ==\n    /\\ locked\n    /\\ locked\' = FALSE\n    /\\ view\' = (IF view = 2 THEN 1 ELSE view)\n    /\\ result\' = 1 /\\ didRead\' = 0\n    /\\ UNCHANGED <<\n        scenario, status, head, hasRot, hasRem, hasRec,\n        localAdmitted, peerAdmitted, mgmtSuspended, storageUncertain,\n        sessionLive, disturbance\n       >>',
    violation,
  },
  {
    name: 'reauth-revives-view',
    before: 'Reauthenticate ==\n    /\\ scenario = 0 /\\ ~sessionLive /\\ ~locked /\\ ~storageUncertain /\\ disturbance \\in {6, 7, 8}\n    /\\ sessionLive\' = TRUE\n    /\\ result\' = 1 /\\ didRead\' = 0\n    /\\ UNCHANGED <<\n        scenario, status, head, hasRot, hasRem, hasRec,\n        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,\n        view, disturbance\n       >>',
    after: 'Reauthenticate ==\n    /\\ scenario = 0 /\\ ~sessionLive /\\ ~locked /\\ ~storageUncertain /\\ disturbance \\in {6, 7, 8}\n    /\\ sessionLive\' = TRUE\n    /\\ view\' = (IF view = 2 THEN 1 ELSE view)\n    /\\ result\' = 1 /\\ didRead\' = 0\n    /\\ UNCHANGED <<\n        scenario, status, head, hasRot, hasRem, hasRec,\n        localAdmitted, peerAdmitted, mgmtSuspended, locked, storageUncertain,\n        disturbance\n       >>',
    violation,
  },
  {
    name: 'other-member-update-keeps-old-view',
    before: 'UpdateOtherMember ==\n    /\\ scenario = 0 /\\ status = 0 /\\ ~mgmtSuspended /\\ disturbance = 0\n    /\\ ~locked /\\ ~storageUncertain /\\ view = 1\n    /\\ view\' = StaleIfOpen(view)',
    after: 'UpdateOtherMember ==\n    /\\ scenario = 0 /\\ status = 0 /\\ ~mgmtSuspended /\\ disturbance = 0\n    /\\ ~locked /\\ ~storageUncertain /\\ view = 1\n    /\\ view\' = view',
    violation,
  },
  {
    name: 'stale-view-queries-original',
    before: 'ViewCanServe == ViewCanOpen /\\ view = 1',
    after: 'ViewCanServe == ViewCanOpen /\\ view # 0',
    violation,
  },
];
