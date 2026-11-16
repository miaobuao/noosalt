const violation =
  /(Action property (PhaseOneNeverCommits|QualificationRequiredForStep|RejectedInputIsAtomic|DeviceCommitEndsDeviceSession|OldRoundNeverRevives|UserSetupBlocksBootstrap|InvalidInputsNeverCommit|BootstrapAnchorCommitsFirst|RecoveryPreservesPendingUpdate|RestartUsesOnlyDurableState)|Invariant (TypeOK|TopologicalCommit|CompletionRequiresTargets|BootstrapHasNoDeviceSession)) is violated( by the initial state)?[:.]/;

export const modelMutations = [
  {
    name: 'round-ignore-usable-guard',
    before: "ELSE IF ~Usable THEN\n                 /\\ result' = 9",
    after: "ELSE IF FALSE THEN\n                 /\\ result' = 9",
    violation,
  },
  {
    name: 'round-unavailable-clears-requested',
    before:
      "IF requested = node THEN\n               /\\ result' = 5\n               /\\ UNCHANGED <<activeSet, readySet, commitQueue, stack, requested, bootstrapAnchor, roundLive>>",
    after:
      "IF requested = node THEN\n               /\\ requested' = -1\n               /\\ result' = 5\n               /\\ UNCHANGED <<activeSet, readySet, commitQueue, stack, bootstrapAnchor, roundLive>>",
    violation,
  },
  {
    name: 'round-accept-wrong-scope-reply',
    before:
      "ELSE IF kind = 2 THEN\n           /\\ result' = 6",
    after:
      "ELSE IF FALSE THEN\n           /\\ result' = 6",
    violation,
  },
  {
    name: 'round-accept-bad-precheck-signature',
    before: "ELSE IF scenario = 5 /\\ targetKind = 0 THEN",
    after: "ELSE IF FALSE /\\ scenario = 5 /\\ targetKind = 0 THEN",
    violation,
  },
  {
    name: 'round-accept-bad-management-preview',
    before: "ELSE IF scenario = 5 /\\ targetKind = 1 THEN",
    after: "ELSE IF FALSE /\\ scenario = 5 /\\ targetKind = 1 THEN",
    violation,
  },
  {
    name: 'round-accept-replacement-genesis',
    before: "ELSE IF scenario = 5 /\\ targetKind = 2 THEN",
    after: "ELSE IF FALSE /\\ scenario = 5 /\\ targetKind = 2 THEN",
    violation,
  },
  {
    name: 'round-commit-keeps-old-device-session',
    before: "/\\ live' = FALSE\n                     /\\ commitQueue' = Tail(commitQueue)",
    after: "/\\ live' = live\n                     /\\ commitQueue' = Tail(commitQueue)",
    violation,
  },
  {
    name: 'round-unlock-revives-round',
    before:
      "/\\ locked' = FALSE /\\ result' = 12\n    /\\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, live, roundLive",
    after:
      "/\\ locked' = FALSE /\\ roundLive' = TRUE /\\ result' = 12\n    /\\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, pending, blocked, live",
    violation,
  },
  {
    name: 'round-ignore-user-setup-conflict',
    before: 'ELSE IF recoveryMode /\\ userSetup THEN',
    after: 'ELSE IF FALSE THEN',
    violation,
  },
  {
    name: 'round-skip-missing-ancestors',
    before: 'LET missing == MissingParentsReversed(node, readySet)',
    after: 'LET missing == <<>>',
    violation,
  },
  {
    name: 'round-recovery-forgets-pending',
    before: "durable' = (IF pending # -1 THEN durable \\cup {pending} ELSE durable)",
    after: "durable' = durable",
    violation,
  },
  {
    name: 'round-restart-promotes-pending',
    before: '/\\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, durable, locked, disturbed, faultUsed',
    after:
      "/\\ durable' = (IF pending # -1 THEN durable \\cup {pending} ELSE durable)\n    /\\ UNCHANGED <<scenario, phase, recoveryMode, targetKind, locked, disturbed, faultUsed",
    violation,
  },
  {
    name: 'round-bootstrap-grants-device-session',
    before: '/\\ live = (scenario \\notin {1, 4})',
    after: '/\\ live = TRUE',
    violation,
  },
];
