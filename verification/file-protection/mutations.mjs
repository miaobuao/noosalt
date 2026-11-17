const safety = /(Invariant (TypeOK|ResultsMatchOracle|ExtraReplicaRequiresActiveVerifiedTarget|ReceiptAloneNeverVerifiesReplica|OriginalsAndBundlesStayProtected)|Action property (CheckFailureClearedOnlyByVerifiedCheck|PreparedProtectionMonotonic)) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'non-durable-target-approved',
    before: 'LET accepted == mode = 0 /\\ approval \\in {0, 1} /\\ (scenario # 1 \\/ peerActive)',
    after: 'LET accepted == approval \\in {0, 1} /\\ (scenario # 1 \\/ peerActive)',
    violation: safety,
  },
  {
    name: 'prepare-without-approved-target',
    before: 'LET accepted == prepared \\/ TargetActive',
    after: 'LET accepted == TRUE',
    violation: safety,
  },
  {
    name: 'receipt-alone-marks-replica-verified',
    before: 'ELSE IF replica = 0 THEN 1',
    after: 'ELSE IF replica = 0 THEN 2',
    violation: safety,
  },
  {
    name: 'receipt-replay-clears-check-failure',
    before: 'ELSE IF sameReceipt THEN replica',
    after: 'ELSE IF sameReceipt THEN 1',
    violation: safety,
  },
  {
    name: 'store-migration-keeps-stale-verification',
    before: 'ELSE IF replica = 3 THEN 3\n                         ELSE 1)',
    after: 'ELSE replica)',
    violation: safety,
  },
  {
    name: 'finish-accepts-incomplete-replica-check',
    before: 'LET accepted == CheckQualified /\\ checkPos = TotalSteps',
    after: 'LET accepted == CheckQualified',
    violation: safety,
  },
  {
    name: 'finish-ignores-target-invalidation',
    before: 'LET accepted == CheckQualified /\\ checkPos = TotalSteps',
    after: 'LET accepted == checking /\\ checkPos = TotalSteps',
    violation: safety,
  },
  {
    name: 'revoked-or-retired-target-stays-extra-verified',
    before: 'ELSE IF replica = 2 /\\ TargetActive THEN 2',
    after: 'ELSE IF replica = 2 THEN 2',
    violation: safety,
  },
  {
    name: 'revocation-drops-bundle-protection-root',
    before: 'ProtectedMask == IF prepared THEN 3 ELSE 1',
    after: 'ProtectedMask == IF prepared /\\ approval # 2 THEN 3 ELSE 1',
    violation: safety,
  },
];
