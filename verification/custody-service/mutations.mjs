const safety = /(Invariant (TypeOK|ResultsMatchOracle|CustodianHoldsZeroSpaceSecrets|ReceiptRequiresActiveServiceAndCompleteClosure|InactiveLiveServiceDisclosesNothing|AcceptedBackupsStayProtected|PhysicalLossDetectedBeforeDisclosure)|Action property (AcceptedBundleMonotonic|ReceiptMonotonic)) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'volatile-custody-approval-accepted',
    before: 'LET ok == mode = 0 /\\ approval \\in {0, 1}',
    after: 'LET ok == approval \\in {0, 1}',
    violation: safety,
  },
  {
    name: 'unapproved-offer-accepts-bundle',
    before: 'LET ok == mode = 0 /\\ LiveCustodyActive',
    after: 'LET ok == mode = 0 /\\ uploaderActive',
    violation: safety,
  },
  {
    name: 'incomplete-closure-issues-receipt',
    before: 'complete == ok /\\ nextMask = FullMask',
    after: 'complete == ok',
    violation: safety,
  },
  {
    name: 'revoked-service-still-discloses-on-live-check',
    before: 'LET ok == LiveCustodyActive /\\ accepted\n                 /\\ (kind = 0',
    after: 'LET ok == uploaderActive /\\ accepted\n                 /\\ (kind = 0',
    violation: safety,
  },
  {
    name: 'physical-loss-cached-receipt-skips-repair',
    before: 'complete == ok /\\ objMask = FullMask',
    after: 'complete == ok /\\ (objMask = FullMask \\/ receipt)',
    violation: safety,
  },
  {
    name: 'physical-loss-still-passes-cold-body-fetch',
    before: 'LET ok == accepted /\\ (kind \\in {0, 1} \\/ HasObj(ColdTargetIdx))',
    after: 'LET ok == accepted',
    violation: safety,
  },
  {
    name: 'revocation-drops-custody-retention-root',
    before: 'ProtectedRoot == Bit(accepted)',
    after: 'ProtectedRoot == Bit(accepted /\\ approval # 2)',
    violation: safety,
  },
];
