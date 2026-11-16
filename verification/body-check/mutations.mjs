const safety = /Invariant (TypeOK|ResultsMatchOracle|CleanupMatchesOwnership|EvidenceRequiresFreshCompletion) is violated\./;

export const modelMutations = [
  { name: 'body-step-ignores-qualification', before: 'accepted == Qualified /\\ (Complete \\/ (mode = 0 /\\ position < Count))', after: 'accepted == (Complete \\/ (mode = 0 /\\ position < Count))', violation: safety },
  { name: 'body-invalid-input-advances', before: 'advanced == Qualified /\\ ~Complete /\\ mode = 0 /\\ position < Count', after: 'advanced == Qualified /\\ ~Complete /\\ position < Count', violation: safety },
  { name: 'body-finish-ignores-qualification', before: 'accepted == Qualified /\\ Complete', after: 'accepted == Complete', violation: safety },
  { name: 'body-finish-accepts-prefix', before: 'accepted == Qualified /\\ Complete', after: 'accepted == Qualified', violation: safety },
  { name: 'content-finish-ignores-source-disclosure',
    before: 'accepted == Qualified /\\ Complete /\\ (mode = 0 \\/ scenario # 3)',
    after: 'accepted == Qualified /\\ Complete', violation: safety },
  { name: 'body-finish-bypasses-private-context', before: 'Complete == position = Count /\\ scenario # 2', after: 'Complete == position = Count', violation: safety },
  { name: 'body-finish-leaks-lease',
    before: "owned' = FALSE /\\ tracked' = FALSE /\\ pending' = FALSE\n    /\\ reads' = 0",
    after: "owned' = FALSE /\\ tracked' = tracked /\\ pending' = FALSE\n    /\\ reads' = 0", violation: safety },
  { name: 'body-drop-loses-cleanup', before: "pending' = (status # 2)", after: "pending' = FALSE", violation: safety },
];
