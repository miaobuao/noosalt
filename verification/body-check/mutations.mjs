const safety = /Invariant (TypeOK|ResultsMatchOracle|CleanupMatchesOwnership|EvidenceRequiresFreshCompletion) is violated\./;

export const modelMutations = [
  { name: 'body-step-ignores-qualification', before: 'accepted == Qualified /\\ (Complete \\/ (mode = 0 /\\ position < Count))', after: 'accepted == (Complete \\/ (mode = 0 /\\ position < Count))', violation: safety },
  { name: 'body-invalid-input-advances', before: 'advanced == Qualified /\\ ~Complete /\\ mode = 0 /\\ position < Count', after: 'advanced == Qualified /\\ ~Complete /\\ position < Count', violation: safety },
  { name: 'body-finish-ignores-qualification', before: 'accepted == Qualified /\\ Complete', after: 'accepted == Complete', violation: safety },
  { name: 'body-finish-accepts-prefix', before: 'accepted == Qualified /\\ Complete', after: 'accepted == Qualified', violation: safety },
  { name: 'body-finish-bypasses-private-context', before: 'Complete == position = Count /\\ scenario # 2', after: 'Complete == position = Count', violation: safety },
  { name: 'body-finish-leaks-lease',
    before: "expected' = Bit(status = 0 /\\ position = Count /\\ scenario # 2)\n    /\\ owned' = FALSE /\\ tracked' = FALSE /\\ pending' = FALSE",
    after: "expected' = Bit(status = 0 /\\ position = Count /\\ scenario # 2)\n    /\\ owned' = FALSE /\\ tracked' = tracked /\\ pending' = FALSE", violation: safety },
  { name: 'body-drop-loses-cleanup', before: "pending' = (status # 2)", after: "pending' = FALSE", violation: safety },
];
