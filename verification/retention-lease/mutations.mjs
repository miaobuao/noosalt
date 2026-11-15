const safety = /Invariant (TypeOK|LastResultMatchesOracle|TrackedMatchesOwnership|LiveReadersBlockCollection|PersistentRootsSurvive) is violated\./;

export const modelMutations = [
  { name: 'lease-drop-loses-cleanup', before: "pending' = (IF born[slot] = epoch THEN pending \\cup {slot} ELSE pending)", after: "pending' = pending", violation: safety },
  { name: 'lease-drop-reaches-new-owner', before: "pending' = (IF born[slot] = epoch THEN pending \\cup {slot} ELSE pending)", after: "pending' = pending \\cup {slot}", violation: safety },
  { name: 'lease-reap-releases-live-readers', before: "Reap == /\\ tracked' = tracked \\ pending", after: "Reap == /\\ tracked' = {}", violation: safety },
  { name: 'lease-acquire-skips-cleanup', before: "tracked' = (tracked \\ pending) \\cup (IF accepted THEN {2} ELSE {})", after: "tracked' = tracked \\cup (IF accepted THEN {2} ELSE {})", violation: safety },
  { name: 'lease-mark-accepts-stale-revision', before: 'planRevision = revision + Cardinality(pending) /\\ selection \\subseteq Free(tracked \\ pending, marks)', after: 'selection \\subseteq Free(tracked \\ pending, marks)', violation: safety },
  { name: 'lease-recovery-keeps-old-cancellations', before: "Recover == /\\ epoch = 0 /\\ epoch' = 1 /\\ tracked' = {} /\\ pending' = {}", after: "Recover == /\\ epoch = 0 /\\ epoch' = 1 /\\ tracked' = {} /\\ pending' = pending", violation: safety },
];
