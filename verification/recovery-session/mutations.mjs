const violation = /Action property (OnlyExactRootProofQualifies|EveryFinishConsumesChallenge|OwnOriginalOnly|ReadNeverChangesQualification|HeadsMatchesLiveIdentity|HeadsNeverChangesQualification|InvalidationEndsQualification|OldQualificationNeverRevives) is violated\./;

export const modelMutations = [
  { name: 'accept-substituted-claim', before: 'accepted == Live /\\ kind = 0',
    after: 'accepted == Live /\\ kind \\in {0, 1}', violation },
  { name: 'accept-wrong-root', before: 'accepted == Live /\\ kind = 0',
    after: 'accepted == Live /\\ kind \\in {0, 7}', violation },
  { name: 'accept-wrong-purpose', before: 'accepted == Live /\\ kind = 0',
    after: 'accepted == Live /\\ kind \\in {0, 8}', violation },
  { name: 'ignore-original-owners', before: 'accepted == Live /\\ kind = 0',
    after: 'accepted == kind = 0', violation },
  { name: 'retry-consumed-challenge', before: "stage' = (IF accepted THEN 2 ELSE 3)",
    after: "stage' = (IF accepted THEN 2 ELSE 1)", violation },
  { name: 'disclose-foreign-original', before: "result' = Bit(Live /\\ kind = 0)",
    after: "result' = Bit(Live /\\ kind \\in {0, 1})", violation },
  { name: 'read-through-invalidation', before: "result' = Bit(Live /\\ kind = 0)",
    after: "result' = Bit(kind = 0)", violation },
  { name: 'unlock-revives-qualification', before: '/\\ UNCHANGED <<scenario, stage, disturbed>>',
    after: "/\\ disturbed' = 0\n    /\\ UNCHANGED <<scenario, stage>>", violation },
  { name: 'heads-through-invalidation', before: 'LET ok == Live /\\ kind = 0',
    after: 'LET ok == kind = 0', violation },
  { name: 'fork-hides-branch', before: "heads' = (IF ok THEN (IF scenario = 0 THEN 1 ELSE 2) ELSE 0)",
    after: "heads' = (IF ok THEN 1 ELSE 0)", violation },
];
