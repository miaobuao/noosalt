const gates = /(?:Invariant (?:TypeOK|LastResultMatchesOracle|NoPersistentCacheClaim)|Action property (?:TerminalIsStable|CompletionNeedsValidation|DropKeepsWish|RecoveryCannotReviveRound)) is violated\./;

export const modelMutations = [
  { name: 'fetch-finish-without-validation', before: 'FinishAllowed == phase # 1 \\/ (round = 2 /\\ RoundLive)', after: 'FinishAllowed == TRUE', violation: gates },
  { name: 'fetch-cancel-rewrites-acquired', before: 'CancelChanges == phase = 1', after: 'CancelChanges == phase \\in {1, 2}', violation: gates },
  { name: 'fetch-drop-discards-wish', before: "Drop == /\\ round # 0 /\\ round' = 0 /\\ roundEpoch' = -1\n    /\\ UNCHANGED <<scenario, phase, epoch, commits>>", after: "Drop == /\\ round # 0 /\\ round' = 0 /\\ roundEpoch' = -1\n    /\\ phase' = (IF phase = 1 THEN 3 ELSE phase) /\\ UNCHANGED <<scenario, epoch, commits>>", violation: gates },
  { name: 'fetch-request-revives-terminal', before: "phase' = (IF phase = 0 THEN 1 ELSE phase)", after: "phase' = 1", violation: gates },
  { name: 'fetch-recovery-revives-round', before: '/\\ UNCHANGED <<scenario, phase, round, roundEpoch, commits>>', after: "/\\ roundEpoch' = (IF round # 0 THEN 1 ELSE roundEpoch) /\\ UNCHANGED <<scenario, phase, round, commits>>", violation: gates },
];
