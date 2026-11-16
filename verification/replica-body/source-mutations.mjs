const gates = /Invariant (LastResultMatchesOracle|TypeOK) is violated\./;

export const sourceMutations = [
  { name: 'source-allow-backward-hints', before: 'Forward(hint) == hint = -1 \\/ hint >= position',
    after: 'Forward(hint) == TRUE', violation: gates },
  { name: 'source-skip-without-indexed-read', before: 'reads\' = Bit(Reads(hint))',
    after: 'reads\' = Bit(Reads(hint) /\\ ~Skip(hint))', violation: gates },
  { name: 'source-ignore-prefix-authentication-failure', before: 'ELSE IF fault = 1 THEN 5 ELSE IF fault = 2 THEN 6',
    after: 'ELSE IF fault = 1 THEN 5 ELSE IF fault = 2 /\\ ~Skip(hint) THEN 6', violation: gates },
  { name: 'source-consume-two-contexts', before: "position' = position + Bit(answer \\in {1, 2})",
    after: "position' = position + 2 * Bit(answer \\in {1, 2})",
    violation: /Invariant (TypeOK|LastResultMatchesOracle) is violated\.|Action property OneContextPerStep is violated\./ },
  { name: 'source-ignore-closing-io-callback', before: 'ELSE IF fault = 3 THEN 7',
    after: 'ELSE IF FALSE THEN 7', violation: gates },
  { name: 'source-complete-without-qualification', before: 'Answer(hint, fault) == IF closed THEN 7',
    after: 'Answer(hint, fault) == IF position = Count THEN 3 ELSE IF closed THEN 7', violation: gates },
];
