const gates = /Invariant (LastResultMatchesOracle|IndexRequiresPublishedBytes|AcknowledgementRequiresIndex|StagingIsNotAcknowledgement|CompletionRequiresSelectedBody) is violated\./;

export const modelMutations = [
  { name: 'body-accept-substituted-object', before: 'ResponseOK(kind) == kind = 0', after: 'ResponseOK(kind) == TRUE', violation: gates },
  { name: 'body-ack-staged-ciphertext', before: "acknowledged' = (IF answer = 2 THEN acknowledged \\cup {object} ELSE acknowledged)\n          /\\ result' = answer",
    after: "acknowledged' = (IF answer \\in {2, 3} THEN acknowledged \\cup {object} ELSE acknowledged)\n          /\\ result' = answer", violation: gates },
  { name: 'body-complete-before-publication', before: 'ELSE IF pending # -1 THEN IF kind = 0 THEN 2', after: 'ELSE IF FALSE THEN IF kind = 0 THEN 2', violation: gates },
  { name: 'body-ignore-publication-callback', before: '[] scenario = 6 -> 8 [] OTHER -> 10', after: '[] scenario = 6 -> 8 [] OTHER -> 2', violation: gates },
  { name: 'body-index-without-bytes', before: 'wroteBytes == publishing /\\ ~(failing /\\ scenario = 4)', after: 'wroteBytes == FALSE', violation: gates },
  { name: 'body-ignore-runtime-replacement', before: 'RoundLive == sessionOpen /\\ (scenario \\notin {5, 6, 8} \\/ change = 0 \\/ fresh)', after: 'RoundLive == sessionOpen', violation: gates },
  { name: 'body-forget-uncertain-index', before: "durable' = durable \\cup {uncertain} /\\ blocked' = FALSE", after: "durable' = durable /\\ blocked' = FALSE", violation: /Action property RecoveryReconcilesOriginal is violated\./ },
  { name: 'body-revive-old-round', before: "result' = 10 /\\ value' = -1 /\\ expected' = 10", after: "result' = 4 /\\ value' = -1 /\\ expected' = 10", violation: gates },
  { name: 'body-never-completes', before: 'Advance(kind) == /\\ kind \\in {0, 1}', after: 'Advance(kind) == /\\ ~(position = Count /\\ pending = -1) /\\ kind \\in {0, 1}', violation: /Temporal properties were violated\./ },
  { name: 'body-range-overfetches', before: 'ELSE IF position = Count THEN 4 ELSE IF position \\in durable THEN 2 ELSE 1',
    after: 'ELSE IF position = Count THEN IF scenario = 11 THEN 1 ELSE 4 ELSE IF position \\in durable THEN 2 ELSE 1', violation: /Invariant RequestsStayInSelection is violated\./ },
  { name: 'body-empty-range-skips-qualification', before: 'RoundLive == sessionOpen /\\ (scenario \\notin {5, 6, 8} \\/ change = 0 \\/ fresh)',
    after: 'RoundLive == (scenario = 13 \\/ sessionOpen) /\\ (scenario \\notin {5, 6, 8} \\/ change = 0 \\/ fresh)', violation: gates },
];
