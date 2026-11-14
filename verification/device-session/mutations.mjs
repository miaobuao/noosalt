const gates = /Invariant (LastResultMatchesOracle|LiveSessionRequiresOriginalContext) is violated\./;

export const modelMutations = [
  { name: 'session-ignore-hello-role', before: 'HelloRoleOK(kind) == kind # 1', after: 'HelloRoleOK(kind) == TRUE', violation: gates },
  { name: 'session-ignore-endpoint', before: 'HelloEndpointOK(kind) == kind # 2', after: 'HelloEndpointOK(kind) == TRUE', violation: gates },
  { name: 'session-ignore-profile', before: 'HelloProfileOK(kind) == kind # 3', after: 'HelloProfileOK(kind) == TRUE', violation: gates },
  { name: 'session-ignore-peer-role', before: 'PeerRoleOK(kind) == kind # 1', after: 'PeerRoleOK(kind) == TRUE', violation: gates },
  { name: 'session-replay-challenges', before: 'ChallengeOK(kind) == kind # 2 /\\ kind # 3', after: 'ChallengeOK(kind) == TRUE', violation: gates },
  { name: 'session-ignore-signature', before: 'SignatureOK(kind) == kind # 4 /\\ kind # 5', after: 'SignatureOK(kind) == TRUE', violation: gates },
  { name: 'session-ignore-generations', before: 'TokenOK(epoch) == ~Locked /\\ ~Closed /\\ epoch = Epoch', after: 'TokenOK(epoch) == ~Locked /\\ ~Closed', violation: gates },
  { name: 'session-use-closed-connection', before: 'TokenOK(epoch) == ~Locked /\\ ~Closed /\\ epoch = Epoch', after: 'TokenOK(epoch) == ~Locked /\\ epoch = Epoch', violation: gates },
  { name: 'session-ignore-closed-connection', before: 'CanBegin == ~Locked /\\ ~Closed /\\ ~Retired', after: 'CanBegin == ~Locked /\\ ~Retired', violation: gates },
  { name: 'session-ignore-lock', before: 'CanBegin == ~Locked /\\ ~Closed /\\ ~Retired', after: 'CanBegin == ~Closed /\\ ~Retired', violation: gates },
  { name: 'session-ignore-current-device', before: 'CanBegin == ~Locked /\\ ~Closed /\\ ~Retired', after: 'CanBegin == ~Locked /\\ ~Closed', violation: gates },
  { name: 'session-use-other-connection', before: 'CanCheck(kind) == haveSession /\\ sessionOpen /\\ TokenOK(sessionStamp) /\\ kind = 0', after: 'CanCheck(kind) == haveSession /\\ sessionOpen /\\ TokenOK(sessionStamp)', violation: gates },
  { name: 'session-use-closed-session', before: 'CanCheck(kind) == haveSession /\\ sessionOpen /\\ TokenOK(sessionStamp) /\\ kind = 0', after: 'CanCheck(kind) == haveSession /\\ TokenOK(sessionStamp) /\\ kind = 0', violation: gates },
  { name: 'session-never-authenticates', before: 'Finish(kind) == /\\ stage = 2', after: 'Finish(kind) == /\\ FALSE /\\ stage = 2', violation: /Temporal properties were violated\./ },
  { name: 'session-reuse-pending-proof', before: "/\\ stage' = 0 /\\ stamp' = -1\n    /\\ UNCHANGED <<scenario, attempts, change, signCalls>>", after: "/\\ UNCHANGED <<stage, stamp>>\n    /\\ UNCHANGED <<scenario, attempts, change, signCalls>>", violation: /Action property OneShotStateTransitions is violated\./ },
];
