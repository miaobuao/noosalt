export const modelMutations = [
  {
    name: 'ready-before-notification',
    before: 'IF notified = 1 THEN 2 ELSE IF owner \\in {1, 3} THEN 1 ELSE 0',
    after: 'IF owner \\in {1, 3} THEN 1 ELSE IF notified = 1 THEN 2 ELSE 0',
    violation: /NotificationFirst/,
  },
  {
    name: 'idle-spurious-ready',
    before: 'IF notified = 1 THEN 2 ELSE IF owner \\in {1, 3} THEN 1 ELSE 0',
    after: 'IF notified = 1 THEN 2 ELSE IF owner \\in {1, 3} THEN 1 ELSE 1',
    violation: /NoLeakedAdmission|IdleObservationPending/,
  },
  {
    name: 'abandon-leaks-admission',
    before: "Abandon == /\\ owner' = 0 /\\ admitted' = 0",
    after: "Abandon == /\\ owner' = 0 /\\ admitted' = admitted",
    violation: /NoLeakedAdmission/,
  },
  {
    name: 'cancelled-observation-drops-owner',
    before: "/\\ owner' = owner\n    /\\ UNCHANGED <<phase, notified, admitted>>",
    after: "/\\ owner' = 0\n    /\\ UNCHANGED <<phase, notified, admitted>>",
    violation: /NoLeakedAdmission|CancelledObservationPreservesOwner/,
  },
  {
    name: 'cleanup-removes-pending',
    before: 'Cleanup == LET removed == phase = 2 /\\ owner # 0 IN',
    after: 'Cleanup == LET removed == owner # 0 IN',
    violation: /PendingCleanupPreservesOwner/,
  },
  {
    name: 'rearm-keeps-old-notification',
    before: "Rearm == /\\ notified' = 0",
    after: "Rearm == /\\ notified' = notified",
    violation: /RearmedIsPending/,
  },
];
