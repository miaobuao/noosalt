export const modelMutations = [
  {
    name: 'driver-scan-before-notification',
    before: 'Kind == IF notified /\\ (preferChange \\/ (~active /\\ Len(ready) = 0)) THEN 3',
    after: 'Kind == IF active THEN 1 ELSE IF notified THEN 3',
    violation: /NotificationPriority|FreshPassCoversPending/,
  },
  {
    name: 'driver-notifications-starve-work',
    before: 'Kind == IF notified /\\ (preferChange \\/ (~active /\\ Len(ready) = 0)) THEN 3',
    after: 'Kind == IF notified THEN 3',
    violation: /WorkAfterNotification/,
  },
  {
    name: 'driver-change-resets-work-preference',
    before: "/\\ preferChange' = FALSE /\\ UNCHANGED <<fifo, preferScan>>",
    after: "/\\ preferChange' = FALSE /\\ preferScan' = TRUE /\\ UNCHANGED fifo",
    violation: /ChangedPreservesWorkPreference/,
  },
  {
    name: 'driver-scan-starves-ready',
    before: 'active /\\ (preferScan \\/ Len(ready) = 0)',
    after: 'active',
    violation: /ScanReadyAlternate/,
  },
  {
    name: 'driver-duplicate-admission',
    before: "ready' = (IF canSelect /\\ w \\notin Items(ready) THEN Append(ready, w) ELSE ready)",
    after: "ready' = (IF canSelect THEN Append(ready, w) ELSE ready)",
    violation: /SingleAdmission|TypeOK/,
  },
  {
    name: 'driver-remove-keeps-owners',
    before: "Remove == /\\ source' = FALSE /\\ ready' = <<>>",
    after: "Remove == /\\ source' = FALSE /\\ ready' = ready",
    violation: /RemovedSourceReleasesOwners/,
  },
  {
    name: 'driver-change-discards-partial-sweep',
    before: "/\\ ready' = SelectSeq(ready, LAMBDA w : phases[w] = 1)\n    /\\ active' = TRUE\n    /\\ prefix' = (counted /\\ remaining > 0)\n    /\\ counted' = prefix'\n    /\\ remaining' = (IF prefix' THEN remaining ELSE 0)",
    after: "/\\ ready' = SelectSeq(ready, LAMBDA w : phases[w] = 1)\n    /\\ active' = TRUE\n    /\\ prefix' = FALSE\n    /\\ counted' = FALSE\n    /\\ remaining' = 0",
    violation: /ChangedPreservesSourceSweep/,
  },
  {
    name: 'driver-change-keeps-ended-owner',
    before: "ready' = SelectSeq(ready, LAMBDA w : phases[w] = 1)",
    after: "ready' = ready",
    violation: /ChangedCleansEnded/,
  },
];
