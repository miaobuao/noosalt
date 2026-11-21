export { replaceOnce } from '../mutation.mjs';

const portViolation = /Invariant OneShotParentPort is violated\./;
const crossSpaceViolation = /Invariant NoCrossSpaceMountAccess is violated\./;
const terminatedViolation = /Invariant (TerminatedProcessNoAccess|NoCrossSpaceMountAccess) is violated\./;
const revokedViolation = /Invariant (RevokedMountDenied|NoCrossSpaceMountAccess) is violated\./;
const transitionViolation = /Action property ProcessSafetyTransitions is violated\./;
const livenessViolation = /Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'allow-spoofed-port-source',
    before: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF source # 0 THEN 2\n               ELSE IF portAttached[p] THEN 3',
    after: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF FALSE THEN 2\n               ELSE IF portAttached[p] THEN 3',
    violation: portViolation,
  },
  {
    name: 'allow-duplicate-port-attach',
    before: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF source # 0 THEN 2\n               ELSE IF portAttached[p] THEN 3\n               ELSE 1',
    after: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF source # 0 THEN 2\n               ELSE IF FALSE THEN 3\n               ELSE 1',
    violation: portViolation,
  },
  {
    name: 'allow-cross-space-mount-access',
    before: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF procState[p] # 2 \\/ ~portAttached[p] \\/ portSource[p] # 0 THEN 4\n               ELSE IF space # procSpace[p] THEN 6',
    after: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF procState[p] # 2 \\/ ~portAttached[p] \\/ portSource[p] # 0 THEN 4\n               ELSE IF FALSE THEN 6',
    violation: crossSpaceViolation,
  },
  {
    name: 'allow-revoked-mount-access',
    before: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF procState[p] # 2 \\/ ~portAttached[p] \\/ portSource[p] # 0 THEN 4\n               ELSE IF space # procSpace[p] THEN 6\n               ELSE IF dir \\in revokedMounts[p] THEN 7\n               ELSE IF dir \\notin mounts[p] THEN 8',
    after: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF procState[p] # 2 \\/ ~portAttached[p] \\/ portSource[p] # 0 THEN 4\n               ELSE IF space # procSpace[p] THEN 6\n               ELSE IF FALSE THEN 7\n               ELSE IF dir \\notin mounts[p] /\\ dir \\notin revokedMounts[p] THEN 8',
    violation: revokedViolation,
  },
  {
    name: 'allow-terminated-process-access',
    before: '    /\\ LET outcome ==\n               IF procState[p] = 3 THEN 5\n               ELSE IF procState[p] # 2 \\/ ~portAttached[p] \\/ portSource[p] # 0 THEN 4',
    after: '    /\\ LET outcome ==\n               IF FALSE THEN 5\n               ELSE IF procState[p] = 1 \\/ (procState[p] = 2 /\\ (~portAttached[p] \\/ portSource[p] # 0)) THEN 4\n               ELSE IF procState[p] = 3 THEN 1',
    violation: terminatedViolation,
  },
  {
    name: 'terminate-leaks-mounts-and-handles',
    before: '    /\\ mounts\' = [mounts EXCEPT ![p] = {}]\n    /\\ activeHandles\' = [activeHandles EXCEPT ![p] = {}]',
    after: '    /\\ mounts\' = mounts\n    /\\ activeHandles\' = activeHandles',
    violation: terminatedViolation,
  },
  {
    name: 'abort-call-leaks-pending-wait',
    before: 'AbortCall(p) ==\n    /\\ p \\in Procs\n    /\\ procState[p] = 2\n    /\\ pendingCall[p]\n    /\\ pendingCall\' = [pendingCall EXCEPT ![p] = FALSE]',
    after: 'AbortCall(p) ==\n    /\\ p \\in Procs\n    /\\ procState[p] = 2\n    /\\ pendingCall[p]\n    /\\ pendingCall\' = pendingCall',
    violation: transitionViolation,
  },
  {
    name: 'terminate-never-runs',
    before: 'Terminate(p) ==\n    /\\ p \\in Procs\n    /\\ procState[p] \\in {1, 2}',
    after: 'Terminate(p) ==\n    /\\ FALSE\n    /\\ p \\in Procs\n    /\\ procState[p] \\in {1, 2}',
    violation: livenessViolation,
  },
];
