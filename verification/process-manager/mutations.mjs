import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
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

const rustMutations = [
  {
    name: 'rust-unbind-leaks-open-handles',
    file: 'crates/space-vfs/src/namespace.rs',
    before: '            handles.retain(|_, h| &h.mount_point != mount_point);',
    after: '            let _ = (&mut handles, mount_point);',
  },
  {
    name: 'rust-kill-skips-namespace-invalidate',
    file: 'crates/space-apps/src/process.rs',
    before: '            if let Some(proc_ref) = map.remove(target_pid) {\n                proc_ref.namespace.invalidate();\n            }',
    after: '            if let Some(proc_ref) = map.remove(target_pid) {\n                let _ = proc_ref;\n            }',
  },
  {
    name: 'rust-revoke-skips-unbind',
    file: 'crates/space-apps/src/process.rs',
    before: '        let removed = proc_ref.namespace.unbind(&mp)?;',
    after: '        let _ = &mp;\n        let removed = true;',
  },
];

const sdkMutations = [
  {
    name: 'sdk-accepts-spoofed-port-source',
    before: '      if (ev.source !== win.parent) return;',
    after: '      let _ = ev.source;',
  },
  {
    name: 'sdk-allows-duplicate-port-attach',
    before: '  function attachPort(port: MessagePort, meta: Partial<SessionMeta>): void {\n    if (hostPort !== null) return;\n    hostPort = port;\n    wirePort(port);\n    finalizeSessionInit(meta);\n  }',
    after: '  function attachPort(port: MessagePort, meta: Partial<SessionMeta>): void {\n    hostPort = port;\n    wirePort(port);\n    finalizeSessionInit(meta);\n  }',
    extraBefore: '        win.removeEventListener("message", onInitMessage);\n        attachPort(ev.ports[0], data.meta || {});',
    extraAfter: '        attachPort(ev.ports[0], data.meta || {});',
    extraBefore2: '      if (ev.source !== win.parent) return;\n      if (hostPort !== null) return;',
    extraAfter2: '      if (ev.source !== win.parent) return;',
  },
];

export function checkImplementationMutations(root, directory, replayRust, replaySdk) {
  mkdirSync(directory);
  for (const file of ['Cargo.toml', 'Cargo.lock']) {
    copyFileSync(join(root, file), join(directory, file));
  }
  cpSync(join(root, 'crates'), join(directory, 'crates'), {
    recursive: true,
    dereference: true,
    filter: (src) => !src.endsWith('/node_modules') && !src.includes('/node_modules/'),
  });
  mkdirSync(join(directory, 'verification'));
  copyFileSync(join(root, 'verification/trace-replay.rs'), join(directory, 'verification/trace-replay.rs'));

  const detected = [];
  const rustOriginals = new Map();
  for (const m of rustMutations) {
    const p = join(directory, m.file);
    if (!rustOriginals.has(m.file)) {
      rustOriginals.set(m.file, readFileSync(p, 'utf8'));
    }
  }

  replayRust('rust-snapshot-baseline', directory);
  for (const { name, file, before, after } of rustMutations) {
    const targetPath = join(directory, file);
    const baseSource = rustOriginals.get(file);
    writeFileSync(targetPath, replaceOnce(baseSource, before, after));
    replayRust(name, directory, true);
    writeFileSync(targetPath, baseSource);
    detected.push(name);
  }

  const runtimePath = join(directory, 'crates/sys-apps/frontend/packages/sdk/src/runtime.ts');
  const runtimeOriginal = readFileSync(runtimePath, 'utf8');
  replaySdk('sdk-snapshot-baseline', directory);
  for (const m of sdkMutations) {
    let mutated = replaceOnce(runtimeOriginal, m.before, m.after);
    if (m.extraBefore) mutated = replaceOnce(mutated, m.extraBefore, m.extraAfter);
    if (m.extraBefore2) mutated = replaceOnce(mutated, m.extraBefore2, m.extraAfter2);
    writeFileSync(runtimePath, mutated);
    replaySdk(m.name, directory, true);
    writeFileSync(runtimePath, runtimeOriginal);
    detected.push(m.name);
  }
  return detected;
}
