import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

const lockViolation = /Invariant SingleLockHolder is violated\./;
const epochViolation = /Invariant MonotonicEpochFencing is violated\./;
const blockedViolation = /(Invariant (NoWriteWhenBlocked|LinearRevisionHistory)|Action property StorageSafetyTransitions) is violated\./;
const revisionViolation = /(Invariant LinearRevisionHistory|Action property StorageSafetyTransitions) is violated\./;
const livenessViolation = /Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'allow-concurrent-lock-holders',
    before: '    /\\ LET outcome == IF holders = {} THEN 1 ELSE 2',
    after: '    /\\ LET outcome == 1',
    violation: lockViolation,
  },
  {
    name: 'skip-epoch-increment-on-acquire',
    before: '                 /\\ writerEpoch\' = writerEpoch + 1\n                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]',
    after: '                 /\\ writerEpoch\' = writerEpoch\n                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch]',
    violation: epochViolation,
  },
  {
    name: 'allow-stale-epoch-write',
    before: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF usedEpoch < writerEpoch \\/ usedEpoch < persistedEpoch \\/ usedEpoch = 0 THEN 5\n               ELSE 1',
    after: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF FALSE THEN 5\n               ELSE 1',
    violation: epochViolation,
  },
  {
    name: 'allow-write-without-lock',
    before: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF usedEpoch < writerEpoch \\/ usedEpoch < persistedEpoch \\/ usedEpoch = 0 THEN 5',
    after: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF FALSE THEN 4\n               ELSE IF usedEpoch < writerEpoch \\/ usedEpoch < persistedEpoch \\/ usedEpoch = 0 THEN 5',
    violation: epochViolation,
  },
  {
    name: 'allow-write-when-blocked',
    before: '    /\\ LET outcome ==\n               IF tabPhase[tab] = 2 THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF tabEpoch[tab] < writerEpoch \\/ tabEpoch[tab] < persistedEpoch \\/ tabEpoch[tab] = 0 THEN 5',
    after: '    /\\ LET outcome ==\n               IF FALSE THEN 3\n               ELSE IF tab \\notin holders THEN 4\n               ELSE IF tabEpoch[tab] < writerEpoch \\/ tabEpoch[tab] < persistedEpoch \\/ tabEpoch[tab] = 0 THEN 5',
    violation: blockedViolation,
  },
  {
    name: 'recover-skips-revision-reconcile',
    before: 'RecoverTab(tab) ==\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2\n    /\\ (holders = {} \\/ tab \\in holders)\n    /\\ tabPhase\' = [tabPhase EXCEPT ![tab] = 0]\n    /\\ tabViewRev\' = [tabViewRev EXCEPT ![tab] = persistedRev]',
    after: 'RecoverTab(tab) ==\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2\n    /\\ (holders = {} \\/ tab \\in holders)\n    /\\ tabPhase\' = [tabPhase EXCEPT ![tab] = 0]\n    /\\ tabViewRev\' = tabViewRev',
    violation: revisionViolation,
  },
  {
    name: 'acquire-skips-idb-hydration',
    before: '                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]\n                 /\\ tabViewRev\' = [tabViewRev EXCEPT ![tab] = persistedRev]',
    after: '                 /\\ tabEpoch\' = [tabEpoch EXCEPT ![tab] = writerEpoch + 1]\n                 /\\ tabViewRev\' = tabViewRev',
    violation: revisionViolation,
  },
  {
    name: 'recover-never-runs',
    before: 'RecoverTab(tab) ==\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2',
    after: 'RecoverTab(tab) ==\n    /\\ FALSE\n    /\\ tab \\in Tabs\n    /\\ tabPhase[tab] = 2',
    violation: livenessViolation,
  },
];

const rustMutations = [
  {
    name: 'rust-allow-concurrent-lock-holders',
    before: '        if !self.holders.is_empty() {\n            self.last_result = FencingOutcome::LockBusy as i64;\n            return Err(RepositoryError::Busy);\n        }',
    after: '        let _ = &self.holders;',
  },
  {
    name: 'rust-skip-epoch-increment-on-acquire',
    before: '        self.holders.insert(tab);\n        self.writer_epoch += 1;',
    after: '        self.holders.insert(tab);',
  },
  {
    name: 'rust-allow-stale-epoch-write',
    before: '        if used_epoch < self.writer_epoch || used_epoch < self.persisted_epoch || used_epoch == 0 {',
    after: '        let _ = used_epoch;\n        if false {',
  },
  {
    name: 'rust-allow-write-when-blocked',
    before: 'pub fn check_usable(recovery_required: bool) -> Result<(), RepositoryError> {\n    if recovery_required {\n        return Err(RepositoryError::OutcomeUnknown);\n    }\n    Ok(())\n}',
    after: 'pub fn check_usable(recovery_required: bool) -> Result<(), RepositoryError> {\n    let _ = recovery_required;\n    Ok(())\n}',
  },
  {
    name: 'rust-recover-skips-revision-reconcile',
    before: '        self.tabs[tab].phase = TabPhase::Idle;\n        self.tabs[tab].view_rev = self.persisted_rev;',
    after: '        self.tabs[tab].phase = TabPhase::Idle;',
  },
];

export function checkRustMutations(root, directory, replay) {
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
  const path = join(directory, 'crates/local-repository/src/wasm_fencing.rs');
  const source = readFileSync(path, 'utf8');
  replay('rust-snapshot-baseline', directory);
  const detected = [];
  for (const { name, before, after } of rustMutations) {
    writeFileSync(path, replaceOnce(source, before, after));
    replay(name, directory, true);
    detected.push(name);
  }
  return detected;
}
