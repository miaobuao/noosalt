import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

export const modelMutations = [
  {
    name: 'early-admission',
    before: "/\\ admitted' = admitted",
    after: "/\\ admitted' = IF role = 0 THEN admitted ELSE admitted \\cup {epoch}",
    violation: /Invariant AdmissionSealed is violated\./,
  },
  {
    name: 'reused-membership-episode',
    before: 'ELSE IF roles[parent] = 0 THEN id ELSE epochs[parent]',
    after: 'ELSE IF roles[parent] = 0 THEN 0 ELSE epochs[parent]',
    violation: /Invariant MembershipContinuity is violated\./,
  },
  {
    name: 'recovery-expands-role',
    before: "roles' = [roles EXCEPT ![id] = Floor(cut, selected)]",
    after: "roles' = [roles EXCEPT ![id] = roles[selected]]",
    violation: /Invariant RecoveryNarrowing is violated\./,
  },
  {
    name: 'seals-never-finish',
    before: 'Finish(id) ==\n    /\\ id \\in pending',
    after: 'Finish(id) ==\n    /\\ FALSE\n    /\\ id \\in pending',
    violation: /Temporal properties were violated\./,
  },
];

const rustMutations = [
  {
    name: 'rust-early-admission',
    before: '            .filter(|member| member.admitted.get().is_some())\n',
    after: '',
  },
  {
    name: 'rust-recovery-expands-role',
    before: 'member.role = member.role.intersect(other.role);',
    after: 'member.role = { let _ = other; member.role };',
  },
];

// Never patch and restore live sources: the working tree may change during a
// check. All mutants share a private snapshot with its own successful baseline.
export function checkRustMutations(root, directory, replay) {
  mkdirSync(directory);
  for (const file of ['Cargo.toml', 'Cargo.lock']) {
    copyFileSync(join(root, file), join(directory, file));
  }
  cpSync(join(root, 'crates'), join(directory, 'crates'), { recursive: true, dereference: true });
  mkdirSync(join(directory, 'verification'));
  copyFileSync(join(root, 'verification/trace-replay.rs'), join(directory, 'verification/trace-replay.rs'));
  const path = join(directory, 'crates/replica-kernel/src/authority.rs');
  const source = readFileSync(path, 'utf8');
  replay('rust-snapshot-baseline', directory);
  for (const { name, before, after } of rustMutations) {
    writeFileSync(path, replaceOnce(source, before, after));
    replay(name, directory, true);
  }
}
