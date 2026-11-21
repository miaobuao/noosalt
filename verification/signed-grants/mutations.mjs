import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

const safety = /(Invariant (TypeOK|ResultsMatchOracle|BoundedUses)|Action property GrantSafetyTransitions) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'allow-revoked-targeted-redeem',
    before: '    /\\ LET outcome ==\n               IF actor # 0 THEN 2\n               ELSE IF issuerRole < 2 \\/ revokedT THEN 3',
    after: '    /\\ LET outcome ==\n               IF actor # 0 THEN 2\n               ELSE IF issuerRole < 2 THEN 3',
    violation: safety,
  },
  {
    name: 'allow-demoted-issuer-open-redeem',
    before: '           outcome ==\n               IF issuerRole < 2 \\/ revokedO THEN 3',
    after: '           outcome ==\n               IF issuerRole < 1 \\/ revokedO THEN 3',
    violation: safety,
  },
  {
    name: 'allow-over-max-uses-open-redeem',
    before: '           outcome ==\n               IF issuerRole < 2 \\/ revokedO THEN 3\n               ELSE IF alreadyMember \\/ usesO >= 2 THEN 4',
    after: '           outcome ==\n               IF issuerRole < 2 \\/ revokedO THEN 3\n               ELSE IF alreadyMember THEN 4',
    violation: safety,
  },
  {
    name: 'allow-wrong-target-redeem',
    before: '    /\\ LET outcome ==\n               IF actor # 0 THEN 2',
    after: '    /\\ LET outcome ==\n               IF FALSE THEN 2',
    violation: safety,
  },
  {
    name: 'recovery-drops-revoked-and-uses',
    before: '    /\\ usesT\' = usesT\n    /\\ usesO\' = usesO\n    /\\ revokedT\' = revokedT\n    /\\ revokedO\' = revokedO',
    after: '    /\\ usesT\' = 0\n    /\\ usesO\' = usesO\n    /\\ revokedT\' = FALSE\n    /\\ revokedO\' = revokedO',
    violation: safety,
  },
  {
    name: 'recovery-never-runs',
    before: 'RecoverDomain ==\n    /\\ ~recovered',
    after: 'RecoverDomain ==\n    /\\ FALSE\n    /\\ ~recovered',
    violation: /Temporal properties were violated\./,
  },
];

const rustMutations = [
  {
    name: 'rust-skip-issuer-cascade',
    before: '                if !issuer_role.can_manage(admit.role) {\n                    return Err(RuleError::NotAuthorized);\n                }',
    after: '                if false && !issuer_role.can_manage(admit.role) {\n                    return Err(RuleError::NotAuthorized);\n                }',
  },
  {
    name: 'rust-skip-revoked-grant-check',
    before: '                if previous.revoked_grants.contains(&grant.grant_id) {\n                    return Err(RuleError::NotAuthorized);\n                }',
    after: '                if false && previous.revoked_grants.contains(&grant.grant_id) {\n                    return Err(RuleError::NotAuthorized);\n                }',
  },
  {
    name: 'rust-skip-open-max-uses',
    before: '                    GrantAudience::Open { max_uses } => {\n                        if max_uses.is_some_and(|max| current_uses >= max) {\n                            return Err(RuleError::InvalidChange);\n                        }\n                    }',
    after: '                    GrantAudience::Open { max_uses } => {\n                        let _ = (max_uses, current_uses);\n                    }',
  },
  {
    name: 'rust-recovery-drops-revoked-grants',
    before: '            state.revoked_grants.extend(&parent_state.revoked_grants);',
    after: '            let _ = &parent_state.revoked_grants;',
  },
  {
    name: 'rust-recovery-drops-grant-uses',
    before: '            for (&grant_id, &uses) in &parent_state.grant_uses {\n                if let Some(entry) = state.grant_uses.get_mut(&grant_id) {\n                    *entry = (*entry).max(uses);\n                } else {\n                    state.grant_uses.insert(grant_id, uses);\n                }\n            }',
    after: '            let _ = &parent_state.grant_uses;',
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
