import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

const safety = /(Invariant (TypeOK|ResultsMatchOracle|PhaseNeverBumped|PublicReadDisallowsViewer)|Action property UnifiedSafetyTransitions) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'allow-viewer-on-public-read',
    before: '    /\\ LET outcome == IF vis = 1 THEN 2 ELSE 1\n           oracle == IF vis = 1 THEN 2 ELSE 1',
    after: '    /\\ LET outcome == IF FALSE THEN 2 ELSE 1\n           oracle == IF vis = 1 THEN 2 ELSE 1',
    violation: safety,
  },
  {
    name: 'deny-outsider-read-on-public-read',
    before: '    /\\ LET outcome == IF who = 0 /\\ vis = 0 THEN 3 ELSE 1\n           oracle == IF who = 0 /\\ vis = 0 THEN 3 ELSE 1',
    after: '    /\\ LET outcome == IF who = 0 THEN 3 ELSE 1\n           oracle == IF who = 0 /\\ vis = 0 THEN 3 ELSE 1',
    violation: safety,
  },
  {
    name: 'allow-non-member-group-write',
    before: '    /\\ LET outcome ==\n               IF stale = 1 THEN 4\n               ELSE IF ~inG1 THEN 3\n               ELSE 1',
    after: '    /\\ LET outcome ==\n               IF stale = 1 THEN 4\n               ELSE 1',
    violation: safety,
  },
  {
    name: 'allow-stale-group-barrier',
    before: '    /\\ LET outcome ==\n               IF stale = 1 THEN 4\n               ELSE IF ~inG1 THEN 3',
    after: '    /\\ LET outcome ==\n               IF FALSE THEN 4\n               ELSE IF ~inG1 THEN 3',
    violation: safety,
  },
  {
    name: 'allow-revoked-write-grant',
    before: '    /\\ LET outcome ==\n               IF target # 0 \\/ grantRevoked THEN 3',
    after: '    /\\ LET outcome ==\n               IF target # 0 THEN 3',
    violation: safety,
  },
  {
    name: 'revoke-bumps-phase',
    before: '    /\\ event\' = <<8, 0, 0, 0>>\n    /\\ UNCHANGED <<scenario, vis, phase, uRole, inG1, g1Epoch, g2Epoch>>',
    after: '    /\\ phase\' = phase + 1\n    /\\ event\' = <<8, 0, 0, 0>>\n    /\\ UNCHANGED <<scenario, vis, uRole, inG1, g1Epoch, g2Epoch>>',
    violation: safety,
  },
  {
    name: 'revoke-never-runs',
    before: 'RevokeGrant ==\n    /\\ scenario = 2',
    after: 'RevokeGrant ==\n    /\\ FALSE\n    /\\ scenario = 2',
    violation: /Temporal properties were violated\./,
  },
];

const rustMutations = [
  {
    name: 'rust-skip-group-write-barrier',
    file: 'crates/replica-kernel/src/authority.rs',
    before: '        if cited_epoch != head_epoch\n            || head_start.is_some_and(|start| !self.selected_history.contains(cited_policy, start))\n        {\n            return Err(RuleError::ClosedPhase);\n        }',
    after: '        if false\n            && (cited_epoch != head_epoch\n                || head_start\n                    .is_some_and(|start| !self.selected_history.contains(cited_policy, start)))\n        {\n            return Err(RuleError::ClosedPhase);\n        }',
  },
  {
    name: 'rust-skip-group-membership-check',
    file: 'crates/replica-kernel/src/files/history.rs',
    before: '        ResourceWritePolicy::Group(_) => {\n            if !in_group && !writer_role.is_manager_or_owner() {\n                return Err(RuleError::NotAuthorized);\n            }\n        }',
    after: '        ResourceWritePolicy::Group(_) => {\n            if false && !in_group && !writer_role.is_manager_or_owner() {\n                return Err(RuleError::NotAuthorized);\n            }\n        }',
  },
  {
    name: 'rust-skip-revoked-write-grant-check',
    file: 'crates/replica-kernel/src/kernel.rs',
    before: '        if authority.is_write_grant_revoked(grant.grant_id)? {\n            return Err(RuleError::NotAuthorized);\n        }',
    after: '        if false && authority.is_write_grant_revoked(grant.grant_id)? {\n            return Err(RuleError::NotAuthorized);\n        }',
  },
  {
    name: 'rust-allow-viewer-on-public-read',
    file: 'crates/replica-kernel/src/authority.rs',
    edits: [
      {
        before: '        if previous.state.visibility == DomainVisibility::PublicRead\n            && matches!(\n                &request.action.change,\n                DomainChange::GrantHistory { .. }\n                    | DomainChange::GrantPhaseAccess { .. }\n                    | DomainChange::SetMember {\n                        role: Some(Role::Viewer),\n                        ..\n                    }\n            )',
        after: '        if previous.state.visibility == DomainVisibility::PublicRead\n            && matches!(\n                &request.action.change,\n                DomainChange::GrantHistory { .. } | DomainChange::GrantPhaseAccess { .. }\n            )',
      },
      {
        before: '                if previous.visibility == DomainVisibility::PublicRead\n                    && *next_role == Some(Role::Viewer)\n                {\n                    return Err(RuleError::InvalidChange);\n                }',
        after: '                if false\n                    && previous.visibility == DomainVisibility::PublicRead\n                    && *next_role == Some(Role::Viewer)\n                {\n                    return Err(RuleError::InvalidChange);\n                }',
      },
    ],
  },
  {
    name: 'rust-skip-public-read-content-check',
    file: 'crates/replica-kernel/src/authority.rs',
    before: '    pub fn can_read_content(&self, user: UserId) -> Result<(), RuleError> {\n        let head = self.qualified_head()?;\n        if head.state.visibility == DomainVisibility::PublicRead {\n            return Ok(());\n        }\n        self.can_read(user)\n    }',
    after: '    pub fn can_read_content(&self, user: UserId) -> Result<(), RuleError> {\n        let head = self.qualified_head()?;\n        if false && head.state.visibility == DomainVisibility::PublicRead {\n            return Ok(());\n        }\n        self.can_read(user)\n    }',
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
  const originals = new Map();
  for (const relPath of new Set(rustMutations.map((mutation) => mutation.file))) {
    originals.set(relPath, readFileSync(join(directory, relPath), 'utf8'));
  }
  replay('rust-snapshot-baseline', directory);
  for (const mutation of rustMutations) {
    const absPath = join(directory, mutation.file);
    const patches = mutation.edits ?? [{ before: mutation.before, after: mutation.after }];
    let mutated = originals.get(mutation.file);
    for (const { before, after } of patches) {
      mutated = replaceOnce(mutated, before, after);
    }
    writeFileSync(absPath, mutated);
    replay(mutation.name, directory, true);
    writeFileSync(absPath, originals.get(mutation.file));
  }
}
