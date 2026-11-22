import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

const safety = /(Invariant (TypeOK|ResultsMatchOracle|PolicyBounds)|Action property WritePolicySafety) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'allow-editor-managers-only',
    before: '    /\\ LET outcome == IF CanMgrWrite(actor, roleA) THEN 1 ELSE 2\n           oracle == IF CanMgrWrite(actor, roleA) THEN 1 ELSE 2',
    after: '    /\\ LET outcome == 1\n           oracle == IF CanMgrWrite(actor, roleA) THEN 1 ELSE 2',
    violation: safety,
  },
  {
    name: 'allow-non-creator-author-file',
    before: '    /\\ LET allowed == actor = 1 \\/ CanMgrWrite(actor, roleA)\n           outcome == IF allowed THEN 1 ELSE 2\n           oracle == IF allowed THEN 1 ELSE 2',
    after: '    /\\ LET allowed == actor = 1 \\/ CanMgrWrite(actor, roleA)\n           outcome == 1\n           oracle == IF allowed THEN 1 ELSE 2',
    violation: safety,
  },
  {
    name: 'allow-non-creator-sticky-dir',
    before: '    /\\ LET allowed == actor = 2 \\/ CanMgrWrite(actor, roleA)\n           outcome == IF allowed THEN 1 ELSE 2\n           oracle == IF allowed THEN 1 ELSE 2',
    after: '    /\\ LET allowed == actor = 2 \\/ CanMgrWrite(actor, roleA)\n           outcome == 1\n           oracle == IF allowed THEN 1 ELSE 2',
    violation: safety,
  },
  {
    name: 'allow-stale-phase-write',
    before: '    /\\ LET outcome == 3\n           oracle == 3',
    after: '    /\\ LET outcome == 1\n           oracle == 3',
    violation: safety,
  },
  {
    name: 'demote-never-runs',
    before: 'DemoteA ==\n    /\\ phase = 0',
    after: 'DemoteA ==\n    /\\ FALSE\n    /\\ phase = 0',
    violation: /Temporal properties were violated\./,
  },
];

const rustMutations = [
  {
    name: 'rust-skip-managers-only-guard',
    file: 'crates/replica-kernel/src/files/history.rs',
    before: '        ResourceWritePolicy::ManagersOnly => {\n            if !writer_role.is_manager_or_owner() {\n                return Err(RuleError::NotAuthorized);\n            }\n        }',
    after: '        ResourceWritePolicy::ManagersOnly => {\n            let _ = writer_role;\n        }',
  },
  {
    name: 'rust-skip-author-only-guard',
    file: 'crates/replica-kernel/src/files/history.rs',
    before: '        ResourceWritePolicy::AuthorOnly => {\n            if writer != owner_or_creator && !writer_role.is_manager_or_owner() {\n                return Err(RuleError::NotAuthorized);\n            }\n        }',
    after: '        ResourceWritePolicy::AuthorOnly => {\n            let _ = (writer, owner_or_creator, writer_role);\n        }',
  },
  {
    name: 'rust-skip-stale-phase-barrier',
    file: 'crates/replica-kernel/src/kernel.rs',
    before: '        if authorization.phase != authority.current_phase()? {\n            return Err(RuleError::ClosedPhase);\n        }',
    after: '        let _ = authorization.phase;',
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
  replay('rust-snapshot-baseline', directory);
  for (const { name, file, before, after } of rustMutations) {
    const path = join(directory, file);
    const original = readFileSync(path, 'utf8');
    writeFileSync(path, replaceOnce(original, before, after));
    try {
      replay(name, directory, true);
    } finally {
      writeFileSync(path, original);
    }
  }
}
