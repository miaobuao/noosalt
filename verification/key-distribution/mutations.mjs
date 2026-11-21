import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

export const modelMutations = [
  {
    name: 'skip-shard-proof-root-check',
    before: '               ELSE IF ~ProofRootValid(proofKind) THEN 5\n               ELSE IF ~ProofRangeValid(proofKind) THEN 5',
    after: '               ELSE IF FALSE THEN 5\n               ELSE IF ~ProofRangeValid(proofKind) THEN 5',
    violation: /Invariant TamperedProofRejected is violated\./,
  },
  {
    name: 'skip-shard-proof-range-check',
    before: '               ELSE IF ~ProofRootValid(proofKind) THEN 5\n               ELSE IF ~ProofRangeValid(proofKind) THEN 5',
    after: '               ELSE IF ~ProofRootValid(proofKind) THEN 5\n               ELSE IF FALSE THEN 5',
    violation: /Invariant TamperedProofRejected is violated\./,
  },
  {
    name: 'allow-cross-user-shard-fetch',
    before: '               IF requester \\notin members THEN 3\n               ELSE IF requester # target THEN 3',
    after: '               IF requester \\notin members THEN 3\n               ELSE IF FALSE THEN 3',
    violation: /Invariant CrossUserShardFetchRejected is violated\./,
  },
  {
    name: 'open-secret-without-shard-or-grant',
    before: '               ELSE IF CoveredByInstalledShard(actor, dev) THEN 1\n               ELSE IF CoveredByGrant(actor, dev) THEN 1\n               ELSE IF actor \\in distMembers /\\ ShardOf(actor) \\notin installedShards THEN 2',
    after: '               ELSE IF CoveredByInstalledShard(actor, dev) THEN 1\n               ELSE IF CoveredByGrant(actor, dev) THEN 1\n               ELSE IF actor \\in distMembers /\\ ShardOf(actor) \\notin installedShards THEN 1',
    violation: /Invariant NoSecretWithoutVerifiedShardOrGrant is violated\./,
  },
  {
    name: 'allow-open-after-shard-retirement',
    before: '               ELSE IF HasRetiredInstalledShardRecipient THEN 4\n               ELSE IF HasRetiredGrantRecipient THEN 4',
    after: '               ELSE IF FALSE THEN 4\n               ELSE IF HasRetiredGrantRecipient THEN 4',
    violation: /Invariant RetiredDeviceFailsClosed is violated\./,
  },
  {
    name: 'skip-grant-retirement-check',
    before: '               ELSE IF HasRetiredInstalledShardRecipient THEN 4\n               ELSE IF HasRetiredGrantRecipient THEN 4',
    after: '               ELSE IF HasRetiredInstalledShardRecipient THEN 4\n               ELSE IF FALSE THEN 4',
    violation: /Invariant RetiredDeviceFailsClosed is violated\./,
  },
  {
    name: 'stall-existing-devices-on-additive-enroll',
    before: '               ELSE IF HasRetiredInstalledShardRecipient THEN 4\n               ELSE IF HasRetiredGrantRecipient THEN 4\n               ELSE IF CoveredByInstalledShard(actor, dev) THEN 1',
    after: '               ELSE IF HasRetiredInstalledShardRecipient \\/ HasUncommittedAdditiveDevice THEN 4\n               ELSE IF HasRetiredGrantRecipient THEN 4\n               ELSE IF CoveredByInstalledShard(actor, dev) THEN 1',
    violation: /Invariant ExistingDevicesNotStalled is violated\./,
  },
  {
    name: 'remove-member-keeps-active-keys',
    before: '    /\\ members\' = members \\ {user}\n    /\\ keysActive\' = FALSE\n    /\\ installedShards\' = {}\n    /\\ grantRecipients\' = {}',
    after: '    /\\ members\' = members \\ {user}\n    /\\ keysActive\' = keysActive\n    /\\ installedShards\' = installedShards\n    /\\ grantRecipients\' = grantRecipients',
    violation: /Invariant (TypeOK|RemovedMemberExcluded) is violated\./,
  },
  {
    name: 'block-rotate-secret-convergence',
    before: 'RotateSecret ==\n    /\\ phase < 2',
    after: 'RotateSecret ==\n    /\\ FALSE\n    /\\ phase < 2',
    violation: /Temporal properties were violated\./,
  },
];

const kernelKeysMutations = [
  {
    name: 'rust-skip-shard-proof-verification',
    file: 'crates/replica-kernel/src/kernel/keys.rs',
    before: '        if !source.distribution.verify_shard_proof(proof) {\n            return Err(RuleError::RecipientsMismatch);\n        }',
    after: '        if false && !source.distribution.verify_shard_proof(proof) {\n            return Err(RuleError::RecipientsMismatch);\n        }',
  },
  {
    name: 'rust-skip-installed-shard-retirement-check',
    file: 'crates/replica-kernel/src/kernel/keys.rs',
    before: '                    for expected in &shard.recipients {\n                        if let Some(identity) = self.identities.get(&expected.user) {\n                            let device = identity\n                                .current_device(expected.device)\n                                .map_err(|_| RuleError::StaleGeneration)?;\n                            if recipient(&device) != *expected {\n                                return Err(RuleError::StaleGeneration);\n                            }\n                        }\n                    }',
    after: '                    let _ = &shard.recipients;',
  },
  {
    name: 'rust-skip-phase-grant-retirement-check',
    file: 'crates/replica-kernel/src/kernel/keys.rs',
    before: '            self.require_no_retired_recipients(&pg.grant.plan)?;',
    after: '            let _ = &pg.grant.plan;',
  },
  {
    name: 'rust-missing-external-shard-returns-not-authorized',
    file: 'crates/replica-kernel/src/kernel/keys.rs',
    before: '        if source.distribution.is_external()\n            && authority\n                .has_member_at(source.distribution.base, subject.user)\n                .unwrap_or(false)\n            && !source.has_shard_for_user(subject.user)\n        {\n            return Err(RuleError::WaitingKeys);\n        }',
    after: '        if source.distribution.is_external()\n            && authority\n                .has_member_at(source.distribution.base, subject.user)\n                .unwrap_or(false)\n            && !source.has_shard_for_user(subject.user)\n        {\n            return Err(RuleError::NotAuthorized);\n        }',
  },
  {
    name: 'rust-remove-member-keeps-active-keys',
    file: 'crates/replica-kernel/src/authority.rs',
    before: '                    None => {\n                        state.members.remove(user);\n                    }\n                }\n                state.phase = next(state.phase)?;\n                state.keys = None;',
    after: '                    None => {\n                        state.members.remove(user);\n                    }\n                }\n                state.phase = next(state.phase)?;',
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
  for (const { file } of kernelKeysMutations) {
    if (!originals.has(file)) {
      originals.set(file, readFileSync(join(directory, file), 'utf8'));
    }
  }
  replay('rust-snapshot-baseline', directory);
  for (const { name, file, before, after } of kernelKeysMutations) {
    const targetPath = join(directory, file);
    const baseSource = originals.get(file);
    writeFileSync(targetPath, replaceOnce(baseSource, before, after));
    try {
      replay(name, directory, true);
    } finally {
      writeFileSync(targetPath, baseSource);
    }
  }
}
