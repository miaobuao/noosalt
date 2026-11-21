import { copyFileSync, cpSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { replaceOnce } from '../mutation.mjs';
export { replaceOnce } from '../mutation.mjs';

const safety = /(Invariant (TypeOK|ResultsMatchOracle|TopicDisjointness)|Action property GossipSafetyTransitions) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'accept-replay-sequence',
    before: '    /\\ LET ok == IsOpen(phase) /\\ seq > lastSeq[sender]\n           oracle == IsOpen(phase) /\\ seq > lastSeq[sender]',
    after: '    /\\ LET ok == IsOpen(phase) /\\ seq >= lastSeq[sender]\n           oracle == IsOpen(phase) /\\ seq > lastSeq[sender]',
    violation: safety,
  },
  {
    name: 'accept-closed-topic-hint',
    before: '    /\\ LET ok == IsOpen(phase) /\\ seq > lastSeq[sender]\n           oracle == IsOpen(phase) /\\ seq > lastSeq[sender]',
    after: '    /\\ LET ok == seq > lastSeq[sender]\n           oracle == IsOpen(phase) /\\ seq > lastSeq[sender]',
    violation: safety,
  },
  {
    name: 'active-stays-in-draining',
    before: 'ELSE IF active # 0 THEN (draining \\cup {active}) \\ {phase}',
    after: 'ELSE IF active # 0 THEN draining \\cup {active}',
    violation: safety,
  },
  {
    name: 'lag-misses-control-dirty',
    before: '                 /\\ controlDirty\' = TRUE\n                 /\\ catalogDirty\' = TRUE',
    after: '                 /\\ controlDirty\' = controlDirty\n                 /\\ catalogDirty\' = TRUE',
    violation: safety,
  },
  {
    name: 'reset-leaks-draining',
    before: '    /\\ active\' = 0\n    /\\ draining\' = {}',
    after: '    /\\ active\' = 0\n    /\\ draining\' = draining',
    violation: safety,
  },
  {
    name: 'drains-never-expire',
    before: 'ExpireDrain(phase) ==\n    /\\ phase \\in IF scenario = 0 THEN Phases ELSE {1, 2}',
    after: 'ExpireDrain(phase) ==\n    /\\ FALSE\n    /\\ phase \\in IF scenario = 0 THEN Phases ELSE {1, 2}',
    violation: /Temporal properties were violated\./,
  },
];

const rustMutations = [
  {
    name: 'rust-accept-replay-seq',
    before: '    if let Some(&prev) = last_seen.get(&sender)\n        && seq <= prev',
    after: '    if let Some(&prev) = last_seen.get(&sender)\n        && seq < prev',
  },
  {
    name: 'rust-deliver-ignores-closed-topic',
    before: '        if !self.is_open(topic) {\n            return false;\n        }\n        if !accept_inbound_seq(&mut self.last_seen_seq, sender, seq) {',
    after: '        let _ = topic;\n        if !accept_inbound_seq(&mut self.last_seen_seq, sender, seq) {',
  },
  {
    name: 'rust-reconcile-keeps-active-in-draining',
    before: '        self.draining.remove(topic.as_bytes());',
    after: '        let _ = &topic;',
  },
  {
    name: 'rust-lag-misses-control-dirty',
    before: '        self.control_dirty = true;\n        self.catalog_dirty = true;\n        true',
    after: '        self.catalog_dirty = true;\n        true',
  },
  {
    name: 'rust-reset-leaks-watermarks',
    before: '        self.last_seen_seq.clear();',
    after: '        let _ = &self.last_seen_seq;',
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
  const path = join(directory, 'crates/peer-runtime/src/gossip.rs');
  const source = readFileSync(path, 'utf8');
  replay('rust-snapshot-baseline', directory);
  for (const { name, before, after } of rustMutations) {
    writeFileSync(path, replaceOnce(source, before, after));
    replay(name, directory, true);
  }
}
