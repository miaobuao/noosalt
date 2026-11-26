import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { replaceOnce } from '../mutation.mjs';
import { FORMAL_MODELS } from './mutations.mjs';

const dir = fileURLToPath(new URL('./', import.meta.url));

test('focused TLA+ protocol suite contains only genuine concurrent/distributed models (no theater specs)', () => {
  assert.equal(FORMAL_MODELS.length, 3);
  const modules = FORMAL_MODELS.map((m) => m.module);
  assert.deepEqual(modules, [
    'ManagedSubdomainRevocation',
    'CausalDagAndConcurrentGC',
    'SyncObligationAndDrop',
  ]);
  for (const model of FORMAL_MODELS) {
    const src = readFileSync(join(dir, `${model.module}.tla`), 'utf8');
    // Forbid scripted `Scenarios == 0..N` theater patterns in TLA+ specs!
    assert.equal(
      /\bScenarios\s*==/.test(src),
      false,
      `${model.module}.tla must explore a real concurrent state space, not scripted Scenarios`,
    );
  }
});

test('every TLA+ protocol mutation matches uniquely inside its spec', () => {
  for (const model of FORMAL_MODELS) {
    const src = readFileSync(join(dir, `${model.module}.tla`), 'utf8');
    assert(model.mutations.length >= 4, `${model.module} must define at least 4 genuine protocol mutations`);
    for (const mut of model.mutations) {
      const mutated = replaceOnce(src, mut.before, mut.after);
      assert.notEqual(mutated, src, `${model.module}:${mut.name} must modify spec`);
    }
  }
});
