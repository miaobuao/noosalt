import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { replaceOnce } from '../mutation.mjs';
import { FORMAL_MODELS } from './mutations.mjs';

const dir = fileURLToPath(new URL('./', import.meta.url));

test('LayeredKernel Stage 1 models cover all 17 mandatory assertions and INV-17..27', () => {
  const covered = new Set(FORMAL_MODELS.flatMap((m) => m.assertions));
  const required = [
    '#1', '#2', '#3', '#4', '#5', '#6', '#7', '#8', '#9', '#10',
    '#11', '#12', '#13', '#14', '#15', '#16a', '#16b', '#17',
    'INV-17', 'INV-18', 'INV-19', 'INV-20', 'INV-21', 'INV-22',
    'INV-23', 'INV-24', 'INV-25', 'INV-26', 'INV-27',
  ];
  for (const tag of required) {
    assert(covered.has(tag), `Missing Stage 1 traceability coverage for ${tag}`);
  }
});

test('LayeredKernel Stage 1 mutations each match uniquely inside their TLA+ spec', () => {
  for (const model of FORMAL_MODELS) {
    const src = readFileSync(join(dir, `${model.module}.tla`), 'utf8');
    assert(model.mutations.length >= 2, `${model.module} must define at least 2 negative mutations`);
    for (const mut of model.mutations) {
      const mutated = replaceOnce(src, mut.before, mut.after);
      assert.notEqual(mutated, src, `${model.module}:${mut.name} must modify spec`);
    }
  }
});
