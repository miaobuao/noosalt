import assert from 'node:assert/strict';
import test from 'node:test';

import { computeSlotJobBudgets, parseKaniCrateSpecs } from './run.mjs';

test('parseKaniCrateSpecs parses crate names, stubbing flag, and rejects unknown flags', () => {
  assert.deepEqual(
    parseKaniCrateSpecs(['--slots=3', 'protocol-core', 'replica-kernel:stubbing', 'space-vfs']),
    [
      { crateName: 'protocol-core', extraArgs: [] },
      { crateName: 'replica-kernel', extraArgs: ['-Z', 'stubbing'] },
      { crateName: 'space-vfs', extraArgs: [] },
    ],
  );
  assert.throws(
    () => parseKaniCrateSpecs(['protocol-core:bogus']),
    /Unknown Kani crate flag/,
  );
});

test('computeSlotJobBudgets distributes total CPU cores across concurrent slots without oversubscribing', () => {
  assert.deepEqual(computeSlotJobBudgets(14, 3), [5, 5, 4]);
  assert.deepEqual(computeSlotJobBudgets(8, 2), [4, 4]);
  assert.deepEqual(computeSlotJobBudgets(2, 1), [2]);
  assert.deepEqual(computeSlotJobBudgets(2, 1, 1), [1]);
  assert.deepEqual(computeSlotJobBudgets(8, 3, 2), [1, 1]);
});
