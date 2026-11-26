import assert from 'node:assert/strict';
import test from 'node:test';

import {
  applyUniqueMutation,
  classifyMutantResult,
  evaluateMutationOutcomes,
  validateAllMutationAnchors,
} from './check.mjs';
import { CODE_SECURITY_MUTATIONS } from './mutations.mjs';

test('applyUniqueMutation enforces exact single match and rejects stale, ambiguous, or no-op anchors', () => {
  const mutant = {
    id: 'demo',
    file: 'demo.rs',
    before: 'role.is_manager_or_owner()',
    after: 'role.can_edit()',
  };
  assert.equal(
    applyUniqueMutation('fn ok() { role.is_manager_or_owner() }', mutant),
    'fn ok() { role.can_edit() }',
  );
  assert.throws(
    () => applyUniqueMutation('fn ok() { something_else() }', mutant),
    /Stale code-mutation anchor/,
  );
  assert.throws(
    () => applyUniqueMutation('role.is_manager_or_owner(); role.is_manager_or_owner();', mutant),
    /Ambiguous code-mutation anchor/,
  );
  assert.throws(
    () => applyUniqueMutation('x', { id: 'noop', file: 'a.rs', before: 'x', after: 'x' }),
    /No-op code-mutation/,
  );
});

test('classifyMutantResult and evaluateMutationOutcomes distinguish KILLED, SURVIVED, and COMPILE_ERROR', () => {
  assert.equal(classifyMutantResult(0, 'test result: ok.', ''), 'SURVIVED');
  assert.equal(classifyMutantResult(101, 'test result: FAILED. 1 failed;', ''), 'KILLED');
  assert.equal(
    classifyMutantResult(101, '', 'error[E0308]: mismatched types\nerror: could not compile `x`'),
    'COMPILE_ERROR',
  );

  evaluateMutationOutcomes([
    { id: 'm1', layer: 'L1', file: 'a.rs', invariant: 'inv', status: 'KILLED', killed: true },
  ]);
  assert.throws(
    () =>
      evaluateMutationOutcomes([
        { id: 'm1', layer: 'L1', file: 'a.rs', invariant: 'inv1', status: 'KILLED', killed: true },
        { id: 'm2', layer: 'L3', file: 'b.rs', invariant: 'inv2', status: 'SURVIVED', killed: false },
      ]),
    /1 mutant\(s\) SURVIVED[\s\S]*m2/,
  );
  assert.throws(
    () =>
      evaluateMutationOutcomes([
        { id: 'm3', layer: 'L1', file: 'c.rs', invariant: 'inv3', status: 'COMPILE_ERROR', killed: false },
      ]),
    /1 mutant\(s\) had COMPILE_ERROR[\s\S]*m3/,
  );
});

test('all production CODE_SECURITY_MUTATIONS anchors match uniquely in current workspace', () => {
  assert.ok(CODE_SECURITY_MUTATIONS.length >= 8);
  validateAllMutationAnchors();
});
