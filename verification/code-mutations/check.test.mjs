import assert from 'node:assert/strict';
import test from 'node:test';

import {
  applyUniqueMutation,
  assertBaselineExecutedTests,
  classifyMutantResult,
  countPassedTestsInCargoOutput,
  evaluateMutationOutcomes,
  groupBaselineSuites,
  parseCargoTestArgs,
  partitionMutantsIntoBuckets,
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

test('groupBaselineSuites coalesces filters targeting the same compiled test binary', () => {
  const parsed = parseCargoTestArgs([
    'test',
    '-p',
    'peer-fabric',
    '--locked',
    '--test',
    'security_hardening',
    'test_a',
  ]);
  assert.equal(parsed?.binaryKey, 'peer-fabric::test::security_hardening');

  const suites = groupBaselineSuites([
    {
      cargoArgs: ['test', '-p', 'peer-fabric', '--locked', '--test', 'security_hardening', 'test_b'],
    },
    {
      cargoArgs: ['test', '-p', 'peer-fabric', '--locked', '--test', 'security_hardening', 'test_a'],
    },
    {
      cargoArgs: ['test', '-p', 'replica-kernel', '--locked', '--lib', 'unit_a'],
    },
  ]);
  assert.equal(suites.length, 2);
  assert.deepEqual(suites[0].cargoArgs, [
    'test',
    '-p',
    'peer-fabric',
    '--locked',
    '--test',
    'security_hardening',
    '--',
    'test_a',
    'test_b',
  ]);
  assert.deepEqual(suites[1].cargoArgs, [
    'test',
    '-p',
    'replica-kernel',
    '--locked',
    '--lib',
    'unit_a',
  ]);
});

test('partitionMutantsIntoBuckets keeps same-file mutants together while balancing worker loads', () => {
  const sample = [
    { id: 'a1', file: 'a.rs' },
    { id: 'a2', file: 'a.rs' },
    { id: 'a3', file: 'a.rs' },
    { id: 'b1', file: 'b.rs' },
    { id: 'b2', file: 'b.rs' },
    { id: 'c1', file: 'c.rs' },
  ];
  const buckets = partitionMutantsIntoBuckets(sample, 2);
  assert.equal(buckets.length, 2);
  assert.equal(buckets[0].length, 3);
  assert.equal(buckets[1].length, 3);
  assert.deepEqual(
    buckets.map((b) => new Set(b.map((m) => m.file)).size),
    [1, 2],
  );
});

test('assertBaselineExecutedTests rejects 0-test filter typos and counts multi-binary passes', () => {
  assert.equal(
    countPassedTestsInCargoOutput('test result: ok. 0 passed; 0 failed; 12 filtered out;', ''),
    0,
  );
  assert.throws(
    () =>
      assertBaselineExecutedTests(
        'demo::lib::typo_filter',
        'test result: ok. 0 passed; 0 failed; 12 filtered out;',
        '',
      ),
    /executed 0 passing tests/,
  );
  assert.equal(
    assertBaselineExecutedTests(
      'demo::lib::valid_filter',
      'test result: ok. 2 passed; 0 failed; 0 ignored;\ntest result: ok. 1 passed; 0 failed;',
      '',
    ),
    3,
  );
});
