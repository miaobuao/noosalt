import assert from 'node:assert/strict';
import test from 'node:test';

import { parseCompiledWasmTestArtifacts, resolveWasmTestConcurrency } from './run-tests.mjs';

test('parseCompiledWasmTestArtifacts extracts .wasm test executables from cargo JSON output', () => {
  const sample = [
    JSON.stringify({ reason: 'compiler-artifact', target: { name: 'space_vfs' }, executable: '/tmp/a/space_vfs.wasm' }),
    JSON.stringify({ reason: 'compiler-artifact', target: { name: 'helper' }, executable: null }),
    JSON.stringify({ reason: 'build-finished', success: true }),
    'not-json-line',
  ].join('\n');
  assert.deepEqual(parseCompiledWasmTestArtifacts(sample), [
    { name: 'space_vfs', executable: '/tmp/a/space_vfs.wasm' },
  ]);
  assert.equal(resolveWasmTestConcurrency(7, 2), 2);
  assert.equal(resolveWasmTestConcurrency(7, 14), 7);
  assert.equal(resolveWasmTestConcurrency(7, 14, '3'), 3);
});
