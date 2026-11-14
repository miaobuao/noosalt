import assert from 'node:assert/strict';
import { test } from 'node:test';
import { replaceOnce } from './mutation.mjs';

test('a guard mutation requires exactly one nonempty literal anchor', () => {
  assert.equal(replaceOnce('before .* after', '.*', 'new .* guard'), 'before new .* guard after');
  assert.throws(() => replaceOnce('no guard', 'missing', 'changed'), /exactly once/);
  assert.throws(() => replaceOnce('guard guard', 'guard', 'changed'), /exactly once/);
  assert.throws(() => replaceOnce('ab', '', 'changed'), /must not be empty/);
});
