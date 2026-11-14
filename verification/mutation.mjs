import assert from 'node:assert/strict';

export function replaceOnce(source, before, after) {
  assert(before.length > 0, 'mutation anchor must not be empty');
  assert.equal(source.split(before).length, 2, `mutation anchor must occur exactly once: ${before}`);
  return source.replace(before, after);
}
