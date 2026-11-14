import assert from 'node:assert/strict';

export function replaceOnce(source, before, after) {
  assert.equal(source.split(before).length, 2, `mutation anchor must occur exactly once: ${before}`);
  return source.replace(before, after);
}

export const modelMutations = [
  {
    name: 'proof-grants-admission',
    before: "/\\ admitted' = admitted\n",
    after: "/\\ admitted' = TRUE\n",
    violation: /Invariant AdmissionRequiresCompletion is violated\./,
  },
  {
    name: 'root-alone-completes',
    before: 'CanComplete(kind) == ready \\/ (kind = 0 /\\ MetadataValid)',
    after: 'CanComplete(kind) == ready \\/ kind = 0',
    violation: /Invariant CompletionRequiresValidation is violated\./,
  },
  {
    name: 'ignore-resource-partition',
    before: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ Closed /\\ Compatible',
    after: 'MetadataValid == /\\ Unique /\\ TRUE /\\ Closed /\\ Compatible',
    violation: /Invariant CompletionRequiresValidation is violated\./,
  },
  {
    name: 'ignore-duplicate-facts',
    before: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ Closed /\\ Compatible',
    after: 'MetadataValid == /\\ TRUE /\\ Partitioned /\\ Closed /\\ Compatible',
    violation: /Invariant CompletionRequiresValidation is violated\./,
  },
  {
    name: 'ignore-causal-closure',
    before: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ Closed /\\ Compatible',
    after: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ TRUE /\\ Compatible',
    violation: /Invariant CompletionRequiresValidation is violated\./,
  },
  {
    name: 'never-complete',
    before: 'CanComplete(kind) == ready \\/ (kind = 0 /\\ MetadataValid)',
    after: 'CanComplete(kind) == FALSE',
    violation: /Temporal properties were violated\./,
  },
];
