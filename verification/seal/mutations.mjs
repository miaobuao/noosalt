import assert from 'node:assert/strict';

export function replaceOnce(source, before, after) {
  assert.equal(source.split(before).length, 2, `mutation anchor must occur exactly once: ${before}`);
  return source.replace(before, after);
}

export const modelMutations = [
  {
    name: 'proof-grants-admission',
    before: "Prove(resource) ==\n    /\\ observed /\\ resource \\in Resources\n    /\\ admitted' = admitted\n",
    after: "Prove(resource) ==\n    /\\ observed /\\ resource \\in Resources\n    /\\ admitted' = TRUE\n",
    violation: /Invariant AdmissionRequiresCompletion is violated\./,
  },
  {
    name: 'root-alone-completes',
    before: 'CanComplete(kind) == ready \\/ (kind = 0 /\\ MetadataValid)',
    after: 'CanComplete(kind) == ready \\/ kind = 0',
    violation: /Invariant (CompletionRequiresValidation|ResourceAggregationMatchesFullValidation) is violated\./,
  },
  {
    name: 'ignore-resource-partition',
    before: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ Closed /\\ Compatible',
    after: 'MetadataValid == /\\ Unique /\\ TRUE /\\ Closed /\\ Compatible',
    violation: /Invariant (CompletionRequiresValidation|ResourceAggregationMatchesFullValidation) is violated\./,
  },
  {
    name: 'ignore-duplicate-facts',
    before: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ Closed /\\ Compatible',
    after: 'MetadataValid == /\\ TRUE /\\ Partitioned /\\ Closed /\\ Compatible',
    violation: /Invariant (CompletionRequiresValidation|ResourceAggregationMatchesFullValidation) is violated\./,
  },
  {
    name: 'ignore-causal-closure',
    before: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ Closed /\\ Compatible',
    after: 'MetadataValid == /\\ Unique /\\ Partitioned /\\ TRUE /\\ Compatible',
    violation: /Invariant (CompletionRequiresValidation|ResourceAggregationMatchesFullValidation) is violated\./,
  },
  {
    name: 'never-complete',
    before: 'CanComplete(kind) == ready \\/ (kind = 0 /\\ MetadataValid)',
    after: 'CanComplete(kind) == FALSE',
    violation: /Temporal properties were violated\./,
  },
  {
    name: 'resource-validation-grants-admission',
    before: "ValidateResource(resource) ==\n    /\\ observed /\\ resource \\in Resources\n    /\\ admitted' = admitted\n",
    after: "ValidateResource(resource) ==\n    /\\ observed /\\ resource \\in Resources\n    /\\ admitted' = TRUE\n",
    violation: /Invariant AdmissionRequiresCompletion is violated\./,
  },
  {
    name: 'resource-validation-ignores-partition',
    before: 'ResourceMetadataValid(resource) == /\\ ResourcePartitioned(resource)',
    after: 'ResourceMetadataValid(resource) == /\\ TRUE',
    violation: /Invariant (ResourceAggregationMatchesFullValidation|ResourceValidationRequiresMetadata) is violated\./,
  },
  {
    name: 'resource-validation-ignores-causal-closure',
    before: '/\\ ResourceClosed(resource) /\\ ResourceCompatible(resource)',
    after: '/\\ TRUE /\\ ResourceCompatible(resource)',
    violation: /Invariant (ResourceAggregationMatchesFullValidation|ResourceValidationRequiresMetadata) is violated\./,
  },
  {
    name: 'resource-validation-ignores-genesis-conflict',
    before: '/\\ ResourceClosed(resource) /\\ ResourceCompatible(resource)',
    after: '/\\ ResourceClosed(resource) /\\ TRUE',
    violation: /Invariant (ResourceAggregationMatchesFullValidation|ResourceValidationRequiresMetadata) is violated\./,
  },
  {
    name: 'resource-validation-ignores-missing-metadata',
    before: '    /\\ At(resource) \\subseteq retained\n',
    after: '    /\\ TRUE\n',
    violation: /Invariant (ResourceAggregationMatchesFullValidation|ResourceValidationRequiresMetadata) is violated(?:\.| by the initial state:)/,
  },
  {
    name: 'resource-evidence-ignores-pending-barrier',
    before: 'ResourceEvidenceOK(resource) == ~ready /\\ ResourcePartitioned(resource)',
    after: 'ResourceEvidenceOK(resource) == ResourcePartitioned(resource)',
    violation: /Invariant ResourceEvidenceAuthenticatesScope is violated\./,
  },
];
