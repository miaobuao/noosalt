export const modelMutations = [
  {
    name: 'lockstep-pairing',
    before: 'ELSE (IF remaining = 0 THEN Len(fifo) ELSE remaining) - 1',
    after: 'ELSE 0',
    violation: /BoundedPairOvertaking|FairPairs/,
  },
  {
    name: 'recount-every-turn',
    before: 'ELSE (IF remaining = 0 THEN Len(fifo) ELSE remaining) - 1',
    after: 'ELSE Len(fifo) - 1',
    violation: /BoundedPairOvertaking|FairPairs|TypeOK/,
  },
  {
    name: 'duplicate-source-requeues',
    before: 'IF source \\in Members(sources) THEN sources ELSE Append(sources, source)',
    after: 'Append(Without(sources, source), source)',
    violation: /BoundedPairOvertaking|FairPairs/,
  },
  {
    name: 'removed-current-survives',
    before: "current' = (IF current = source THEN -1 ELSE current)",
    after: "current' = current",
    violation: /CurrentSourcePresent/,
  },
];
