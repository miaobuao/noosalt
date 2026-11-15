const gates = /Invariant (LastResultMatchesOracle|HintsAreOnlyRemoteMissing|CompletionIsExact) is violated/;

export const modelMutations = [
  { name: 'inventory-ignore-runtime', before: 'Usable == live /\\ ~invalid',
    after: 'Usable == TRUE', violation: gates },
  { name: 'inventory-accept-unsolicited', before: 'Allowed(node) == node = requested \\/ node = last',
    after: 'Allowed(node) == TRUE', violation: gates },
  { name: 'inventory-ignore-proof-root', before: 'kind # 0 \\/ ~Allowed(node)',
    after: 'kind = 2 \\/ ~Allowed(node)', violation: gates },
  { name: 'inventory-ignore-request-prefix', before: 'kind # 0 \\/ ~Allowed(node)',
    after: 'kind = 1 \\/ ~Allowed(node)', violation: gates },
  { name: 'inventory-prune-unequal-subtree', before: 'Same(node) == Local \\cap Keys(node) = Remote \\cap Keys(node)',
    after: 'Same(node) == TRUE', violation: gates },
  { name: 'inventory-local-superset-is-absence', before: 'missing == leaf /\\ node - 3 \\notin Local',
    after: 'missing == leaf', violation: gates },
  { name: 'inventory-arrival-rewrites-snapshot', before: 'missing == leaf /\\ node - 3 \\notin Local',
    after: 'missing == leaf /\\ node - 3 \\notin Durable', violation: gates },
  { name: 'inventory-premature-completion', before: "done' = (done \\/ (Usable /\\ wanted = -1))",
    after: "done' = (done \\/ Usable)", violation: gates },
  { name: 'inventory-never-finishes', before: 'Advance ==\n    /\\ LET fresh',
    after: 'Advance == /\\ Wanted # -1\n    /\\ LET fresh', violation: /Temporal properties were violated\./ },
];
