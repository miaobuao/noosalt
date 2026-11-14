const semanticViolation = /Invariant (ImplementationMatchesSpecification|AcceptanceRequiresExactBoundary) is violated(?:\.| by the initial state:)/;

export const modelMutations = [
  {
    name: 'chain-ignore-predecessor-boundary',
    before: '    /\\ (\\A i \\in 2..Len(path) : Predecessor(path[i]) = path[i - 1])',
    after: '    /\\ TRUE',
    violation: semanticViolation,
  },
  {
    name: 'chain-trust-pending-anchor',
    before: 'Ready(Predecessor(path[1]))',
    after: 'TRUE',
    violation: semanticViolation,
  },
  {
    name: 'chain-current-additions-become-prior-basis',
    before: '        phaseBasis == prefix',
    after: '        phaseBasis == prefix \\cup additions',
    violation: semanticViolation,
  },
  {
    name: 'chain-ignore-phase',
    before: '(f \\in phaseBasis \\/ FactPhase[f] = Phase(control))',
    after: 'TRUE',
    violation: semanticViolation,
  },
  {
    name: 'chain-trust-retained-candidates',
    before: 'ValidateFrom(Path(kind), 1, Confirmed)',
    after: 'ValidateFrom(Path(kind), 1, retained)',
    violation: semanticViolation,
  },
  {
    name: 'chain-ignore-causal-closure',
    before: 'Parents[f] \\subseteq included)',
    after: 'TRUE)',
    violation: semanticViolation,
  },
  {
    name: 'chain-ignore-genesis-conflict',
    before: '       /\\ (scenario # 4 \\/ ~({0, 3} \\subseteq included))',
    after: '       /\\ TRUE',
    violation: semanticViolation,
  },
  {
    name: 'chain-ignore-proof-authentication',
    before: '/\\ observed /\\ ~recovered /\\ kind \\notin {6, 7}',
    after: '/\\ observed /\\ ~recovered',
    violation: semanticViolation,
  },
  {
    name: 'chain-receipt-grants-membership',
    before: "Validate(kind) == /\\ observed /\\ kind \\in Kinds /\\ (kind # 5 \\/ scenario = 8)\n    /\\ admitted' = admitted",
    after: "Validate(kind) == /\\ observed /\\ kind \\in Kinds /\\ (kind # 5 \\/ scenario = 8)\n    /\\ admitted' = (admitted \\/ CanValidate(kind))",
    violation: /Invariant NoAdmission is violated\./,
  },
  {
    name: 'chain-never-validates',
    before: '/\\ result\' = Bit(CanValidate(kind))',
    after: '/\\ result\' = 0',
    violation: /Temporal properties were violated\./,
  },
];
