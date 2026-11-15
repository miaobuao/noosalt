const gates = /Invariant (LastResultMatchesOracle|OneTransferPerObject|TransferDoesNotOwnDemand|RecoveryInvalidatesOldTransfers|DemandObservationMatchesOracle) is violated\./;

export const modelMutations = [
  { name: 'demand-duplicate-transfer', before: 'CanClaim == flights = {}', after: 'CanClaim == TRUE', violation: gates },
  { name: 'demand-cancel-discards-all-consumers', before: "owned' = owned \\ {consumer}", after: "owned' = {}", violation: /Action property CancellationIsLocal is violated\./ },
  { name: 'demand-transfer-keeps-consumer-alive', before: 'DemandLive == ~changed /\\ owned # {}', after: 'DemandLive == ~changed', violation: gates },
  { name: 'demand-recovery-revives-transfer', before: 'DemandLive == ~changed /\\ owned # {}', after: 'DemandLive == owned # {}', violation: gates },
  { name: 'demand-never-retries', before: 'CanClaim == flights = {}', after: 'CanClaim == flights = {} /\\ result = -1', violation: gates },
  { name: 'demand-fails-to-release', before: "flights' = flights \\ {consumer}", after: "flights' = flights", violation: /Action property ReleaseFreesTheTransfer is violated\./ },
];
