const safety = /(Invariant (TypeOK|ResultsMatchOracle|WatermarkSafety|SingleFlightBound)|Action property (MonotonicCursors|EpochAndRetireSafety)) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'off-by-one-lag-check',
    before: 'LET isLag == readerAll + 1 < Oldest',
    after: 'LET isLag == readerAll < Oldest',
    violation: safety,
  },
  {
    name: 'ahead-of-head-probe-returns-events',
    before: 'ahead == cur > Latest',
    after: 'ahead == FALSE',
    violation: safety,
  },
  {
    name: 'stale-epoch-clears-in-flight',
    before: 'LET ok == ~retired /\\ inFlight[peer] > 0 /\\ callEpoch = inFlight[peer]',
    after: 'LET ok == ~retired /\\ inFlight[peer] > 0',
    violation: safety,
  },
  {
    name: 'bump-epoch-clears-in-flight',
    before: '    /\\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, retired, inFlight, pending, aux>>',
    after: '    /\\ inFlight\' = [p \\in Peers |-> 0]\n    /\\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, retired, pending, aux>>',
    violation: safety,
  },
  {
    name: 'begin-sync-allows-duplicate-in-flight',
    before: 'LET eligible == pending \\ ActivePeers(inFlight)',
    after: 'LET eligible == pending',
    violation: safety,
  },
  {
    name: 'retire-leaves-pending-peers',
    before: '    /\\ inFlight\' = [p \\in Peers |-> 0]\n    /\\ pending\' = {}',
    after: '    /\\ inFlight\' = [p \\in Peers |-> 0]\n    /\\ pending\' = pending',
    violation: safety,
  },
];
