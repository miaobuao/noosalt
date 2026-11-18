const safety = /(Invariant (TypeOK|ResultsMatchOracle|CeremonyBoundEnrollment|ZeroMnemonicDomainAccess)|Action property (RetiredApproverNeverEnrolls|StaleOutboxNeverEnrolls|SingleWriterLinearity)) is violated\.|Temporal properties were violated\./;

export const modelMutations = [
  {
    name: 'tampered-handshake-still-allows-enrollment',
    before: 'LET ok == mode = 0 /\\ handshake = 0 /\\ approval = 0 /\\ ApproverKnowsActive',
    after: 'LET ok == handshake = 0 /\\ approval = 0 /\\ ApproverKnowsActive',
    violation: safety,
  },
  {
    name: 'unapproved-enrollee-gains-enrollment',
    before: 'LET ok == mode = 0 /\\ handshake = 1 /\\ approval \\in {0, 1} /\\ ApproverKnowsActive',
    after: 'LET ok == handshake = 1 /\\ approval \\in {0, 1} /\\ ApproverKnowsActive',
    violation: safety,
  },
  {
    name: 'stale-outbox-submits-and-enrolls-directly',
    before: 'stale == approverActive /\\ syncHead < hostHead\n           accept == approverActive /\\ syncHead = hostHead',
    after: 'stale == FALSE\n           accept == approverActive',
    violation: safety,
  },
  {
    name: 'retired-approver-still-enrolls-on-submit',
    before: 'failClosed == ~approverActive\n           stale == approverActive /\\ syncHead < hostHead',
    after: 'failClosed == FALSE\n           stale == syncHead < hostHead',
    violation: safety,
  },
  {
    name: 'retired-approver-rebase-fails-to-close',
    before: 'failClosed == hasPending /\\ ~approverActive\n           doRebase == hasPending /\\ approverActive',
    after: 'failClosed == FALSE\n           doRebase == hasPending',
    violation: safety,
  },
  {
    name: 'enrollee-unlocks-space-without-enrollment',
    before: 'LET approverSeesRetired == ~approverActive /\\ syncHead = hostHead\n           canEnroll == enrolled /\\ ~approverSeesRetired /\\ approval = 1',
    after: 'LET approverSeesRetired == ~approverActive /\\ syncHead = hostHead\n           canEnroll == ~approverSeesRetired',
    violation: safety,
  },
];
