const gates = /(?:Invariant (?:TypeOK|QueueExactlyPending|JournalExactlyKnown|LastResultMatchesOracle|BoundedOvertaking)|Action property (?:EnqueueAtTail|SelectionKeepsDurableState|RecoveryRebuildsPending)) is violated\./;

export const modelMutations = [
  { name: 'schedule-stops-rotating', before: 'ELSE Append(Tail(fifo), Head(fifo)))', after: 'ELSE fifo)', violation: gates },
  { name: 'schedule-newcomer-overtakes', before: 'THEN Append(fifo, task) ELSE fifo)', after: 'THEN <<task>> \\o fifo ELSE fifo)', violation: gates },
  { name: 'schedule-cancel-keeps-terminal', before: 'AfterCancel(task) == Without(fifo, task)', after: 'AfterCancel(task) == fifo', violation: gates },
  { name: 'schedule-retry-enqueues-again', before: 'THEN Append(fifo, task) ELSE fifo)', after: 'THEN Append(fifo, task) ELSE Append(fifo, task))', violation: gates },
  { name: 'schedule-recovery-restores-terminal', before: "Recover == /\\ epoch = 0 /\\ epoch' = 1\n    /\\ fifo' = SelectSeq(journal, LAMBDA task : task \\in Pending)", after: "Recover == /\\ epoch = 0 /\\ epoch' = 1\n    /\\ fifo' = journal", violation: gates },
];
