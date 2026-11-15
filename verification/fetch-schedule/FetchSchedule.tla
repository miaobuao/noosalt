--------------------------- MODULE FetchSchedule ---------------------------
EXTENDS Integers, Sequences, FiniteSets

(**************************************************************************
 Three immutable private wishes share one local pending FIFO. New wishes
 append, selection rotates without owning an attempt, and either original
 terminal transaction removes only its wish. Recovery reconstructs pending
 order from authenticated requests, not from the disposable rotation.

 Fairness assumes the host continues calling the local selector, independently
 of blocked sources. It guarantees turns, never network delivery, authority,
 body availability, crash durability, cross-subject/source fairness or full
 Rust refinement. Acquire abstracts a qualified empty selection; the original
 body/workflow models and platform tests cover the separate durable boundaries.
**************************************************************************)

VARIABLES phase, fifo, journal, waits, epoch, commits, event, result, value,
          expected, observation
vars == <<phase, fifo, journal, waits, epoch, commits, event, result, value,
          expected, observation>>
Tasks == 0..2
Bit(b) == IF b THEN 1 ELSE 0
Pending == {task \in Tasks : phase[task] = 1}
Members(sequence) == {sequence[i] : i \in 1..Len(sequence)}
Without(sequence, task) == SelectSeq(sequence, LAMBDA item : item # task)
AfterCancel(task) == Without(fifo, task)
Projection == <<phase[0], phase[1], phase[2], Cardinality(Pending), commits,
    result, value, epoch>>

Init == /\ phase = [task \in Tasks |-> 0] /\ fifo = <<>> /\ journal = <<>>
    /\ waits = [task \in Tasks |-> 0] /\ epoch = 0 /\ commits = 0
    /\ event = <<0, 0, 0, 0>> /\ result = -1 /\ value = -1 /\ expected = -1
    /\ observation = Projection

Request(task) == /\ task \in Tasks
    /\ phase' = (IF phase[task] = 0 THEN [phase EXCEPT ![task] = 1] ELSE phase)
    /\ fifo' = (IF phase[task] = 0 THEN Append(fifo, task) ELSE fifo)
    /\ journal' = (IF phase[task] = 0 THEN Append(journal, task) ELSE journal)
    /\ commits' = commits + Bit(phase[task] = 0)
    /\ UNCHANGED <<waits, epoch>>
    /\ result' = 1 /\ value' = task /\ expected' = 1
    /\ event' = <<1, task, 0, 0>> /\ observation' = Projection'

Select == /\ value' = (IF fifo = <<>> THEN -1 ELSE Head(fifo))
    /\ fifo' = (IF fifo = <<>> THEN fifo ELSE Append(Tail(fifo), Head(fifo)))
    /\ waits' = [task \in Tasks |->
        IF task \in Pending /\ task # value' THEN waits[task] + 1 ELSE 0]
    /\ UNCHANGED <<phase, journal, epoch, commits>>
    /\ result' = 1 /\ expected' = 1
    /\ event' = <<2, 0, 0, 0>> /\ observation' = Projection'

Cancel(task) == /\ task \in Tasks
    /\ phase' = (IF phase[task] = 1 THEN [phase EXCEPT ![task] = 3] ELSE phase)
    /\ fifo' = AfterCancel(task)
    /\ waits' = [waits EXCEPT ![task] = 0]
    /\ commits' = commits + Bit(phase[task] = 1)
    /\ UNCHANGED <<journal, epoch>>
    /\ result' = Bit(phase[task] # 0) /\ value' = task
    /\ expected' = Bit(phase[task] # 0)
    /\ event' = <<3, task, 0, 0>> /\ observation' = Projection'

Acquire(task) == /\ task \in Pending
    /\ phase' = [phase EXCEPT ![task] = 2]
    /\ fifo' = Without(fifo, task)
    /\ waits' = [waits EXCEPT ![task] = 0]
    /\ commits' = commits + 1 /\ UNCHANGED <<journal, epoch>>
    /\ result' = 1 /\ value' = task /\ expected' = 1
    /\ event' = <<4, task, 0, 0>> /\ observation' = Projection'

Recover == /\ epoch = 0 /\ epoch' = 1
    /\ fifo' = SelectSeq(journal, LAMBDA task : task \in Pending)
    /\ waits' = [task \in Tasks |-> 0]
    /\ UNCHANGED <<phase, journal, commits>>
    /\ result' = 1 /\ value' = -1 /\ expected' = 1
    /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Next == (\E task \in Tasks : Request(task) \/ Cancel(task) \/ Acquire(task))
    \/ Select \/ Recover
Spec == Init /\ [][Next]_vars /\ WF_vars(Select)

TypeOK == /\ phase \in [Tasks -> 0..3] /\ fifo \in Seq(Tasks) /\ journal \in Seq(Tasks)
    /\ waits \in [Tasks -> Nat] /\ epoch \in 0..1 /\ commits \in 0..6
    /\ result \in -1..1 /\ value \in -1..2 /\ observation = Projection
QueueExactlyPending == Members(fifo) = Pending /\ Len(fifo) = Cardinality(Pending)
JournalExactlyKnown == Members(journal) = {task \in Tasks : phase[task] # 0}
    /\ Len(journal) = Cardinality(Members(journal))
LastResultMatchesOracle == result = expected
BoundedOvertaking == \A task \in Pending : waits[task] <= Cardinality(Tasks) - 1
EnqueueAtTail == [][event'[1] = 1 /\ phase[event'[2]] = 0 => fifo' = fifo \o <<event'[2]>>]_vars
SelectionKeepsDurableState == [][event'[1] = 2 =>
    <<phase', journal', commits', epoch'>> = <<phase, journal, commits, epoch>>]_vars
RecoveryRebuildsPending == [][event'[1] = 5 =>
    fifo' = SelectSeq(journal, LAMBDA task : task \in Pending)]_vars
FairLocalTurns == \A task \in Tasks : (task \in Pending) ~>
    ((event[1] = 2 /\ value = task) \/ task \notin Pending \/ event[1] = 5)
=============================================================================
