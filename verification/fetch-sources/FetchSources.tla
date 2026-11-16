--------------------------- MODULE FetchSources ---------------------------
EXTENDS Integers, Sequences, FiniteSets

(**************************************************************************
 Two private wishes and two already authenticated source owners. Each source
 gets a finite sweep of the original FIFO, counted when its sweep starts.
 Later arrivals append, cancellation removes only its own wish, and removing
 the current source ends its sweep. Duplicate source insertion cannot requeue.

 Fairness assumes one host selector continues taking turns without awaiting
 network completion. A turn is not an attempt reservation, qualification,
 delivery, discovery, retry deadline or durable result. Connection validity,
 replacement identity, crypto and publication are separate implementation
 boundaries. This model contains no crash/recovery or network operation.
**************************************************************************)

VARIABLES phase, fifo, sources, current, remaining, waits,
          event, result, taskValue, sourceValue, observation
vars == <<phase, fifo, sources, current, remaining, waits,
    event, result, taskValue, sourceValue, observation>>
Tasks == 0..1
Sources == 0..1
Members(sequence) == {sequence[i] : i \in 1..Len(sequence)}
Pending == {task \in Tasks : phase[task] = 1}
Without(sequence, item) == SelectSeq(sequence, LAMBDA value : value # item)
Rotate(sequence) == Append(Tail(sequence), Head(sequence))
Projection == <<phase[0], phase[1], Len(fifo), Len(sources),
    result, taskValue, sourceValue, 0>>
ResetWaits(pending, present) == [task \in Tasks |-> [source \in Sources |->
    IF task \in pending /\ source \in present THEN waits[task][source] ELSE 0]]

Init == /\ phase = [task \in Tasks |-> 0] /\ fifo = <<>> /\ sources = <<>>
    /\ current = -1 /\ remaining = 0
    /\ waits = [task \in Tasks |-> [source \in Sources |-> 0]]
    /\ event = <<0, 0, 0, 0>> /\ result = -1
    /\ taskValue = -1 /\ sourceValue = -1 /\ observation = Projection

Request(task) == /\ task \in Tasks
    /\ phase' = (IF phase[task] = 0 THEN [phase EXCEPT ![task] = 1] ELSE phase)
    /\ fifo' = (IF phase[task] = 0 THEN Append(fifo, task) ELSE fifo)
    /\ UNCHANGED <<sources, current, remaining, waits>>
    /\ result' = 1 /\ taskValue' = -1 /\ sourceValue' = -1
    /\ event' = <<1, task, 0, 0>> /\ observation' = Projection'

Cancel(task) == /\ task \in Tasks
    /\ phase' = (IF phase[task] = 1 THEN [phase EXCEPT ![task] = 2] ELSE phase)
    /\ fifo' = Without(fifo, task)
    /\ waits' = ResetWaits(Pending \ {task}, Members(sources))
    /\ UNCHANGED <<sources, current, remaining>>
    /\ result' = (IF phase[task] = 0 THEN 0 ELSE 1)
    /\ taskValue' = -1 /\ sourceValue' = -1
    /\ event' = <<2, task, 0, 0>> /\ observation' = Projection'

Insert(source) == /\ source \in Sources
    /\ sources' = (IF source \in Members(sources) THEN sources ELSE Append(sources, source))
    /\ result' = (IF source \in Members(sources) THEN 0 ELSE 1)
    /\ UNCHANGED <<phase, fifo, current, remaining, waits>>
    /\ taskValue' = -1 /\ sourceValue' = -1
    /\ event' = <<3, source, 0, 0>> /\ observation' = Projection'

Remove(source) == /\ source \in Sources
    /\ sources' = Without(sources, source)
    /\ current' = (IF current = source THEN -1 ELSE current)
    /\ remaining' = (IF current = source THEN 0 ELSE remaining)
    /\ waits' = ResetWaits(Pending, Members(sources'))
    /\ result' = (IF source \in Members(sources) THEN 1 ELSE 0)
    /\ UNCHANGED <<phase, fifo>>
    /\ taskValue' = -1 /\ sourceValue' = -1
    /\ event' = <<4, source, 0, 0>> /\ observation' = Projection'

Select == LET active == IF remaining > 0 THEN current
        ELSE IF sources = <<>> THEN -1 ELSE Head(sources)
    IN /\ taskValue' = (IF fifo = <<>> \/ active = -1 THEN -1 ELSE Head(fifo))
       /\ sourceValue' = (IF taskValue' = -1 THEN -1 ELSE active)
       /\ current' = (IF fifo = <<>> THEN -1 ELSE active)
       /\ remaining' = (IF taskValue' = -1 THEN 0
           ELSE (IF remaining = 0 THEN Len(fifo) ELSE remaining) - 1)
       /\ sources' = (IF fifo # <<>> /\ remaining = 0 /\ sources # <<>>
           THEN Rotate(sources) ELSE sources)
       /\ fifo' = (IF taskValue' = -1 THEN fifo ELSE Rotate(fifo))
       /\ waits' = [task \in Tasks |-> [source \in Sources |->
           IF task \in Pending /\ source \in Members(sources) /\
               <<task, source>> # <<taskValue', sourceValue'>>
           THEN waits[task][source] + 1 ELSE 0]]
       /\ UNCHANGED phase
       /\ result' = (IF taskValue' = -1 THEN 0 ELSE 1)
       /\ event' = <<5, 0, 0, 0>> /\ observation' = Projection'

Next == (\E task \in Tasks : Request(task) \/ Cancel(task))
    \/ (\E source \in Sources : Insert(source) \/ Remove(source)) \/ Select
Spec == Init /\ [][Next]_vars /\ WF_vars(Select)
TypeOK == /\ phase \in [Tasks -> 0..2] /\ fifo \in Seq(Tasks)
    /\ sources \in Seq(Sources) /\ current \in {-1} \cup Sources
    /\ remaining \in 0..2 /\ result \in -1..1
    /\ taskValue \in {-1} \cup Tasks /\ sourceValue \in {-1} \cup Sources
    /\ waits \in [Tasks -> [Sources -> Nat]] /\ observation = Projection
OriginalPendingFIFO == Members(fifo) = Pending /\ Len(fifo) = Cardinality(Pending)
UniqueSources == Len(sources) = Cardinality(Members(sources))
CurrentSourcePresent == current # -1 => current \in Members(sources)
BoundedPairOvertaking == \A task \in Pending, source \in Members(sources) :
    waits[task][source] <= 5
FairPairs == \A task \in Tasks, source \in Sources :
    (task \in Pending /\ source \in Members(sources)) ~>
    ((event[1] = 5 /\ taskValue = task /\ sourceValue = source)
        \/ task \notin Pending \/ source \notin Members(sources))
=============================================================================
