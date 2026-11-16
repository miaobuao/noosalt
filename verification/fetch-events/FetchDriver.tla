---------------------------- MODULE FetchDriver ----------------------------
EXTENDS Integers, Sequences, FiniteSets

(**************************************************************************
 Two private wishes and one qualified source. Each observed Ready owner is
 immediately resumed locally without dispatching network work. Observe is
 the host's next/advance pair; the host does not interleave another event
 between them. No metadata, transport, completion, lock/recovery, delayed
 owners, source replacement or crypto is modeled. This is a safety model,
 not an executor fairness or eventual delivery claim. Notifications and work
 alternate under contention; scan/ready preference survives notifications.
 A rescan finishes the original finite source sweep, then covers the current
 pending population in a new full pass; repeated changes never reset that
 original sweep. prefix records the unfinished sweep before the full pass.

 required is a ghost set: a restarted finite pass must select each wish
 pending at its start unless cancelled or the source is removed. It records
 selection, not admission, authority, availability or successful delivery.
**************************************************************************)

Wishes == {0, 1}
Items(q) == {q[i] : i \in 1..Len(q)}
Without(q, w) == SelectSeq(q, LAMBDA x : x # w)
Rotate(q) == Append(Tail(q), Head(q))
Flag(condition) == IF condition THEN 1 ELSE 0

VARIABLES phases, fifo, source, ready, notified, active, counted, remaining,
          prefix, preferScan, preferChange, required, event, result, task, previous, observation
vars == <<phases, fifo, source, ready, notified, active, counted, remaining,
    prefix, preferScan, preferChange, required, event, result, task, previous, observation>>
Projection == <<phases[0], phases[1], Flag(source), Len(ready), result,
    task, Len(fifo), 0>>
Before == <<notified, active, preferScan, Len(ready), Len(fifo), preferChange, counted, remaining>>
Record(action, item, outcome, selected) ==
    /\ event' = <<action, item, 0, 0>> /\ result' = outcome /\ task' = selected
    /\ previous' = Before /\ observation' = Projection'

Init == /\ phases = [w \in Wishes |-> 0] /\ fifo = <<>>
    /\ source = FALSE /\ ready = <<>> /\ notified = FALSE
    /\ active = TRUE /\ counted = FALSE /\ remaining = 0
    /\ prefix = FALSE /\ preferScan = TRUE /\ preferChange = TRUE /\ required = {}
    /\ event = <<0, 0, 0, 0>> /\ result = -1 /\ task = -1
    /\ previous = Before /\ observation = Projection

Request(w) == /\ w \in Wishes
    /\ phases' = (IF phases[w] = 0 THEN [phases EXCEPT ![w] = 1] ELSE phases)
    /\ fifo' = (IF phases[w] = 0 THEN Append(fifo, w) ELSE fifo)
    /\ notified' = (notified \/ phases[w] = 0)
    /\ UNCHANGED <<source, ready, active, counted, remaining, prefix, preferScan, preferChange, required>>
    /\ Record(1, w, 1, -1)

Cancel(w) == /\ w \in Wishes
    /\ phases' = (IF phases[w] = 1 THEN [phases EXCEPT ![w] = 2] ELSE phases)
    /\ fifo' = Without(fifo, w) /\ required' = required \ {w}
    /\ notified' = (notified \/ phases[w] = 1)
    /\ UNCHANGED <<source, ready, active, counted, remaining, prefix, preferScan, preferChange>>
    /\ Record(2, w, Flag(phases[w] # 0), -1)

Insert == /\ source' = TRUE
    /\ active' = (IF source THEN active ELSE TRUE)
    /\ counted' = (IF source THEN counted ELSE FALSE)
    /\ remaining' = (IF source THEN remaining ELSE 0)
    /\ prefix' = (IF source THEN prefix ELSE FALSE)
    /\ required' = (IF source THEN required ELSE Items(fifo))
    /\ UNCHANGED <<phases, fifo, ready, notified, preferScan, preferChange>>
    /\ Record(3, 0, Flag(~source), -1)

Remove == /\ source' = FALSE /\ ready' = <<>>
    /\ active' = (IF source THEN TRUE ELSE active)
    /\ counted' = (IF source THEN FALSE ELSE counted)
    /\ remaining' = (IF source THEN 0 ELSE remaining)
    /\ prefix' = (IF source THEN FALSE ELSE prefix)
    /\ required' = {} /\ UNCHANGED <<phases, fifo, notified, preferScan, preferChange>>
    /\ Record(4, 0, Flag(source), -1)

Kind == IF notified /\ (preferChange \/ (~active /\ Len(ready) = 0)) THEN 3
    ELSE IF active /\ (preferScan \/ Len(ready) = 0) THEN 1
    ELSE IF Len(ready) > 0 THEN 2 ELSE 0

ChangedStep ==
    /\ notified' = FALSE
    /\ ready' = SelectSeq(ready, LAMBDA w : phases[w] = 1)
    /\ active' = TRUE
    /\ prefix' = (counted /\ remaining > 0)
    /\ counted' = prefix'
    /\ remaining' = (IF prefix' THEN remaining ELSE 0)
    /\ required' = (IF source THEN Items(fifo) ELSE {})
    /\ preferChange' = FALSE /\ UNCHANGED <<fifo, preferScan>>

ScanStep == LET fresh == ~counted \/ (remaining = 0 /\ prefix)
                canSelect == source /\ Len(fifo) > 0 /\ (fresh \/ remaining > 0)
                w == IF Len(fifo) > 0 THEN Head(fifo) ELSE 0 IN
    /\ preferScan' = FALSE /\ preferChange' = TRUE /\ UNCHANGED notified
    /\ fifo' = (IF canSelect THEN Rotate(fifo) ELSE fifo)
    /\ ready' = (IF canSelect /\ w \notin Items(ready) THEN Append(ready, w) ELSE ready)
    /\ active' = canSelect
    /\ counted' = canSelect
    /\ remaining' = (IF canSelect THEN (IF fresh THEN Len(fifo) ELSE remaining) - 1 ELSE 0)
    /\ prefix' = (canSelect /\ ~fresh /\ prefix)
    /\ required' = (IF canSelect THEN required \ {w} ELSE required)

ReadyStep ==
    /\ ready' = Rotate(ready) /\ preferScan' = TRUE /\ preferChange' = TRUE
    /\ UNCHANGED <<fifo, notified, active, counted, remaining, prefix, required>>

IdleStep == UNCHANGED <<fifo, ready, notified, active, counted, remaining, prefix, required, preferScan, preferChange>>
Observe ==
    /\ (IF Kind = 3 THEN ChangedStep ELSE IF Kind = 1 THEN ScanStep
        ELSE IF Kind = 2 THEN ReadyStep ELSE IdleStep)
    /\ UNCHANGED <<phases, source>>
    /\ Record(5, 0, Kind, IF Kind = 2 THEN Head(ready) ELSE -1)

Abandon(w) == /\ w \in Wishes /\ ready' = Without(ready, w)
    /\ UNCHANGED <<phases, fifo, source, notified, active, counted, remaining, prefix, preferScan, preferChange, required>>
    /\ Record(6, w, Flag(w \in Items(ready)), -1)

Rescan == /\ active' = TRUE
    /\ prefix' = (counted /\ remaining > 0)
    /\ counted' = prefix'
    /\ remaining' = (IF prefix' THEN remaining ELSE 0)
    /\ required' = (IF source THEN Items(fifo) ELSE {})
    /\ UNCHANGED <<phases, fifo, source, ready, notified, preferScan, preferChange>>
    /\ Record(7, 0, 1, -1)

CancelObservation == /\ Kind = 0
    /\ UNCHANGED <<phases, fifo, source, ready, notified, active, counted, remaining, prefix, preferScan, preferChange, required>>
    /\ Record(8, 0, 0, -1)

Next == (\E w \in Wishes : Request(w) \/ Cancel(w) \/ Abandon(w))
    \/ Insert \/ Remove \/ Observe \/ Rescan \/ CancelObservation
Spec == Init /\ [][Next]_vars
TypeOK == /\ phases \in [Wishes -> 0..2] /\ fifo \in Seq(Wishes)
    /\ ready \in Seq(Wishes) /\ Len(fifo) <= 2 /\ Len(ready) <= 2
    /\ source \in BOOLEAN /\ notified \in BOOLEAN /\ active \in BOOLEAN
    /\ counted \in BOOLEAN /\ prefix \in BOOLEAN
    /\ preferScan \in BOOLEAN /\ preferChange \in BOOLEAN /\ remaining \in 0..2
    /\ required \subseteq Wishes /\ result \in -1..3 /\ task \in -1..1
    /\ observation = Projection
OriginalPendingFIFO == /\ Len(fifo) = Cardinality(Items(fifo))
    /\ Items(fifo) = {w \in Wishes : phases[w] = 1}
SingleAdmission == Len(ready) = Cardinality(Items(ready))
RemovedSourceReleasesOwners == ~source => ready = <<>>
NotificationPriority == event[1] = 5 /\ previous[1] /\
    (previous[6] \/ (~previous[2] /\ previous[4] = 0)) => result = 3
WorkAfterNotification == event[1] = 5 /\ previous[1] /\ ~previous[6] /\
    (previous[2] \/ previous[4] > 0) => result \in {1, 2}
ChangedPreservesWorkPreference == event[1] = 5 /\ result = 3 => preferScan = previous[3]
ChangedPreservesSourceSweep == event[1] = 5 /\ result = 3 /\ previous[7] /\ previous[8] > 0 =>
    counted /\ remaining = previous[8] /\ prefix
ScanReadyAlternate == event[1] = 5 /\ result # 3 /\ previous[2] /\ previous[4] > 0 =>
    result = IF previous[3] THEN 1 ELSE 2
SingleScanAdmission == event[1] = 5 /\ result = 1 =>
    Len(ready) >= previous[4] /\ Len(ready) <= previous[4] + 1
FreshPassCoversPending == event[1] = 5 /\ result = 1 /\ ~active => required = {}
ChangedCleansEnded == event[1] = 5 /\ result = 3 =>
    \A w \in Items(ready) : phases[w] = 1
IdleIsPending == event[1] = 5 /\ ~previous[1] /\ ~previous[2] /\ previous[4] = 0 => result = 0
=============================================================================
