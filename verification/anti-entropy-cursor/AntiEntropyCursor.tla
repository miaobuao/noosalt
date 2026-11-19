-------------------------- MODULE AntiEntropyCursor --------------------------
EXTENDS Integers, Sequences, FiniteSets

CONSTANTS Cap, Peers

VARIABLES scenario, nextSeq, log, readerAll, readerDom, matchCount,
          epoch, retired, inFlight, pending, aux,
          event, result, expected, observation

vars == <<scenario, nextSeq, log, readerAll, readerDom, matchCount,
          epoch, retired, inFlight, pending, aux,
          event, result, expected, observation>>

Bit(b) == IF b THEN 1 ELSE 0
ActivePeers(f) == {p \in Peers : f[p] > 0}
SetMask(S) == (IF 0 \in S THEN 1 ELSE 0) + (IF 1 \in S THEN 2 ELSE 0)

Latest == nextSeq - 1
Oldest == nextSeq - Len(log)

\* Tail sequence retaining at most Cap entries from 1..4.
TrimAppend(seq, entry) ==
    IF Len(seq) = Cap THEN Tail(seq) \o <<entry>> ELSE seq \o <<entry>>

MatchingAfter(entries, cursor, dom) ==
    Cardinality({i \in 1..Len(entries) : entries[i][1] > cursor /\ entries[i][2] = dom})

MinPeer(S) == CHOOSE p \in S : \A q \in S : p <= q

\* result:
\*   -1 = Init
\*    0 = Noop / Ignored
\*    1 = Ok / Completed / ObservationBatch::Events
\*    2 = ReleasedStale / ObservationBatch::Lagged
Projection == <<scenario, nextSeq, Len(log), readerAll, readerDom, matchCount,
                epoch, Bit(retired), SetMask(ActivePeers(inFlight)), SetMask(pending), aux, result>>

Init == /\ scenario \in 0..1
    /\ nextSeq = 1
    /\ log = <<>>
    /\ readerAll = 0
    /\ readerDom = 0
    /\ matchCount = 0
    /\ epoch = 1
    /\ retired = FALSE
    /\ inFlight = [p \in Peers |-> 0]
    /\ pending = {}
    /\ aux = 0
    /\ result = -1
    /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

\* ---- Scenario 0: EventLog bounded cursor and lag watermark ----

AppendEvent(dom) == /\ scenario = 0 /\ dom \in 0..1 /\ nextSeq <= 4
    /\ log' = TrimAppend(log, <<nextSeq, dom>>)
    /\ nextSeq' = nextSeq + 1
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<1, dom, 0, 0>>
    /\ UNCHANGED <<scenario, readerAll, readerDom, matchCount, epoch, retired, inFlight, pending, aux>>
    /\ observation' = Projection'

AdvanceAllReader == /\ scenario = 0
    /\ LET isLag == readerAll + 1 < Oldest
           nextCursor == IF isLag THEN Oldest - 1 ELSE Latest
       IN /\ readerAll' = nextCursor
          /\ result' = (IF isLag THEN 2 ELSE 1)
    /\ expected' = (IF readerAll + 1 < Oldest THEN 2 ELSE 1)
    /\ event' = <<2, 0, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerDom, matchCount, epoch, retired, inFlight, pending, aux>>
    /\ observation' = Projection'

AdvanceDomainReader == /\ scenario = 0
    /\ LET isLag == readerDom + 1 < Oldest
           nextCursor == IF isLag THEN Oldest - 1 ELSE Latest
           matched == IF isLag THEN 0 ELSE MatchingAfter(log, readerDom, 0)
       IN /\ readerDom' = nextCursor
          /\ matchCount' = matched
          /\ result' = (IF isLag THEN 2 ELSE 1)
    /\ expected' = (IF readerDom + 1 < Oldest THEN 2 ELSE 1)
    /\ event' = <<3, 0, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, epoch, retired, inFlight, pending, aux>>
    /\ observation' = Projection'

ProbeCursor(mode) == /\ scenario = 0 /\ mode \in 0..1
    /\ LET cur == IF mode = 0 THEN 0 ELSE nextSeq
           ahead == cur > Latest
           behind == ~ahead /\ (cur + 1 < Oldest)
           resumed == IF ahead THEN Latest
                      ELSE IF behind THEN Oldest - 1
                      ELSE Latest
       IN /\ aux' = resumed
          /\ result' = (IF ahead \/ behind THEN 2 ELSE 1)
    /\ expected' = (LET curOracle == IF mode = 0 THEN 0 ELSE nextSeq
                    IN IF (curOracle > Latest) \/ (curOracle + 1 < Oldest) THEN 2 ELSE 1)
    /\ event' = <<4, mode, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, epoch, retired, inFlight, pending>>
    /\ observation' = Projection'

\* ---- Scenario 1: SyncCoordinatorState epoch/single-flight/retirement ----

RequestSync(peer) == /\ scenario = 1 /\ peer \in Peers
    /\ LET inserted == ~retired /\ peer \notin pending
       IN /\ pending' = (IF retired THEN pending ELSE pending \cup {peer})
          /\ result' = Bit(inserted)
    /\ expected' = Bit(~retired /\ peer \notin pending)
    /\ event' = <<5, peer, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, epoch, retired, inFlight, aux>>
    /\ observation' = Projection'

BeginNextSync == /\ scenario = 1
    /\ LET eligible == pending \ ActivePeers(inFlight)
           ok == ~retired /\ eligible /= {}
           picked == IF ok THEN MinPeer(eligible) ELSE 0
       IN /\ pending' = (IF ok THEN pending \ {picked} ELSE pending)
          /\ inFlight' = (IF ok THEN [inFlight EXCEPT ![picked] = epoch] ELSE inFlight)
          /\ aux' = (IF ok THEN picked + 1 ELSE aux)
          /\ result' = Bit(ok)
    /\ expected' = Bit(~retired /\ (pending \ ActivePeers(inFlight)) /= {})
    /\ event' = <<6, 0, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, epoch, retired>>
    /\ observation' = Projection'

CompleteSync(peer, callEpoch) == /\ scenario = 1 /\ peer \in Peers /\ callEpoch \in 1..3
    /\ LET ok == ~retired /\ inFlight[peer] > 0 /\ callEpoch = inFlight[peer]
           compResult == IF ~ok THEN 0 ELSE IF callEpoch = epoch THEN 1 ELSE 2
       IN /\ inFlight' = (IF ok THEN [inFlight EXCEPT ![peer] = 0] ELSE inFlight)
          /\ result' = compResult
          /\ expected' = compResult
    /\ event' = <<7, peer, callEpoch, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, epoch, retired, pending, aux>>
    /\ observation' = Projection'

BumpEpoch == /\ scenario = 1 /\ ~retired /\ epoch < 3
    /\ epoch' = epoch + 1
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<8, 0, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, retired, inFlight, pending, aux>>
    /\ observation' = Projection'

Retire == /\ scenario = 1 /\ ~retired /\ epoch < 3
    /\ retired' = TRUE
    /\ epoch' = epoch + 1
    /\ inFlight' = [p \in Peers |-> 0]
    /\ pending' = {}
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<9, 0, 0, 0>>
    /\ UNCHANGED <<scenario, nextSeq, log, readerAll, readerDom, matchCount, aux>>
    /\ observation' = Projection'

Next == (\E dom \in 0..1 : AppendEvent(dom))
    \/ AdvanceAllReader
    \/ AdvanceDomainReader
    \/ (\E mode \in 0..1 : ProbeCursor(mode))
    \/ (\E peer \in Peers : RequestSync(peer))
    \/ BeginNextSync
    \/ (\E peer \in Peers, callEpoch \in 1..3 : CompleteSync(peer, callEpoch))
    \/ BumpEpoch
    \/ Retire

Spec == Init
    /\ [][Next]_vars
    /\ WF_vars(BeginNextSync)
    /\ \A p \in Peers, e \in 1..3 : WF_vars(CompleteSync(p, e))

TypeOK == /\ scenario \in 0..1
    /\ nextSeq \in 1..5
    /\ Len(log) <= Cap
    /\ readerAll \in 0..4
    /\ readerDom \in 0..4
    /\ matchCount \in 0..2
    /\ epoch \in 1..3
    /\ retired \in BOOLEAN
    /\ inFlight \in [Peers -> 0..3]
    /\ pending \subseteq Peers
    /\ aux \in 0..4
    /\ result \in -1..2
    /\ expected \in -1..2
    /\ observation = Projection

ResultsMatchOracle == result = expected

WatermarkSafety ==
    /\ readerAll <= Latest
    /\ readerDom <= Latest

SingleFlightBound ==
    /\ Cardinality(ActivePeers(inFlight)) <= Cardinality(Peers)
    /\ \A p \in Peers : inFlight[p] <= epoch
    /\ (retired => (ActivePeers(inFlight) = {} /\ pending = {}))

MonotonicCursors ==
    [][readerAll' >= readerAll /\ readerDom' >= readerDom /\ nextSeq' >= nextSeq /\ epoch' >= epoch]_vars

EpochAndRetireSafety ==
    [][(retired => retired')
        /\ ((event'[1] = 8) => (inFlight' = inFlight))
        /\ ((event'[1] = 7 /\ event'[3] /= inFlight[event'[2]]) => (inFlight' = inFlight))]_vars

FairSyncProgress ==
    /\ ((scenario = 1 /\ (pending \ ActivePeers(inFlight)) /= {} /\ ~retired)
        ~> (ActivePeers(inFlight) /= {} \/ (pending \ ActivePeers(inFlight)) = {} \/ retired))
    /\ (\A p \in Peers : (scenario = 1 /\ inFlight[p] > 0) ~> (inFlight[p] = 0))
=============================================================================
