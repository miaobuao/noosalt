--------------------------- MODULE DeviceSession ---------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 One local handshake slot and one retained session, two fresh attempts, two
 device subjects and an unrelated identity. Public hello/proof bytes are not
 credentials. Signature validity and collision-free fresh challenges are
 abstract inputs; this is not a proof of Ed25519, BLAKE3, transport crypto or
 complete Rust refinement. Trusted endpoint observations must come from the
 actual encrypted transport. There is no identity bootstrap or domain access.

 Healthy scenarios 0/1 cover both transport roles with fair valid delivery.
 Scenarios 2..9 allow malformed messages and one disturbance at any stage:
 local identity update, peer update, unrelated update, peer retirement,
 local retirement, lock/unlock, foreign kernel, or connection closure.
 Established sessions can also close independently of their transport; a new
 successful handshake replaces the modeled credential slot. Resource-view
 lifetimes are checked separately by API tests, not enumerated in this model.
 Rust replay also checks passive connection and device-qualification wakes,
 including consumed failures and successful one-shot state transfers. These
 use the original kernel/participant lifetimes, not a new authority ledger.
 This does not model arbitrary executor scheduling or domain-control watches.
 Sign kinds: valid, wrong role, wrong endpoint, wrong profile, signer failure.
 Finish kinds: valid, peer-signed wrong role, old local challenge, substituted
 peer challenge, wrong signing purpose, wrong signing key. Independent byte-
 level and API tests additionally cover every subject/transcript field.
 Only the finite workload limits attempts; the implementation has no such cap.
**************************************************************************)

VARIABLES scenario, stage, attempts, change, stamp, haveSession, sessionOpen, sessionStamp,
          signCalls, event, result, expected, observation
vars == <<scenario, stage, attempts, change, stamp, haveSession, sessionOpen, sessionStamp,
          signCalls, event, result, expected, observation>>

Scenarios == 0..9
Healthy == scenario \in {0, 1}
Role == IF scenario = 1 THEN 1 ELSE 0
Locked == scenario = 7 /\ change = 1
Closed == scenario = 9 /\ change = 1
Retired == scenario \in {5, 6} /\ change = 1
Epoch == IF scenario \in {0, 1, 4, 9} THEN 0 ELSE change
CanBegin == ~Locked /\ ~Closed /\ ~Retired
TokenOK(epoch) == ~Locked /\ ~Closed /\ epoch = Epoch
HelloRoleOK(kind) == kind # 1
HelloEndpointOK(kind) == kind # 2
HelloProfileOK(kind) == kind # 3
SignerOK(kind) == kind # 4
CanSign(kind) == TokenOK(stamp) /\ HelloRoleOK(kind)
    /\ HelloEndpointOK(kind) /\ HelloProfileOK(kind) /\ SignerOK(kind)
PeerRoleOK(kind) == kind # 1
ChallengeOK(kind) == kind # 2 /\ kind # 3
SignatureOK(kind) == kind # 4 /\ kind # 5
CanFinish(kind) == TokenOK(stamp) /\ PeerRoleOK(kind)
    /\ ChallengeOK(kind) /\ SignatureOK(kind)
CanCheck(kind) == haveSession /\ sessionOpen /\ TokenOK(sessionStamp) /\ kind = 0

\* Independent finite oracle spells out the scenario outcomes, rather than
\* treating a signed transcript, cached identity, or matching endpoint as live.
ExpectedBegin == ~(scenario \in {5, 6, 9} /\ change > 0)
    /\ ~(scenario = 7 /\ change = 1)
ExpectedToken(epoch) == CASE scenario \in {0, 1, 4} -> epoch = 0
    [] scenario = 9 -> change = 0 /\ epoch = 0
    [] scenario = 7 -> change # 1 /\ epoch = change
    [] OTHER -> epoch = change
ExpectedCheck(kind) == haveSession /\ sessionOpen /\ kind = 0 /\ ExpectedToken(sessionStamp)

Bit(value) == IF value THEN 1 ELSE 0
Projection == <<stage, attempts, change, Bit(haveSession), Bit(CanCheck(0)),
    stamp, sessionStamp, signCalls, result, Role, Bit(sessionOpen)>>

Init == /\ scenario \in Scenarios /\ stage = 0 /\ attempts = 0 /\ change = 0
    /\ stamp = -1 /\ haveSession = FALSE /\ sessionOpen = FALSE /\ sessionStamp = -1 /\ signCalls = 0
    /\ event = <<0, scenario, 0, 0>> /\ result = -1 /\ expected = -1
    /\ observation = Projection

Begin(kind) == /\ stage = 0 /\ attempts < 2 /\ kind \in {0, 1}
    /\ LET ok == CanBegin /\ kind = 0
       IN /\ stage' = (IF ok THEN 1 ELSE 0)
          /\ attempts' = attempts + Bit(ok)
          /\ stamp' = (IF ok THEN Epoch ELSE -1)
          /\ result' = Bit(ok)
    /\ expected' = Bit(ExpectedBegin /\ kind = 0)
    /\ UNCHANGED <<scenario, change, haveSession, sessionOpen, sessionStamp, signCalls>>
    /\ event' = <<1, kind, 0, 0>> /\ observation' = Projection'
Sign(kind) == /\ stage = 1 /\ kind \in (IF Healthy THEN {0} ELSE 0..4)
    /\ stage' = (IF CanSign(kind) THEN 2 ELSE 0)
    /\ stamp' = (IF CanSign(kind) THEN stamp ELSE -1)
    /\ signCalls' = signCalls + Bit(TokenOK(stamp) /\ kind \in {0, 4})
    /\ result' = Bit(CanSign(kind))
    /\ expected' = Bit(ExpectedToken(stamp) /\ kind = 0)
    /\ UNCHANGED <<scenario, attempts, change, haveSession, sessionOpen, sessionStamp>>
    /\ event' = <<2, kind, 0, 0>> /\ observation' = Projection'
Finish(kind) == /\ stage = 2 /\ kind \in (IF Healthy THEN {0} ELSE 0..5)
    /\ haveSession' = (haveSession \/ CanFinish(kind))
    /\ sessionOpen' = (sessionOpen \/ CanFinish(kind))
    /\ sessionStamp' = (IF CanFinish(kind) THEN stamp ELSE sessionStamp)
    /\ result' = Bit(CanFinish(kind))
    /\ expected' = Bit(ExpectedToken(stamp) /\ kind = 0)
    /\ stage' = 0 /\ stamp' = -1
    /\ UNCHANGED <<scenario, attempts, change, signCalls>>
    /\ event' = <<3, kind, 0, 0>> /\ observation' = Projection'
Check(kind) == /\ kind \in {0, 1}
    /\ result' = Bit(CanCheck(kind)) /\ expected' = Bit(ExpectedCheck(kind))
    /\ UNCHANGED <<scenario, stage, attempts, change, stamp, haveSession, sessionOpen, sessionStamp, signCalls>>
    /\ event' = <<4, kind, 0, 0>> /\ observation' = Projection'
Disturb == /\ ~Healthy /\ change = 0 /\ change' = 1
    /\ UNCHANGED <<scenario, stage, attempts, stamp, haveSession, sessionOpen, sessionStamp, signCalls>>
    /\ event' = <<5, 0, 0, 0>> /\ result' = 1 /\ expected' = 1 /\ observation' = Projection'
Unlock == /\ scenario = 7 /\ change = 1 /\ change' = 2
    /\ UNCHANGED <<scenario, stage, attempts, stamp, haveSession, sessionOpen, sessionStamp, signCalls>>
    /\ event' = <<6, 0, 0, 0>> /\ result' = 1 /\ expected' = 1 /\ observation' = Projection'
CloseSession == /\ haveSession /\ sessionOpen /\ sessionOpen' = FALSE
    /\ UNCHANGED <<scenario, stage, attempts, change, stamp, haveSession, sessionStamp, signCalls>>
    /\ event' = <<7, 0, 0, 0>> /\ result' = 1 /\ expected' = 1 /\ observation' = Projection'

Next == (\E kind \in {0, 1} : Begin(kind) \/ Check(kind))
    \/ (\E kind \in 0..4 : Sign(kind)) \/ (\E kind \in 0..5 : Finish(kind))
    \/ Disturb \/ Unlock \/ CloseSession
Spec == Init /\ [][Next]_vars /\ WF_vars(Begin(0)) /\ WF_vars(Sign(0)) /\ WF_vars(Finish(0))

TypeOK == /\ scenario \in Scenarios /\ stage \in 0..2 /\ attempts \in 0..2
    /\ change \in 0..2 /\ stamp \in -1..2 /\ sessionStamp \in -1..2
    /\ haveSession \in BOOLEAN /\ sessionOpen \in BOOLEAN /\ (sessionOpen => haveSession)
    /\ signCalls \in 0..2 /\ result \in {-1, 0, 1}
    /\ (stage = 0 <=> stamp = -1) /\ (haveSession <=> sessionStamp # -1)
    /\ observation = Projection
LastResultMatchesOracle == result = expected
LiveSessionRequiresOriginalContext == \A kind \in {0, 1} : CanCheck(kind) = ExpectedCheck(kind)
HealthyAuthenticationProgress == Healthy => <>haveSession
OneShotStateTransitions == [][((event'[1] = 2 /\ result' = 0) \/ event'[1] = 3)
    => (stage' = 0 /\ stamp' = -1)]_vars
=============================================================================
