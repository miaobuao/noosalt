---------------------------- MODULE SignedGrants ----------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 One domain with fixed Owner (management host), Manager M (issuer of two
 grants: gT targeted at A with maxUses = 1, and gO open with maxUses = 2,
 both for Role::Editor), and Candidates A (0) and B (1).

 Scenario 0 models settled control transitions (`observe_domain` followed by
 `finish_domain`) and `DomainRecovery` over the settled head.
 Scenario 1 models unsealed pending controls (`observe_domain` without
 `finish_domain`, bounded to 2 pending steps before recovery) followed by
 `DomainRecovery` selecting the ready baseline control, verifying monotonic
 preservation of `revoked_grants`, `grant_uses`, and issuer narrowing even
 when pending member admissions are rolled back.
**************************************************************************)

CONSTANTS Actors, Grants

VARIABLES scenario, issuerRole, memberA, memberB, admittedA, admittedB,
          usesT, usesO, revokedT, revokedO, pendingSteps, recovered,
          event, result, expected, observation

vars == <<scenario, issuerRole, memberA, memberB, admittedA, admittedB,
          usesT, usesO, revokedT, revokedO, pendingSteps, recovered,
          event, result, expected, observation>>

Bit(b) == IF b THEN 1 ELSE 0
IsSettledStep == scenario = 0 \/ recovered
Status == IF pendingSteps > 0 THEN 1 ELSE 0
VisibleUsesT == IF pendingSteps > 0 THEN -1 ELSE usesT
VisibleUsesO == IF pendingSteps > 0 THEN -1 ELSE usesO
VisibleRevokedT == IF pendingSteps > 0 THEN -1 ELSE Bit(revokedT)
VisibleRevokedO == IF pendingSteps > 0 THEN -1 ELSE Bit(revokedO)

\* result codes:
\*   -1 = Init
\*    1 = Ok (accepted)
\*    2 = Err(WrongSubject)
\*    3 = Err(NotAuthorized) (cascade invalidation or revoked grant)
\*    4 = Err(InvalidChange) (already member, max uses exhausted, already revoked, or no-op role)
Projection == <<scenario, Status, issuerRole, admittedA, admittedB,
                VisibleUsesT, VisibleUsesO, VisibleRevokedT, VisibleRevokedO,
                result>>

Init ==
    /\ scenario \in 0..1
    /\ issuerRole = 2
    /\ memberA = 0
    /\ memberB = 0
    /\ admittedA = 0
    /\ admittedB = 0
    /\ usesT = 0
    /\ usesO = 0
    /\ revokedT = FALSE
    /\ revokedO = FALSE
    /\ pendingSteps = 0
    /\ recovered = FALSE
    /\ result = -1
    /\ expected = -1
    /\ event = <<0, scenario, 0, 0>>
    /\ observation = Projection

RedeemTargeted(actor) ==
    /\ actor \in Actors
    /\ (IsSettledStep \/ pendingSteps < 2)
    /\ LET outcome ==
               IF actor # 0 THEN 2
               ELSE IF issuerRole < 2 \/ revokedT THEN 3
               ELSE IF memberA = 1 \/ usesT >= 1 THEN 4
               ELSE 1
           oracle ==
               IF actor # 0 THEN 2
               ELSE IF issuerRole < 2 \/ revokedT THEN 3
               ELSE IF memberA = 1 \/ usesT >= 1 THEN 4
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ usesT' = usesT + 1
                 /\ memberA' = 1
                 /\ admittedA' = IF IsSettledStep THEN 1 ELSE admittedA
                 /\ pendingSteps' = IF IsSettledStep THEN 0 ELSE pendingSteps + 1
             ELSE
                 /\ UNCHANGED <<usesT, memberA, admittedA, pendingSteps>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<1, actor, 0, 0>>
    /\ UNCHANGED <<scenario, issuerRole, memberB, admittedB, usesO, revokedT, revokedO, recovered>>
    /\ observation' = Projection'

RedeemOpen(actor) ==
    /\ actor \in Actors
    /\ (IsSettledStep \/ pendingSteps < 2)
    /\ LET alreadyMember == (actor = 0 /\ memberA = 1) \/ (actor = 1 /\ memberB = 1)
           outcome ==
               IF issuerRole < 2 \/ revokedO THEN 3
               ELSE IF alreadyMember \/ usesO >= 2 THEN 4
               ELSE 1
           oracle ==
               IF issuerRole < 2 \/ revokedO THEN 3
               ELSE IF alreadyMember \/ usesO >= 2 THEN 4
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ usesO' = usesO + 1
                 /\ memberA' = IF actor = 0 THEN 1 ELSE memberA
                 /\ memberB' = IF actor = 1 THEN 1 ELSE memberB
                 /\ admittedA' = IF actor = 0 /\ IsSettledStep THEN 1 ELSE admittedA
                 /\ admittedB' = IF actor = 1 /\ IsSettledStep THEN 1 ELSE admittedB
                 /\ pendingSteps' = IF IsSettledStep THEN 0 ELSE pendingSteps + 1
             ELSE
                 /\ UNCHANGED <<usesO, memberA, memberB, admittedA, admittedB, pendingSteps>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<2, actor, 0, 0>>
    /\ UNCHANGED <<scenario, issuerRole, usesT, revokedT, revokedO, recovered>>
    /\ observation' = Projection'

Revoke(grant) ==
    /\ grant \in Grants
    /\ (IsSettledStep \/ pendingSteps < 2)
    /\ LET alreadyRevoked == (grant = 0 /\ revokedT) \/ (grant = 1 /\ revokedO)
           outcome == IF alreadyRevoked THEN 4 ELSE 1
           oracle == IF alreadyRevoked THEN 4 ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ revokedT' = IF grant = 0 THEN TRUE ELSE revokedT
                 /\ revokedO' = IF grant = 1 THEN TRUE ELSE revokedO
                 /\ pendingSteps' = IF IsSettledStep THEN 0 ELSE pendingSteps + 1
             ELSE
                 /\ UNCHANGED <<revokedT, revokedO, pendingSteps>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<3, grant, 0, 0>>
    /\ UNCHANGED <<scenario, issuerRole, memberA, memberB, admittedA, admittedB, usesT, usesO, recovered>>
    /\ observation' = Projection'

DemoteOrRemoveIssuer(effect) ==
    /\ effect \in 0..1
    /\ effect <= issuerRole
    /\ (IsSettledStep \/ pendingSteps < 2)
    /\ LET outcome == IF effect = issuerRole THEN 4 ELSE 1
           oracle == IF effect = issuerRole THEN 4 ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ issuerRole' = effect
                 /\ pendingSteps' = IF IsSettledStep THEN 0 ELSE pendingSteps + 1
             ELSE
                 /\ UNCHANGED <<issuerRole, pendingSteps>>
          /\ result' = outcome
          /\ expected' = oracle
    /\ event' = <<4, effect, 0, 0>>
    /\ UNCHANGED <<scenario, memberA, memberB, admittedA, admittedB, usesT, usesO, revokedT, revokedO, recovered>>
    /\ observation' = Projection'

RecoverDomain ==
    /\ ~recovered
    /\ (scenario = 0 \/ pendingSteps > 0)
    /\ recovered' = TRUE
    /\ pendingSteps' = 0
    /\ memberA' = IF scenario = 0 THEN memberA ELSE 0
    /\ memberB' = IF scenario = 0 THEN memberB ELSE 0
    /\ admittedA' = IF scenario = 0 THEN admittedA ELSE 0
    /\ admittedB' = IF scenario = 0 THEN admittedB ELSE 0
    /\ issuerRole' = issuerRole
    /\ usesT' = usesT
    /\ usesO' = usesO
    /\ revokedT' = revokedT
    /\ revokedO' = revokedO
    /\ result' = 1
    /\ expected' = 1
    /\ event' = <<5, 0, 0, 0>>
    /\ UNCHANGED <<scenario>>
    /\ observation' = Projection'

Next ==
    (\E actor \in Actors : RedeemTargeted(actor))
    \/ (\E actor \in Actors : RedeemOpen(actor))
    \/ (\E grant \in Grants : Revoke(grant))
    \/ (\E effect \in 0..1 : DemoteOrRemoveIssuer(effect))
    \/ RecoverDomain

Spec == Init /\ [][Next]_vars /\ WF_vars(RecoverDomain)

TypeOK ==
    /\ scenario \in 0..1
    /\ issuerRole \in 0..2
    /\ memberA \in 0..1
    /\ memberB \in 0..1
    /\ admittedA \in 0..1
    /\ admittedB \in 0..1
    /\ usesT \in 0..1
    /\ usesO \in 0..2
    /\ revokedT \in BOOLEAN
    /\ revokedO \in BOOLEAN
    /\ pendingSteps \in 0..2
    /\ recovered \in BOOLEAN
    /\ result \in -1..4
    /\ expected \in -1..4
    /\ observation = Projection

ResultsMatchOracle == result = expected

BoundedUses ==
    /\ usesT <= 1
    /\ usesO <= 2
    /\ admittedA <= memberA
    /\ admittedB <= memberB
    /\ (pendingSteps = 0 => (admittedA = memberA /\ admittedB = memberB))
    /\ (scenario = 0 => pendingSteps = 0)
    /\ (recovered => pendingSteps = 0)

GrantSafetyTransitions ==
    [][
        /\ usesT' >= usesT
        /\ usesO' >= usesO
        /\ (revokedT => revokedT')
        /\ (revokedO => revokedO')
        /\ issuerRole' <= issuerRole
        /\ (revokedT => usesT' = usesT)
        /\ (revokedO => usesO' = usesO)
        /\ (issuerRole < 2 => (usesT' = usesT /\ usesO' = usesO))
        /\ ((event'[1] = 1 /\ event'[2] = 0 /\ memberA = 1) => (result' # 1 /\ usesT' = usesT))
        /\ ((event'[1] = 2 /\ event'[2] = 0 /\ memberA = 1) => (result' # 1 /\ usesO' = usesO))
        /\ ((event'[1] = 2 /\ event'[2] = 1 /\ memberB = 1) => (result' # 1 /\ usesO' = usesO))
        /\ ((event'[1] = 1 /\ event'[2] # 0) => (result' # 1 /\ usesT' = usesT))
        /\ (event'[1] = 5 => (usesT' = usesT /\ usesO' = usesO /\ revokedT' = revokedT /\ revokedO' = revokedO /\ issuerRole' = issuerRole))
    ]_vars

PendingEventuallyRecovers ==
    (scenario = 1 /\ pendingSteps > 0) ~> (pendingSteps = 0)
=============================================================================
