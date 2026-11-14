------------------------------ MODULE Seal ------------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 One nonempty signed control, two resources and four possible facts. Facts
 0 and 3 are competing genesis facts for resource 0; fact 1 succeeds fact 0;
 fact 2 is a genesis for resource 1. All originals have qualified signatures
 and individually valid metadata. Retaining metadata is not confirmation.

 Scenarios: 0 complete additions; 1 substituted resource; 2 duplicate fact
 across partitions; 3 missing causal addition; 4 conflicting genesis facts;
 5 incremental additions with fact 0 already confirmed by the ready basis;
 6 absence at resource 0 while fact 0 remains in that ready basis.

 A root is an injective abstract commitment to (domain, resource partition).
 This assumes collision resistance; TLC does NOT prove BLAKE3 or the tree.
 Prove models successful membership/absence verification of that commitment,
 not metadata validity. Authenticate remembers an actual returned candidate,
 not a Kernel capability. Finishing need not first call Authenticate.
 CheckResourceEvidence authenticates one exact public leaf before material IO;
 ValidateResource checks its metadata against the ready predecessor. Neither
 action creates a persistent local-validation or confirmation ledger. The
 pending-only APIs reject after full completion; their receipt is not ready.

 The finite fair workload eventually observes the control, retains all its
 needed metadata and attempts completion. Only scenarios 0, 5 and 6 can finish.
 The predecessor is fixed and ready. Waiting predecessors, arbitrary
 transport loss, invalid individual signatures, identity changes, forks
 and membership episodes remain outside this boundary model; the
 separate authority model covers its own fork/member/recovery properties.
**************************************************************************)

Facts == 0..3
Resources == 0..1
Scenarios == 0..6
ResourceOf == [f \in Facts |-> IF f = 2 THEN 1 ELSE 0]
Parents == [f \in Facts |-> IF f = 1 THEN {0} ELSE {}]

VARIABLES scenario, observed, authenticated, retained, ready, confirmed,
          admitted, event, result, observation

vars == <<scenario, observed, authenticated, retained, ready, confirmed,
          admitted, event, result, observation>>

Claims == CASE scenario = 0 -> <<{0, 1}, {2}>>
            [] scenario = 1 -> <<{0, 1, 2}, {}>>
            [] scenario = 2 -> <<{0}, {0}>>
            [] scenario = 3 -> <<{1}, {2}>>
            [] scenario = 4 -> <<{0, 3}, {2}>>
            [] scenario = 5 -> <<{1}, {2}>>
            [] scenario = 6 -> <<{}, {2}>>
At(resource) == Claims[resource + 1]
Additions == UNION {At(r) : r \in Resources}
Basis == IF scenario \in {5, 6} THEN {0} ELSE {}
Needed == Basis \cup Additions \cup UNION {Parents[f] : f \in Additions}
Unique == Cardinality(At(0)) + Cardinality(At(1)) = Cardinality(Additions)
Partitioned == \A f \in Additions : f \in At(ResourceOf[f])
Closed == \A f \in Additions : Parents[f] \subseteq (Basis \cup Additions)
Compatible == ~({0, 3} \subseteq (Basis \cup Additions))
MetadataValid == /\ Unique /\ Partitioned /\ Closed /\ Compatible
                 /\ Additions \subseteq retained
ResourceBasis(resource) == {f \in Basis : ResourceOf[f] = resource}
ResourcePartitioned(resource) == \A f \in At(resource) : ResourceOf[f] = resource
ResourceClosed(resource) == \A f \in At(resource) :
    Parents[f] \subseteq (ResourceBasis(resource) \cup At(resource))
ResourceCompatible(resource) == ~({0, 3} \subseteq
    (ResourceBasis(resource) \cup At(resource)))
ResourceMetadataValid(resource) == /\ ResourcePartitioned(resource)
    /\ ResourceClosed(resource) /\ ResourceCompatible(resource)
    /\ At(resource) \subseteq retained

Mask(facts) == IF facts = {} THEN 0 ELSE
    LET RECURSIVE Sum(_)
        Sum(s) == IF s = {} THEN 0 ELSE
            LET f == CHOOSE x \in s : TRUE
            IN 2^f + Sum(s \ {f})
    IN Sum(facts)
Bit(value) == IF value THEN 1 ELSE 0

\* Candidates: exact index (0), inexact nonempty index (1), wrong domain (2).
CanComplete(kind) == ready \/ (kind = 0 /\ MetadataValid)
\* Originals: exact distinct originals (0), empty (1), duplicated (2).
EvidenceOK(kind) == IF ready THEN kind = 1
                    ELSE kind = 0 /\ Unique /\ Partitioned
CanValidateResource(resource) == ~ready /\ ResourceMetadataValid(resource)
ResourceEvidenceOK(resource) == ~ready /\ ResourcePartitioned(resource)

Projection == <<Bit(observed), Bit(authenticated), Mask(retained), Bit(ready),
                Mask(confirmed), IF observed /\ ~ready THEN 1 ELSE 0,
                Bit(admitted), Bit(observed) + Bit(ready), result,
                Bit(observed /\ CanComplete(0)), Bit(observed /\ ~ready)>>

Init ==
    /\ scenario \in Scenarios
    /\ observed = FALSE /\ authenticated = FALSE
    /\ retained = Basis /\ confirmed = Basis
    /\ ready = FALSE /\ admitted = FALSE
    /\ event = <<0, scenario, 0, 0>> /\ result = -1
    /\ observation = Projection

Observe ==
    /\ ~observed
    /\ observed' = TRUE
    /\ UNCHANGED <<scenario, authenticated, retained, ready, confirmed, admitted>>
    /\ event' = <<1, 0, 0, 0>> /\ result' = 1
    /\ observation' = Projection'

Prove(resource) ==
    /\ observed /\ resource \in Resources
    /\ admitted' = admitted
    /\ UNCHANGED <<scenario, observed, authenticated, retained, ready, confirmed>>
    /\ event' = <<2, resource, 0, 0>> /\ result' = 1
    /\ observation' = Projection'

Authenticate(kind) ==
    /\ observed /\ kind \in 0..2
    /\ authenticated' = (authenticated \/ (~ready /\ EvidenceOK(kind)))
    /\ UNCHANGED <<scenario, observed, retained, ready, confirmed, admitted>>
    /\ event' = <<3, kind, 0, 0>> /\ result' = Bit(EvidenceOK(kind))
    /\ observation' = Projection'

Retain(fact) ==
    /\ observed /\ fact \in Needed \ retained
    /\ Parents[fact] \subseteq retained
    /\ retained' = retained \cup {fact}
    /\ UNCHANGED <<scenario, observed, authenticated, ready, confirmed, admitted>>
    /\ event' = <<4, fact, 0, 0>> /\ result' = 1
    /\ observation' = Projection'

Plan(kind) ==
    /\ observed /\ kind \in 0..2
    /\ UNCHANGED <<scenario, observed, authenticated, retained, ready, confirmed, admitted>>
    /\ event' = <<5, kind, 0, 0>> /\ result' = Bit(CanComplete(kind))
    /\ observation' = Projection'

Finish(kind) ==
    /\ observed /\ kind \in 0..2
    /\ ready' = (ready \/ CanComplete(kind))
    /\ confirmed' = IF CanComplete(kind) THEN Basis \cup Additions ELSE confirmed
    /\ admitted' = (admitted \/ CanComplete(kind))
    /\ UNCHANGED <<scenario, observed, authenticated, retained>>
    /\ event' = <<6, kind, 0, 0>> /\ result' = Bit(CanComplete(kind))
    /\ observation' = Projection'

ValidateResource(resource) ==
    /\ observed /\ resource \in Resources
    /\ admitted' = admitted
    /\ UNCHANGED <<scenario, observed, authenticated, retained, ready, confirmed>>
    /\ event' = <<7, resource, 0, 0>>
    /\ result' = Bit(CanValidateResource(resource))
    /\ observation' = Projection'

CheckResourceEvidence(resource) ==
    /\ observed /\ resource \in Resources
    /\ UNCHANGED <<scenario, observed, authenticated, retained, ready, confirmed, admitted>>
    /\ event' = <<8, resource, 0, 0>>
    /\ result' = Bit(ResourceEvidenceOK(resource))
    /\ observation' = Projection'

Next == Observe \/ (\E r \in Resources :
            Prove(r) \/ ValidateResource(r) \/ CheckResourceEvidence(r))
        \/ (\E k \in 0..2 : Authenticate(k) \/ Plan(k) \/ Finish(k))
        \/ (\E f \in Facts : Retain(f))

Spec == Init /\ [][Next]_vars /\ WF_vars(Observe)
        /\ (\A f \in Facts : WF_vars(Retain(f))) /\ WF_vars(Finish(0))

TypeOK ==
    /\ scenario \in Scenarios
    /\ observed \in BOOLEAN /\ authenticated \in BOOLEAN
    /\ ready \in BOOLEAN /\ admitted \in BOOLEAN
    /\ retained \subseteq Needed /\ confirmed \subseteq Facts
    /\ Basis \subseteq retained /\ Basis \subseteq confirmed
    /\ result \in {-1, 0, 1}
    /\ observation = Projection
CompletionRequiresValidation == ready =>
    /\ observed /\ Unique /\ Partitioned /\ Closed /\ Compatible
    /\ Additions \subseteq retained
ExactConfirmation == confirmed = IF ready THEN Basis \cup Additions ELSE Basis
AdmissionRequiresCompletion == admitted = ready
AuthenticatedClaimsAreExact == authenticated => (Unique /\ Partitioned)
ResourceAggregationMatchesFullValidation == MetadataValid =
    (Unique /\ (\A r \in Resources : ResourceMetadataValid(r)))
ResourceValidationRequiresMetadata == (event[1] = 7 /\ result = 1) =>
    /\ observed /\ ~ready
    /\ ResourcePartitioned(event[2]) /\ ResourceClosed(event[2])
    /\ ResourceCompatible(event[2]) /\ At(event[2]) \subseteq retained
ResourceEvidenceAuthenticatesScope == (event[1] = 8 /\ result = 1) =>
    /\ observed /\ ~ready /\ ResourcePartitioned(event[2])
ChecksDoNotComplete == [][(event'[1] \in {2, 3, 4, 5, 7, 8}) =>
    UNCHANGED <<ready, confirmed, admitted>>]_vars
RejectionIsAtomic == [][(result' = 0) => UNCHANGED <<ready, confirmed, admitted>>]_vars
ValidEventuallyCompletes == scenario \in {0, 5, 6} => <>ready
=============================================================================
