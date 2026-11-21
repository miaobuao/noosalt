-------------------------- MODULE KeyDistribution --------------------------
EXTENDS Integers, FiniteSets

(**************************************************************************
 Wave 2B-2 Sharded HPKE KeyDistribution + O(1) GrantPhaseAccess protocol.

 Fixed domain with Owner (0, management host, never removed) and members
 A (1), B (2), C (3) partitioned into 2 range-authenticated shards without
 splitting any user across shard boundaries:
   - Shard 0: {Owner (0), A (1)}  range [0, 1]
   - Shard 1: {B (2), C (3)}      range [2, 3]
 Bounded phases: 1..2; per-user devices: d0 (0, initial), d1 (1, additive).

 Scenarios:
   - Scenario 0: Additive device enrollment on A (Shard 0) and B (Shard 1),
     non-stalling existing devices, O(1) GrantPhaseAccess without bumping
     phase, Merkle shard proof verification (Valid / WrongRoot / WrongRange),
     and self-scoped PeerFetchShard anti-enumeration (requester = target).
   - Scenario 1: Retiring a shard-covered device (A, d0) or a grant-covered
     device (A, d1) immediately fails closed with StaleGeneration until
     RotateSecret commits a fresh phase-2 distribution (plan_root, shards_root).
   - Scenario 2: Removing member B or C (preserving Owner) immediately clears
     active keys, rejects removed members on OpenSecret/PeerFetchShard/
     InstallShard, and forces RotateSecret to phase 2 where remaining members
     converge while removed members stay permanently excluded.
**************************************************************************)

CONSTANTS Users, Devices, Shards, Phases, ProofKinds

VARIABLES scenario, phase, keysActive, members, distMembers,
          activeDevices, retiredDevices, shardRecipients,
          installedShards, installedTampered, grantRecipients,
          planRoot, shardsRoot, event, result, observation

vars == <<scenario, phase, keysActive, members, distMembers,
          activeDevices, retiredDevices, shardRecipients,
          installedShards, installedTampered, grantRecipients,
          planRoot, shardsRoot, event, result, observation>>

Bit(b) == IF b THEN 1 ELSE 0
ShardUsers(s) == IF s = 0 THEN {0, 1} ELSE {2, 3}
ShardOf(u) == IF u \in {0, 1} THEN 0 ELSE 1

InitialRecipients(ms, devs, s) ==
    { <<u, d>> \in (ms \cap ShardUsers(s)) \X Devices : d \in devs[u] }

InstalledShardRecipients ==
    UNION { IF s \in installedShards THEN shardRecipients[s] ELSE {} : s \in Shards }

IsRetired(u, d) == d \in retiredDevices[u]

HasRetiredInstalledShardRecipient ==
    \E pair \in InstalledShardRecipients : IsRetired(pair[1], pair[2])

HasRetiredGrantRecipient ==
    \E pair \in grantRecipients : IsRetired(pair[1], pair[2])

HasRetiredInDistributionOrGrant ==
    (\E s \in Shards : \E pair \in shardRecipients[s] : IsRetired(pair[1], pair[2]))
    \/ HasRetiredGrantRecipient

HasUncommittedAdditiveDevice ==
    \E u \in members : \E d \in activeDevices[u] :
        /\ <<u, d>> \notin shardRecipients[ShardOf(u)]
        /\ <<u, d>> \notin grantRecipients

CoveredByInstalledShard(actor, dev) ==
    /\ ShardOf(actor) \in installedShards
    /\ <<actor, dev>> \in shardRecipients[ShardOf(actor)]

CoveredByGrant(actor, dev) ==
    <<actor, dev>> \in grantRecipients

HasVerifiedCoverage(actor, dev) ==
    CoveredByInstalledShard(actor, dev) \/ CoveredByGrant(actor, dev)

ProofRootValid(proofKind) == proofKind # 1
ProofRangeValid(proofKind) == proofKind # 2

ShardInstaller(s) ==
    IF s = 0 THEN 0
    ELSE IF 2 \in members THEN 2
    ELSE 3

MemberMask ==
    Bit(0 \in members)
    + 2 * Bit(1 \in members)
    + 4 * Bit(2 \in members)
    + 8 * Bit(3 \in members)

ActiveDevMask(u) ==
    Bit(0 \in activeDevices[u]) + 2 * Bit(1 \in activeDevices[u])

RetiredDevMask(u) ==
    Bit(0 \in retiredDevices[u]) + 2 * Bit(1 \in retiredDevices[u])

InstalledMask ==
    Bit(0 \in installedShards) + 2 * Bit(1 \in installedShards)

GrantMask ==
    Bit(<<1, 1>> \in grantRecipients) + 2 * Bit(<<2, 1>> \in grantRecipients)

StaleFlag ==
    Bit(HasRetiredInstalledShardRecipient \/ HasRetiredGrantRecipient)

\* result codes (aligned with replica_kernel::RuleError):
\*   -1 = Init
\*    1 = Ok
\*    2 = Err(WaitingKeys)
\*    3 = Err(NotAuthorized)
\*    4 = Err(StaleGeneration)
\*    5 = Err(RecipientsMismatch)
\*    6 = Err(DeviceRetired)
Projection == <<
    scenario, phase, Bit(keysActive), MemberMask,
    ActiveDevMask(1), ActiveDevMask(2), RetiredDevMask(1),
    InstalledMask, GrantMask, StaleFlag, result
>>

Init ==
    /\ scenario \in 0..2
    /\ phase = 1
    /\ keysActive = TRUE
    /\ members = Users
    /\ distMembers = Users
    /\ activeDevices = [u \in Users |-> {0}]
    /\ retiredDevices = [u \in Users |-> {}]
    /\ shardRecipients = [s \in Shards |-> InitialRecipients(Users, [u \in Users |-> {0}], s)]
    /\ installedShards = {}
    /\ installedTampered = FALSE
    /\ grantRecipients = {}
    /\ planRoot = 1
    /\ shardsRoot = 1
    /\ event = <<0, scenario, 0, 0>>
    /\ result = -1
    /\ observation = Projection

EnrollDevice(user) ==
    /\ phase = 1
    /\ ((scenario = 0 /\ user \in {1, 2}) \/ (scenario = 1 /\ user = 1))
    /\ user \in members
    /\ 1 \notin activeDevices[user]
    /\ 1 \notin retiredDevices[user]
    /\ activeDevices' = [activeDevices EXCEPT ![user] = @ \cup {1}]
    /\ result' = 1
    /\ event' = <<1, user, 1, 0>>
    /\ UNCHANGED <<scenario, phase, keysActive, members, distMembers,
                   retiredDevices, shardRecipients, installedShards,
                   installedTampered, grantRecipients, planRoot, shardsRoot>>
    /\ observation' = Projection'

RetireDevice(user, dev) ==
    /\ scenario = 1
    /\ phase = 1
    /\ user = 1
    /\ dev \in activeDevices[user]
    /\ Cardinality(activeDevices[user]) > 1
    /\ activeDevices' = [activeDevices EXCEPT ![user] = @ \ {dev}]
    /\ retiredDevices' = [retiredDevices EXCEPT ![user] = @ \cup {dev}]
    /\ result' = 1
    /\ event' = <<2, user, dev, 0>>
    /\ UNCHANGED <<scenario, phase, keysActive, members, distMembers,
                   shardRecipients, installedShards, installedTampered,
                   grantRecipients, planRoot, shardsRoot>>
    /\ observation' = Projection'

GrantPhaseAccess(user) ==
    /\ phase = 1
    /\ keysActive
    /\ ((scenario = 0 /\ user = 1) \/ (scenario = 1 /\ user = 1))
    /\ user \in members
    /\ 1 \in activeDevices[user]
    /\ <<user, 1>> \notin grantRecipients
    /\ grantRecipients' = grantRecipients \cup { <<user, d>> : d \in activeDevices[user] }
    /\ result' = 1
    /\ event' = <<3, user, 0, 0>>
    /\ UNCHANGED <<scenario, phase, keysActive, members, distMembers,
                   activeDevices, retiredDevices, shardRecipients,
                   installedShards, installedTampered, planRoot, shardsRoot>>
    /\ observation' = Projection'

RemoveMember(user) ==
    /\ scenario = 2
    /\ phase = 1
    /\ keysActive
    /\ user \in {2, 3}
    /\ user \in members
    /\ members' = members \ {user}
    /\ keysActive' = FALSE
    /\ installedShards' = {}
    /\ grantRecipients' = {}
    /\ result' = 1
    /\ event' = <<4, user, 0, 0>>
    /\ UNCHANGED <<scenario, phase, distMembers, activeDevices, retiredDevices,
                   shardRecipients, installedTampered, planRoot, shardsRoot>>
    /\ observation' = Projection'

RotateSecret ==
    /\ phase < 2
    /\ (~keysActive \/ HasRetiredInDistributionOrGrant)
    /\ phase' = phase + 1
    /\ keysActive' = TRUE
    /\ distMembers' = members
    /\ shardRecipients' = [s \in Shards |-> InitialRecipients(members, activeDevices, s)]
    /\ installedShards' = {}
    /\ grantRecipients' = {}
    /\ planRoot' = phase + 1
    /\ shardsRoot' = phase + 1
    /\ result' = 1
    /\ event' = <<5, 0, 0, 0>>
    /\ UNCHANGED <<scenario, members, activeDevices, retiredDevices, installedTampered>>
    /\ observation' = Projection'

AllowedInstall(actor, shardIdx, proofKind) ==
    /\ shardIdx \in Shards
    /\ proofKind \in ProofKinds
    /\ shardIdx \notin installedShards
    /\ \/ /\ actor = ShardInstaller(shardIdx)
          /\ (scenario \in {0, 2} \/ proofKind = 0)
       \/ /\ scenario = 2
          /\ shardIdx = 1
          /\ proofKind = 0
          /\ actor \in ({2, 3} \ members)

InstallShard(actor, shardIdx, proofKind) ==
    /\ AllowedInstall(actor, shardIdx, proofKind)
    /\ LET outcome ==
               IF actor \notin members THEN 3
               ELSE IF ~keysActive THEN 2
               ELSE IF ~ProofRootValid(proofKind) THEN 5
               ELSE IF ~ProofRangeValid(proofKind) THEN 5
               ELSE 1
       IN /\ IF outcome = 1 THEN
                 /\ installedShards' = installedShards \cup {shardIdx}
                 /\ installedTampered' = (installedTampered \/ proofKind # 0)
             ELSE
                 /\ UNCHANGED <<installedShards, installedTampered>>
          /\ result' = outcome
    /\ event' = <<6, actor, shardIdx, proofKind>>
    /\ UNCHANGED <<scenario, phase, keysActive, members, distMembers,
                   activeDevices, retiredDevices, shardRecipients,
                   grantRecipients, planRoot, shardsRoot>>
    /\ observation' = Projection'

AllowedPeerFetch(requester, target) ==
    IF scenario = 0 THEN
        <<requester, target>> \in { <<0, 0>>, <<1, 1>>, <<2, 2>>, <<1, 0>>, <<1, 2>>, <<2, 0>> }
    ELSE IF scenario = 2 THEN
        <<requester, target>> \in { <<0, 0>>, <<2, 2>>, <<3, 3>>, <<2, 3>>, <<3, 2>> }
    ELSE
        FALSE

PeerFetchShard(requester, target) ==
    /\ AllowedPeerFetch(requester, target)
    /\ LET outcome ==
               IF requester \notin members THEN 3
               ELSE IF requester # target THEN 3
               ELSE IF ~keysActive THEN 2
               ELSE IF target \notin distMembers THEN 2
               ELSE 1
       IN result' = outcome
    /\ event' = <<7, requester, target, 0>>
    /\ UNCHANGED <<scenario, phase, keysActive, members, distMembers,
                   activeDevices, retiredDevices, shardRecipients,
                   installedShards, installedTampered, grantRecipients,
                   planRoot, shardsRoot>>
    /\ observation' = Projection'

AllowedOpen(actor, dev) ==
    /\ dev \in (activeDevices[actor] \cup retiredDevices[actor])
    /\ IF scenario = 0 THEN
           actor \in {0, 1, 2}
       ELSE IF scenario = 1 THEN
           actor \in {0, 1, 2}
       ELSE
           actor \in {0, 2, 3}

OpenSecret(actor, dev) ==
    /\ AllowedOpen(actor, dev)
    /\ LET outcome ==
               IF dev \in retiredDevices[actor] THEN 6
               ELSE IF actor \notin members THEN 3
               ELSE IF ~keysActive THEN 2
               ELSE IF HasRetiredInstalledShardRecipient THEN 4
               ELSE IF HasRetiredGrantRecipient THEN 4
               ELSE IF CoveredByInstalledShard(actor, dev) THEN 1
               ELSE IF CoveredByGrant(actor, dev) THEN 1
               ELSE IF actor \in distMembers /\ ShardOf(actor) \notin installedShards THEN 2
               ELSE 3
       IN result' = outcome
    /\ event' = <<8, actor, dev, 0>>
    /\ UNCHANGED <<scenario, phase, keysActive, members, distMembers,
                   activeDevices, retiredDevices, shardRecipients,
                   installedShards, installedTampered, grantRecipients,
                   planRoot, shardsRoot>>
    /\ observation' = Projection'

Next ==
    (\E user \in Users : EnrollDevice(user))
    \/ (\E user \in Users, dev \in Devices : RetireDevice(user, dev))
    \/ (\E user \in Users : GrantPhaseAccess(user))
    \/ (\E user \in Users : RemoveMember(user))
    \/ RotateSecret
    \/ (\E actor \in Users, s \in Shards, k \in ProofKinds : InstallShard(actor, s, k))
    \/ (\E req \in Users, tgt \in Users : PeerFetchShard(req, tgt))
    \/ (\E actor \in Users, dev \in Devices : OpenSecret(actor, dev))

InstallValidShard(s) ==
    /\ keysActive
    /\ s \notin installedShards
    /\ InstallShard(ShardInstaller(s), s, 0)

Spec ==
    Init
    /\ [][Next]_vars
    /\ WF_vars(RotateSecret)
    /\ \A s \in Shards : WF_vars(InstallValidShard(s))

TypeOK ==
    /\ scenario \in 0..2
    /\ phase \in Phases
    /\ keysActive \in BOOLEAN
    /\ members \subseteq Users
    /\ 0 \in members
    /\ distMembers \subseteq Users
    /\ activeDevices \in [Users -> SUBSET Devices]
    /\ retiredDevices \in [Users -> SUBSET Devices]
    /\ \A u \in Users :
           /\ activeDevices[u] # {}
           /\ activeDevices[u] \cap retiredDevices[u] = {}
    /\ \A s \in Shards :
           /\ shardRecipients[s] \subseteq (ShardUsers(s) \X Devices)
           /\ \A pair \in shardRecipients[s] : ShardOf(pair[1]) = s
    /\ shardRecipients[0] \cap shardRecipients[1] = {}
    /\ installedShards \subseteq Shards
    /\ installedTampered \in BOOLEAN
    /\ grantRecipients \subseteq (Users \X Devices)
    /\ planRoot \in Phases
    /\ shardsRoot \in Phases
    /\ planRoot = phase
    /\ shardsRoot = phase
    /\ (~keysActive => (installedShards = {} /\ grantRecipients = {}))
    /\ result \in ({-1} \cup (1..6))
    /\ observation = Projection

NoSecretWithoutVerifiedShardOrGrant ==
    (event[1] = 8 /\ result = 1) =>
        /\ keysActive
        /\ ~installedTampered
        /\ event[2] \in members
        /\ event[3] \in activeDevices[event[2]]
        /\ HasVerifiedCoverage(event[2], event[3])

RetiredDeviceFailsClosed ==
    /\ (event[1] = 8 /\ result = 1) =>
           /\ event[3] \notin retiredDevices[event[2]]
           /\ ~HasRetiredInstalledShardRecipient
           /\ ~HasRetiredGrantRecipient
    /\ (event[1] = 8 /\ event[2] \in members /\ event[3] \in activeDevices[event[2]]
        /\ keysActive /\ (HasRetiredInstalledShardRecipient \/ HasRetiredGrantRecipient))
       => result = 4

CrossUserShardFetchRejected ==
    (event[1] = 7 /\ event[2] # event[3]) => result = 3

TamperedProofRejected ==
    /\ ~installedTampered
    /\ (event[1] = 6 /\ event[4] \in {1, 2} /\ keysActive /\ event[2] \in members) => result = 5
    /\ (event[1] = 6 /\ event[4] \in {1, 2}) => result # 1

RemovedMemberExcluded ==
    /\ 0 \in members
    /\ (event[1] = 4 /\ result = 1) => (~keysActive /\ installedShards = {} /\ grantRecipients = {})
    /\ (keysActive => distMembers \subseteq members)
    /\ (keysActive => \A s \in Shards : \A pair \in shardRecipients[s] : pair[1] \in members)
    /\ (keysActive => \A pair \in grantRecipients : pair[1] \in members)
    /\ (event[1] = 8 /\ event[2] \notin members) => result = 3
    /\ (event[1] = 7 /\ event[2] \notin members) => result = 3

ExistingDevicesNotStalled ==
    (event[1] = 8 /\ keysActive /\ event[2] \in members /\ event[3] \in activeDevices[event[2]]
     /\ ~HasRetiredInstalledShardRecipient /\ ~HasRetiredGrantRecipient
     /\ HasVerifiedCoverage(event[2], event[3]))
    => result = 1

NeedsRotation == ~keysActive \/ HasRetiredInDistributionOrGrant
Converged == keysActive /\ ~HasRetiredInDistributionOrGrant /\ installedShards = Shards

ConvergenceRemainsPossible ==
    (NeedsRotation \/ installedShards # Shards) ~> Converged
=============================================================================
