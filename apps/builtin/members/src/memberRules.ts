import { compareCodeUnits, type GrantLifecycle, type MemberRole } from "@spacekernel/sdk";

export interface SortableMember {
  userHex: string;
  role: MemberRole;
  displayName?: string | null;
  profileName?: string | null;
  localAlias?: string | null;
}

export function roleRank(role: MemberRole): number {
  switch (role) {
    case "Owner":
      return 0;
    case "Manager":
      return 1;
    case "Editor":
      return 2;
    case "Viewer":
      return 3;
  }
}

export function canGovernSpaceRole(
  hasGovernanceCapability: boolean,
  spaceRole?: MemberRole,
): boolean {
  if (!hasGovernanceCapability) return false;
  return spaceRole === "Owner" || spaceRole === "Manager";
}

export function canRevokeGrant(lifecycle: GrantLifecycle): boolean {
  return lifecycle === "active";
}

function sortableMemberLabel(member: SortableMember): string {
  return (
    member.displayName?.trim() ||
    member.localAlias?.trim() ||
    member.profileName?.trim() ||
    ""
  ).toLowerCase();
}

export function sortMembersForDisplay<T extends SortableMember>(
  members: readonly T[],
  selfUserHex: string,
): T[] {
  const self = selfUserHex.trim().toLowerCase();
  return members.slice().sort((a, b) => {
    const ra = roleRank(a.role);
    const rb = roleRank(b.role);
    if (ra !== rb) return ra - rb;
    const aSelf = String(a.userHex || "").trim().toLowerCase() === self;
    const bSelf = String(b.userHex || "").trim().toLowerCase() === self;
    if (aSelf !== bSelf) return aSelf ? -1 : 1;
    const aName = sortableMemberLabel(a);
    const bName = sortableMemberLabel(b);
    if (aName && bName && aName !== bName) {
      return compareCodeUnits(aName, bName);
    }
    if (Boolean(aName) !== Boolean(bName)) {
      return aName ? -1 : 1;
    }
    return compareCodeUnits(String(a.userHex || ""), String(b.userHex || ""));
  });
}
