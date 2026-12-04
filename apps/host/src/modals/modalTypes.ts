import type { WebPickedTarget } from "../stage/webHostFiles.ts";
import type { HostOperationOwner } from "./hostOperationController.ts";
import type {
  GrantableRoleKind,
  OpenResolutionInfo,
  PackageSummary,
  PermissionDecisionKind,
  PermissionTargetInput,
  PickedHandleInfo,
  ServiceProviderCandidateInfo,
  SpaceBindingInfo,
  SpaceMountBindingInput,
  FsMountInfo,
} from "../transport/types.ts";

export interface PermissionPromptRequest {
  pid: number;
  appName: string;
  target: PermissionTargetInput;
  reason: string | null;
  approvalId: string;
  providers?: ServiceProviderCandidateInfo[];
  contract?: string;
}

export interface PermissionPromptResult {
  decision: PermissionDecisionKind;
  selectedProvider?: ServiceProviderCandidateInfo | null;
  spaceBinding?: SpaceBindingInfo | null;
}

export interface HostPermissionConfirmRequest {
  appName: string;
  target: PermissionTargetInput;
  decision: PermissionDecisionKind;
  spaceBinding?: SpaceBindingInfo | null;
}

export interface PackageApprovalRequest {
  summary: PackageSummary;
  isUpdate: boolean;
  personalSpaceHex: string | null;
}

export interface PackageActionConfirmRequest {
  kind: "uninstall" | "bindings_set" | "bindings_clear";
  callerAppName: string;
  targetAppId?: string;
  scope?: string;
  matchKind?: string;
  key?: string;
  targetPackageId?: string;
  isSystemContract?: boolean;
}

export interface PackageApprovalResult {
  capabilities: string[];
  spaceBindings: SpaceMountBindingInput[];
}

export interface PortalPickRequest {
  pid: number;
  appName: string;
  intent: "open" | "save";
  kind: "file" | "directory";
  writable: boolean;
  persistent: boolean;
  multiple: boolean;
  source?: "space" | "device" | null;
  initialSpaceHex?: string | null;
  suggestedName?: string | null;
}

export type PortalPickResult =
  | {
      kind: "space";
      spaceHex: string;
      subpath: string;
      resourceKind: "file" | "directory";
      writable: boolean;
      persistent: boolean;
    }
  | {
      kind: "spaceSave";
      spaceHex: string;
      dirSubpath: string;
      fileName: string;
    }
  | {
      kind: "deviceWeb";
      targets: WebPickedTarget[];
    }
  | {
      kind: "deviceNative";
      handles: PickedHandleInfo[];
      mounts: FsMountInfo[];
    };

export interface OpenWithChoice {
  appId: string;
  sourceSpaceHex: string | null;
  saveBinding?: {
    scope: "global" | "space";
    matchKind: "extension" | "mimeExact" | "mimeFamily";
  } | null;
}

export type InviteAudience =
  | { kind: "open"; maxUses?: number | null }
  | { kind: "targeted"; targetUserHex: string };

export interface CreatedInvitation {
  invitationHex: string;
  domainHex: string;
  bundleHex: string;
}

export interface TrustedInviteRequest {
  spaceName: string;
  requestedRole: GrantableRoleKind;
  audience: InviteAudience;
  expiresAtUnixSecs?: number | null;
  existingInvitation?: CreatedInvitation | null;
  onConfirm: (
    role: GrantableRoleKind,
    audience: InviteAudience,
    expiresAtUnixSecs?: number | null,
  ) => Promise<CreatedInvitation>;
}

export interface TrustedInviteResult {
  invitationHex: string;
  domainHex: string;
  role: GrantableRoleKind;
  restricted: boolean;
}

export interface GovernanceConfirmRequest {
  kind: "revoke_grant" | "set_role" | "remove_member" | "transfer_ownership";
  spaceName: string;
  grantIdHex?: string;
  memberLabel?: string;
  role?: GrantableRoleKind;
}

export interface ExternalUrlConfirmRequest {
  appName: string;
  url: string;
  displayHost: string;
  protocol: "http:" | "https:" | "mailto:";
}

export interface HostUiModalsDelegate {
  requestPermissionPrompt(
    req: PermissionPromptRequest,
    owner?: HostOperationOwner,
  ): Promise<PermissionPromptResult>;
  confirmHostPermissionChange(
    req: HostPermissionConfirmRequest,
    owner?: HostOperationOwner,
  ): Promise<boolean>;
  showPackageApproval(
    req: PackageApprovalRequest,
    owner?: HostOperationOwner,
  ): Promise<PackageApprovalResult | null>;
  confirmPackageAction(
    req: PackageActionConfirmRequest,
    owner?: HostOperationOwner,
  ): Promise<boolean>;
  pickPortalHandles(
    req: PortalPickRequest,
    owner?: HostOperationOwner,
  ): Promise<PortalPickResult | null>;
  showOpenWithChooser(
    resolution: OpenResolutionInfo,
    owner?: HostOperationOwner,
  ): Promise<OpenWithChoice | null>;
  showTrustedInvite(
    req: TrustedInviteRequest,
    owner?: HostOperationOwner,
  ): Promise<TrustedInviteResult | null>;
  confirmGovernanceAction(
    req: GovernanceConfirmRequest,
    owner?: HostOperationOwner,
  ): Promise<boolean>;
  confirmExternalUrl(
    req: ExternalUrlConfirmRequest,
    owner?: HostOperationOwner,
  ): Promise<boolean>;
  openSecurityAction(
    action: string,
    spaceHex?: string,
    owner?: HostOperationOwner,
  ): Promise<void>;
}
