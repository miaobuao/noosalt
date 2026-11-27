import type { InteractionMode, RuntimeMode, ThreadPolicy } from "./types.ts";

export type CallerAuthority =
  | { kind: "user" }
  | { kind: "agent"; threadId: string };

export const RUNTIME_MODE_RANK: Record<RuntimeMode, number> = {
  "read-only": 0,
  "approval-required": 1,
  auto: 2,
};

export const INTERACTION_MODE_RANK: Record<InteractionMode, number> = {
  plan: 0,
  default: 1,
};

export function isRuntimeModeBroader(
  candidate: RuntimeMode,
  ceiling: RuntimeMode,
): boolean {
  return RUNTIME_MODE_RANK[candidate] > RUNTIME_MODE_RANK[ceiling];
}

export function isInteractionModeBroader(
  candidate: InteractionMode,
  ceiling: InteractionMode,
): boolean {
  return INTERACTION_MODE_RANK[candidate] > INTERACTION_MODE_RANK[ceiling];
}

export function assertPolicyWithinCeiling(
  candidate: ThreadPolicy,
  ceiling: ThreadPolicy,
  contextLabel = "Policy",
): void {
  if (isRuntimeModeBroader(candidate.runtimeMode, ceiling.runtimeMode)) {
    throw new Error(
      `${contextLabel} runtimeMode "${candidate.runtimeMode}" exceeds caller ceiling "${ceiling.runtimeMode}".`,
    );
  }
  if (isInteractionModeBroader(candidate.interactionMode, ceiling.interactionMode)) {
    throw new Error(
      `${contextLabel} interactionMode "${candidate.interactionMode}" exceeds caller ceiling "${ceiling.interactionMode}".`,
    );
  }
  if (candidate.maxDelegationDepth > ceiling.maxDelegationDepth) {
    throw new Error(
      `${contextLabel} maxDelegationDepth (${candidate.maxDelegationDepth}) exceeds caller ceiling (${ceiling.maxDelegationDepth}).`,
    );
  }
}

export function assertCanDriveThread(
  callerPolicy: ThreadPolicy,
  targetPolicy: ThreadPolicy,
): void {
  assertPolicyWithinCeiling(targetPolicy, callerPolicy, "Cannot drive thread whose");
}

export function assertChildPolicy(
  parentPolicy: ThreadPolicy,
  requested?: Partial<ThreadPolicy>,
): ThreadPolicy {
  if (parentPolicy.maxDelegationDepth <= 0) {
    throw new Error(
      "Delegation depth exhausted: threads with maxDelegationDepth 0 cannot delegate subagents.",
    );
  }
  const runtimeMode = requested?.runtimeMode ?? parentPolicy.runtimeMode;
  if (isRuntimeModeBroader(runtimeMode, parentPolicy.runtimeMode)) {
    throw new Error(
      `Child runtimeMode "${runtimeMode}" cannot exceed caller ceiling "${parentPolicy.runtimeMode}".`,
    );
  }
  const interactionMode = requested?.interactionMode ?? parentPolicy.interactionMode;
  if (isInteractionModeBroader(interactionMode, parentPolicy.interactionMode)) {
    throw new Error(
      `Child interactionMode "${interactionMode}" cannot exceed caller ceiling "${parentPolicy.interactionMode}".`,
    );
  }
  const availableChildBudget = parentPolicy.maxDelegationDepth - 1;
  const requestedDepth =
    typeof requested?.maxDelegationDepth === "number"
      ? Math.max(0, Math.floor(requested.maxDelegationDepth))
      : availableChildBudget;
  if (requestedDepth > availableChildBudget) {
    throw new Error(
      `Child maxDelegationDepth (${requestedDepth}) cannot exceed remaining depth ceiling (${availableChildBudget}).`,
    );
  }
  return {
    runtimeMode,
    interactionMode,
    maxDelegationDepth: requestedDepth,
  };
}

export function assertPeerCreatePolicy(
  callerPolicy: ThreadPolicy,
  requested?: Partial<ThreadPolicy>,
): ThreadPolicy {
  const runtimeMode = requested?.runtimeMode ?? callerPolicy.runtimeMode;
  if (isRuntimeModeBroader(runtimeMode, callerPolicy.runtimeMode)) {
    throw new Error(
      `New thread runtimeMode "${runtimeMode}" cannot exceed caller ceiling "${callerPolicy.runtimeMode}".`,
    );
  }
  const interactionMode = requested?.interactionMode ?? callerPolicy.interactionMode;
  if (isInteractionModeBroader(interactionMode, callerPolicy.interactionMode)) {
    throw new Error(
      `New thread interactionMode "${interactionMode}" cannot exceed caller ceiling "${callerPolicy.interactionMode}".`,
    );
  }
  const requestedDepth =
    typeof requested?.maxDelegationDepth === "number"
      ? Math.max(0, Math.floor(requested.maxDelegationDepth))
      : callerPolicy.maxDelegationDepth;
  if (requestedDepth > callerPolicy.maxDelegationDepth) {
    throw new Error(
      `New thread maxDelegationDepth (${requestedDepth}) cannot exceed caller limit (${callerPolicy.maxDelegationDepth}).`,
    );
  }
  return {
    runtimeMode,
    interactionMode,
    maxDelegationDepth: requestedDepth,
  };
}

export function assertAgentPolicyTransition(
  callerPolicy: ThreadPolicy,
  targetPolicy: ThreadPolicy,
  patch: Partial<Pick<ThreadPolicy, "runtimeMode" | "interactionMode">>,
): ThreadPolicy {
  assertCanDriveThread(callerPolicy, targetPolicy);
  if (targetPolicy.interactionMode === "plan" && patch.interactionMode === "default") {
    throw new Error(
      'Cannot exit "plan" interactionMode via thread_organize; use propose_plan for user approval.',
    );
  }
  const nextPolicy: ThreadPolicy = {
    runtimeMode: patch.runtimeMode ?? targetPolicy.runtimeMode,
    interactionMode: patch.interactionMode ?? targetPolicy.interactionMode,
    maxDelegationDepth: targetPolicy.maxDelegationDepth,
  };
  assertCanDriveThread(callerPolicy, nextPolicy);
  return nextPolicy;
}
