/**
 * Response verification against an independently recorded assignment and
 * order-independent target reconciliation.
 *
 * Preserves misses, extras, duplicates, and conflicting variants.
 * Never fabricates missing historical Attempt numbers.
 * Never assigns normative Pass/Fail/Gate/Decision.
 */

import { canonicalDigest, compareAscii } from "./canonical.js";
import { verifyExpectedWorkPlanIntegrity } from "./plan.js";
import type {
  ConflictGroup,
  ExpectedWorkPlan,
  ObservedTool,
  ObservedWorkResponse,
  ReconcileResponsesResult,
  ReconciliationSummary,
  ResponseRejectionReason,
  ToolConstraint,
  VerifiedResponseRecord,
  WorkAssignment,
} from "./types.js";

export function verifyObservedTool(
  constraint: ToolConstraint,
  observed: ObservedTool,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (constraint.kind === "none") {
    if (observed.kind === "none") return { ok: true };
    if (observed.kind === "unknown") return { ok: false, reason: "tool_unknown_for_no_tool_method" };
    return { ok: false, reason: `unexpected_tool_used:${observed.name}@${observed.version}` };
  }
  if (observed.kind === "none") {
    return { ok: false, reason: "expected_tool_missing" };
  }
  if (observed.kind === "unknown") {
    return { ok: false, reason: "observed_tool_unknown" };
  }
  if (observed.name !== constraint.name) {
    return { ok: false, reason: `tool_name_mismatch:${observed.name}!==${constraint.name}` };
  }
  if (observed.version !== constraint.version) {
    return { ok: false, reason: `tool_version_mismatch:${observed.version}!==${constraint.version}` };
  }
  if (constraint.digest !== undefined && observed.digest !== constraint.digest) {
    return { ok: false, reason: "tool_digest_mismatch" };
  }
  return { ok: true };
}

function computeResponsePayloadDigest(r: ObservedWorkResponse): string {
  return canonicalDigest({
    messageId: r.messageId,
    origin: r.origin,
    assignmentId: r.assignmentId,
    runId: r.runId,
    attempt: r.attempt,
    planDigest: r.planDigest,
    methodCanonicalRef: r.methodCanonicalRef,
    methodDigest: r.methodDigest,
    provider: r.provider,
    subjectDigest: r.subjectDigest,
    lockDigest: r.lockDigest,
    authorizationRef: r.authorizationRef,
    observedTool: r.observedTool,
    started: r.started,
    exitCode: r.exitCode,
    completed: r.completed,
    targets: r.targets,
    rawDigest: r.rawDigest,
    sourceRef: r.sourceRef,
    adapterVersion: r.adapterVersion,
    knownLosses: r.knownLosses,
  });
}

export function verifyAndReconcileResponses(
  assignment: WorkAssignment,
  plan: ExpectedWorkPlan,
  responses: readonly ObservedWorkResponse[],
): ReconcileResponsesResult {
  // Verify canonical integrity of plan BEFORE processing any responses (handles direct, imported, and empty responses).
  const planCheck = verifyExpectedWorkPlanIntegrity(plan);
  if (!planCheck.ok) {
    return {
      ok: false,
      reason: "plan_integrity_mismatch",
      detail: planCheck.detail,
      acceptedResponseCount: 0,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }

  // Verify assignment and plan are a single consistent pair.
  if (
    assignment.planDigest !== plan.planDigest ||
    assignment.methodCanonicalRef !== plan.methodCanonicalRef ||
    assignment.methodDigest !== plan.methodDigest ||
    assignment.provider.providerId !== plan.provider.providerId ||
    assignment.provider.revision !== plan.provider.revision ||
    assignment.subjectDigest !== plan.subject.subjectDigest ||
    assignment.lockDigest !== plan.lockDigest ||
    assignment.authorizationRef !== plan.authorizationRef
  ) {
    return {
      ok: false,
      reason: "assignment_plan_mismatch",
      detail: `assignment ${assignment.assignmentId} (planDigest=${assignment.planDigest}) does not match plan ${plan.planDigest}`,
      acceptedResponseCount: 0,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }

  const verified: VerifiedResponseRecord[] = [];
  const duplicatesSet = new Set<string>();
  const variantsByMessage = new Map<string, Map<string, ObservedWorkResponse>>();
  const acceptedResponses = new Map<string, ObservedWorkResponse>();

  for (const r of responses) {
    const rejections: ResponseRejectionReason[] = [];
    const payloadDigest = computeResponsePayloadDigest(r);

    // Common provenance checks
    if (r.rawDigest.length === 0) rejections.push("missing_raw_digest");
    if (r.sourceRef.length === 0) rejections.push("missing_source_ref");
    if (r.adapterVersion.length === 0) rejections.push("missing_adapter_version");

    // Explicit adapter-reported integrity failures and binding contradictions ALWAYS reject (direct, imported, synthetic).
    if (r.integrityErrors !== undefined && r.integrityErrors.length > 0) {
      rejections.push("integrity_mismatch");
    }
    if (r.bindingContradictions !== undefined && r.bindingContradictions.length > 0) {
      rejections.push("binding_contradiction");
    }

    // Subject & method checks apply to all origins
    if (r.subjectDigest !== assignment.subjectDigest) {
      rejections.push("subject_mismatch");
    }
    if (
      r.methodDigest !== assignment.methodDigest ||
      r.methodCanonicalRef !== assignment.methodCanonicalRef
    ) {
      rejections.push("stale_response_method_mismatch");
    }

    let freshness: VerifiedResponseRecord["freshness"];
    if (r.origin === "imported") {
      freshness = "historical";
      if (assignment.freshRunRequired) {
        rejections.push("import_cannot_satisfy_fresh_run");
      }
      if (r.lockDigest !== null && r.lockDigest !== assignment.lockDigest) {
        rejections.push("lock_mismatch");
      }
      if (r.authorizationRef !== null && r.authorizationRef !== assignment.authorizationRef) {
        rejections.push("authorization_mismatch");
      }
    } else if (r.origin === "synthetic") {
      freshness = "synthetic";
      if (assignment.freshRunRequired) {
        rejections.push("synthetic_cannot_satisfy_fresh_run");
      }
      if (r.lockDigest !== null && r.lockDigest !== assignment.lockDigest) {
        rejections.push("lock_mismatch");
      }
      if (r.authorizationRef !== null && r.authorizationRef !== assignment.authorizationRef) {
        rejections.push("authorization_mismatch");
      }
    } else if (r.origin === "direct") {
      freshness = "live";
      // Direct execution must match the exact independently fixed assignment
      if (r.assignmentId !== assignment.assignmentId) {
        rejections.push("stale_response_assignment_mismatch");
      }
      if (r.runId !== assignment.runId) {
        rejections.push("stale_response_run_mismatch");
      }
      if (r.attempt !== assignment.attempt) {
        rejections.push("attempt_mismatch");
      }
      if (r.planDigest !== assignment.planDigest) {
        rejections.push("stale_response_plan_mismatch");
      }
      if (
        !r.provider ||
        r.provider.providerId !== assignment.provider.providerId ||
        r.provider.revision !== assignment.provider.revision
      ) {
        rejections.push("provider_mismatch");
      }
      if (r.lockDigest !== assignment.lockDigest) {
        rejections.push("lock_mismatch");
      }
      if (r.authorizationRef !== assignment.authorizationRef) {
        rejections.push("authorization_mismatch");
      }
    } else {
      freshness = "unknown";
      rejections.push("unknown_origin");
    }

    const toolCheck = verifyObservedTool(plan.toolConstraint, r.observedTool);
    if (!toolCheck.ok) {
      rejections.push("tool_mismatch_post_launch");
    }

    const accepted = rejections.length === 0;

    verified.push({
      responseId: r.responseId,
      messageId: r.messageId,
      payloadDigest,
      origin: r.origin,
      freshness,
      attempt: r.attempt,
      accepted,
      rejections,
      toolCheck: toolCheck.ok
        ? { ok: true, reason: null }
        : { ok: false, reason: toolCheck.reason },
      providerClaimedPassIgnored: r.providerClaimedPass === true,
      knownLosses: [...r.knownLosses],
      adapterVersion: r.adapterVersion,
      rawDigest: r.rawDigest,
      sourceRef: r.sourceRef,
    });

    const msgVariants = variantsByMessage.get(r.messageId) ?? new Map<string, ObservedWorkResponse>();
    const existing = msgVariants.get(payloadDigest);
    if (existing !== undefined) {
      duplicatesSet.add(r.messageId);
      // R01: Choose a deterministic canonical representative for identical (messageId, payloadDigest)
      // so conflictGroups never depend on delivery arrival order.
      const byResp = compareAscii(r.responseId, existing.responseId);
      const byRaw = byResp !== 0 ? byResp : compareAscii(r.rawDigest, existing.rawDigest);
      const bySrc = byRaw !== 0 ? byRaw : compareAscii(r.sourceRef, existing.sourceRef);
      if (bySrc < 0) {
        msgVariants.set(payloadDigest, r);
      }
    } else {
      msgVariants.set(payloadDigest, r);
      variantsByMessage.set(r.messageId, msgVariants);
    }
    // The digest includes messageId. Copies can differ in material integrity,
    // so deduplicate accepted copies independently of the first delivery.
    if (accepted && !acceptedResponses.has(payloadDigest)) {
      acceptedResponses.set(payloadDigest, r);
    }
  }

  // Deterministic conflict detection (A/B and B/A produce identical ConflictGroup ordering)
  const conflictGroups: ConflictGroup[] = [];
  const sortedMessageIds = Array.from(variantsByMessage.keys()).sort(compareAscii);
  for (const msgId of sortedMessageIds) {
    const map = variantsByMessage.get(msgId)!;
    if (map.size > 1) {
      const sortedDigests = Array.from(map.keys()).sort(compareAscii);
      conflictGroups.push({
        messageId: msgId,
        variants: sortedDigests.map((d) => {
          const v = map.get(d)!;
          return {
            payloadDigest: d,
            responseId: v.responseId,
            origin: v.origin,
            targets: [...v.targets],
          };
        }),
      });
    }
  }

  const expectedTargets = [...plan.expectedTargets];
  const expectedSet = new Set(expectedTargets);
  const observedSet = new Set<string>();
  const conflictMsgSet = new Set(conflictGroups.map((g) => g.messageId));

  for (const r of acceptedResponses.values()) {
    if (conflictMsgSet.has(r.messageId)) continue;
    for (const t of r.targets) {
      if (t.status === "observed") {
        observedSet.add(t.target);
      }
    }
  }

  const observedTargets = Array.from(observedSet).sort(compareAscii);
  const missingTargets = expectedTargets.filter((t) => !observedSet.has(t));
  const unexpectedTargets = observedTargets.filter((t) => !expectedSet.has(t));

  const reconciliation: ReconciliationSummary = {
    expectedTargets,
    observedTargets,
    missingTargets,
    unexpectedTargets,
    duplicateMessageIds: Array.from(duplicatesSet).sort(compareAscii),
    conflictGroups,
    hasConflict: conflictGroups.length > 0,
    acceptedResponseCount: acceptedResponses.size,
    rejectedResponseCount: verified.filter((v) => !v.accepted).length,
  };

  return {
    ok: true,
    definitionDigest: plan.definitionDigest,
    planDigest: plan.planDigest,
    assignmentId: assignment.assignmentId,
    runId: assignment.runId,
    attempt: assignment.attempt,
    previousAttempt: assignment.previousAttempt,
    methodCanonicalRef: plan.methodCanonicalRef,
    methodDigest: plan.methodDigest,
    provider: plan.provider,
    responses: verified,
    reconciliation,
    limitations: [
      "neutral-layer-does-not-assign-normative-outcome",
      ...(conflictGroups.length > 0 ? ["conflicting-responses-preserved"] : []),
      ...(missingTargets.length > 0 ? ["missing-expected-targets"] : []),
      ...(unexpectedTargets.length > 0 ? ["unexpected-targets-observed"] : []),
    ],
    normativeOutcome: null,
    coreDecisionRequired: true,
  };
}
