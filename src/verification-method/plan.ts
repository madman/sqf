/**
 * Expected work plan construction and assignment/run lifecycle checks.
 *
 * Separates:
 * - rule definition digest (`definitionDigest`: rule semantics & fact contract only)
 * - expected plan digest (`planDigest`: product, subject, rule, policy, scope,
 *   targets, outputs, context, method, provider, tool constraint, lock, auth)
 * - concrete dispatch identity (`assignmentId`, `runId`, `attempt`)
 */

import { canonicalDigest } from "./canonical.js";
import { computeRuleDefinitionDigest } from "./select.js";
import type {
  AssignmentResult,
  ExpectedWorkPlan,
  ExpectedWorkPlanInput,
  WorkAssignment,
  WorkAssignmentInput,
} from "./types.js";

export function computeExpectedWorkPlanDigest(
  plan: Omit<ExpectedWorkPlan, "planDigest" | "rule" | "toolConstraint">,
): string {
  return canonicalDigest({
    productId: plan.productId,
    subject: {
      productId: plan.subject.productId,
      subjectDigest: plan.subject.subjectDigest,
      manifestDigest: plan.subject.manifestDigest,
      stable: plan.subject.stable,
      omissionsCount: plan.subject.omissionsCount,
    },
    requirementId: plan.requirementId,
    definitionDigest: plan.definitionDigest,
    policyDigest: plan.policyDigest,
    scope: plan.scope,
    expectedTargets: [...plan.expectedTargets],
    expectedOutputs: [...plan.expectedOutputs],
    contextDigest: plan.contextDigest,
    methodCanonicalRef: plan.methodCanonicalRef,
    methodDigest: plan.methodDigest,
    provider: {
      providerId: plan.provider.providerId,
      revision: plan.provider.revision,
    },
    bindingRef: plan.bindingRef,
    providerArtifactDigest: plan.providerArtifactDigest,
    toolConstraintDigest: plan.toolConstraintDigest,
    lockDigest: plan.lockDigest,
    authorizationRef: plan.authorizationRef,
  });
}

export function verifyExpectedWorkPlanIntegrity(
  plan: ExpectedWorkPlan,
): { readonly ok: true } | { readonly ok: false; readonly reason: "plan_integrity_mismatch"; readonly detail: string } {
  const expectedDefinitionDigest = computeRuleDefinitionDigest(plan.rule);
  if (plan.definitionDigest !== expectedDefinitionDigest) {
    return {
      ok: false,
      reason: "plan_integrity_mismatch",
      detail: `definitionDigest ${plan.definitionDigest} !== computed ${expectedDefinitionDigest}`,
    };
  }
  const expectedToolDigest = canonicalDigest(plan.toolConstraint);
  if (plan.toolConstraintDigest !== expectedToolDigest) {
    return {
      ok: false,
      reason: "plan_integrity_mismatch",
      detail: `toolConstraintDigest ${plan.toolConstraintDigest} !== computed ${expectedToolDigest}`,
    };
  }
  const expectedPlanDigest = computeExpectedWorkPlanDigest(plan);
  if (plan.planDigest !== expectedPlanDigest) {
    return {
      ok: false,
      reason: "plan_integrity_mismatch",
      detail: `planDigest ${plan.planDigest} !== computed ${expectedPlanDigest}`,
    };
  }
  return { ok: true };
}

export function buildExpectedWorkPlan(
  input: ExpectedWorkPlanInput,
): { readonly ok: true; readonly plan: ExpectedWorkPlan } | { readonly ok: false; readonly reason: string; readonly detail: string } {
  if (input.productId.length === 0) {
    return { ok: false, reason: "missing_product", detail: "productId must be non-empty" };
  }
  if (input.subject.productId !== input.productId) {
    return {
      ok: false,
      reason: "product_subject_mismatch",
      detail: `subject.productId ${input.subject.productId} !== productId ${input.productId}`,
    };
  }
  if (input.authorization.revoked === true || input.selection.binding.revoked) {
    return { ok: false, reason: "authorization_revoked", detail: "cannot bind plan with revoked authorization" };
  }
  if (input.policyDigest !== input.authorization.policyDigest) {
    return { ok: false, reason: "policy_mismatch", detail: "plan policyDigest does not match authorization policyDigest" };
  }
  if (input.authorization.lockDigest !== input.selection.binding.lockDigest) {
    return { ok: false, reason: "lock_mismatch", detail: "plan lockDigest does not match provider binding lockDigest" };
  }
  if (input.authorization.authorizationRef !== input.selection.binding.authorizationRef) {
    return { ok: false, reason: "authorization_mismatch", detail: "plan authorizationRef does not match provider binding" };
  }

  const definitionDigest = computeRuleDefinitionDigest(input.rule);
  const contextDigest = canonicalDigest(input.context);

  const expectedTargets = [...input.expectedTargets];
  const expectedOutputs = [...input.expectedOutputs];

  const planPayload = {
    productId: input.productId,
    subject: {
      productId: input.subject.productId,
      subjectDigest: input.subject.subjectDigest,
      manifestDigest: input.subject.manifestDigest,
      stable: input.subject.stable,
      omissionsCount: input.subject.omissionsCount,
    },
    requirementId: input.requirementId,
    definitionDigest,
    policyDigest: input.policyDigest,
    scope: input.scope,
    expectedTargets,
    expectedOutputs,
    contextDigest,
    methodCanonicalRef: input.selection.methodCanonicalRef,
    methodDigest: input.selection.methodDigest,
    provider: {
      providerId: input.selection.provider.identity.providerId,
      revision: input.selection.provider.identity.revision,
    },
    bindingRef: input.selection.binding.bindingRef,
    providerArtifactDigest: input.selection.provider.artifactDigest,
    toolConstraintDigest: input.selection.toolConstraintDigest,
    lockDigest: input.authorization.lockDigest,
    authorizationRef: input.authorization.authorizationRef,
  };

  return {
    ok: true,
    plan: {
      productId: input.productId,
      subject: input.subject,
      requirementId: input.requirementId,
      rule: input.rule,
      definitionDigest,
      policyDigest: input.policyDigest,
      scope: input.scope,
      expectedTargets,
      expectedOutputs,
      contextDigest,
      methodCanonicalRef: input.selection.methodCanonicalRef,
      methodDigest: input.selection.methodDigest,
      provider: input.selection.provider.identity,
      bindingRef: input.selection.binding.bindingRef,
      providerArtifactDigest: input.selection.provider.artifactDigest,
      toolConstraint: input.selection.toolConstraint,
      toolConstraintDigest: input.selection.toolConstraintDigest,
      lockDigest: input.authorization.lockDigest,
      authorizationRef: input.authorization.authorizationRef,
      planDigest: canonicalDigest(planPayload),
    },
  };
}

export function createWorkAssignment(
  plan: ExpectedWorkPlan,
  input: WorkAssignmentInput,
): AssignmentResult {
  if (input.stopReason !== undefined && input.stopReason !== null) {
    return {
      ok: false,
      reason: input.stopReason,
      detail: `plan refused before launch: ${input.stopReason}`,
      run: null,
      startCount: 0,
    };
  }
  if (input.authorizationRevoked === true) {
    return {
      ok: false,
      reason: "authorization_revoked",
      detail: "authorization revoked before assignment dispatch",
      run: null,
      startCount: 0,
    };
  }
  if (input.assignmentId.length === 0 || input.runId.length === 0) {
    return {
      ok: false,
      reason: "invalid_assignment_identity",
      detail: "assignmentId and runId must be non-empty",
      run: null,
      startCount: 0,
    };
  }
  if (!Number.isSafeInteger(input.attempt) || input.attempt < 1) {
    return {
      ok: false,
      reason: "invalid_attempt_number",
      detail: "attempt must be a positive safe integer",
      run: null,
      startCount: 0,
    };
  }
  const previousAttempt = input.previousAttempt ?? null;
  if (previousAttempt !== null && previousAttempt >= input.attempt) {
    return {
      ok: false,
      reason: "invalid_attempt_continuity",
      detail: `previousAttempt ${previousAttempt} must be strictly less than attempt ${input.attempt}`,
      run: null,
      startCount: 0,
    };
  }

  return {
    ok: true,
    assignment: {
      assignmentId: input.assignmentId,
      runId: input.runId,
      attempt: input.attempt,
      previousAttempt,
      planDigest: plan.planDigest,
      methodCanonicalRef: plan.methodCanonicalRef,
      methodDigest: plan.methodDigest,
      provider: plan.provider,
      subjectDigest: plan.subject.subjectDigest,
      lockDigest: plan.lockDigest,
      authorizationRef: plan.authorizationRef,
      freshRunRequired: input.freshRunRequired,
      issuedAtMs: input.issuedAtMs,
    },
  };
}

export function validateAssignmentContinuity(
  previous: WorkAssignment,
  next: WorkAssignment,
): { readonly ok: true; readonly mode: "retry" | "new-run" } | { readonly ok: false; readonly reason: string; readonly detail: string } {
  const samePlan =
    previous.planDigest === next.planDigest &&
    previous.subjectDigest === next.subjectDigest &&
    previous.methodDigest === next.methodDigest;

  if (!samePlan) {
    if (previous.runId === next.runId) {
      return {
        ok: false,
        reason: "new_run_required",
        detail: "changing Subject, Method revision, or Plan binding requires a new runId",
      };
    }
    return { ok: true, mode: "new-run" };
  }

  if (previous.runId === next.runId) {
    if (next.attempt <= previous.attempt) {
      return {
        ok: false,
        reason: "retry_requires_new_attempt",
        detail: `retry within run ${next.runId} must increment attempt past ${previous.attempt}`,
      };
    }
    if (next.previousAttempt !== previous.attempt) {
      return {
        ok: false,
        reason: "retry_continuity_mismatch",
        detail: `expected previousAttempt=${previous.attempt}, got ${String(next.previousAttempt)}`,
      };
    }
    return { ok: true, mode: "retry" };
  }

  return { ok: true, mode: "new-run" };
}
