/**
 * Pure zero-I/O Core normative evaluation engine for B-EXT-07.5.7.
 *
 * Implements the single generic set operator `all-expected-targets-observed`
 * with explicit evidence admissibility rules, completeness proofs for negative
 * findings (N02 vs N03), order-independent contradiction preservation (N04),
 * forbidden authority field rejection (N07), and offline replay (N10).
 */

import {
  verifyRecordedEvaluationProfileSelection,
  type EvaluationProfileSelectionRecord,
  type EvaluationProfileSnapshot,
} from "../evaluation-profile/index.js";
import {
  canonicalDigest,
  compareAscii,
  isSha256Digest,
} from "../verification-method/canonical.js";
import {
  computeRuleDefinitionDigest,
  verifyAndReconcileResponses,
  verifyExpectedWorkPlanIntegrity,
} from "../verification-method/index.js";
import type {
  ObservedWorkResponse,
  VerifiedResponseRecord,
} from "../verification-method/index.js";
import {
  COMPLETENESS_ATTESTATION_SCHEMA,
  CORE_CRITERION_SCHEMA,
  CORE_CRITERION_VERSION,
  CORE_EVALUATION_REPORT_SCHEMA,
  CORE_EVALUATION_REPORT_VERSION,
  OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED,
  type CompletenessAttestation,
  type CoreCompletenessProofRef,
  type CoreContradictionEntry,
  type CoreCriterionSpec,
  type CoreEvaluationBindings,
  type CoreEvaluationOutcome,
  type CoreEvaluationReport,
  type CoreEvaluationState,
  type CoreEvidenceRef,
  type EvaluateCoreCriterionInput,
  type ReplayCoreEvaluationRequest,
  type ReplayCoreEvaluationResult,
} from "./types.js";

/**
 * Authority/normative fields forbidden inside untrusted envelopes or profile
 * outputs. Attempting to smuggle Gate, Decision, Verdict, Risk acceptance,
 * Policy mutation, or self-authorization is explicitly rejected.
 */
const FORBIDDEN_AUTHORITY_KEYS = new Set<string>([
  "gate",
  "decision",
  "verdict",
  "acceptedRisk",
  "riskAcceptance",
  "policyChange",
  "policyMutation",
  "autoPolicy",
  "trusted",
  "selfTrusted",
  "trustAnchor",
  "authorized",
  "authorizedBy",
  "authorization",
  "authorizationRef",
  "grantedRights",
  "permissions",
  "outcome",
  "pass",
  "fail",
  "waiver",
]);

function sortedUnique(values: readonly string[]): string[] {
  return Array.from(new Set(values)).sort(compareAscii);
}

function sameStringSet(a: readonly string[], b: readonly string[]): boolean {
  const sa = sortedUnique(a);
  const sb = sortedUnique(b);
  if (sa.length !== sb.length) return false;
  for (let i = 0; i < sa.length; i += 1) {
    if (sa[i] !== sb[i]) return false;
  }
  return true;
}

export function computeCoreCriterionDigest(criterion: CoreCriterionSpec): string {
  const normalizedParams =
    criterion.parameters !== undefined
      ? { expectedTargets: sortedUnique(criterion.parameters.expectedTargets) }
      : undefined;
  return canonicalDigest({
    schema: criterion.schema,
    operator: criterion.operator,
    version: criterion.version,
    parameters: normalizedParams ?? null,
  });
}

export function computeCompletenessAttestationDigest(
  attestation: Omit<CompletenessAttestation, "attestationDigest">,
): string {
  return canonicalDigest({
    schema: attestation.schema,
    attestationId: attestation.attestationId,
    planDigest: attestation.planDigest,
    assignmentId: attestation.assignmentId,
    runId: attestation.runId,
    attempt: attestation.attempt,
    subjectDigest: attestation.subjectDigest,
    scope: attestation.scope,
    coveredTargets: sortedUnique(attestation.coveredTargets),
    absentTargets: sortedUnique(attestation.absentTargets),
    evidenceResponseId: attestation.evidenceResponseId,
    evidenceMessageId: attestation.evidenceMessageId,
    evidencePayloadDigest: attestation.evidencePayloadDigest,
    evidenceRawDigest: attestation.evidenceRawDigest,
    sourceRef: attestation.sourceRef,
    attestedBy: attestation.attestedBy,
    attestedAt: attestation.attestedAt,
    complete: attestation.complete,
  });
}

export function createCompletenessAttestation(
  input: Omit<CompletenessAttestation, "schema" | "attestationDigest">,
): CompletenessAttestation {
  const unsigned: Omit<CompletenessAttestation, "attestationDigest"> = {
    schema: COMPLETENESS_ATTESTATION_SCHEMA,
    attestationId: input.attestationId,
    planDigest: input.planDigest,
    assignmentId: input.assignmentId,
    runId: input.runId,
    attempt: input.attempt,
    subjectDigest: input.subjectDigest,
    scope: input.scope,
    coveredTargets: sortedUnique(input.coveredTargets),
    absentTargets: sortedUnique(input.absentTargets),
    evidenceResponseId: input.evidenceResponseId,
    evidenceMessageId: input.evidenceMessageId,
    evidencePayloadDigest: input.evidencePayloadDigest,
    evidenceRawDigest: input.evidenceRawDigest,
    sourceRef: input.sourceRef,
    attestedBy: input.attestedBy,
    attestedAt: input.attestedAt,
    complete: input.complete,
  };
  return {
    ...unsigned,
    attestationDigest: computeCompletenessAttestationDigest(unsigned),
  };
}

function isNonEmptyTrimmedString(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.trim() === value;
}

const ISO_TIMESTAMP_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

function isValidIsoTimestamp(value: unknown): value is string {
  return typeof value === "string" && ISO_TIMESTAMP_RE.test(value) && !Number.isNaN(Date.parse(value));
}

function validateAuthorizationInput(
  authorization: unknown,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (authorization === null || typeof authorization !== "object" || Array.isArray(authorization)) {
    return { ok: false, reason: "invalid_authorization_input" };
  }
  const auth = authorization as Record<string, unknown>;
  if (typeof auth.authorized !== "boolean") {
    return { ok: false, reason: "invalid_authorization_input" };
  }
  if (auth.revoked !== undefined && typeof auth.revoked !== "boolean") {
    return { ok: false, reason: "invalid_authorization_input" };
  }
  if (auth.reason !== undefined && typeof auth.reason !== "string") {
    return { ok: false, reason: "invalid_authorization_input" };
  }
  if (auth.revoked === true) {
    return { ok: false, reason: "authorization_revoked" };
  }
  if (auth.authorized !== true) {
    return { ok: false, reason: "authorization_missing" };
  }
  return { ok: true };
}

function validateApplicabilityInput(
  applicability: unknown,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (applicability === null || typeof applicability !== "object" || Array.isArray(applicability)) {
    return { ok: false, reason: "invalid_applicability_input" };
  }
  const app = applicability as Record<string, unknown>;
  if (app.reason !== undefined && typeof app.reason !== "string") {
    return { ok: false, reason: "invalid_applicability_input" };
  }
  if (app.status === "Not Applicable") {
    return { ok: false, reason: "not_applicable" };
  }
  if (app.status !== "Applicable") {
    return { ok: false, reason: "applicability_unknown" };
  }
  return { ok: true };
}

export function verifyCompletenessAttestation(
  attestation: CompletenessAttestation,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (
    attestation === null ||
    typeof attestation !== "object" ||
    Array.isArray(attestation) ||
    attestation.schema !== COMPLETENESS_ATTESTATION_SCHEMA
  ) {
    return { ok: false, reason: "invalid_attestation_schema" };
  }
  if (
    !isNonEmptyTrimmedString(attestation.attestationId) ||
    !isNonEmptyTrimmedString(attestation.assignmentId) ||
    !isNonEmptyTrimmedString(attestation.runId) ||
    !isNonEmptyTrimmedString(attestation.scope) ||
    !isNonEmptyTrimmedString(attestation.evidenceResponseId) ||
    !isNonEmptyTrimmedString(attestation.evidenceMessageId) ||
    !isNonEmptyTrimmedString(attestation.sourceRef) ||
    !isNonEmptyTrimmedString(attestation.attestedBy)
  ) {
    return { ok: false, reason: "invalid_attestation_fields" };
  }
  if (!isValidIsoTimestamp(attestation.attestedAt)) {
    return { ok: false, reason: "invalid_attestation_timestamp" };
  }
  if (
    !isSha256Digest(attestation.planDigest) ||
    !isSha256Digest(attestation.subjectDigest) ||
    !isSha256Digest(attestation.evidencePayloadDigest) ||
    !isSha256Digest(attestation.evidenceRawDigest) ||
    !isSha256Digest(attestation.attestationDigest)
  ) {
    return { ok: false, reason: "invalid_attestation_digest" };
  }
  if (!Number.isSafeInteger(attestation.attempt) || attestation.attempt < 1) {
    return { ok: false, reason: "invalid_attestation_attempt" };
  }
  if (
    typeof attestation.complete !== "boolean" ||
    !Array.isArray(attestation.coveredTargets) ||
    !Array.isArray(attestation.absentTargets)
  ) {
    return { ok: false, reason: "invalid_attestation_fields" };
  }
  const expected = computeCompletenessAttestationDigest(attestation);
  if (attestation.attestationDigest !== expected) {
    return { ok: false, reason: "attestation_digest_mismatch" };
  }
  return { ok: true };
}

export function computeCoreReportDigest(
  report: Omit<CoreEvaluationReport, "reportDigest">,
): string {
  return canonicalDigest({
    schema: report.schema,
    version: report.version,
    evaluationState: report.evaluationState,
    outcome: report.outcome,
    reasons: report.reasons,
    warnings: report.warnings,
    bindings: report.bindings,
    expectedTargets: report.expectedTargets,
    observedTargets: report.observedTargets,
    absentTargets: report.absentTargets,
    unobservedTargets: report.unobservedTargets,
    unexpectedTargets: report.unexpectedTargets,
    duplicateMessageIds: report.duplicateMessageIds,
    conflictGroups: report.conflictGroups,
    contradictions: report.contradictions,
    evidenceRefs: report.evidenceRefs,
    completenessProofs: report.completenessProofs,
    acceptedResponseCount: report.acceptedResponseCount,
    rejectedResponseCount: report.rejectedResponseCount,
    ignoredHints: report.ignoredHints,
    ignoredClaimsCount: report.ignoredClaimsCount,
  });
}

/**
 * Recursively scan an untrusted value for forbidden authority/normative keys.
 * `normativeOutcome` is permitted strictly when its value is `null`.
 */
export function findForbiddenAuthorityFields(
  value: unknown,
  path = "$",
  depth = 0,
): string[] {
  if (depth > 32 || value === null || typeof value !== "object") {
    return [];
  }
  const hits: string[] = [];
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      hits.push(...findForbiddenAuthorityFields(value[i], `${path}[${i}]`, depth + 1));
    }
    return hits;
  }
  const rec = value as Record<string, unknown>;
  for (const key of Object.keys(rec).sort(compareAscii)) {
    const childPath = `${path}.${key}`;
    if (FORBIDDEN_AUTHORITY_KEYS.has(key)) {
      hits.push(childPath);
    } else if (key === "normativeOutcome" && rec[key] !== null) {
      hits.push(childPath);
    }
    hits.push(...findForbiddenAuthorityFields(rec[key], childPath, depth + 1));
  }
  return hits;
}

function makeBindings(
  input: EvaluateCoreCriterionInput,
  profileSelection?: EvaluationProfileSelectionRecord,
): CoreEvaluationBindings {
  const sel = profileSelection ?? input.profileSelection;
  return {
    ruleId: input.rule.ruleId,
    ruleRevision: input.rule.revision,
    definitionDigest: computeRuleDefinitionDigest(input.rule),
    criterionSchema: input.criterion.schema,
    criterionOperator: input.criterion.operator,
    criterionVersion: input.criterion.version,
    criterionDigest: computeCoreCriterionDigest(input.criterion),
    planDigest: input.plan.planDigest,
    assignmentId: input.assignment.assignmentId,
    runId: input.assignment.runId,
    attempt: input.assignment.attempt,
    subjectDigest: input.plan.subject.subjectDigest,
    scope: input.plan.scope,
    methodCanonicalRef: input.plan.methodCanonicalRef,
    methodDigest: input.plan.methodDigest,
    provider: {
      providerId: input.plan.provider.providerId,
      revision: input.plan.provider.revision,
    },
    lockDigest: input.plan.lockDigest,
    authorizationRef: input.plan.authorizationRef,
    profile: sel ? { profileId: sel.profile.profileId, revision: sel.profile.revision } : null,
    profileDigest: sel ? sel.profileDigest : null,
    profileImplementationDigest: sel ? sel.implementationDigest : null,
    profileRegistryId: sel ? sel.registryId : null,
    profileRegistryRevision: sel ? sel.registryRevision : null,
    profileRegistrySnapshotDigest: sel ? sel.registrySnapshotDigest : null,
    profileSelectionDigest: sel ? sel.selectionDigest : null,
  };
}

function buildReport(
  partial: Omit<CoreEvaluationReport, "schema" | "version" | "reportDigest">,
): CoreEvaluationReport {
  const unsigned: Omit<CoreEvaluationReport, "reportDigest"> = {
    schema: CORE_EVALUATION_REPORT_SCHEMA,
    version: CORE_EVALUATION_REPORT_VERSION,
    ...partial,
  };
  return {
    ...unsigned,
    reportDigest: computeCoreReportDigest(unsigned),
  };
}

function notEvaluatedReport(
  input: EvaluateCoreCriterionInput,
  reasons: readonly string[],
  warnings: readonly string[] = [],
  expectedTargets: readonly string[] = [],
  verifiedSelection?: EvaluationProfileSelectionRecord,
): CoreEvaluationReport {
  const sortedReasons = sortedUnique(reasons);
  const sortedWarnings = sortedUnique(warnings);
  const sortedExpected = sortedUnique(expectedTargets);
  return buildReport({
    evaluationState: "Not Evaluated",
    outcome: null,
    reasons: sortedReasons,
    warnings: sortedWarnings,
    bindings: makeBindings(input, verifiedSelection),
    expectedTargets: sortedExpected,
    observedTargets: [],
    absentTargets: [],
    unobservedTargets: sortedExpected,
    unexpectedTargets: [],
    duplicateMessageIds: [],
    conflictGroups: [],
    contradictions: [],
    evidenceRefs: [],
    completenessProofs: [],
    acceptedResponseCount: 0,
    rejectedResponseCount: 0,
    ignoredHints: [],
    ignoredClaimsCount: 0,
  });
}

function sortEvidenceRefs(refs: CoreEvidenceRef[]): CoreEvidenceRef[] {
  return refs.sort((a, b) => {
    const byTarget = compareAscii(a.target, b.target);
    if (byTarget !== 0) return byTarget;
    const byStatus = compareAscii(a.status, b.status);
    if (byStatus !== 0) return byStatus;
    const byPayload = compareAscii(a.payloadDigest, b.payloadDigest);
    if (byPayload !== 0) return byPayload;
    const byResp = compareAscii(a.responseId, b.responseId);
    if (byResp !== 0) return byResp;
    return compareAscii(a.messageId, b.messageId);
  });
}

function sortContradictions(items: CoreContradictionEntry[]): CoreContradictionEntry[] {
  return items
    .map((item) => ({
      ...item,
      variants: [...item.variants].sort((a, b) => {
        const byPayload = compareAscii(a.payloadDigest, b.payloadDigest);
        if (byPayload !== 0) return byPayload;
        const byResp = compareAscii(a.responseId, b.responseId);
        if (byResp !== 0) return byResp;
        return compareAscii(a.messageId, b.messageId);
      }),
    }))
    .sort((a, b) => {
      const byKind = compareAscii(a.kind, b.kind);
      if (byKind !== 0) return byKind;
      const byTarget = compareAscii(a.target ?? "", b.target ?? "");
      if (byTarget !== 0) return byTarget;
      return compareAscii(a.messageId ?? "", b.messageId ?? "");
    });
}

/**
 * Pure Core evaluation function.
 *
 * Independently verifies plan, assignment, raw responses, profile selection
 * (when provided), criterion schema/version/operator, authorization,
 * applicability, forbidden authority fields, and explicit completeness proofs.
 */
export function evaluateCoreCriterion(
  input: EvaluateCoreCriterionInput,
): CoreEvaluationReport {
  // 1. Strict authorization gate (N05, F04)
  const authCheck = validateAuthorizationInput(input.authorization);
  if (!authCheck.ok) {
    return notEvaluatedReport(input, [authCheck.reason]);
  }

  // 2. Strict applicability gate (N05, F04)
  const appCheck = validateApplicabilityInput(input.applicability);
  if (!appCheck.ok) {
    return notEvaluatedReport(input, [appCheck.reason]);
  }

  // 3. Criterion schema, version, and operator validation (N08)
  if (input.criterion.schema !== CORE_CRITERION_SCHEMA) {
    return notEvaluatedReport(input, ["unsupported_criterion_schema"]);
  }
  if (input.criterion.version !== CORE_CRITERION_VERSION) {
    return notEvaluatedReport(input, ["unsupported_criterion_version"]);
  }
  if (input.criterion.operator !== OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED) {
    return notEvaluatedReport(input, ["unknown_operator"]);
  }

  // 4. Required parameter & empty scope check (N05, N08)
  if (
    input.criterion.parameters === undefined ||
    !Array.isArray(input.criterion.parameters.expectedTargets)
  ) {
    return notEvaluatedReport(input, ["required_parameter_missing"]);
  }
  const trustedExpectedTargets = sortedUnique(input.criterion.parameters.expectedTargets);
  if (trustedExpectedTargets.length === 0) {
    return notEvaluatedReport(input, ["empty_scope"]);
  }

  // 5. Reject forbidden authority/normative fields in untrusted inputs (N07)
  if (input.untrustedEnvelope !== undefined) {
    const hits = findForbiddenAuthorityFields(input.untrustedEnvelope, "untrustedEnvelope");
    if (hits.length > 0) {
      return notEvaluatedReport(
        input,
        ["forbidden_authority_field"],
        hits.map((h) => `forbidden:${h}`),
        trustedExpectedTargets,
      );
    }
  }
  if (input.profileOutput !== undefined) {
    const hits = findForbiddenAuthorityFields(input.profileOutput, "profileOutput");
    if (hits.length > 0) {
      return notEvaluatedReport(
        input,
        ["forbidden_authority_field"],
        hits.map((h) => `forbidden:${h}`),
        trustedExpectedTargets,
      );
    }
  }

  // 6. Plan integrity & rule definition binding
  const planIntegrity = verifyExpectedWorkPlanIntegrity(input.plan);
  if (!planIntegrity.ok) {
    return notEvaluatedReport(
      input,
      ["plan_integrity_mismatch"],
      [planIntegrity.detail],
      trustedExpectedTargets,
    );
  }
  if (input.plan.definitionDigest !== computeRuleDefinitionDigest(input.rule)) {
    return notEvaluatedReport(
      input,
      ["rule_definition_mismatch"],
      [],
      trustedExpectedTargets,
    );
  }

  // 7. Prevent narrowing of expected target set in plan vs trusted rule params (N06)
  if (!sameStringSet(input.plan.expectedTargets, trustedExpectedTargets)) {
    const planSet = new Set(input.plan.expectedTargets);
    const narrowed = trustedExpectedTargets.some((t) => !planSet.has(t));
    return notEvaluatedReport(
      input,
      [narrowed ? "plan_scope_narrowed" : "plan_scope_mismatch"],
      [],
      trustedExpectedTargets,
    );
  }

  // 8. Optional recorded profile selection verification
  let verifiedSelection: EvaluationProfileSelectionRecord | undefined;
  if (input.profileSelection !== undefined || input.profileSnapshot !== undefined) {
    if (input.profileSelection === undefined || input.profileSnapshot === undefined) {
      return notEvaluatedReport(
        input,
        ["profile_binding_incomplete"],
        [],
        trustedExpectedTargets,
      );
    }
    const selCheck = verifyRecordedEvaluationProfileSelection(
      input.profileSelection,
      input.plan.planDigest,
      input.profileSnapshot,
    );
    if (!selCheck.ok) {
      return notEvaluatedReport(
        input,
        [selCheck.reason],
        [selCheck.detail],
        trustedExpectedTargets,
      );
    }
    verifiedSelection = selCheck.selection;
  }

  // 9. Independently re-verify & reconcile raw responses inside Core
  const handoff = verifyAndReconcileResponses(
    input.assignment,
    input.plan,
    input.responses,
  );
  if (!handoff.ok) {
    return notEvaluatedReport(
      input,
      [handoff.reason],
      [handoff.detail],
      trustedExpectedTargets,
      verifiedSelection,
    );
  }

  // F01: Pair each response strictly by index (1:1 positional correspondence from verifyAndReconcileResponses).
  // Never concatenate responseId and messageId into a collision-prone string key.
  if (handoff.responses.length !== input.responses.length) {
    return notEvaluatedReport(
      input,
      ["reconciliation_length_mismatch"],
      [],
      trustedExpectedTargets,
      verifiedSelection,
    );
  }

  let ignoredClaimsCount = 0;
  const conflictMsgSet = new Set(handoff.reconciliation.conflictGroups.map((g) => g.messageId));
  type DeliveryEntry = {
    readonly response: ObservedWorkResponse;
    readonly verified: VerifiedResponseRecord;
  };
  const acceptedDeliveriesByPayload = new Map<string, DeliveryEntry[]>();
  const warnings: string[] = [];
  let coreAcceptedPayloadCount = 0;
  let coreRejectedDeliveryCount = 0;

  for (let i = 0; i < input.responses.length; i += 1) {
    const r = input.responses[i]!;
    const vr = handoff.responses[i]!;
    if (vr.responseId !== r.responseId || vr.messageId !== r.messageId) {
      return notEvaluatedReport(
        input,
        ["reconciliation_alignment_mismatch"],
        [],
        trustedExpectedTargets,
        verifiedSelection,
      );
    }
    if (vr.providerClaimedPassIgnored) {
      ignoredClaimsCount += 1;
    }
    if (!vr.accepted) {
      coreRejectedDeliveryCount += 1;
      continue;
    }
    // F03: Contract-level admissibility checks for accepted responses.
    if (!isSha256Digest(vr.rawDigest)) {
      warnings.push("invalid_raw_digest_rejected");
      coreRejectedDeliveryCount += 1;
      continue;
    }
    if (r.origin === "direct") {
      if (r.started !== true || r.completed !== true) {
        warnings.push("direct_execution_incomplete_rejected");
        coreRejectedDeliveryCount += 1;
        continue;
      }
      if (r.exitCode !== null && (!Number.isSafeInteger(r.exitCode))) {
        warnings.push("invalid_exit_code_rejected");
        coreRejectedDeliveryCount += 1;
        continue;
      }
    }
    if (conflictMsgSet.has(r.messageId)) {
      continue;
    }
    const list = acceptedDeliveriesByPayload.get(vr.payloadDigest) ?? [];
    list.push({ response: r, verified: vr });
    acceptedDeliveriesByPayload.set(vr.payloadDigest, list);
  }

  // F02: Sort deliveries deterministically per payloadDigest so representation and reportDigest
  // never depend on arrival order.
  const compareDeliveries = (a: DeliveryEntry, b: DeliveryEntry): number => {
    const byResp = compareAscii(a.response.responseId, b.response.responseId);
    if (byResp !== 0) return byResp;
    const byMsg = compareAscii(a.response.messageId, b.response.messageId);
    if (byMsg !== 0) return byMsg;
    const byRaw = compareAscii(a.verified.rawDigest, b.verified.rawDigest);
    if (byRaw !== 0) return byRaw;
    return compareAscii(a.verified.sourceRef, b.verified.sourceRef);
  };
  const sortedPayloadDigests = Array.from(acceptedDeliveriesByPayload.keys()).sort(compareAscii);
  for (const digest of sortedPayloadDigests) {
    acceptedDeliveriesByPayload.get(digest)!.sort(compareDeliveries);
  }
  coreAcceptedPayloadCount = sortedPayloadDigests.length;

  // Collect per-target admissible evidence refs using the canonical representative per payload.
  const observedByTarget = new Map<string, CoreEvidenceRef[]>();
  const missingByTarget = new Map<string, CoreEvidenceRef[]>();
  const errorByTarget = new Map<string, CoreEvidenceRef[]>();
  const allEvidenceRefs: CoreEvidenceRef[] = [];

  for (const digest of sortedPayloadDigests) {
    const { response, verified } = acceptedDeliveriesByPayload.get(digest)![0]!;
    for (const fact of response.targets) {
      const ref: CoreEvidenceRef = {
        target: fact.target,
        status: fact.status,
        responseId: response.responseId,
        messageId: response.messageId,
        payloadDigest: verified.payloadDigest,
        rawDigest: verified.rawDigest,
        sourceRef: verified.sourceRef,
        origin: response.origin,
      };
      allEvidenceRefs.push(ref);
      const bucket =
        fact.status === "observed"
          ? observedByTarget
          : fact.status === "missing"
            ? missingByTarget
            : errorByTarget;
      const list = bucket.get(fact.target) ?? [];
      list.push(ref);
      bucket.set(fact.target, list);
    }
  }

  // Build order-independent contradictions list (same-messageId + cross-source)
  const contradictions: CoreContradictionEntry[] = [];
  for (const group of handoff.reconciliation.conflictGroups) {
    contradictions.push({
      kind: "message_payload_conflict",
      target: null,
      messageId: group.messageId,
      variants: group.variants.map((v) => {
        const statuses = new Set(v.targets.map((t) => t.status));
        const status: "observed" | "missing" | "error" | "mixed" =
          statuses.size === 1 ? [...statuses][0]! : "mixed";
        return {
          responseId: v.responseId,
          messageId: group.messageId,
          payloadDigest: v.payloadDigest,
          rawDigest: "",
          sourceRef: "",
          status,
        };
      }),
    });
  }

  const expectedSet = new Set(trustedExpectedTargets);
  const contradictedTargets = new Set<string>();
  const allSeenTargets = new Set<string>([
    ...observedByTarget.keys(),
    ...missingByTarget.keys(),
    ...errorByTarget.keys(),
  ]);

  for (const target of Array.from(allSeenTargets).sort(compareAscii)) {
    const obs = observedByTarget.get(target) ?? [];
    const mis = missingByTarget.get(target) ?? [];
    const err = errorByTarget.get(target) ?? [];
    const hasObserved = obs.length > 0;
    const hasNonObserved = mis.length > 0 || err.length > 0;
    if (hasObserved && hasNonObserved) {
      contradictedTargets.add(target);
      contradictions.push({
        kind: "cross_source_target_conflict",
        target,
        messageId: null,
        variants: [...obs, ...mis, ...err].map((r) => ({
          responseId: r.responseId,
          messageId: r.messageId,
          payloadDigest: r.payloadDigest,
          rawDigest: r.rawDigest,
          sourceRef: r.sourceRef,
          status: r.status,
        })),
      });
    }
  }

  // Validate explicit completeness attestations (for N02, F02, F03)
  const validProofsByTarget = new Map<string, CoreCompletenessProofRef[]>();
  const trustedAttesters = new Set(input.trustedCompletenessAttesters ?? []);
  const trustedDigests = new Set(input.trustedAttestationDigests ?? []);

  for (const attestation of input.completenessAttestations ?? []) {
    const check = verifyCompletenessAttestation(attestation);
    if (!check.ok) {
      warnings.push(`invalid_completeness_attestation:${check.reason}`);
      continue;
    }
    if (!attestation.complete) {
      warnings.push("incomplete_survey_attestation_ignored");
      continue;
    }
    // R03: Exact host-approved digest is mandatory; a self-claimed `attestedBy` name
    // alone never grants trust. When `trustedCompletenessAttesters` is also supplied,
    // both checks must pass (AND semantics, never OR).
    const isTrustedDigest = trustedDigests.has(attestation.attestationDigest);
    const hasAttesterAllowlist = input.trustedCompletenessAttesters !== undefined;
    const isTrustedAttester = !hasAttesterAllowlist || trustedAttesters.has(attestation.attestedBy);
    if (!isTrustedDigest || !isTrustedAttester) {
      warnings.push("completeness_attestation_untrusted");
      continue;
    }
    if (
      attestation.planDigest !== input.plan.planDigest ||
      attestation.assignmentId !== input.assignment.assignmentId ||
      attestation.runId !== input.assignment.runId ||
      attestation.attempt !== input.assignment.attempt ||
      attestation.subjectDigest !== input.plan.subject.subjectDigest ||
      attestation.scope !== input.plan.scope
    ) {
      warnings.push("completeness_attestation_binding_mismatch");
      continue;
    }
    if (!sameStringSet(attestation.coveredTargets, trustedExpectedTargets)) {
      warnings.push("completeness_attestation_scope_incomplete");
      continue;
    }
    // F02: Check ALL accepted deliveries sharing this payloadDigest (never just the first copy),
    // while never resurrecting a rejected delivery.
    const deliveries = acceptedDeliveriesByPayload.get(attestation.evidencePayloadDigest) ?? [];
    const ev = deliveries.find(
      (d) =>
        d.response.responseId === attestation.evidenceResponseId &&
        d.response.messageId === attestation.evidenceMessageId &&
        d.verified.rawDigest === attestation.evidenceRawDigest &&
        d.verified.sourceRef === attestation.sourceRef,
    );
    if (!ev) {
      warnings.push("completeness_attestation_evidence_unverified");
      continue;
    }
    for (const target of attestation.absentTargets) {
      if (!expectedSet.has(target)) continue;
      // The referenced accepted response itself must explicitly report `status: "missing"`.
      const explicitMissing = ev.response.targets.some(
        (t) => t.target === target && t.status === "missing",
      );
      if (!explicitMissing) {
        warnings.push("completeness_attestation_target_not_marked_missing");
        continue;
      }
      const proofRef: CoreCompletenessProofRef = {
        attestationId: attestation.attestationId,
        attestationDigest: attestation.attestationDigest,
        scope: attestation.scope,
        coveredTargets: sortedUnique(attestation.coveredTargets),
        absentTargets: sortedUnique(attestation.absentTargets),
        evidenceResponseId: attestation.evidenceResponseId,
        evidencePayloadDigest: attestation.evidencePayloadDigest,
        evidenceRawDigest: attestation.evidenceRawDigest,
        sourceRef: attestation.sourceRef,
        attestedBy: attestation.attestedBy,
      };
      const list = validProofsByTarget.get(target) ?? [];
      list.push(proofRef);
      validProofsByTarget.set(target, list);
    }
  }

  // Classify expected targets
  const observedTargets: string[] = [];
  const absentTargets: string[] = [];
  const unobservedTargets: string[] = [];
  const usedProofsByDigest = new Map<string, CoreCompletenessProofRef>();

  for (const target of trustedExpectedTargets) {
    if (contradictedTargets.has(target)) {
      unobservedTargets.push(target);
      continue;
    }
    const hasObs = (observedByTarget.get(target)?.length ?? 0) > 0;
    const proofs = validProofsByTarget.get(target) ?? [];
    if (hasObs) {
      observedTargets.push(target);
    } else if (proofs.length > 0) {
      absentTargets.push(target);
      for (const p of proofs) {
        usedProofsByDigest.set(p.attestationDigest, p);
      }
    } else {
      unobservedTargets.push(target);
    }
  }

  const unexpectedTargets = Array.from(allSeenTargets)
    .filter((t) => !expectedSet.has(t))
    .sort(compareAscii);

  if (unexpectedTargets.length > 0) {
    warnings.push("unexpected_targets_observed");
  }
  if (handoff.reconciliation.duplicateMessageIds.length > 0) {
    warnings.push("duplicate_messages_deduplicated");
  }

  // Inspect profile output strictly as an untrusted hint (N06, N07)
  const ignoredHints: string[] = [];
  if (
    input.profileOutput !== null &&
    typeof input.profileOutput === "object" &&
    !Array.isArray(input.profileOutput)
  ) {
    const out = input.profileOutput as Record<string, unknown>;
    if (typeof out.hint === "string") {
      ignoredHints.push(out.hint);
    }
    if (out.claimedPass === true) {
      ignoredHints.push("claimedPass:true");
      ignoredClaimsCount += 1;
    }
  }

  // Determine Core normative outcome (N01–N04)
  let evaluationState: CoreEvaluationState = "Completed";
  let outcome: CoreEvaluationOutcome;
  const reasons: string[] = [];

  if (contradictions.length > 0) {
    // N04: unresolved contradictions never yield Pass or Fail.
    outcome = "Inconclusive";
    reasons.push("contradictory_evidence");
  } else if (absentTargets.length > 0) {
    // N02: explicit absence confirmed by a valid complete-scope survey.
    outcome = "Fail";
    reasons.push("required_target_explicitly_absent");
  } else if (unobservedTargets.length > 0) {
    // N03: missing response / unverified absence without completeness proof.
    outcome = "Inconclusive";
    reasons.push("missing_target_observation", "completeness_not_proven");
  } else {
    // N01: every expected target has admissible confirmed observation.
    outcome = "Pass";
    reasons.push("all_expected_targets_observed");
  }

  const completenessProofs = Array.from(usedProofsByDigest.values()).sort((a, b) =>
    compareAscii(a.attestationDigest, b.attestationDigest),
  );

  return buildReport({
    evaluationState,
    outcome,
    reasons: sortedUnique(reasons),
    warnings: sortedUnique(warnings),
    bindings: makeBindings(input, verifiedSelection),
    expectedTargets: trustedExpectedTargets,
    observedTargets: sortedUnique(observedTargets),
    absentTargets: sortedUnique(absentTargets),
    unobservedTargets: sortedUnique(unobservedTargets),
    unexpectedTargets,
    duplicateMessageIds: [...handoff.reconciliation.duplicateMessageIds],
    conflictGroups: handoff.reconciliation.conflictGroups,
    contradictions: sortContradictions(contradictions),
    evidenceRefs: sortEvidenceRefs(allEvidenceRefs),
    completenessProofs,
    acceptedResponseCount: coreAcceptedPayloadCount,
    rejectedResponseCount: coreRejectedDeliveryCount,
    ignoredHints: sortedUnique(ignoredHints),
    ignoredClaimsCount,
  });
}

/**
 * Pure offline replay of a Core evaluation report (N10).
 *
 * Requires the trusted host to explicitly supply an own primitive boolean
 * `replayAuthorized: true` on `request` for this call. Checked via
 * `Object.hasOwn` with a single property read before any plan/profile
 * inspection or implementation invocation (`invocationCount: 0`, `report: null`
 * on refusal). Separate from historical `authorization`; neither substitutes
 * for the other.
 *
 * Verifies recorded profile selection, snapshot, plan, assignment, responses,
 * input digest, and static host implementation BEFORE invoking the profile
 * (`invocationCount: 0` on any pre-invocation mismatch).
 * After invocation, verifies output digest AND recomputes the Core report
 * independently, comparing its canonical digest against `expectedReportDigest`.
 */
export function replayCoreEvaluationReport(
  request: ReplayCoreEvaluationRequest,
): ReplayCoreEvaluationResult {
  // B-EXT-07.5.8: Require own primitive boolean `replayAuthorized: true` from the
  // trusted host for this call before any plan/profile inspection or invocation.
  // Read the own property exactly once to avoid getter TOCTOU.
  if (
    request === null ||
    typeof request !== "object" ||
    !Object.hasOwn(request, "replayAuthorized")
  ) {
    return {
      ok: false,
      reason: "replay_not_authorized",
      detail: "host must provide own property replayAuthorized: true to execute replay",
      invocationCount: 0,
      report: null,
    };
  }
  const replayAuthorized: unknown = request.replayAuthorized;
  if (typeof replayAuthorized !== "boolean") {
    return {
      ok: false,
      reason: "invalid_replay_authorization",
      detail: "own replayAuthorized property must be a primitive boolean (true or false)",
      invocationCount: 0,
      report: null,
    };
  }
  if (replayAuthorized !== true) {
    return {
      ok: false,
      reason: "replay_not_authorized",
      detail: "host did not authorize replay execution (replayAuthorized is false)",
      invocationCount: 0,
      report: null,
    };
  }

  if (
    request.plan === null ||
    request.plan === undefined ||
    typeof request.plan !== "object"
  ) {
    return {
      ok: false,
      reason: "missing_plan",
      detail: "plan is required for offline replay",
      invocationCount: 0,
      report: null,
    };
  }
  if (
    request.assignment === null ||
    request.assignment === undefined ||
    typeof request.assignment !== "object"
  ) {
    return {
      ok: false,
      reason: "missing_assignment",
      detail: "assignment is required for offline replay",
      invocationCount: 0,
      report: null,
    };
  }
  if (!Array.isArray(request.responses)) {
    return {
      ok: false,
      reason: "missing_responses",
      detail: "responses array is required for offline replay",
      invocationCount: 0,
      report: null,
    };
  }

  // F04: Strict pre-invocation validation of historical authorization, applicability, and anchors.
  const authCheck = validateAuthorizationInput(request.authorization);
  if (!authCheck.ok) {
    return {
      ok: false,
      reason: authCheck.reason,
      detail: `historical authorization rejected before replay invocation: ${authCheck.reason}`,
      invocationCount: 0,
      report: null,
    };
  }
  const appCheck = validateApplicabilityInput(request.applicability);
  if (!appCheck.ok) {
    return {
      ok: false,
      reason: appCheck.reason,
      detail: `historical applicability rejected before replay invocation: ${appCheck.reason}`,
      invocationCount: 0,
      report: null,
    };
  }
  if (request.expectedAuthorizationDigest !== undefined) {
    const actualAuthDigest = canonicalDigest({
      authorized: request.authorization.authorized,
      revoked: request.authorization.revoked ?? false,
      reason: request.authorization.reason ?? null,
    });
    if (actualAuthDigest !== request.expectedAuthorizationDigest) {
      return {
        ok: false,
        reason: "authorization_digest_mismatch",
        detail: `authorizationDigest ${actualAuthDigest} !== expected ${request.expectedAuthorizationDigest}`,
        invocationCount: 0,
        report: null,
      };
    }
  }
  if (request.expectedApplicabilityDigest !== undefined) {
    const actualAppDigest = canonicalDigest({
      status: request.applicability.status,
      reason: request.applicability.reason ?? null,
    });
    if (actualAppDigest !== request.expectedApplicabilityDigest) {
      return {
        ok: false,
        reason: "applicability_digest_mismatch",
        detail: `applicabilityDigest ${actualAppDigest} !== expected ${request.expectedApplicabilityDigest}`,
        invocationCount: 0,
        report: null,
      };
    }
  }
  // R02: Validate every completeness attestation's structure and integrity AND recompute
  // its canonical digest from actual content BEFORE invoking the profile.
  if (
    request.completenessAttestations !== undefined &&
    !Array.isArray(request.completenessAttestations)
  ) {
    return {
      ok: false,
      reason: "invalid_completeness_attestation",
      detail: "completenessAttestations must be an array when provided",
      invocationCount: 0,
      report: null,
    };
  }
  const recomputedAttestationDigests: string[] = [];
  for (const [idx, att] of (request.completenessAttestations ?? []).entries()) {
    const check = verifyCompletenessAttestation(att);
    if (!check.ok) {
      return {
        ok: false,
        reason: "invalid_completeness_attestation",
        detail: `completenessAttestations[${idx}] failed verification: ${check.reason}`,
        invocationCount: 0,
        report: null,
      };
    }
    recomputedAttestationDigests.push(computeCompletenessAttestationDigest(att));
  }
  recomputedAttestationDigests.sort(compareAscii);
  if (request.expectedCompletenessAttestationsDigest !== undefined) {
    const actualAttDigest = canonicalDigest(recomputedAttestationDigests);
    if (actualAttDigest !== request.expectedCompletenessAttestationsDigest) {
      return {
        ok: false,
        reason: "completeness_attestations_digest_mismatch",
        detail: `completenessAttestationsDigest ${actualAttDigest} !== expected ${request.expectedCompletenessAttestationsDigest}`,
        invocationCount: 0,
        report: null,
      };
    }
  }

  const verifiedSel = verifyRecordedEvaluationProfileSelection(
    request.profileSelection,
    request.expectedPlanDigest,
    request.profileSnapshot,
  );
  if (!verifiedSel.ok) {
    return {
      ok: false,
      reason: verifiedSel.reason,
      detail: verifiedSel.detail,
      invocationCount: 0,
      report: null,
    };
  }
  const sel = verifiedSel.selection;

  const planCheck = verifyExpectedWorkPlanIntegrity(request.plan);
  if (!planCheck.ok) {
    return {
      ok: false,
      reason: planCheck.reason,
      detail: planCheck.detail,
      invocationCount: 0,
      report: null,
    };
  }
  if (request.plan.planDigest !== request.expectedPlanDigest) {
    return {
      ok: false,
      reason: "plan_digest_mismatch",
      detail: `plan.planDigest ${request.plan.planDigest} !== expected ${request.expectedPlanDigest}`,
      invocationCount: 0,
      report: null,
    };
  }

  // Pre-invocation criterion & rule checks (prevents running profile on tampered criterion/rule).
  const criterionDigest = computeCoreCriterionDigest(request.criterion);
  if (
    request.expectedCriterionDigest !== undefined &&
    criterionDigest !== request.expectedCriterionDigest
  ) {
    return {
      ok: false,
      reason: "criterion_digest_mismatch",
      detail: `criterionDigest ${criterionDigest} !== expected ${request.expectedCriterionDigest}`,
      invocationCount: 0,
      report: null,
    };
  }
  if (request.plan.definitionDigest !== computeRuleDefinitionDigest(request.rule)) {
    return {
      ok: false,
      reason: "rule_definition_mismatch",
      detail: "plan.definitionDigest does not match rule definition",
      invocationCount: 0,
      report: null,
    };
  }
  if (request.criterion.schema !== CORE_CRITERION_SCHEMA) {
    return {
      ok: false,
      reason: "unsupported_criterion_schema",
      detail: `unsupported criterion schema "${request.criterion.schema}"`,
      invocationCount: 0,
      report: null,
    };
  }
  if (request.criterion.version !== CORE_CRITERION_VERSION) {
    return {
      ok: false,
      reason: "unsupported_criterion_version",
      detail: `unsupported criterion version "${request.criterion.version}"`,
      invocationCount: 0,
      report: null,
    };
  }
  if (request.criterion.operator !== OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED) {
    return {
      ok: false,
      reason: "unknown_operator",
      detail: `unknown criterion operator "${request.criterion.operator}"`,
      invocationCount: 0,
      report: null,
    };
  }
  if (
    request.criterion.parameters === undefined ||
    !Array.isArray(request.criterion.parameters.expectedTargets)
  ) {
    return {
      ok: false,
      reason: "required_parameter_missing",
      detail: "criterion.parameters.expectedTargets is required",
      invocationCount: 0,
      report: null,
    };
  }
  if (!sameStringSet(request.plan.expectedTargets, request.criterion.parameters.expectedTargets)) {
    return {
      ok: false,
      reason: "criterion_plan_scope_mismatch",
      detail: "criterion expectedTargets do not match plan expectedTargets",
      invocationCount: 0,
      report: null,
    };
  }

  const preReconcile = verifyAndReconcileResponses(
    request.assignment,
    request.plan,
    request.responses,
  );
  if (!preReconcile.ok) {
    return {
      ok: false,
      reason: preReconcile.reason,
      detail: preReconcile.detail,
      invocationCount: 0,
      report: null,
    };
  }

  const matches = request.implementations.filter(
    (impl) =>
      impl.profile.profileId === sel.profile.profileId &&
      impl.profile.revision === sel.profile.revision,
  );
  if (matches.length === 0) {
    return {
      ok: false,
      reason: "missing_implementation",
      detail: `no host implementation supplied for ${sel.profile.profileId}@${sel.profile.revision}`,
      invocationCount: 0,
      report: null,
    };
  }
  if (matches.length > 1) {
    return {
      ok: false,
      reason: "conflicting_implementation",
      detail: `multiple host implementations supplied for ${sel.profile.profileId}@${sel.profile.revision}`,
      invocationCount: 0,
      report: null,
    };
  }
  const impl = matches[0]!;
  if (impl.implementationDigest !== sel.implementationDigest) {
    return {
      ok: false,
      reason: "implementation_digest_mismatch",
      detail: `supplied implementationDigest ${impl.implementationDigest} !== recorded ${sel.implementationDigest}`,
      invocationCount: 0,
      report: null,
    };
  }

  const isolatedInput = structuredClone(request.profileInput);
  const profileInputDigest = canonicalDigest(isolatedInput);
  if (
    !isSha256Digest(request.expectedProfileInputDigest) ||
    profileInputDigest !== request.expectedProfileInputDigest
  ) {
    return {
      ok: false,
      reason: "replay_input_digest_mismatch",
      detail: `profileInputDigest ${profileInputDigest} !== expected ${String(request.expectedProfileInputDigest)}`,
      invocationCount: 0,
      report: null,
    };
  }

  // F04: Direct API protection against tampered responses paired with stale profileInput.handoff.
  if (
    isolatedInput !== null &&
    typeof isolatedInput === "object" &&
    !Array.isArray(isolatedInput) &&
    Object.prototype.hasOwnProperty.call(isolatedInput, "handoff")
  ) {
    const suppliedHandoff = (isolatedInput as Record<string, unknown>).handoff;
    if (canonicalDigest(suppliedHandoff) !== canonicalDigest(preReconcile)) {
      return {
        ok: false,
        reason: "handoff_reconciliation_mismatch",
        detail: "profileInput.handoff does not match recomputed verifyAndReconcileResponses output",
        invocationCount: 0,
        report: null,
      };
    }
  }

  // Invoke profile strictly after all pre-invocation checks succeed.
  const profileOutput = impl.evaluate(isolatedInput);
  const profileOutputDigest = canonicalDigest(profileOutput);
  if (profileOutputDigest !== request.expectedProfileOutputDigest) {
    return {
      ok: false,
      reason: "replay_output_digest_mismatch",
      detail: `profileOutputDigest ${profileOutputDigest} !== expected ${request.expectedProfileOutputDigest}`,
      invocationCount: 1,
      report: null,
    };
  }

  const report = evaluateCoreCriterion({
    rule: request.rule,
    criterion: request.criterion,
    applicability: request.applicability,
    authorization: request.authorization,
    plan: request.plan,
    assignment: request.assignment,
    responses: request.responses,
    completenessAttestations: request.completenessAttestations,
    trustedCompletenessAttesters: request.trustedCompletenessAttesters,
    trustedAttestationDigests: request.trustedAttestationDigests,
    profileSelection: sel,
    profileSnapshot: request.profileSnapshot,
    profileOutput,
  });

  if (report.reportDigest !== request.expectedReportDigest) {
    return {
      ok: false,
      reason: "replay_report_digest_mismatch",
      detail: `recomputed reportDigest ${report.reportDigest} !== expected ${request.expectedReportDigest}`,
      invocationCount: 1,
      report,
    };
  }

  return {
    ok: true,
    report,
    reportDigest: report.reportDigest,
    profileOutput,
    profileInputDigest,
    profileOutputDigest,
    invocationCount: 1,
  };
}
