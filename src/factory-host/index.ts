/**
 * Narrow, versioned public host entrypoint for an explicitly managed SQF factory
 * (`sqf/factory-host`).
 *
 * Exposes ONLY technology-neutral verification-method orchestration contracts,
 * authorized evaluation-profile registry contracts, and pure offline replay
 * verification helpers.
 *
 * Security boundary:
 * - No filesystem stores, internal codecs, CLI runners, or `dist/*` exposure.
 * - No dynamic import, `eval`, or manifest-driven code loading.
 * - Operator/host explicitly supplies authorized bindings and implementations.
 * - Never assigns normative Outcome (`Pass`/`Fail`), Gate, or Decision.
 */

import {
  computeEvaluationProfileIdentityDigest,
  evaluationProfileIdentitiesEqual,
  verifyRecordedEvaluationProfileSelection,
} from "../evaluation-profile/index.js";
import type {
  EvaluationProfileImplementation,
  EvaluationProfileRefusal,
  EvaluationProfileSelectionRecord,
  EvaluationProfileSnapshot,
} from "../evaluation-profile/index.js";
import { canonicalDigest, isSha256Digest } from "../verification-method/canonical.js";

export const FACTORY_HOST_API_SCHEMA = "sqf.factory-host/1" as const;
export const FACTORY_HOST_CONTRACT_VERSION = "1.0.0" as const;

export {
  canonicalDigest,
  canonicalJson,
  compareAscii,
  isSha256Digest,
} from "../verification-method/canonical.js";

export {
  buildExpectedWorkPlan,
  canonicalMethodRef,
  computeExpectedWorkPlanDigest,
  computeMethodRevisionDigest,
  computeRuleDefinitionDigest,
  computeToolConstraintDigest,
  createWorkAssignment,
  selectMethodAndProvider,
  validateAssignmentContinuity,
  verifyAndReconcileResponses,
  verifyExpectedWorkPlanIntegrity,
  verifyObservedTool,
} from "../verification-method/index.js";

export type {
  AssignmentResult,
  ConflictGroup,
  ConflictVariant,
  DeclaredTool,
  ExpectedWorkPlan,
  ExpectedWorkPlanInput,
  FactContract,
  MethodRevision,
  MethodSelectionRequest,
  MethodSelectionResult,
  NeutralAuthorizationContext,
  NeutralEvaluationHandoff,
  NeutralSubjectRef,
  ObservedTargetFact,
  ObservedTool,
  ObservedWorkResponse,
  ProviderBinding,
  ProviderIdentity,
  ProviderImplementation,
  ReconcileResponsesResult,
  ReconciliationSummary,
  ResponseOrigin,
  ResponseRejectionReason,
  RuleDefinition,
  SelectedMethodExecution,
  SelectionRefusalReason,
  ToolConstraint,
  VerifiedResponseRecord,
  WorkAssignment,
  WorkAssignmentInput,
} from "../verification-method/index.js";

export {
  computeEvaluationProfileAuthorizationDigest,
  computeEvaluationProfileIdentityDigest,
  computeEvaluationProfileSelectionDigest,
  computeEvaluationProfileTripleDigest,
  createEvaluationProfileRegistry,
  EVALUATION_PROFILE_REGISTRY_SCHEMA,
  EVALUATION_PROFILE_SELECTION_SCHEMA,
  EVALUATION_PROFILE_SNAPSHOT_SCHEMA,
  evaluationProfileIdentitiesEqual,
  evaluationProfileIdentityKey,
  evaluationProfileTriplesEqual,
  evaluationProfileTripleKey,
  resolveAndInvokeEvaluationProfile,
  resolveEvaluationProfile,
  validateEvaluationProfileIdentity,
  validateEvaluationProfileTriple,
  verifyEvaluationProfileSelectionIntegrity,
  verifyRecordedEvaluationProfileSelection,
} from "../evaluation-profile/index.js";

export type {
  EvaluationProfileAuthorization,
  EvaluationProfileIdentity,
  EvaluationProfileImplementation,
  EvaluationProfileRefusal,
  EvaluationProfileRefusalReason,
  EvaluationProfileRegistry,
  EvaluationProfileRegistryInput,
  EvaluationProfileSelectionRecord,
  EvaluationProfileSnapshot,
  EvaluationProfileTriple,
  InvokeEvaluationProfileResult,
  ResolveEvaluationProfileRequest,
  ResolveEvaluationProfileResult,
  ResolvedEvaluationProfile,
  VersionedIdentityRef,
} from "../evaluation-profile/index.js";

export {
  COMPLETENESS_ATTESTATION_SCHEMA,
  computeCompletenessAttestationDigest,
  computeCoreCriterionDigest,
  computeCoreReportDigest,
  CORE_CRITERION_SCHEMA,
  CORE_CRITERION_VERSION,
  CORE_EVALUATION_REPORT_SCHEMA,
  CORE_EVALUATION_REPORT_VERSION,
  createCompletenessAttestation,
  evaluateCoreCriterion,
  findForbiddenAuthorityFields,
  OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED,
  replayCoreEvaluationReport,
  verifyCompletenessAttestation,
} from "../core-evaluation/index.js";

export type {
  ApplicabilityStatus,
  CompletenessAttestation,
  CoreApplicabilityInput,
  CoreAuthorizationInput,
  CoreCompletenessProofRef,
  CoreContradictionEntry,
  CoreCriterionParameters,
  CoreCriterionSpec,
  CoreEvaluationBindings,
  CoreEvaluationOutcome,
  CoreEvaluationReport,
  CoreEvaluationState,
  CoreEvidenceRef,
  EvaluateCoreCriterionInput,
  ReplayCoreEvaluationRequest,
  ReplayCoreEvaluationResult,
} from "../core-evaluation/index.js";

export interface ReplayRecordedEvaluationProfileRequest<TInput = unknown> {
  readonly selection: unknown;
  readonly expectedPlanDigest: string;
  readonly snapshot: EvaluationProfileSnapshot;
  readonly implementations: readonly EvaluationProfileImplementation<TInput, unknown>[];
  readonly input: TInput;
  /** Independently anchored canonical SHA-256 digest of the exact verified input prior to evaluation. */
  readonly expectedInputDigest: string;
  readonly expectedOutputDigest: string;
}

export type ReplayRecordedEvaluationProfileResult<TOutput = unknown> =
  | {
      readonly ok: true;
      readonly selection: EvaluationProfileSelectionRecord;
      readonly output: TOutput;
      readonly inputDigest: string;
      readonly outputDigest: string;
      readonly profileDigest: string;
      readonly invocationCount: 1;
      readonly normativeOutcome: null;
      readonly coreDecisionRequired: true;
    }
  | (Omit<EvaluationProfileRefusal, "reason" | "invocationCount"> & {
      readonly reason:
        | EvaluationProfileRefusal["reason"]
        | "replay_input_digest_mismatch";
      readonly invocationCount: 0;
    })
  | {
      readonly ok: false;
      readonly reason: "replay_output_digest_mismatch";
      readonly detail: string;
      readonly invocationCount: 1;
      readonly normativeOutcome: null;
      readonly coreDecisionRequired: true;
    };

/**
 * Pure offline replay of a recorded evaluation profile selection against an
 * immutable snapshot, explicitly supplied host implementations, an
 * independently anchored input digest, and an expected canonical output digest.
 *
 * Input is cloned via `structuredClone` and digest-verified BEFORE invoking
 * the implementation. Guarantees `invocationCount: 0` on any pre-invocation
 * verification failure (including `replay_input_digest_mismatch`).
 */
export function replayRecordedEvaluationProfile<TInput, TOutput>(
  request: ReplayRecordedEvaluationProfileRequest<TInput>,
): ReplayRecordedEvaluationProfileResult<TOutput> {
  const verified = verifyRecordedEvaluationProfileSelection(
    request.selection,
    request.expectedPlanDigest,
    request.snapshot,
  );
  if (!verified.ok) {
    return verified;
  }
  const sel = verified.selection;
  const matches = request.implementations.filter((impl) =>
    evaluationProfileIdentitiesEqual(impl.profile, sel.profile),
  );
  if (matches.length === 0) {
    return {
      ok: false,
      reason: "missing_implementation",
      detail: `no host implementation supplied for recorded profile ${sel.profile.profileId}@${sel.profile.revision}`,
      invocationCount: 0,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }
  if (matches.length > 1) {
    return {
      ok: false,
      reason: "conflicting_implementation",
      detail: `multiple host implementations supplied for recorded profile ${sel.profile.profileId}@${sel.profile.revision}`,
      invocationCount: 0,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }
  const impl = matches[0]!;
  if (impl.implementationDigest !== sel.implementationDigest) {
    return {
      ok: false,
      reason: "implementation_digest_mismatch",
      detail: `supplied implementationDigest ${impl.implementationDigest} !== recorded ${sel.implementationDigest}`,
      invocationCount: 0,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }
  const isolatedInput = structuredClone(request.input);
  const inputDigest = canonicalDigest(isolatedInput);
  if (!isSha256Digest(request.expectedInputDigest) || inputDigest !== request.expectedInputDigest) {
    return {
      ok: false,
      reason: "replay_input_digest_mismatch",
      detail: `replayed inputDigest ${inputDigest} !== expected ${String(request.expectedInputDigest)}`,
      invocationCount: 0,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }
  const output = impl.evaluate(isolatedInput) as TOutput;
  const outputDigest = canonicalDigest(output);
  if (outputDigest !== request.expectedOutputDigest) {
    return {
      ok: false,
      reason: "replay_output_digest_mismatch",
      detail: `replayed outputDigest ${outputDigest} !== expected ${request.expectedOutputDigest}`,
      invocationCount: 1,
      normativeOutcome: null,
      coreDecisionRequired: true,
    };
  }
  return {
    ok: true,
    selection: sel,
    output,
    inputDigest,
    outputDigest,
    profileDigest: computeEvaluationProfileIdentityDigest(sel.profile),
    invocationCount: 1,
    normativeOutcome: null,
    coreDecisionRequired: true,
  };
}
