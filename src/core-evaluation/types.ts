/**
 * Technology-neutral Core normative evaluation contract for B-EXT-07.5.7.
 *
 * Boundary rules:
 * - Evaluates a declarative criterion strictly from trusted rule parameters,
 *   verified plan/assignment/responses, optional explicit completeness proofs,
 *   and verified profile selection metadata.
 * - Never copies outcome, gate, decision, or target lists from a profile output.
 * - Never emits Gate, Decision, Waiver, acceptedRisk, or Policy mutation.
 * - Zero knowledge of Go, build.success, ruleId literals, local paths, or I/O.
 */

import type {
  EvaluationProfileIdentity,
  EvaluationProfileImplementation,
  EvaluationProfileSelectionRecord,
  EvaluationProfileSnapshot,
} from "../evaluation-profile/index.js";
import type {
  ConflictGroup,
  ExpectedWorkPlan,
  ObservedWorkResponse,
  ProviderIdentity,
  RuleDefinition,
  WorkAssignment,
} from "../verification-method/index.js";

export const CORE_CRITERION_SCHEMA = "sqf.core-criterion/1" as const;
export const CORE_CRITERION_VERSION = "1.0.0" as const;
export const CORE_EVALUATION_REPORT_SCHEMA = "sqf.core-evaluation-report/1" as const;
export const CORE_EVALUATION_REPORT_VERSION = "1.0.0" as const;
export const COMPLETENESS_ATTESTATION_SCHEMA = "sqf.completeness-attestation/1" as const;

export const OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED = "all-expected-targets-observed" as const;

export type CoreEvaluationState = "Completed" | "Not Evaluated";
export type CoreEvaluationOutcome = "Pass" | "Fail" | "Inconclusive" | null;

export interface CoreCriterionParameters {
  readonly expectedTargets: readonly string[];
}

export interface CoreCriterionSpec {
  readonly schema: string;
  readonly operator: string;
  readonly version: string;
  readonly parameters?: CoreCriterionParameters | undefined;
}

export type ApplicabilityStatus = "Applicable" | "Not Applicable" | "Unknown";

export interface CoreApplicabilityInput {
  readonly status: ApplicabilityStatus;
  readonly reason?: string | undefined;
}

export interface CoreAuthorizationInput {
  readonly authorized: boolean;
  readonly revoked?: boolean | undefined;
  readonly reason?: string | undefined;
}

/**
 * Explicit proof that a complete survey over the exact plan scope observed
 * specific required targets as absent (enabling Fail in N02 without confusing
 * absence of response / timeout with proven violation).
 */
export interface CompletenessAttestation {
  readonly schema: typeof COMPLETENESS_ATTESTATION_SCHEMA;
  readonly attestationId: string;
  readonly planDigest: string;
  readonly assignmentId: string;
  readonly runId: string;
  readonly attempt: number;
  readonly subjectDigest: string;
  readonly scope: string;
  readonly coveredTargets: readonly string[];
  readonly absentTargets: readonly string[];
  readonly evidenceResponseId: string;
  readonly evidenceMessageId: string;
  readonly evidencePayloadDigest: string;
  readonly evidenceRawDigest: string;
  readonly sourceRef: string;
  readonly attestedBy: string;
  readonly attestedAt: string;
  readonly complete: boolean;
  readonly attestationDigest: string;
}

export interface CoreEvidenceRef {
  readonly target: string;
  readonly status: "observed" | "missing" | "error";
  readonly responseId: string;
  readonly messageId: string;
  readonly payloadDigest: string;
  readonly rawDigest: string;
  readonly sourceRef: string;
  readonly origin: ObservedWorkResponse["origin"];
}

export interface CoreContradictionEntry {
  readonly kind: "message_payload_conflict" | "cross_source_target_conflict";
  readonly target: string | null;
  readonly messageId: string | null;
  readonly variants: readonly {
    readonly responseId: string;
    readonly messageId: string;
    readonly payloadDigest: string;
    readonly rawDigest: string;
    readonly sourceRef: string;
    readonly status: "observed" | "missing" | "error" | "mixed";
  }[];
}

export interface CoreCompletenessProofRef {
  readonly attestationId: string;
  readonly attestationDigest: string;
  readonly scope: string;
  readonly coveredTargets: readonly string[];
  readonly absentTargets: readonly string[];
  readonly evidenceResponseId: string;
  readonly evidencePayloadDigest: string;
  readonly evidenceRawDigest: string;
  readonly sourceRef: string;
  readonly attestedBy: string;
}

export interface CoreEvaluationBindings {
  readonly ruleId: string;
  readonly ruleRevision: string;
  readonly definitionDigest: string;
  readonly criterionSchema: string;
  readonly criterionOperator: string;
  readonly criterionVersion: string;
  readonly criterionDigest: string;
  readonly planDigest: string;
  readonly assignmentId: string;
  readonly runId: string;
  readonly attempt: number;
  readonly subjectDigest: string;
  readonly scope: string;
  readonly methodCanonicalRef: string;
  readonly methodDigest: string;
  readonly provider: ProviderIdentity;
  readonly lockDigest: string;
  readonly authorizationRef: string;
  readonly profile: EvaluationProfileIdentity | null;
  readonly profileDigest: string | null;
  readonly profileImplementationDigest: string | null;
  readonly profileRegistryId: string | null;
  readonly profileRegistryRevision: string | null;
  readonly profileRegistrySnapshotDigest: string | null;
  readonly profileSelectionDigest: string | null;
}

export interface CoreEvaluationReport {
  readonly schema: typeof CORE_EVALUATION_REPORT_SCHEMA;
  readonly version: typeof CORE_EVALUATION_REPORT_VERSION;
  readonly evaluationState: CoreEvaluationState;
  readonly outcome: CoreEvaluationOutcome;
  readonly reasons: readonly string[];
  readonly warnings: readonly string[];
  readonly bindings: CoreEvaluationBindings;
  readonly expectedTargets: readonly string[];
  readonly observedTargets: readonly string[];
  readonly absentTargets: readonly string[];
  readonly unobservedTargets: readonly string[];
  readonly unexpectedTargets: readonly string[];
  readonly duplicateMessageIds: readonly string[];
  readonly conflictGroups: readonly ConflictGroup[];
  readonly contradictions: readonly CoreContradictionEntry[];
  readonly evidenceRefs: readonly CoreEvidenceRef[];
  readonly completenessProofs: readonly CoreCompletenessProofRef[];
  readonly acceptedResponseCount: number;
  readonly rejectedResponseCount: number;
  readonly ignoredHints: readonly string[];
  readonly ignoredClaimsCount: number;
  readonly reportDigest: string;
}

export interface EvaluateCoreCriterionInput {
  readonly rule: RuleDefinition;
  readonly criterion: CoreCriterionSpec;
  readonly applicability: CoreApplicabilityInput;
  readonly authorization: CoreAuthorizationInput;
  readonly plan: ExpectedWorkPlan;
  readonly assignment: WorkAssignment;
  readonly responses: readonly ObservedWorkResponse[];
  readonly completenessAttestations?: readonly CompletenessAttestation[] | undefined;
  /**
   * Host-configured allowlist of authorized completeness attester identities.
   * A completeness attestation digest proves integrity only, never authority.
   * Without an explicit match here (or in `trustedAttestationDigests`), absence
   * attestations are NOT accepted to produce Fail.
   */
  readonly trustedCompletenessAttesters?: readonly string[] | undefined;
  /** Optional host-configured allowlist of exact trusted attestation digests. */
  readonly trustedAttestationDigests?: readonly string[] | undefined;
  readonly profileSelection?: EvaluationProfileSelectionRecord | undefined;
  readonly profileSnapshot?: EvaluationProfileSnapshot | undefined;
  readonly profileOutput?: unknown;
  /** Optional untrusted envelope checked for forbidden normative/authority fields. */
  readonly untrustedEnvelope?: unknown;
}

export interface ReplayCoreEvaluationRequest {
  readonly criterion: CoreCriterionSpec;
  readonly rule: RuleDefinition;
  readonly applicability: CoreApplicabilityInput;
  readonly authorization: CoreAuthorizationInput;
  /**
   * Required trusted-host permission authorizing replay execution for this call.
   * Only an own primitive boolean `true` permits execution.
   *
   * - Own `false`, omitted field, or prototype-inherited `true` -> `replay_not_authorized` (`invocationCount: 0`).
   * - Own non-boolean value (`undefined`, `null`, strings, numbers, objects, arrays, `new Boolean(true)`) -> `invalid_replay_authorization` (`invocationCount: 0`).
   *
   * Breaking change for callers omitting `replayAuthorized`. Separate from
   * historical evaluation `authorization`; neither substitutes for the other.
   * Never persisted into reports, snapshots, plans, or their digests.
   */
  readonly replayAuthorized: boolean;
  readonly plan: ExpectedWorkPlan;
  readonly assignment: WorkAssignment;
  readonly responses: readonly ObservedWorkResponse[];
  readonly completenessAttestations?: readonly CompletenessAttestation[] | undefined;
  readonly trustedCompletenessAttesters?: readonly string[] | undefined;
  readonly trustedAttestationDigests?: readonly string[] | undefined;
  readonly profileSelection: unknown;
  readonly profileSnapshot: EvaluationProfileSnapshot;
  readonly implementations: readonly EvaluationProfileImplementation<any, any>[];
  readonly profileInput: unknown;
  readonly expectedProfileInputDigest: string;
  readonly expectedProfileOutputDigest: string;
  readonly expectedPlanDigest: string;
  readonly expectedCriterionDigest?: string | undefined;
  readonly expectedAuthorizationDigest?: string | undefined;
  readonly expectedApplicabilityDigest?: string | undefined;
  readonly expectedCompletenessAttestationsDigest?: string | undefined;
  readonly expectedReportDigest: string;
}

export type ReplayCoreEvaluationResult =
  | {
      readonly ok: true;
      readonly report: CoreEvaluationReport;
      readonly reportDigest: string;
      readonly profileOutput: unknown;
      readonly profileInputDigest: string;
      readonly profileOutputDigest: string;
      readonly invocationCount: 1;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail: string;
      readonly invocationCount: 0 | 1;
      readonly report: CoreEvaluationReport | null;
    };
