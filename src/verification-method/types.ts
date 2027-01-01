/**
 * Technology-neutral contract types for D6 (method revision, provider binding,
 * tool constraints/observations) and the minimal D7–D8 bridge (expected plan,
 * assignment, response verification, target reconciliation).
 *
 * Boundary rules:
 * - Zero knowledge of any specific language, build tool, ruleId, or provider.
 * - Never assigns normative Outcome (Pass/Fail), Gate, or Decision.
 */

export interface FactContract {
  readonly inputType: string;
  readonly inputVersion: string;
  readonly factType: string;
  readonly factVersion: string;
  readonly unit: string;
}

export interface MethodRevision {
  readonly libraryPath: string;
  readonly localId: string;
  readonly revision: string;
  readonly contract: FactContract;
  readonly supportedConditions: readonly string[];
  readonly limitations: readonly string[];
  readonly platforms: readonly string[];
  readonly requiredCapabilities: readonly string[];
}

export interface ProviderIdentity {
  readonly providerId: string;
  readonly revision: string;
}

export interface ProviderImplementation {
  readonly identity: ProviderIdentity;
  readonly artifactDigest: string;
  readonly declaredMethods: readonly string[];
  readonly declaredContracts: readonly FactContract[];
  readonly declaredPlatforms: readonly string[];
  readonly declaredCapabilities: readonly string[];
  readonly declaredRights: readonly string[];
  readonly declaredTool?: DeclaredTool;
}

/**
 * Independently authorized binding between a method revision and a provider
 * implementation. Self-declared provider capabilities are never sufficient
 * without a matching authorized binding.
 */
export interface ProviderBinding {
  readonly bindingRef: string;
  readonly methodCanonicalRef: string;
  readonly provider: ProviderIdentity;
  readonly expectedArtifactDigest: string;
  readonly allowedPlatforms: readonly string[];
  readonly allowedCapabilities: readonly string[];
  readonly allowedRights: readonly string[];
  readonly authorizedBy: string;
  readonly lockDigest: string;
  readonly policyDigest: string;
  readonly authorizationRef: string;
  readonly revoked: boolean;
}

export type DeclaredTool =
  | { readonly kind: "none" }
  | {
      readonly kind: "tool";
      readonly name: string;
      readonly version: string;
      readonly digest?: string;
    };

export type ToolConstraint =
  | { readonly kind: "none" }
  | {
      readonly kind: "required";
      readonly name: string;
      readonly version: string;
      readonly digest?: string;
    };

export type ObservedTool =
  | { readonly kind: "none" }
  | {
      readonly kind: "observed";
      readonly name: string;
      readonly version: string;
      readonly digest?: string;
    }
  | {
      readonly kind: "unknown";
      readonly reason: string;
    };

export interface RuleDefinition {
  readonly ruleId: string;
  readonly revision: string;
  readonly semantics: string;
  readonly criterion: string;
  readonly factContract: FactContract;
}

export interface NeutralSubjectRef {
  readonly productId: string;
  readonly subjectDigest: string;
  readonly manifestDigest: string;
  readonly stable: boolean;
  readonly omissionsCount: number;
}

export interface NeutralAuthorizationContext {
  readonly lockDigest: string;
  readonly policyDigest: string;
  readonly authorizationRef: string;
  readonly revoked?: boolean;
}

export interface MethodSelectionRequest {
  readonly libraryPath?: string;
  readonly localId: string;
  readonly revision: string;
  readonly requiredContract: FactContract;
  readonly platform: string;
  readonly requiredCapabilities: readonly string[];
  readonly requiredRights: readonly string[];
  readonly toolConstraint: ToolConstraint;
  readonly providerId?: string;
  readonly authorization: NeutralAuthorizationContext;
}

export type SelectionRefusalReason =
  | "missing_method"
  | "ambiguous_method"
  | "incompatible_input_type"
  | "incompatible_input_version"
  | "incompatible_fact_type"
  | "incompatible_fact_version"
  | "incompatible_unit"
  | "platform_unsupported"
  | "missing_provider_binding"
  | "ambiguous_provider_binding"
  | "missing_provider_implementation"
  | "provider_artifact_mismatch"
  | "provider_method_undeclared"
  | "capability_not_declared"
  | "capability_not_authorized"
  | "rights_not_authorized"
  | "rights_excessive"
  | "lock_mismatch"
  | "policy_mismatch"
  | "authorization_mismatch"
  | "authorization_revoked"
  | "tool_unavailable"
  | "tool_unexpected"
  | "tool_version_mismatch"
  | "tool_digest_mismatch";

export interface SelectedMethodExecution {
  readonly method: MethodRevision;
  readonly methodCanonicalRef: string;
  readonly methodDigest: string;
  readonly provider: ProviderImplementation;
  readonly binding: ProviderBinding;
  readonly toolConstraint: ToolConstraint;
  readonly toolConstraintDigest: string;
}

export type MethodSelectionResult =
  | ({ readonly ok: true } & SelectedMethodExecution)
  | {
      readonly ok: false;
      readonly reason: SelectionRefusalReason;
      readonly detail: string;
      readonly startCount: 0;
    };

export interface ExpectedWorkPlanInput {
  readonly productId: string;
  readonly subject: NeutralSubjectRef;
  readonly requirementId: string;
  readonly rule: RuleDefinition;
  readonly policyDigest: string;
  readonly scope: string;
  readonly expectedTargets: readonly string[];
  readonly expectedOutputs: readonly string[];
  readonly context: Readonly<Record<string, unknown>>;
  readonly selection: SelectedMethodExecution;
  readonly authorization: NeutralAuthorizationContext;
}

export interface ExpectedWorkPlan {
  readonly productId: string;
  readonly subject: NeutralSubjectRef;
  readonly requirementId: string;
  readonly rule: RuleDefinition;
  readonly definitionDigest: string;
  readonly policyDigest: string;
  readonly scope: string;
  readonly expectedTargets: readonly string[];
  readonly expectedOutputs: readonly string[];
  readonly contextDigest: string;
  readonly methodCanonicalRef: string;
  readonly methodDigest: string;
  readonly provider: ProviderIdentity;
  readonly bindingRef: string;
  readonly providerArtifactDigest: string;
  readonly toolConstraint: ToolConstraint;
  readonly toolConstraintDigest: string;
  readonly lockDigest: string;
  readonly authorizationRef: string;
  readonly planDigest: string;
}

export interface WorkAssignmentInput {
  readonly assignmentId: string;
  readonly runId: string;
  readonly attempt: number;
  readonly previousAttempt?: number | null;
  readonly freshRunRequired: boolean;
  readonly issuedAtMs: number;
  readonly stopReason?: string | null;
  readonly authorizationRevoked?: boolean;
}

export interface WorkAssignment {
  readonly assignmentId: string;
  readonly runId: string;
  readonly attempt: number;
  readonly previousAttempt: number | null;
  readonly planDigest: string;
  readonly methodCanonicalRef: string;
  readonly methodDigest: string;
  readonly provider: ProviderIdentity;
  readonly subjectDigest: string;
  readonly lockDigest: string;
  readonly authorizationRef: string;
  readonly freshRunRequired: boolean;
  readonly issuedAtMs: number;
}

export type AssignmentResult =
  | { readonly ok: true; readonly assignment: WorkAssignment }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail: string;
      readonly run: null;
      readonly startCount: 0;
    };

export type ResponseOrigin = "direct" | "imported" | "synthetic" | "unknown";

export interface ObservedTargetFact {
  readonly target: string;
  readonly status: "observed" | "missing" | "error";
  readonly detail?: string;
}

export interface ObservedWorkResponse {
  readonly responseId: string;
  readonly messageId: string;
  readonly origin: ResponseOrigin;
  readonly assignmentId: string | null;
  readonly runId: string | null;
  readonly attempt: number | null;
  readonly planDigest: string | null;
  readonly methodCanonicalRef: string;
  readonly methodDigest: string;
  readonly provider: ProviderIdentity | null;
  readonly subjectDigest: string;
  readonly lockDigest: string | null;
  readonly authorizationRef: string | null;
  readonly observedTool: ObservedTool;
  readonly started: boolean;
  readonly exitCode: number | null;
  readonly completed: boolean;
  readonly targets: readonly ObservedTargetFact[];
  readonly rawDigest: string;
  readonly sourceRef: string;
  readonly adapterVersion: string;
  readonly knownLosses: readonly string[];
  /** Explicit contradictions detected by an adapter before reconciliation (rejects both direct and imported). */
  readonly bindingContradictions?: readonly string[];
  /** Explicit integrity failures detected by an adapter (payload digest, material base64/size/digest/ref). */
  readonly integrityErrors?: readonly string[];
  /** Untrusted claim from provider; NEVER creates a normative Outcome. */
  readonly providerClaimedPass?: boolean;
}

export type ResponseRejectionReason =
  | "stale_response_assignment_mismatch"
  | "stale_response_run_mismatch"
  | "stale_response_plan_mismatch"
  | "stale_response_method_mismatch"
  | "provider_mismatch"
  | "subject_mismatch"
  | "lock_mismatch"
  | "authorization_mismatch"
  | "import_cannot_satisfy_fresh_run"
  | "synthetic_cannot_satisfy_fresh_run"
  | "unknown_origin"
  | "binding_contradiction"
  | "integrity_mismatch"
  | "tool_mismatch_post_launch"
  | "missing_raw_digest"
  | "missing_source_ref"
  | "missing_adapter_version"
  | "attempt_mismatch";

export interface VerifiedResponseRecord {
  readonly responseId: string;
  readonly messageId: string;
  readonly payloadDigest: string;
  readonly origin: ResponseOrigin;
  readonly freshness: "live" | "historical" | "synthetic" | "unknown";
  readonly attempt: number | null;
  readonly accepted: boolean;
  readonly rejections: readonly ResponseRejectionReason[];
  readonly toolCheck: {
    readonly ok: boolean;
    readonly reason: string | null;
  };
  readonly providerClaimedPassIgnored: boolean;
  readonly knownLosses: readonly string[];
  readonly adapterVersion: string;
  readonly rawDigest: string;
  readonly sourceRef: string;
}

export interface ConflictVariant {
  readonly payloadDigest: string;
  readonly responseId: string;
  readonly origin: ResponseOrigin;
  readonly targets: readonly ObservedTargetFact[];
}

export interface ConflictGroup {
  readonly messageId: string;
  readonly variants: readonly ConflictVariant[];
}

export interface ReconciliationSummary {
  readonly expectedTargets: readonly string[];
  readonly observedTargets: readonly string[];
  readonly missingTargets: readonly string[];
  readonly unexpectedTargets: readonly string[];
  readonly duplicateMessageIds: readonly string[];
  readonly conflictGroups: readonly ConflictGroup[];
  readonly hasConflict: boolean;
  readonly acceptedResponseCount: number;
  readonly rejectedResponseCount: number;
}

/**
 * Handoff object passed to Core evaluation.
 * Deliberately carries NO normative Outcome (Pass/Fail), Gate, or Decision.
 */
export interface NeutralEvaluationHandoff {
  readonly definitionDigest: string;
  readonly planDigest: string;
  readonly assignmentId: string;
  readonly runId: string;
  readonly attempt: number;
  readonly previousAttempt: number | null;
  readonly methodCanonicalRef: string;
  readonly methodDigest: string;
  readonly provider: ProviderIdentity;
  readonly responses: readonly VerifiedResponseRecord[];
  readonly reconciliation: ReconciliationSummary;
  readonly limitations: readonly string[];
  readonly normativeOutcome: null;
  readonly coreDecisionRequired: true;
}

export type ReconcileResponsesResult =
  | ({ readonly ok: true } & NeutralEvaluationHandoff)
  | {
      readonly ok: false;
      readonly reason: "plan_integrity_mismatch" | "assignment_plan_mismatch";
      readonly detail: string;
      readonly acceptedResponseCount: 0;
      readonly normativeOutcome: null;
      readonly coreDecisionRequired: true;
    };
