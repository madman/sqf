/**
 * Technology-neutral contract types for B-EXT-07.5.5.7:
 * Authorized Evaluation Profile Registry.
 *
 * Selects an evaluation algorithm by an exact triple of versioned references:
 *   (domain, criterion, evidence)
 * from an independently authorized registry built by the trusted factory side.
 *
 * Boundary rules:
 * - Zero knowledge of Go, build.success, ruleId literals, local paths, or providers.
 * - Distinct from ProviderProfile (execution constraints), suggest markers, and risk profiles.
 * - Never assigns normative Outcome (Pass/Fail/Gate/Decision).
 * - Never falls back to a default algorithm on unknown/ambiguous/revoked triples.
 */

export const EVALUATION_PROFILE_SELECTION_SCHEMA = "sqf.evaluation-profile-selection/1" as const;
export const EVALUATION_PROFILE_SNAPSHOT_SCHEMA = "sqf.evaluation-profile-snapshot/1" as const;
export const EVALUATION_PROFILE_REGISTRY_SCHEMA = "sqf.evaluation-profile-registry/1" as const;

export interface VersionedIdentityRef {
  readonly id: string;
  readonly revision: string;
}

export interface EvaluationProfileTriple {
  readonly domain: VersionedIdentityRef;
  readonly criterion: VersionedIdentityRef;
  readonly evidence: VersionedIdentityRef;
}

export interface EvaluationProfileIdentity {
  readonly profileId: string;
  readonly revision: string;
}

export interface EvaluationProfileImplementation<TInput = unknown, TOutput = unknown> {
  readonly profile: EvaluationProfileIdentity;
  readonly implementationDigest: string;
  readonly evaluate: (input: TInput) => TOutput;
}

export interface EvaluationProfileAuthorization {
  readonly authorizationId: string;
  readonly triple: EvaluationProfileTriple;
  readonly profile: EvaluationProfileIdentity;
  readonly expectedImplementationDigest: string;
  readonly authorizedBy: string;
  readonly authorizedAt: string;
  readonly revoked: boolean;
}

export interface EvaluationProfileRegistryInput {
  readonly registryId: string;
  readonly registryRevision: string;
  readonly authorizations: readonly EvaluationProfileAuthorization[];
  readonly implementations: readonly EvaluationProfileImplementation<any, any>[];
}

export interface EvaluationProfileSnapshot {
  readonly schema: typeof EVALUATION_PROFILE_SNAPSHOT_SCHEMA;
  readonly registryId: string;
  readonly registryRevision: string;
  readonly registrySnapshotDigest: string;
  readonly authorizations: readonly {
    readonly authorizationId: string;
    readonly triple: EvaluationProfileTriple;
    readonly tripleDigest: string;
    readonly profile: EvaluationProfileIdentity;
    readonly profileDigest: string;
    readonly expectedImplementationDigest: string;
    readonly authorizedBy: string;
    readonly authorizedAt: string;
    readonly revoked: boolean;
    readonly authorizationDigest: string;
  }[];
  readonly implementations: readonly {
    readonly profile: EvaluationProfileIdentity;
    readonly profileDigest: string;
    readonly implementationDigest: string;
  }[];
}

export type EvaluationProfileRefusalReason =
  | "invalid_triple"
  | "incomplete_triple"
  | "invalid_profile_identity"
  | "invalid_implementation_digest"
  | "invalid_registry"
  | "duplicate_authorization"
  | "conflicting_authorization"
  | "duplicate_implementation"
  | "conflicting_implementation"
  | "missing_authorization"
  | "authorization_revoked"
  | "missing_implementation"
  | "implementation_digest_mismatch"
  | "profile_identity_mismatch"
  | "registry_snapshot_mismatch"
  | "plan_digest_mismatch"
  | "self_authorization_forbidden"
  | "selection_integrity_mismatch"
  | "selection_plan_mismatch";

export interface EvaluationProfileRefusal {
  readonly ok: false;
  readonly reason: EvaluationProfileRefusalReason;
  readonly detail: string;
  readonly invocationCount: 0;
  readonly normativeOutcome: null;
  readonly coreDecisionRequired: true;
}

export interface EvaluationProfileSelectionRecord {
  readonly schema: typeof EVALUATION_PROFILE_SELECTION_SCHEMA;
  readonly triple: EvaluationProfileTriple;
  readonly tripleDigest: string;
  readonly profile: EvaluationProfileIdentity;
  readonly profileDigest: string;
  readonly implementationDigest: string;
  readonly registryId: string;
  readonly registryRevision: string;
  readonly registrySnapshotDigest: string;
  readonly authorizationId: string;
  readonly authorizationDigest: string;
  readonly planDigest: string;
  readonly selectionReason: string;
  readonly normativeOutcome: null;
  readonly coreDecisionRequired: true;
  readonly selectionDigest: string;
}

export interface EvaluationProfileRegistry {
  readonly schema: typeof EVALUATION_PROFILE_REGISTRY_SCHEMA;
  readonly registryId: string;
  readonly registryRevision: string;
  readonly registrySnapshotDigest: string;
  readonly snapshot: EvaluationProfileSnapshot;
  /** Internal lookup records built strictly from verified factory inputs. */
  readonly authorizationCount: number;
  readonly implementationCount: number;
  /** Diagnostic integrity issues detected during registry construction (never silently dropped). */
  readonly integrityIssues: readonly {
    readonly reason: EvaluationProfileRefusalReason;
    readonly detail: string;
    readonly tripleKey?: string;
    readonly profileKey?: string;
  }[];
  /** Internal maps used by resolver; exposed as readonly for verification only. */
  readonly authorizationsByTripleKey: ReadonlyMap<
    string,
    readonly EvaluationProfileSnapshot["authorizations"][number][]
  >;
  readonly implementationsByProfileKey: ReadonlyMap<
    string,
    readonly EvaluationProfileImplementation<any, any>[]
  >;
}

export interface ResolveEvaluationProfileRequest {
  readonly triple: EvaluationProfileTriple;
  readonly planDigest: string;
  readonly selectionReason?: string;
  readonly expectedProfile?: EvaluationProfileIdentity;
  readonly expectedImplementationDigest?: string;
  readonly expectedRegistrySnapshotDigest?: string;
  /**
   * Untrusted inputs MUST never self-authorize a profile.
   * If a caller surfaces a self-declared authorization claim here, the resolver refuses explicitly.
   */
  readonly selfAuthorizationAttempt?: boolean;
}

export interface ResolvedEvaluationProfile<TInput = unknown, TOutput = unknown> {
  readonly ok: true;
  readonly selection: EvaluationProfileSelectionRecord;
  readonly implementation: EvaluationProfileImplementation<TInput, TOutput>;
  readonly normativeOutcome: null;
  readonly coreDecisionRequired: true;
}

export type ResolveEvaluationProfileResult<TInput = unknown, TOutput = unknown> =
  | ResolvedEvaluationProfile<TInput, TOutput>
  | EvaluationProfileRefusal;

export type InvokeEvaluationProfileResult<TOutput = unknown> =
  | {
      readonly ok: true;
      readonly selection: EvaluationProfileSelectionRecord;
      readonly output: TOutput;
      readonly invocationCount: 1;
      readonly normativeOutcome: null;
      readonly coreDecisionRequired: true;
    }
  | EvaluationProfileRefusal;
