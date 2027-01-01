/**
 * First concrete adapter for B-EXT-07.5.5.7: binds the existing `build.success`
 * scoring logic (`scoreBuildEvidenceItems`) into the technology-neutral
 * Authorized Evaluation Profile Registry.
 *
 * Boundary rules:
 * - Lives strictly in `src/build-success/`; the neutral `src/evaluation-profile/`
 *   layer never imports this module or any Go/ruleId literal.
 * - Never derives the triple from language name, filename, ruleId, local path,
 *   or provider response.
 * - Core retains normative authority to publish Pass/Fail/Inconclusive/Not Evaluated.
 * - Does not alter completeness, independent inspection, conflict, applicability,
 *   or evaluation-state semantics of `scoreBuildEvidenceItems`.
 */

import {
  createEvaluationProfileRegistry,
  evaluationProfileIdentitiesEqual,
  evaluationProfileTriplesEqual,
  type EvaluationProfileAuthorization,
  type EvaluationProfileIdentity,
  type EvaluationProfileImplementation,
  type EvaluationProfileRegistry,
  type EvaluationProfileTriple,
} from "../evaluation-profile/index.js";
import { canonicalDigest } from "../verification-method/canonical.js";
import {
  scoreBuildEvidenceItems,
  type ScoreBuildEvidenceInput,
} from "./evaluate.js";
import { BuildContractError, canonicalBuildDigest } from "./json.js";
import type { BuildEvaluationOutput } from "./types.js";

export const BUILD_SUCCESS_PROFILE_TRIPLE: EvaluationProfileTriple = Object.freeze({
  domain: Object.freeze({ id: "sqf.domain/build", revision: "1" }),
  criterion: Object.freeze({ id: "sqf.criterion/build.success", revision: "1" }),
  evidence: Object.freeze({ id: "sqf.evidence/build.fact-inspection", revision: "1" }),
});

export const BUILD_SUCCESS_PROFILE_IDENTITY: EvaluationProfileIdentity = Object.freeze({
  profileId: "sqf.eval-profile/build.success",
  revision: "1",
});

/**
 * Digest reserved exclusively for the trusted built-in `scoreBuildEvidenceItems`
 * function reference. Arbitrary callbacks MUST NEVER be assigned this digest.
 */
export const BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST = canonicalDigest({
  schema: "sqf.eval-profile-impl/1",
  profileId: BUILD_SUCCESS_PROFILE_IDENTITY.profileId,
  revision: BUILD_SUCCESS_PROFILE_IDENTITY.revision,
  adapter: "src/build-success/evaluation-profile-adapter.ts",
  scoringContract: "scoreBuildEvidenceItems/1",
  reportSchema: "lab.build.report/1",
  useSchema: "lab.build.use/1",
});

export const DEFAULT_BUILD_SUCCESS_REGISTRY_ID = "sqf.factory.eval-profile-registry";
export const DEFAULT_BUILD_SUCCESS_REGISTRY_REVISION = "1";
export const DEFAULT_BUILD_SUCCESS_AUTHORIZATION_ID = "auth:build.success:1";

export function isBuildSuccessProfileTriple(triple: EvaluationProfileTriple): boolean {
  return evaluationProfileTriplesEqual(triple, BUILD_SUCCESS_PROFILE_TRIPLE);
}

/**
 * Verify that an implementation claiming the trusted built-in digest or profile
 * identity is strictly the concrete `scoreBuildEvidenceItems` reference
 * (no `Function.toString` heuristics).
 */
export function verifyBuildSuccessImplementationBinding(
  impl: EvaluationProfileImplementation<any, any>,
): { readonly ok: true } | { readonly ok: false; readonly reason: "implementation_digest_mismatch" | "profile_identity_mismatch"; readonly detail: string } {
  const isBuiltinDigest = impl.implementationDigest === BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST;
  if (isBuiltinDigest) {
    if (!evaluationProfileIdentitiesEqual(impl.profile, BUILD_SUCCESS_PROFILE_IDENTITY)) {
      return {
        ok: false,
        reason: "profile_identity_mismatch",
        detail: `built-in digest is reserved for ${BUILD_SUCCESS_PROFILE_IDENTITY.profileId}@${BUILD_SUCCESS_PROFILE_IDENTITY.revision}`,
      };
    }
    if (impl.evaluate !== scoreBuildEvidenceItems) {
      return {
        ok: false,
        reason: "implementation_digest_mismatch",
        detail: "function does not match the trusted built-in scoreBuildEvidenceItems reference for the declared built-in digest",
      };
    }
  }
  return { ok: true };
}

/**
 * Core normative control: validate that a profile implementation's returned
 * `BuildEvaluationOutput` is structurally valid AND matches Core's authoritative
 * `scoreBuildEvidenceItems` evaluation. Prevents arbitrary external functions from
 * forging Pass/Fail/Inconclusive/Not Evaluated reports.
 */
export function verifyBuildSuccessProfileOutput(
  scoreInput: ScoreBuildEvidenceInput,
  output: unknown,
): { readonly ok: true; readonly output: BuildEvaluationOutput } | { readonly ok: false; readonly detail: string } {
  if (output === null || typeof output !== "object" || Array.isArray(output)) {
    return { ok: false, detail: "profile output must be an object" };
  }
  const out = output as Partial<BuildEvaluationOutput>;
  if (
    out.report === null ||
    typeof out.report !== "object" ||
    Array.isArray(out.report) ||
    !Array.isArray(out.uses) ||
    !Array.isArray(out.duplicates) ||
    !Array.isArray(out.conflicts) ||
    !Array.isArray(out.foreignSubjects) ||
    !Array.isArray(out.uniquePayloadDigests)
  ) {
    return { ok: false, detail: "profile output is missing required report/uses/summary arrays" };
  }
  const r = out.report;
  if (r.schema !== "lab.build.report/1" || r.productCompleteness !== "undetermined") {
    return { ok: false, detail: "profile output returned an invalid report schema or productCompleteness" };
  }
  if (r.evaluationState !== "Completed" && r.evaluationState !== "Not Evaluated") {
    return { ok: false, detail: `profile output returned invalid evaluationState "${String(r.evaluationState)}"` };
  }
  if (r.evaluationState === "Completed") {
    if (r.outcome !== "Pass" && r.outcome !== "Fail" && r.outcome !== "Inconclusive") {
      return { ok: false, detail: `profile output returned invalid outcome "${String(r.outcome)}"` };
    }
  } else if (Object.prototype.hasOwnProperty.call(r, "outcome") && r.outcome !== undefined) {
    return { ok: false, detail: "profile output must not set outcome when evaluationState is Not Evaluated" };
  }

  const authoritative = scoreBuildEvidenceItems(scoreInput);
  if (
    canonicalBuildDigest(out.report) !== canonicalBuildDigest(authoritative.report) ||
    canonicalBuildDigest(out.uses) !== canonicalBuildDigest(authoritative.uses) ||
    canonicalBuildDigest(out.duplicates) !== canonicalBuildDigest(authoritative.duplicates) ||
    canonicalBuildDigest(out.conflicts) !== canonicalBuildDigest(authoritative.conflicts) ||
    canonicalBuildDigest(out.foreignSubjects) !== canonicalBuildDigest(authoritative.foreignSubjects) ||
    canonicalBuildDigest(out.uniquePayloadDigests) !== canonicalBuildDigest(authoritative.uniquePayloadDigests)
  ) {
    return {
      ok: false,
      detail: "profile output diverges from Core authoritative build.success evaluation",
    };
  }

  return { ok: true, output: authoritative };
}

export function createBuildSuccessProfileImplementation(
  scorer: (input: ScoreBuildEvidenceInput) => BuildEvaluationOutput = scoreBuildEvidenceItems,
  overrides?: {
    readonly profile?: EvaluationProfileIdentity;
    readonly implementationDigest?: string;
  },
): EvaluationProfileImplementation<ScoreBuildEvidenceInput, BuildEvaluationOutput> {
  const isTrustedBuiltin = scorer === scoreBuildEvidenceItems;
  const requestedDigest = overrides?.implementationDigest;
  if (!isTrustedBuiltin) {
    if (requestedDigest === undefined || requestedDigest === BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST) {
      throw new BuildContractError(
        "EVALUATION_PROFILE_REFUSED",
        "custom scorer cannot claim the trusted built-in implementation digest; supply an explicit distinct implementationDigest",
      );
    }
  }
  const profile = overrides?.profile ?? BUILD_SUCCESS_PROFILE_IDENTITY;
  const implementationDigest = requestedDigest ?? BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST;
  if (implementationDigest === BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST && !isTrustedBuiltin) {
    throw new BuildContractError(
      "EVALUATION_PROFILE_REFUSED",
      "built-in implementation digest requires the trusted scoreBuildEvidenceItems reference",
    );
  }
  return {
    profile,
    implementationDigest,
    evaluate: scorer,
  };
}

export function createBuildSuccessProfileAuthorization(overrides?: {
  readonly authorizationId?: string;
  readonly triple?: EvaluationProfileTriple;
  readonly profile?: EvaluationProfileIdentity;
  readonly expectedImplementationDigest?: string;
  readonly authorizedBy?: string;
  readonly authorizedAt?: string;
  readonly revoked?: boolean;
}): EvaluationProfileAuthorization {
  return {
    authorizationId: overrides?.authorizationId ?? DEFAULT_BUILD_SUCCESS_AUTHORIZATION_ID,
    triple: overrides?.triple ?? BUILD_SUCCESS_PROFILE_TRIPLE,
    profile: overrides?.profile ?? BUILD_SUCCESS_PROFILE_IDENTITY,
    expectedImplementationDigest: overrides?.expectedImplementationDigest ?? BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST,
    authorizedBy: overrides?.authorizedBy ?? "sqf-trusted-factory",
    authorizedAt: overrides?.authorizedAt ?? "2027-01-01T00:00:00Z",
    revoked: overrides?.revoked ?? false,
  };
}

export interface BuildSuccessAuthorizedRegistryOptions {
  readonly registryId?: string;
  readonly registryRevision?: string;
  readonly scorer?: (input: ScoreBuildEvidenceInput) => BuildEvaluationOutput;
  readonly implementationDigest?: string;
  readonly extraAuthorizations?: readonly EvaluationProfileAuthorization[];
  readonly extraImplementations?: readonly EvaluationProfileImplementation<any, any>[];
}

export function createBuildSuccessAuthorizedRegistry(
  options: BuildSuccessAuthorizedRegistryOptions = {},
): EvaluationProfileRegistry {
  const scorer = options.scorer ?? scoreBuildEvidenceItems;
  const impl = createBuildSuccessProfileImplementation(
    scorer,
    options.implementationDigest !== undefined
      ? { implementationDigest: options.implementationDigest }
      : undefined,
  );
  const auth = createBuildSuccessProfileAuthorization({
    expectedImplementationDigest: impl.implementationDigest,
  });
  return createEvaluationProfileRegistry({
    registryId: options.registryId ?? DEFAULT_BUILD_SUCCESS_REGISTRY_ID,
    registryRevision: options.registryRevision ?? DEFAULT_BUILD_SUCCESS_REGISTRY_REVISION,
    authorizations: [auth, ...(options.extraAuthorizations ?? [])],
    implementations: [impl, ...(options.extraImplementations ?? [])],
  });
}
