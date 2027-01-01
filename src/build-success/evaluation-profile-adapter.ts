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

export function createBuildSuccessProfileImplementation(
  scorer: (input: ScoreBuildEvidenceInput) => BuildEvaluationOutput = scoreBuildEvidenceItems,
  overrides?: {
    readonly profile?: EvaluationProfileIdentity;
    readonly implementationDigest?: string;
  },
): EvaluationProfileImplementation<ScoreBuildEvidenceInput, BuildEvaluationOutput> {
  return {
    profile: overrides?.profile ?? BUILD_SUCCESS_PROFILE_IDENTITY,
    implementationDigest: overrides?.implementationDigest ?? BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST,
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
  readonly extraAuthorizations?: readonly EvaluationProfileAuthorization[];
  readonly extraImplementations?: readonly EvaluationProfileImplementation<any, any>[];
}

export function createBuildSuccessAuthorizedRegistry(
  options: BuildSuccessAuthorizedRegistryOptions = {},
): EvaluationProfileRegistry {
  const impl = createBuildSuccessProfileImplementation(options.scorer);
  const auth = createBuildSuccessProfileAuthorization();
  return createEvaluationProfileRegistry({
    registryId: options.registryId ?? DEFAULT_BUILD_SUCCESS_REGISTRY_ID,
    registryRevision: options.registryRevision ?? DEFAULT_BUILD_SUCCESS_REGISTRY_REVISION,
    authorizations: [auth, ...(options.extraAuthorizations ?? [])],
    implementations: [impl, ...(options.extraImplementations ?? [])],
  });
}
