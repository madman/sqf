/**
 * Trusted factory registry builder, order-independent snapshot hashing,
 * exact-triple resolver, and guarded invocation helper.
 *
 * Security invariants:
 * - Zero fallback on unknown, ambiguous, revoked, or mismatched triples.
 * - Implementation registration is separated from authorization.
 * - Profile identity AND implementation digest are verified BEFORE invocation.
 * - Untrusted inputs cannot self-authorize a profile.
 * - Zero imports of technology-specific code, build-success, Go, network, or dynamic code loading.
 */

import {
  canonicalDigest,
  compareAscii,
  isSha256Digest,
} from "../verification-method/canonical.js";
import {
  computeEvaluationProfileAuthorizationDigest,
  computeEvaluationProfileIdentityDigest,
  computeEvaluationProfileSelectionDigest,
  computeEvaluationProfileTripleDigest,
  evaluationProfileIdentitiesEqual,
  evaluationProfileIdentityKey,
  evaluationProfileTripleKey,
  isValidIdentifierString,
  validateEvaluationProfileIdentity,
  validateEvaluationProfileTriple,
  verifyEvaluationProfileSelectionIntegrity,
} from "./canonical.js";
import {
  EVALUATION_PROFILE_REGISTRY_SCHEMA,
  EVALUATION_PROFILE_SELECTION_SCHEMA,
  EVALUATION_PROFILE_SNAPSHOT_SCHEMA,
  type EvaluationProfileImplementation,
  type EvaluationProfileRefusal,
  type EvaluationProfileRefusalReason,
  type EvaluationProfileRegistry,
  type EvaluationProfileRegistryInput,
  type EvaluationProfileSelectionRecord,
  type EvaluationProfileSnapshot,
  type InvokeEvaluationProfileResult,
  type ResolveEvaluationProfileRequest,
  type ResolveEvaluationProfileResult,
} from "./types.js";

function refuse(reason: EvaluationProfileRefusalReason, detail: string): EvaluationProfileRefusal {
  return {
    ok: false,
    reason,
    detail,
    invocationCount: 0,
    normativeOutcome: null,
    coreDecisionRequired: true,
  };
}

/**
 * Construct an immutable, order-independent authorized evaluation profile registry.
 *
 * Duplicate or conflicting entries are NOT silently dropped or overwritten with
 * last-wins semantics: they are recorded in `integrityIssues` and cause deterministic
 * refusal when resolving affected triples (or invalid registry entries).
 */
export function createEvaluationProfileRegistry(
  input: EvaluationProfileRegistryInput,
): EvaluationProfileRegistry {
  const integrityIssues: {
    readonly reason: EvaluationProfileRefusalReason;
    readonly detail: string;
    readonly tripleKey?: string;
    readonly profileKey?: string;
  }[] = [];

  const registryId = input.registryId;
  const registryRevision = input.registryRevision;
  if (!isValidIdentifierString(registryId)) {
    integrityIssues.push({ reason: "invalid_registry", detail: "registryId must be a non-empty trimmed string" });
  }
  if (!isValidIdentifierString(registryRevision)) {
    integrityIssues.push({ reason: "invalid_registry", detail: "registryRevision must be a non-empty trimmed string" });
  }

  const normalizedAuths: EvaluationProfileSnapshot["authorizations"][number][] = [];
  const authsByTripleKey = new Map<string, EvaluationProfileSnapshot["authorizations"][number][]>();

  for (const [i, auth] of input.authorizations.entries()) {
    const tripleCheck = validateEvaluationProfileTriple(auth.triple);
    if (!tripleCheck.ok) {
      integrityIssues.push({ reason: tripleCheck.reason, detail: `authorizations[${i}]: ${tripleCheck.detail}` });
      continue;
    }
    const profileCheck = validateEvaluationProfileIdentity(auth.profile, `authorizations[${i}].profile`);
    if (!profileCheck.ok) {
      integrityIssues.push({ reason: profileCheck.reason, detail: profileCheck.detail });
      continue;
    }
    if (!isSha256Digest(auth.expectedImplementationDigest)) {
      integrityIssues.push({
        reason: "invalid_implementation_digest",
        detail: `authorizations[${i}].expectedImplementationDigest must be sha256:<64 hex>`,
        tripleKey: evaluationProfileTripleKey(tripleCheck.triple),
        profileKey: evaluationProfileIdentityKey(profileCheck.profile),
      });
      continue;
    }
    if (
      !isValidIdentifierString(auth.authorizationId) ||
      !isValidIdentifierString(auth.authorizedBy) ||
      !isValidIdentifierString(auth.authorizedAt) ||
      typeof auth.revoked !== "boolean"
    ) {
      integrityIssues.push({
        reason: "invalid_registry",
        detail: `authorizations[${i}]: invalid authorization metadata`,
        tripleKey: evaluationProfileTripleKey(tripleCheck.triple),
      });
      continue;
    }

    const cleanAuth = {
      authorizationId: auth.authorizationId,
      triple: tripleCheck.triple,
      tripleDigest: computeEvaluationProfileTripleDigest(tripleCheck.triple),
      profile: profileCheck.profile,
      profileDigest: computeEvaluationProfileIdentityDigest(profileCheck.profile),
      expectedImplementationDigest: auth.expectedImplementationDigest,
      authorizedBy: auth.authorizedBy,
      authorizedAt: auth.authorizedAt,
      revoked: auth.revoked,
      authorizationDigest: computeEvaluationProfileAuthorizationDigest({
        authorizationId: auth.authorizationId,
        triple: tripleCheck.triple,
        profile: profileCheck.profile,
        expectedImplementationDigest: auth.expectedImplementationDigest,
        authorizedBy: auth.authorizedBy,
        authorizedAt: auth.authorizedAt,
        revoked: auth.revoked,
      }),
    };
    const tKey = evaluationProfileTripleKey(tripleCheck.triple);
    const list = authsByTripleKey.get(tKey) ?? [];
    list.push(cleanAuth);
    authsByTripleKey.set(tKey, list);
    normalizedAuths.push(cleanAuth);
  }

  // Sort authorizations deterministically (order-independent snapshot).
  normalizedAuths.sort((a, b) => {
    const byTriple = compareAscii(evaluationProfileTripleKey(a.triple), evaluationProfileTripleKey(b.triple));
    if (byTriple !== 0) return byTriple;
    const byProfile = compareAscii(evaluationProfileIdentityKey(a.profile), evaluationProfileIdentityKey(b.profile));
    if (byProfile !== 0) return byProfile;
    const byId = compareAscii(a.authorizationId, b.authorizationId);
    if (byId !== 0) return byId;
    return compareAscii(a.authorizationDigest, b.authorizationDigest);
  });

  for (const [tKey, list] of authsByTripleKey.entries()) {
    list.sort((a, b) => {
      const byId = compareAscii(a.authorizationId, b.authorizationId);
      if (byId !== 0) return byId;
      return compareAscii(a.authorizationDigest, b.authorizationDigest);
    });
    if (list.length > 1) {
      const uniqueDigests = new Set(list.map((a) => a.authorizationDigest));
      if (uniqueDigests.size < list.length) {
        integrityIssues.push({
          reason: "duplicate_authorization",
          detail: `duplicate authorization entry for triple ${tKey}`,
          tripleKey: tKey,
        });
      }
      const uniqueBindings = new Set(
        list.map((a) => `${a.profileDigest}|${a.expectedImplementationDigest}|${a.revoked}`),
      );
      if (uniqueBindings.size > 1) {
        integrityIssues.push({
          reason: "conflicting_authorization",
          detail: `conflicting authorizations for triple ${tKey}`,
          tripleKey: tKey,
        });
      }
    }
  }

  const normalizedImplDescriptors: EvaluationProfileSnapshot["implementations"][number][] = [];
  const implsByProfileKey = new Map<string, EvaluationProfileImplementation<any, any>[]>();

  for (const [i, impl] of input.implementations.entries()) {
    const profileCheck = validateEvaluationProfileIdentity(impl.profile, `implementations[${i}].profile`);
    if (!profileCheck.ok) {
      integrityIssues.push({ reason: profileCheck.reason, detail: profileCheck.detail });
      continue;
    }
    if (!isSha256Digest(impl.implementationDigest)) {
      integrityIssues.push({
        reason: "invalid_implementation_digest",
        detail: `implementations[${i}].implementationDigest must be sha256:<64 hex>`,
        profileKey: evaluationProfileIdentityKey(profileCheck.profile),
      });
      continue;
    }
    if (typeof impl.evaluate !== "function") {
      integrityIssues.push({
        reason: "invalid_registry",
        detail: `implementations[${i}].evaluate must be a function`,
        profileKey: evaluationProfileIdentityKey(profileCheck.profile),
      });
      continue;
    }
    const cleanImpl: EvaluationProfileImplementation<any, any> = Object.freeze({
      profile: Object.freeze({ ...profileCheck.profile }),
      implementationDigest: impl.implementationDigest,
      evaluate: impl.evaluate,
    });
    const pKey = evaluationProfileIdentityKey(profileCheck.profile);
    const list = implsByProfileKey.get(pKey) ?? [];
    list.push(cleanImpl);
    implsByProfileKey.set(pKey, list);
    normalizedImplDescriptors.push({
      profile: profileCheck.profile,
      profileDigest: computeEvaluationProfileIdentityDigest(profileCheck.profile),
      implementationDigest: impl.implementationDigest,
    });
  }

  normalizedImplDescriptors.sort((a, b) => {
    const byProfile = compareAscii(evaluationProfileIdentityKey(a.profile), evaluationProfileIdentityKey(b.profile));
    if (byProfile !== 0) return byProfile;
    return compareAscii(a.implementationDigest, b.implementationDigest);
  });

  for (const [pKey, list] of implsByProfileKey.entries()) {
    list.sort((a, b) => compareAscii(a.implementationDigest, b.implementationDigest));
    if (list.length > 1) {
      const uniqueDigests = new Set(list.map((x) => x.implementationDigest));
      if (uniqueDigests.size > 1) {
        integrityIssues.push({
          reason: "conflicting_implementation",
          detail: `conflicting implementations registered for profile ${pKey}`,
          profileKey: pKey,
        });
      } else {
        integrityIssues.push({
          reason: "duplicate_implementation",
          detail: `duplicate implementation registered for profile ${pKey}`,
          profileKey: pKey,
        });
      }
    }
  }

  const registrySnapshotDigest = canonicalDigest({
    schema: EVALUATION_PROFILE_SNAPSHOT_SCHEMA,
    registryId,
    registryRevision,
    authorizations: normalizedAuths,
    implementations: normalizedImplDescriptors,
  });

  const snapshot: EvaluationProfileSnapshot = {
    schema: EVALUATION_PROFILE_SNAPSHOT_SCHEMA,
    registryId,
    registryRevision,
    registrySnapshotDigest,
    authorizations: normalizedAuths,
    implementations: normalizedImplDescriptors,
  };

  return {
    schema: EVALUATION_PROFILE_REGISTRY_SCHEMA,
    registryId,
    registryRevision,
    registrySnapshotDigest,
    snapshot,
    authorizationCount: normalizedAuths.length,
    implementationCount: normalizedImplDescriptors.length,
    integrityIssues,
    authorizationsByTripleKey: authsByTripleKey,
    implementationsByProfileKey: implsByProfileKey,
  };
}

/**
 * Resolve an exact (domain, criterion, evidence) triple to an independently
 * authorized evaluation profile implementation. NEVER falls back.
 */
export function resolveEvaluationProfile<TInput = unknown, TOutput = unknown>(
  registry: EvaluationProfileRegistry,
  request: ResolveEvaluationProfileRequest,
): ResolveEvaluationProfileResult<TInput, TOutput> {
  if (request.selfAuthorizationAttempt === true) {
    return refuse(
      "self_authorization_forbidden",
      "Input data, manifests, and deliveries cannot self-authorize an evaluation profile",
    );
  }

  if (registry.integrityIssues.some((issue) => issue.reason === "invalid_registry")) {
    const issue = registry.integrityIssues.find((x) => x.reason === "invalid_registry")!;
    return refuse("invalid_registry", issue.detail);
  }

  if (!isSha256Digest(request.planDigest)) {
    return refuse("plan_digest_mismatch", "planDigest must be a valid sha256:<64 hex> digest");
  }

  const tripleCheck = validateEvaluationProfileTriple(request.triple);
  if (!tripleCheck.ok) {
    return refuse(tripleCheck.reason, tripleCheck.detail);
  }
  const triple = tripleCheck.triple;
  const tKey = evaluationProfileTripleKey(triple);

  if (
    request.expectedRegistrySnapshotDigest !== undefined &&
    registry.registrySnapshotDigest !== request.expectedRegistrySnapshotDigest
  ) {
    return refuse(
      "registry_snapshot_mismatch",
      `registry snapshot digest ${registry.registrySnapshotDigest} !== expected ${request.expectedRegistrySnapshotDigest}`,
    );
  }

  const tripleAuths = registry.authorizationsByTripleKey.get(tKey);
  if (!tripleAuths || tripleAuths.length === 0) {
    return refuse(
      "missing_authorization",
      `No authorized evaluation profile binding for triple ${tKey}`,
    );
  }

  const tripleIssues = registry.integrityIssues.filter((i) => i.tripleKey === tKey);
  const conflictAuth = tripleIssues.find((i) => i.reason === "conflicting_authorization");
  if (conflictAuth) {
    return refuse("conflicting_authorization", conflictAuth.detail);
  }
  const dupAuth = tripleIssues.find((i) => i.reason === "duplicate_authorization");
  if (dupAuth) {
    return refuse("duplicate_authorization", dupAuth.detail);
  }
  if (tripleAuths.length !== 1) {
    return refuse("conflicting_authorization", `Expected exactly 1 authorization for triple ${tKey}, found ${tripleAuths.length}`);
  }

  const auth = tripleAuths[0]!;
  if (auth.revoked) {
    return refuse(
      "authorization_revoked",
      `Authorization "${auth.authorizationId}" for triple ${tKey} is revoked`,
    );
  }

  if (
    request.expectedProfile !== undefined &&
    !evaluationProfileIdentitiesEqual(auth.profile, request.expectedProfile)
  ) {
    return refuse(
      "profile_identity_mismatch",
      `Authorized profile ${auth.profile.profileId}@${auth.profile.revision} !== expected ${request.expectedProfile.profileId}@${request.expectedProfile.revision}`,
    );
  }

  if (
    request.expectedImplementationDigest !== undefined &&
    auth.expectedImplementationDigest !== request.expectedImplementationDigest
  ) {
    return refuse(
      "implementation_digest_mismatch",
      `Authorized implementationDigest ${auth.expectedImplementationDigest} !== expected ${request.expectedImplementationDigest}`,
    );
  }

  const pKey = evaluationProfileIdentityKey(auth.profile);
  const profileIssues = registry.integrityIssues.filter((i) => i.profileKey === pKey);
  const conflictImpl = profileIssues.find((i) => i.reason === "conflicting_implementation");
  if (conflictImpl) {
    return refuse("conflicting_implementation", conflictImpl.detail);
  }
  const dupImpl = profileIssues.find((i) => i.reason === "duplicate_implementation");
  if (dupImpl) {
    return refuse("duplicate_implementation", dupImpl.detail);
  }

  const impls = registry.implementationsByProfileKey.get(pKey);
  if (!impls || impls.length === 0) {
    return refuse(
      "missing_implementation",
      `No implementation registered for authorized profile ${auth.profile.profileId}@${auth.profile.revision}`,
    );
  }
  if (impls.length !== 1) {
    return refuse(
      "conflicting_implementation",
      `Expected exactly 1 implementation for profile ${pKey}, found ${impls.length}`,
    );
  }

  const impl = impls[0]!;
  // Pre-invocation identity and digest verification.
  if (!evaluationProfileIdentitiesEqual(impl.profile, auth.profile)) {
    return refuse(
      "profile_identity_mismatch",
      `Implementation profile ${impl.profile.profileId}@${impl.profile.revision} !== authorized ${auth.profile.profileId}@${auth.profile.revision}`,
    );
  }
  if (impl.implementationDigest !== auth.expectedImplementationDigest) {
    return refuse(
      "implementation_digest_mismatch",
      `Implementation digest ${impl.implementationDigest} !== authorized ${auth.expectedImplementationDigest}`,
    );
  }

  const selectionReason = request.selectionReason ?? "exact-triple-authorized";
  const unsigned: Omit<EvaluationProfileSelectionRecord, "selectionDigest"> = {
    schema: EVALUATION_PROFILE_SELECTION_SCHEMA,
    triple,
    tripleDigest: auth.tripleDigest,
    profile: auth.profile,
    profileDigest: auth.profileDigest,
    implementationDigest: impl.implementationDigest,
    registryId: registry.registryId,
    registryRevision: registry.registryRevision,
    registrySnapshotDigest: registry.registrySnapshotDigest,
    authorizationId: auth.authorizationId,
    authorizationDigest: auth.authorizationDigest,
    planDigest: request.planDigest,
    selectionReason,
    normativeOutcome: null,
    coreDecisionRequired: true,
  };

  const selection: EvaluationProfileSelectionRecord = {
    ...unsigned,
    selectionDigest: computeEvaluationProfileSelectionDigest(unsigned),
  };

  return {
    ok: true,
    selection,
    implementation: impl as EvaluationProfileImplementation<TInput, TOutput>,
    normativeOutcome: null,
    coreDecisionRequired: true,
  };
}

/**
 * Resolve and invoke an authorized evaluation profile exactly once.
 * On any refusal, guarantees `invocationCount: 0`.
 */
export function resolveAndInvokeEvaluationProfile<TInput, TOutput>(
  registry: EvaluationProfileRegistry,
  request: ResolveEvaluationProfileRequest,
  input: TInput,
): InvokeEvaluationProfileResult<TOutput> {
  const resolved = resolveEvaluationProfile<TInput, TOutput>(registry, request);
  if (!resolved.ok) {
    return resolved;
  }
  const output = resolved.implementation.evaluate(structuredClone(input));
  return {
    ok: true,
    selection: resolved.selection,
    output,
    invocationCount: 1,
    normativeOutcome: null,
    coreDecisionRequired: true,
  };
}

/**
 * Verify a previously recorded selection against a snapshot & expected plan digest.
 * Used during offline replay so history is never silently re-evaluated under a new profile.
 *
 * Verifies BOTH internal digests AND exact snapshot composition:
 * - exact registryId & registryRevision match
 * - unique non-revoked authorization for the recorded triple matching id, digest, profile, and implementation digest
 * - unique matching implementation descriptor for the recorded profile and digest
 * - no duplicates, conflicts, or revocations anywhere for the selected triple/profile
 */
export function verifyRecordedEvaluationProfileSelection(
  selection: unknown,
  expectedPlanDigest: string,
  snapshot: EvaluationProfileSnapshot,
): { readonly ok: true; readonly selection: EvaluationProfileSelectionRecord } | EvaluationProfileRefusal {
  const integrity = verifyEvaluationProfileSelectionIntegrity(selection);
  if (!integrity.ok) {
    return refuse(integrity.reason, integrity.detail);
  }
  const sel = integrity.selection;
  if (!isSha256Digest(expectedPlanDigest) || sel.planDigest !== expectedPlanDigest) {
    return refuse(
      "selection_plan_mismatch",
      `recorded selection.planDigest ${sel.planDigest} !== expected ${expectedPlanDigest}`,
    );
  }
  if (
    snapshot === null ||
    typeof snapshot !== "object" ||
    Array.isArray(snapshot) ||
    snapshot.schema !== EVALUATION_PROFILE_SNAPSHOT_SCHEMA
  ) {
    return refuse("registry_snapshot_mismatch", `unexpected snapshot schema "${String((snapshot as { schema?: unknown })?.schema)}"`);
  }
  if (
    !isValidIdentifierString(snapshot.registryId) ||
    !isValidIdentifierString(snapshot.registryRevision) ||
    !Array.isArray(snapshot.authorizations) ||
    !Array.isArray(snapshot.implementations)
  ) {
    return refuse("registry_snapshot_mismatch", "snapshot is missing required registry identity or entry arrays");
  }
  if (snapshot.registryId !== sel.registryId || snapshot.registryRevision !== sel.registryRevision) {
    return refuse(
      "registry_snapshot_mismatch",
      `snapshot registry ${snapshot.registryId}@${snapshot.registryRevision} !== selection ${sel.registryId}@${sel.registryRevision}`,
    );
  }

  const expectedSnapshotDigest = canonicalDigest({
    schema: EVALUATION_PROFILE_SNAPSHOT_SCHEMA,
    registryId: snapshot.registryId,
    registryRevision: snapshot.registryRevision,
    authorizations: snapshot.authorizations,
    implementations: snapshot.implementations,
  });
  if (
    snapshot.registrySnapshotDigest !== expectedSnapshotDigest ||
    sel.registrySnapshotDigest !== expectedSnapshotDigest
  ) {
    return refuse(
      "registry_snapshot_mismatch",
      "recorded evaluation profile snapshot digest does not match recomputed snapshot",
    );
  }

  const selTripleKey = evaluationProfileTripleKey(sel.triple);
  const selProfileKey = evaluationProfileIdentityKey(sel.profile);

  // Validate authorization entries in the recorded snapshot and match selection triple.
  const matchingTripleAuths: EvaluationProfileSnapshot["authorizations"][number][] = [];
  for (const [i, auth] of snapshot.authorizations.entries()) {
    if (auth === null || typeof auth !== "object" || Array.isArray(auth)) {
      return refuse("registry_snapshot_mismatch", `snapshot.authorizations[${i}] must be an object`);
    }
    const tripleCheck = validateEvaluationProfileTriple(auth.triple);
    if (!tripleCheck.ok) {
      return refuse(tripleCheck.reason, `snapshot.authorizations[${i}]: ${tripleCheck.detail}`);
    }
    const profileCheck = validateEvaluationProfileIdentity(auth.profile, `snapshot.authorizations[${i}].profile`);
    if (!profileCheck.ok) {
      return refuse(profileCheck.reason, profileCheck.detail);
    }
    if (
      !isValidIdentifierString(auth.authorizationId) ||
      !isValidIdentifierString(auth.authorizedBy) ||
      !isValidIdentifierString(auth.authorizedAt) ||
      typeof auth.revoked !== "boolean" ||
      !isSha256Digest(auth.expectedImplementationDigest)
    ) {
      return refuse("registry_snapshot_mismatch", `snapshot.authorizations[${i}] has invalid fields`);
    }
    const expectedTripleDigest = computeEvaluationProfileTripleDigest(tripleCheck.triple);
    const expectedProfileDigest = computeEvaluationProfileIdentityDigest(profileCheck.profile);
    const expectedAuthDigest = computeEvaluationProfileAuthorizationDigest({
      authorizationId: auth.authorizationId,
      triple: tripleCheck.triple,
      profile: profileCheck.profile,
      expectedImplementationDigest: auth.expectedImplementationDigest,
      authorizedBy: auth.authorizedBy,
      authorizedAt: auth.authorizedAt,
      revoked: auth.revoked,
    });
    if (
      auth.tripleDigest !== expectedTripleDigest ||
      auth.profileDigest !== expectedProfileDigest ||
      auth.authorizationDigest !== expectedAuthDigest
    ) {
      return refuse(
        "registry_snapshot_mismatch",
        `snapshot.authorizations[${i}] internal digest mismatch`,
      );
    }
    if (evaluationProfileTripleKey(tripleCheck.triple) === selTripleKey) {
      matchingTripleAuths.push(auth);
    }
  }

  if (matchingTripleAuths.length === 0) {
    return refuse(
      "missing_authorization",
      `recorded snapshot contains no authorization for triple ${selTripleKey}`,
    );
  }
  if (matchingTripleAuths.length > 1) {
    const uniqueDigests = new Set(matchingTripleAuths.map((a) => a.authorizationDigest));
    if (uniqueDigests.size < matchingTripleAuths.length) {
      return refuse(
        "duplicate_authorization",
        `recorded snapshot contains duplicate authorizations for triple ${selTripleKey}`,
      );
    }
    return refuse(
      "conflicting_authorization",
      `recorded snapshot contains conflicting authorizations for triple ${selTripleKey}`,
    );
  }

  const matchedAuth = matchingTripleAuths[0]!;
  if (matchedAuth.revoked) {
    return refuse(
      "authorization_revoked",
      `recorded authorization "${matchedAuth.authorizationId}" for triple ${selTripleKey} is revoked`,
    );
  }
  if (matchedAuth.authorizationId !== sel.authorizationId) {
    return refuse(
      "missing_authorization",
      `recorded authorizationId "${matchedAuth.authorizationId}" !== selection "${sel.authorizationId}"`,
    );
  }
  if (matchedAuth.authorizationDigest !== sel.authorizationDigest) {
    return refuse(
      "selection_integrity_mismatch",
      `recorded authorizationDigest ${matchedAuth.authorizationDigest} !== selection ${sel.authorizationDigest}`,
    );
  }
  if (!evaluationProfileIdentitiesEqual(matchedAuth.profile, sel.profile)) {
    return refuse(
      "profile_identity_mismatch",
      `recorded authorization profile ${matchedAuth.profile.profileId}@${matchedAuth.profile.revision} !== selection ${sel.profile.profileId}@${sel.profile.revision}`,
    );
  }
  if (matchedAuth.expectedImplementationDigest !== sel.implementationDigest) {
    return refuse(
      "implementation_digest_mismatch",
      `recorded authorization expectedImplementationDigest ${matchedAuth.expectedImplementationDigest} !== selection ${sel.implementationDigest}`,
    );
  }

  // Validate implementation descriptors in the recorded snapshot and match selection profile.
  const matchingProfileImpls: EvaluationProfileSnapshot["implementations"][number][] = [];
  for (const [i, impl] of snapshot.implementations.entries()) {
    if (impl === null || typeof impl !== "object" || Array.isArray(impl)) {
      return refuse("registry_snapshot_mismatch", `snapshot.implementations[${i}] must be an object`);
    }
    const profileCheck = validateEvaluationProfileIdentity(impl.profile, `snapshot.implementations[${i}].profile`);
    if (!profileCheck.ok) {
      return refuse(profileCheck.reason, profileCheck.detail);
    }
    if (!isSha256Digest(impl.implementationDigest)) {
      return refuse("invalid_implementation_digest", `snapshot.implementations[${i}].implementationDigest must be sha256:<64 hex>`);
    }
    const expectedProfileDigest = computeEvaluationProfileIdentityDigest(profileCheck.profile);
    if (impl.profileDigest !== expectedProfileDigest) {
      return refuse("registry_snapshot_mismatch", `snapshot.implementations[${i}] profileDigest mismatch`);
    }
    if (evaluationProfileIdentityKey(profileCheck.profile) === selProfileKey) {
      matchingProfileImpls.push(impl);
    }
  }

  if (matchingProfileImpls.length === 0) {
    return refuse(
      "missing_implementation",
      `recorded snapshot contains no implementation descriptor for profile ${selProfileKey}`,
    );
  }
  if (matchingProfileImpls.length > 1) {
    const uniqueDigests = new Set(matchingProfileImpls.map((x) => x.implementationDigest));
    if (uniqueDigests.size > 1) {
      return refuse(
        "conflicting_implementation",
        `recorded snapshot contains conflicting implementations for profile ${selProfileKey}`,
      );
    }
    return refuse(
      "duplicate_implementation",
      `recorded snapshot contains duplicate implementations for profile ${selProfileKey}`,
    );
  }

  const matchedImpl = matchingProfileImpls[0]!;
  if (matchedImpl.implementationDigest !== sel.implementationDigest) {
    return refuse(
      "implementation_digest_mismatch",
      `recorded implementationDigest ${matchedImpl.implementationDigest} !== selection ${sel.implementationDigest}`,
    );
  }

  return { ok: true, selection: sel };
}
