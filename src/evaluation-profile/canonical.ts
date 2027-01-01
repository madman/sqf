/**
 * Canonical encoding, unambiguous comparison, validation, and SHA-256 digests
 * for evaluation profile triples, identities, authorizations, and selections.
 *
 * Reuses existing SQF neutral canonical primitives from `src/verification-method/canonical.ts`.
 */

import {
  canonicalDigest,
  canonicalJson,
  compareAscii,
  isSha256Digest,
} from "../verification-method/canonical.js";
import {
  EVALUATION_PROFILE_SELECTION_SCHEMA,
  type EvaluationProfileAuthorization,
  type EvaluationProfileIdentity,
  type EvaluationProfileSelectionRecord,
  type EvaluationProfileTriple,
  type VersionedIdentityRef,
} from "./types.js";

const CONTROL_CHARS_RE = /[\u0000-\u001f\u007f]/;

export function isValidIdentifierString(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (value.length === 0) return false;
  if (value.trim() !== value) return false;
  if (CONTROL_CHARS_RE.test(value)) return false;
  return true;
}

export function validateVersionedIdentityRef(
  ref: unknown,
  label: string,
): { readonly ok: true; readonly ref: VersionedIdentityRef } | { readonly ok: false; readonly reason: "incomplete_triple" | "invalid_triple"; readonly detail: string } {
  if (ref === null || typeof ref !== "object" || Array.isArray(ref)) {
    return { ok: false, reason: "incomplete_triple", detail: `${label} must be an object with id and revision` };
  }
  const rec = ref as Record<string, unknown>;
  const keys = Object.keys(rec);
  for (const k of keys) {
    if (k !== "id" && k !== "revision") {
      return { ok: false, reason: "invalid_triple", detail: `${label} contains unexpected property "${k}"` };
    }
  }
  if (!isValidIdentifierString(rec.id)) {
    return { ok: false, reason: "incomplete_triple", detail: `${label}.id must be a non-empty trimmed string without control characters` };
  }
  if (!isValidIdentifierString(rec.revision)) {
    return { ok: false, reason: "incomplete_triple", detail: `${label}.revision must be a non-empty trimmed string without control characters` };
  }
  return {
    ok: true,
    ref: { id: rec.id, revision: rec.revision },
  };
}

export function validateEvaluationProfileTriple(
  triple: unknown,
): { readonly ok: true; readonly triple: EvaluationProfileTriple } | { readonly ok: false; readonly reason: "incomplete_triple" | "invalid_triple"; readonly detail: string } {
  if (triple === null || typeof triple !== "object" || Array.isArray(triple)) {
    return { ok: false, reason: "incomplete_triple", detail: "triple must be an object with domain, criterion, and evidence" };
  }
  const rec = triple as Record<string, unknown>;
  for (const k of Object.keys(rec)) {
    if (k !== "domain" && k !== "criterion" && k !== "evidence") {
      return { ok: false, reason: "invalid_triple", detail: `triple contains unexpected property "${k}"` };
    }
  }
  const domain = validateVersionedIdentityRef(rec.domain, "triple.domain");
  if (!domain.ok) return domain;
  const criterion = validateVersionedIdentityRef(rec.criterion, "triple.criterion");
  if (!criterion.ok) return criterion;
  const evidence = validateVersionedIdentityRef(rec.evidence, "triple.evidence");
  if (!evidence.ok) return evidence;
  return {
    ok: true,
    triple: {
      domain: domain.ref,
      criterion: criterion.ref,
      evidence: evidence.ref,
    },
  };
}

export function validateEvaluationProfileIdentity(
  profile: unknown,
  label = "profile",
): { readonly ok: true; readonly profile: EvaluationProfileIdentity } | { readonly ok: false; readonly reason: "invalid_profile_identity"; readonly detail: string } {
  if (profile === null || typeof profile !== "object" || Array.isArray(profile)) {
    return { ok: false, reason: "invalid_profile_identity", detail: `${label} must be an object with profileId and revision` };
  }
  const rec = profile as Record<string, unknown>;
  for (const k of Object.keys(rec)) {
    if (k !== "profileId" && k !== "revision") {
      return { ok: false, reason: "invalid_profile_identity", detail: `${label} contains unexpected property "${k}"` };
    }
  }
  if (!isValidIdentifierString(rec.profileId)) {
    return { ok: false, reason: "invalid_profile_identity", detail: `${label}.profileId must be a non-empty trimmed string without control characters` };
  }
  if (!isValidIdentifierString(rec.revision)) {
    return { ok: false, reason: "invalid_profile_identity", detail: `${label}.revision must be a non-empty trimmed string without control characters` };
  }
  return {
    ok: true,
    profile: { profileId: rec.profileId, revision: rec.revision },
  };
}

export function compareVersionedIdentityRef(a: VersionedIdentityRef, b: VersionedIdentityRef): number {
  const byId = compareAscii(a.id, b.id);
  if (byId !== 0) return byId;
  return compareAscii(a.revision, b.revision);
}

export function versionedIdentityRefsEqual(a: VersionedIdentityRef, b: VersionedIdentityRef): boolean {
  return a.id === b.id && a.revision === b.revision;
}

export function compareEvaluationProfileTriple(a: EvaluationProfileTriple, b: EvaluationProfileTriple): number {
  const byDomain = compareVersionedIdentityRef(a.domain, b.domain);
  if (byDomain !== 0) return byDomain;
  const byCriterion = compareVersionedIdentityRef(a.criterion, b.criterion);
  if (byCriterion !== 0) return byCriterion;
  return compareVersionedIdentityRef(a.evidence, b.evidence);
}

export function evaluationProfileTriplesEqual(a: EvaluationProfileTriple, b: EvaluationProfileTriple): boolean {
  return (
    versionedIdentityRefsEqual(a.domain, b.domain) &&
    versionedIdentityRefsEqual(a.criterion, b.criterion) &&
    versionedIdentityRefsEqual(a.evidence, b.evidence)
  );
}

export function compareEvaluationProfileIdentity(a: EvaluationProfileIdentity, b: EvaluationProfileIdentity): number {
  const byId = compareAscii(a.profileId, b.profileId);
  if (byId !== 0) return byId;
  return compareAscii(a.revision, b.revision);
}

export function evaluationProfileIdentitiesEqual(a: EvaluationProfileIdentity, b: EvaluationProfileIdentity): boolean {
  return a.profileId === b.profileId && a.revision === b.revision;
}

/**
 * Unambiguous canonical string key for an exact triple (JSON-encoded tuple,
 * immune to delimiter collisions such as `@`, `/`, `:`, or `|`).
 */
export function evaluationProfileTripleKey(triple: EvaluationProfileTriple): string {
  return canonicalJson([
    [triple.domain.id, triple.domain.revision],
    [triple.criterion.id, triple.criterion.revision],
    [triple.evidence.id, triple.evidence.revision],
  ]);
}

export function evaluationProfileIdentityKey(profile: EvaluationProfileIdentity): string {
  return canonicalJson([profile.profileId, profile.revision]);
}

export function computeEvaluationProfileTripleDigest(triple: EvaluationProfileTriple): string {
  return canonicalDigest({
    domain: { id: triple.domain.id, revision: triple.domain.revision },
    criterion: { id: triple.criterion.id, revision: triple.criterion.revision },
    evidence: { id: triple.evidence.id, revision: triple.evidence.revision },
  });
}

export function computeEvaluationProfileIdentityDigest(profile: EvaluationProfileIdentity): string {
  return canonicalDigest({
    profileId: profile.profileId,
    revision: profile.revision,
  });
}

export function computeEvaluationProfileAuthorizationDigest(auth: EvaluationProfileAuthorization): string {
  return canonicalDigest({
    authorizationId: auth.authorizationId,
    triple: {
      domain: { id: auth.triple.domain.id, revision: auth.triple.domain.revision },
      criterion: { id: auth.triple.criterion.id, revision: auth.triple.criterion.revision },
      evidence: { id: auth.triple.evidence.id, revision: auth.triple.evidence.revision },
    },
    profile: {
      profileId: auth.profile.profileId,
      revision: auth.profile.revision,
    },
    expectedImplementationDigest: auth.expectedImplementationDigest,
    authorizedBy: auth.authorizedBy,
    authorizedAt: auth.authorizedAt,
    revoked: auth.revoked,
  });
}

export function computeEvaluationProfileSelectionDigest(
  selection: Omit<EvaluationProfileSelectionRecord, "selectionDigest">,
): string {
  return canonicalDigest({
    schema: EVALUATION_PROFILE_SELECTION_SCHEMA,
    triple: {
      domain: { id: selection.triple.domain.id, revision: selection.triple.domain.revision },
      criterion: { id: selection.triple.criterion.id, revision: selection.triple.criterion.revision },
      evidence: { id: selection.triple.evidence.id, revision: selection.triple.evidence.revision },
    },
    tripleDigest: selection.tripleDigest,
    profile: {
      profileId: selection.profile.profileId,
      revision: selection.profile.revision,
    },
    profileDigest: selection.profileDigest,
    implementationDigest: selection.implementationDigest,
    registryId: selection.registryId,
    registryRevision: selection.registryRevision,
    registrySnapshotDigest: selection.registrySnapshotDigest,
    authorizationId: selection.authorizationId,
    authorizationDigest: selection.authorizationDigest,
    planDigest: selection.planDigest,
    selectionReason: selection.selectionReason,
    normativeOutcome: null,
    coreDecisionRequired: true,
  });
}

export function verifyEvaluationProfileSelectionIntegrity(
  selection: unknown,
): { readonly ok: true; readonly selection: EvaluationProfileSelectionRecord } | { readonly ok: false; readonly reason: "selection_integrity_mismatch" | "incomplete_triple" | "invalid_triple" | "invalid_profile_identity" | "invalid_implementation_digest"; readonly detail: string } {
  if (selection === null || typeof selection !== "object" || Array.isArray(selection)) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection record must be an object" };
  }
  const rec = selection as Record<string, unknown>;
  if (rec.schema !== EVALUATION_PROFILE_SELECTION_SCHEMA) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: `unexpected selection schema "${String(rec.schema)}"` };
  }
  const tripleCheck = validateEvaluationProfileTriple(rec.triple);
  if (!tripleCheck.ok) return tripleCheck;

  const profileCheck = validateEvaluationProfileIdentity(rec.profile);
  if (!profileCheck.ok) return profileCheck;

  if (typeof rec.implementationDigest !== "string" || !isSha256Digest(rec.implementationDigest)) {
    return { ok: false, reason: "invalid_implementation_digest", detail: "selection.implementationDigest must be sha256:<64 hex>" };
  }
  if (
    typeof rec.tripleDigest !== "string" ||
    typeof rec.profileDigest !== "string" ||
    typeof rec.registryId !== "string" ||
    typeof rec.registryRevision !== "string" ||
    typeof rec.registrySnapshotDigest !== "string" ||
    typeof rec.authorizationId !== "string" ||
    typeof rec.authorizationDigest !== "string" ||
    typeof rec.planDigest !== "string" ||
    typeof rec.selectionReason !== "string" ||
    typeof rec.selectionDigest !== "string" ||
    rec.normativeOutcome !== null ||
    rec.coreDecisionRequired !== true
  ) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection record is missing required fields or violates neutral invariants" };
  }
  if (!isSha256Digest(rec.planDigest)) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection.planDigest must be sha256:<64 hex>" };
  }
  if (!isSha256Digest(rec.registrySnapshotDigest)) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection.registrySnapshotDigest must be sha256:<64 hex>" };
  }
  if (!isSha256Digest(rec.authorizationDigest)) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection.authorizationDigest must be sha256:<64 hex>" };
  }

  const expectedTripleDigest = computeEvaluationProfileTripleDigest(tripleCheck.triple);
  if (rec.tripleDigest !== expectedTripleDigest) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection.tripleDigest mismatch" };
  }
  const expectedProfileDigest = computeEvaluationProfileIdentityDigest(profileCheck.profile);
  if (rec.profileDigest !== expectedProfileDigest) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection.profileDigest mismatch" };
  }

  const unsigned: Omit<EvaluationProfileSelectionRecord, "selectionDigest"> = {
    schema: EVALUATION_PROFILE_SELECTION_SCHEMA,
    triple: tripleCheck.triple,
    tripleDigest: expectedTripleDigest,
    profile: profileCheck.profile,
    profileDigest: expectedProfileDigest,
    implementationDigest: rec.implementationDigest,
    registryId: rec.registryId,
    registryRevision: rec.registryRevision,
    registrySnapshotDigest: rec.registrySnapshotDigest,
    authorizationId: rec.authorizationId,
    authorizationDigest: rec.authorizationDigest,
    planDigest: rec.planDigest,
    selectionReason: rec.selectionReason,
    normativeOutcome: null,
    coreDecisionRequired: true,
  };
  const expectedSelectionDigest = computeEvaluationProfileSelectionDigest(unsigned);
  if (rec.selectionDigest !== expectedSelectionDigest) {
    return { ok: false, reason: "selection_integrity_mismatch", detail: "selection.selectionDigest mismatch" };
  }

  return {
    ok: true,
    selection: {
      ...unsigned,
      selectionDigest: expectedSelectionDigest,
    },
  };
}
