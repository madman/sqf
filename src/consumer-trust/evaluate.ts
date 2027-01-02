/**
 * Q04-RC.22 isolated pure deterministic consumer trust evaluator.
 *
 * Implements the Q04-RC.21 contract matching RC.20.2 reference semantics.
 * Zero I/O, zero globals (no Date, Math.random, env, fs, network, subprocess).
 * Never mutates input. The ONLY positive outcome is "lab-review-only".
 */

import type {
  AuthorityRule,
  Code,
  ConsumerContext,
  Decision,
  EvaluationInput,
  EvaluationResult,
  Policy,
  Profile,
  Request,
  RevocationState,
  RevisionKey,
  VerifiedFacts,
} from "./types.js";

const NO_RESOLVER_PROFILE: Profile = "declarative-no-resolver";
const RESOLVER_REQUIRED_PROFILE: Profile = "declarative-resolver-required";
const ALLOWED_PROFILES = new Set<string>([NO_RESOLVER_PROFILE, RESOLVER_REQUIRED_PROFILE]);
const ALLOWED_EFFECTS = new Set<string>(["allow", "deny"]);
const ALLOWED_LEVELS = new Set<string>(["distribution", "user", "factory"]);
const ALLOWED_DIGEST_PREFIXES = new Set<string>(["sha256", "zip-sha256"]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

const TOP_KEYS = [
  "now",
  "request",
  "facts",
  "context",
  "decisions",
  "policy",
  "revocation_state",
] as const;

const REQUEST_KEYS = [
  "path",
  "revision",
  "publisher",
  "artifact_digest",
  "sdk_manifest_digest",
  "consumer",
  "scope",
  "purpose",
  "format_profile",
  "resolver_digest",
  "locator",
  "is_dependency",
  "parent_revision_id",
] as const;

const FACTS_KEYS = [
  "artifact_verified",
  "artifact_digest",
  "sdk_manifest_digest",
  "resolver_digest",
  "publisher",
  "mandate_id",
  "mandate_active",
  "mandate_expiry",
  "allowed_locators",
  "historical_replay_only",
  "evidence_signals",
] as const;

const CONTEXT_KEYS = ["consumer", "mode", "authorized_authorities"] as const;

const AUTHORITY_KEYS = [
  "authority_id",
  "level",
  "can_allow",
  "can_deny",
  "required",
  "allowed_scopes",
  "allowed_purposes",
] as const;

const DECISION_KEYS = [
  "decision_id",
  "authority_id",
  "effect",
  "issued",
  "expiry",
  "path",
  "revision",
  "publisher",
  "artifact_digest",
  "sdk_manifest_digest",
  "resolver_digest",
  "consumer",
  "scope",
  "purpose",
  "format_profile",
] as const;

const POLICY_KEYS = [
  "policy_id",
  "lifetime",
  "freshness",
  "permits",
  "require_resolver_digest",
] as const;

const STATE_KEYS = [
  "known",
  "state_version",
  "min_known_version",
  "state_source_verified",
  "revoked_decisions",
  "revoked_revisions",
  "revoked_mandates",
  "verified_active_at",
] as const;

const REVISION_KEY_KEYS = ["path", "revision", "publisher", "artifact_digest"] as const;

/** Compare strings strictly by Unicode code point order (locale-independent). */
function compareCodePoints(a: string, b: string): number {
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const cpA = a.codePointAt(i)!;
    const cpB = b.codePointAt(j)!;
    if (cpA !== cpB) {
      return cpA < cpB ? -1 : 1;
    }
    i += cpA > 0xffff ? 2 : 1;
    j += cpB > 0xffff ? 2 : 1;
  }
  if (i < a.length) return 1;
  if (j < b.length) return -1;
  return 0;
}

function sortedUnique(items: Iterable<string>): string[] {
  return Array.from(new Set(items)).sort(compareCodePoints);
}

function hasOwn(obj: object, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return false;
  }
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function checkExactKeys(
  obj: Record<string, unknown>,
  requiredKeys: readonly string[],
  errors: Set<string>,
): boolean {
  const required = new Set<string>(requiredKeys);
  let ok = true;
  for (const key of requiredKeys) {
    if (!hasOwn(obj, key)) {
      errors.add("missing-field");
      ok = false;
    }
  }
  for (const key of Object.keys(obj)) {
    if (!required.has(key)) {
      errors.add("unknown-field");
      ok = false;
    }
  }
  return ok;
}

function isDenseArray(value: unknown): value is readonly unknown[] {
  if (!Array.isArray(value)) return false;
  if (Object.getPrototypeOf(value) !== Array.prototype) return false;
  if (Object.getOwnPropertySymbols(value).length !== 0) return false;
  const ownNames = Object.getOwnPropertyNames(value);
  if (ownNames.length !== value.length + 1) return false;
  for (let i = 0; i < value.length; i += 1) {
    const desc = Object.getOwnPropertyDescriptor(value, i);
    if (desc === undefined || !("value" in desc)) return false;
  }
  return true;
}

function isBool(value: unknown): value is boolean {
  return typeof value === "boolean";
}

function isNonNegSafeInt(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isInteger(value) &&
    value >= 0 &&
    value <= Number.MAX_SAFE_INTEGER
  );
}

const NON_WHITESPACE_RE = /[^\p{White_Space}\u001C-\u001F]/u;

function isNonEmptyStr(value: unknown): value is string {
  return typeof value === "string" && NON_WHITESPACE_RE.test(value);
}

/** Strict canonical digest check: no trimming, no trailing LF allowed. */
function isTypedDigest(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  const idx = value.indexOf(":");
  if (idx <= 0) return false;
  if (value.indexOf(":", idx + 1) !== -1) return false;
  const prefix = value.slice(0, idx);
  const body = value.slice(idx + 1);
  if (!ALLOWED_DIGEST_PREFIXES.has(prefix)) return false;
  return body.length === 64 && SHA256_HEX_RE.test(body);
}

function isStrArray(value: unknown): value is readonly string[] {
  if (!isDenseArray(value)) return false;
  for (const item of value) {
    if (!isNonEmptyStr(item)) return false;
  }
  return true;
}

function makeResult(
  code: Code,
  reasons: Iterable<string>,
  applied: Iterable<string>,
  ignored: Iterable<string>,
  policyId: string,
  needsExternalStateStamp = false,
): EvaluationResult {
  return {
    code,
    reasons: sortedUnique(reasons),
    applied_decisions: sortedUnique(applied),
    ignored_decisions: sortedUnique(ignored),
    policy_id: policyId,
    needs_external_state_stamp: needsExternalStateStamp,
  };
}

function stringSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  const setA = new Set(a);
  const setB = new Set(b);
  if (setA.size !== setB.size) return false;
  for (const item of setA) {
    if (!setB.has(item)) return false;
  }
  return true;
}

function authorityRulesEqual(a: AuthorityRule, b: AuthorityRule): boolean {
  return (
    a.authority_id === b.authority_id &&
    a.level === b.level &&
    a.can_allow === b.can_allow &&
    a.can_deny === b.can_deny &&
    a.required === b.required &&
    stringSetsEqual(a.allowed_scopes, b.allowed_scopes) &&
    stringSetsEqual(a.allowed_purposes, b.allowed_purposes)
  );
}

function decisionsEqual(a: Decision, b: Decision): boolean {
  return (
    a.decision_id === b.decision_id &&
    a.authority_id === b.authority_id &&
    a.effect === b.effect &&
    a.issued === b.issued &&
    a.expiry === b.expiry &&
    a.path === b.path &&
    a.revision === b.revision &&
    a.publisher === b.publisher &&
    a.artifact_digest === b.artifact_digest &&
    a.sdk_manifest_digest === b.sdk_manifest_digest &&
    a.resolver_digest === b.resolver_digest &&
    a.consumer === b.consumer &&
    a.scope === b.scope &&
    a.purpose === b.purpose &&
    a.format_profile === b.format_profile
  );
}

function revisionKeyString(k: RevisionKey): string {
  return JSON.stringify([k.path, k.revision, k.publisher, k.artifact_digest]);
}

function isValidRevisionKey(value: unknown, errors: Set<string>): boolean {
  if (!isPlainObject(value)) {
    return false;
  }
  if (!checkExactKeys(value, REVISION_KEY_KEYS, errors)) {
    return false;
  }
  return (
    isNonEmptyStr(value["path"]) &&
    isNonEmptyStr(value["revision"]) &&
    isNonEmptyStr(value["publisher"]) &&
    isTypedDigest(value["artifact_digest"])
  );
}

function validateInput(input: unknown): { errors: string[]; policyId: string } {
  const errors = new Set<string>();
  let policyId = "unknown";

  if (!isPlainObject(input)) {
    return { errors: ["invalid-shape"], policyId };
  }

  checkExactKeys(input, TOP_KEYS, errors);

  const policyRaw = hasOwn(input, "policy") ? input["policy"] : undefined;
  if (isPlainObject(policyRaw) && hasOwn(policyRaw, "policy_id") && isNonEmptyStr(policyRaw["policy_id"])) {
    policyId = policyRaw["policy_id"];
  }

  if (hasOwn(input, "now") && !isNonNegSafeInt(input["now"])) {
    errors.add("invalid-now");
  }

  const reqRaw = hasOwn(input, "request") ? input["request"] : undefined;
  const factsRaw = hasOwn(input, "facts") ? input["facts"] : undefined;
  const ctxRaw = hasOwn(input, "context") ? input["context"] : undefined;
  const decRaw = hasOwn(input, "decisions") ? input["decisions"] : undefined;
  const stateRaw = hasOwn(input, "revocation_state") ? input["revocation_state"] : undefined;

  if (hasOwn(input, "request") && !isPlainObject(reqRaw)) {
    errors.add("invalid-request-type");
  }
  if (hasOwn(input, "facts") && !isPlainObject(factsRaw)) {
    errors.add("invalid-facts-type");
  }
  if (hasOwn(input, "context") && !isPlainObject(ctxRaw)) {
    errors.add("invalid-context-type");
  }
  if (hasOwn(input, "policy") && !isPlainObject(policyRaw)) {
    errors.add("invalid-policy-type");
  }
  if (hasOwn(input, "revocation_state") && !isPlainObject(stateRaw)) {
    errors.add("invalid-state-type");
  }
  if (hasOwn(input, "decisions") && !isDenseArray(decRaw)) {
    errors.add("invalid-decisions-type");
  }

  if (errors.size > 0 && (
    !isPlainObject(reqRaw) ||
    !isPlainObject(factsRaw) ||
    !isPlainObject(ctxRaw) ||
    !isPlainObject(policyRaw) ||
    !isPlainObject(stateRaw) ||
    !isDenseArray(decRaw)
  )) {
    return { errors: sortedUnique(errors), policyId };
  }

  if (!isPlainObject(reqRaw) || !isPlainObject(factsRaw) || !isPlainObject(ctxRaw) ||
      !isPlainObject(policyRaw) || !isPlainObject(stateRaw) || !isDenseArray(decRaw)) {
    return { errors: sortedUnique(errors), policyId };
  }

  // Request validation
  checkExactKeys(reqRaw, REQUEST_KEYS, errors);
  for (const field of ["path", "revision", "publisher", "consumer", "scope", "purpose"] as const) {
    if (hasOwn(reqRaw, field) && !isNonEmptyStr(reqRaw[field])) {
      errors.add(`invalid-request-${field}`);
    }
  }
  if (hasOwn(reqRaw, "format_profile") && (typeof reqRaw["format_profile"] !== "string" || !ALLOWED_PROFILES.has(reqRaw["format_profile"]))) {
    errors.add("invalid-format-profile");
  }
  if (hasOwn(reqRaw, "artifact_digest") && !isTypedDigest(reqRaw["artifact_digest"])) {
    errors.add("invalid-request-artifact-digest");
  }
  if (hasOwn(reqRaw, "sdk_manifest_digest") && !isTypedDigest(reqRaw["sdk_manifest_digest"])) {
    errors.add("invalid-request-sdk-manifest-digest");
  }
  if (hasOwn(reqRaw, "resolver_digest") && reqRaw["resolver_digest"] !== null && !isTypedDigest(reqRaw["resolver_digest"])) {
    errors.add("invalid-request-resolver-digest");
  }
  if (hasOwn(reqRaw, "locator") && reqRaw["locator"] !== null && !isNonEmptyStr(reqRaw["locator"])) {
    errors.add("invalid-request-locator");
  }
  if (hasOwn(reqRaw, "is_dependency") && !isBool(reqRaw["is_dependency"])) {
    errors.add("invalid-request-is-dependency");
  }
  if (hasOwn(reqRaw, "parent_revision_id") && reqRaw["parent_revision_id"] !== null && !isNonEmptyStr(reqRaw["parent_revision_id"])) {
    errors.add("invalid-request-parent-revision-id");
  }

  // Facts validation
  checkExactKeys(factsRaw, FACTS_KEYS, errors);
  if (hasOwn(factsRaw, "artifact_verified") && !isBool(factsRaw["artifact_verified"])) {
    errors.add("invalid-facts-artifact-verified");
  }
  if (hasOwn(factsRaw, "mandate_active") && !isBool(factsRaw["mandate_active"])) {
    errors.add("invalid-facts-mandate-active");
  }
  if (hasOwn(factsRaw, "historical_replay_only") && !isBool(factsRaw["historical_replay_only"])) {
    errors.add("invalid-facts-historical-replay-only");
  }
  if (hasOwn(factsRaw, "publisher") && factsRaw["publisher"] !== null && !isNonEmptyStr(factsRaw["publisher"])) {
    errors.add("invalid-facts-publisher");
  }
  if (hasOwn(factsRaw, "mandate_id") && factsRaw["mandate_id"] !== null && !isNonEmptyStr(factsRaw["mandate_id"])) {
    errors.add("invalid-facts-mandate-id");
  }
  if (hasOwn(factsRaw, "mandate_expiry") && factsRaw["mandate_expiry"] !== null && !isNonNegSafeInt(factsRaw["mandate_expiry"])) {
    errors.add("invalid-mandate-expiry");
  }
  if (hasOwn(factsRaw, "artifact_digest") && factsRaw["artifact_digest"] !== null && !isTypedDigest(factsRaw["artifact_digest"])) {
    errors.add("invalid-facts-artifact-digest");
  }
  if (hasOwn(factsRaw, "sdk_manifest_digest") && factsRaw["sdk_manifest_digest"] !== null && !isTypedDigest(factsRaw["sdk_manifest_digest"])) {
    errors.add("invalid-facts-sdk-manifest-digest");
  }
  if (hasOwn(factsRaw, "resolver_digest") && factsRaw["resolver_digest"] !== null && !isTypedDigest(factsRaw["resolver_digest"])) {
    errors.add("invalid-facts-resolver-digest");
  }
  if (hasOwn(factsRaw, "allowed_locators") && factsRaw["allowed_locators"] !== null && !isStrArray(factsRaw["allowed_locators"])) {
    errors.add("invalid-facts-allowed-locators");
  }
  if (hasOwn(factsRaw, "evidence_signals") && !isStrArray(factsRaw["evidence_signals"])) {
    errors.add("invalid-facts-evidence-signals");
  }

  // Context validation
  checkExactKeys(ctxRaw, CONTEXT_KEYS, errors);
  if (hasOwn(ctxRaw, "consumer") && !isNonEmptyStr(ctxRaw["consumer"])) {
    errors.add("invalid-context-consumer");
  }
  if (hasOwn(ctxRaw, "mode") && !isNonEmptyStr(ctxRaw["mode"])) {
    errors.add("invalid-context-mode");
  }
  if (hasOwn(ctxRaw, "authorized_authorities")) {
    const auths = ctxRaw["authorized_authorities"];
    if (!isDenseArray(auths)) {
      errors.add("invalid-context-authorities");
    } else {
      const seenAuth = new Map<string, AuthorityRule>();
      for (const rule of auths) {
        if (!isPlainObject(rule)) {
          errors.add("invalid-authority-rule");
          continue;
        }
        const keysOk = checkExactKeys(rule, AUTHORITY_KEYS, errors);
        let ruleValid = keysOk;
        if (hasOwn(rule, "authority_id") && !isNonEmptyStr(rule["authority_id"])) {
          errors.add("invalid-authority-id");
          continue;
        }
        if (!hasOwn(rule, "authority_id")) {
          continue;
        }
        if (hasOwn(rule, "level") && (typeof rule["level"] !== "string" || !ALLOWED_LEVELS.has(rule["level"]))) {
          errors.add("invalid-authority-level");
          ruleValid = false;
        }
        if (hasOwn(rule, "can_allow") && !isBool(rule["can_allow"])) {
          errors.add("invalid-authority-can-allow");
          ruleValid = false;
        }
        if (hasOwn(rule, "can_deny") && !isBool(rule["can_deny"])) {
          errors.add("invalid-authority-can-deny");
          ruleValid = false;
        }
        if (hasOwn(rule, "required") && !isBool(rule["required"])) {
          errors.add("invalid-authority-required");
          ruleValid = false;
        }
        if (hasOwn(rule, "allowed_scopes") && !isStrArray(rule["allowed_scopes"])) {
          errors.add("invalid-authority-allowed-scopes");
          ruleValid = false;
        }
        if (hasOwn(rule, "allowed_purposes") && !isStrArray(rule["allowed_purposes"])) {
          errors.add("invalid-authority-allowed-purposes");
          ruleValid = false;
        }
        if (ruleValid) {
          const typedRule = rule as unknown as AuthorityRule;
          const prev = seenAuth.get(typedRule.authority_id);
          if (prev !== undefined && !authorityRulesEqual(prev, typedRule)) {
            errors.add(`conflicting-authority-rule:${typedRule.authority_id}`);
          }
          seenAuth.set(typedRule.authority_id, typedRule);
        }
      }
    }
  }

  // Policy validation
  checkExactKeys(policyRaw, POLICY_KEYS, errors);
  if (hasOwn(policyRaw, "policy_id") && !isNonEmptyStr(policyRaw["policy_id"])) {
    errors.add("invalid-policy-id");
  }
  if (hasOwn(policyRaw, "lifetime") && policyRaw["lifetime"] !== null && !isNonNegSafeInt(policyRaw["lifetime"])) {
    errors.add("invalid-policy-lifetime");
  }
  if (hasOwn(policyRaw, "freshness") && policyRaw["freshness"] !== null && !isNonNegSafeInt(policyRaw["freshness"])) {
    errors.add("invalid-policy-freshness");
  }
  if (hasOwn(policyRaw, "permits") && !isBool(policyRaw["permits"])) {
    errors.add("invalid-policy-permits");
  }
  if (hasOwn(policyRaw, "require_resolver_digest") && !isBool(policyRaw["require_resolver_digest"])) {
    errors.add("invalid-policy-require-resolver-digest");
  }

  // RevocationState validation
  checkExactKeys(stateRaw, STATE_KEYS, errors);
  if (hasOwn(stateRaw, "known") && !isBool(stateRaw["known"])) {
    errors.add("invalid-state-known");
  }
  if (hasOwn(stateRaw, "state_source_verified") && !isBool(stateRaw["state_source_verified"])) {
    errors.add("invalid-state-source-verified");
  }
  if (hasOwn(stateRaw, "state_version") && !isNonNegSafeInt(stateRaw["state_version"])) {
    errors.add("invalid-state-version");
  }
  if (hasOwn(stateRaw, "min_known_version") && !isNonNegSafeInt(stateRaw["min_known_version"])) {
    errors.add("invalid-min-known-version");
  }
  if (hasOwn(stateRaw, "verified_active_at") && stateRaw["verified_active_at"] !== null && !isNonNegSafeInt(stateRaw["verified_active_at"])) {
    errors.add("invalid-verified-active-at");
  }
  if (hasOwn(stateRaw, "revoked_decisions") && !isStrArray(stateRaw["revoked_decisions"])) {
    errors.add("invalid-state-revoked-decisions");
  }
  if (hasOwn(stateRaw, "revoked_mandates") && !isStrArray(stateRaw["revoked_mandates"])) {
    errors.add("invalid-state-revoked-mandates");
  }
  if (hasOwn(stateRaw, "revoked_revisions")) {
    const revs = stateRaw["revoked_revisions"];
    if (!isDenseArray(revs)) {
      errors.add("invalid-state-revoked-revisions");
    } else {
      for (const entry of revs) {
        if (!isValidRevisionKey(entry, errors)) {
          errors.add("invalid-state-revoked-revision-entry");
        }
      }
    }
  }

  // Decisions validation
  for (const d of decRaw) {
    if (!isPlainObject(d)) {
      errors.add("invalid-decision-type");
      continue;
    }
    checkExactKeys(d, DECISION_KEYS, errors);
    if (hasOwn(d, "decision_id") && !isNonEmptyStr(d["decision_id"])) {
      errors.add("invalid-decision-id");
    }
    if (hasOwn(d, "authority_id") && !isNonEmptyStr(d["authority_id"])) {
      errors.add("invalid-decision-authority-id");
    }
    if (hasOwn(d, "effect") && (typeof d["effect"] !== "string" || !ALLOWED_EFFECTS.has(d["effect"]))) {
      errors.add("invalid-decision-effect");
    }
    if (hasOwn(d, "issued") && !isNonNegSafeInt(d["issued"])) {
      errors.add("invalid-decision-issued");
    }
    if (hasOwn(d, "expiry") && d["expiry"] !== null && !isNonNegSafeInt(d["expiry"])) {
      errors.add("invalid-decision-expiry");
    }
    if (hasOwn(d, "format_profile") && d["format_profile"] !== null && (typeof d["format_profile"] !== "string" || !ALLOWED_PROFILES.has(d["format_profile"]))) {
      errors.add("invalid-decision-format-profile");
    }
    for (const optStr of ["path", "revision", "publisher", "consumer", "scope", "purpose"] as const) {
      if (hasOwn(d, optStr) && d[optStr] !== null && !isNonEmptyStr(d[optStr])) {
        errors.add(`invalid-decision-${optStr}`);
      }
    }
    for (const optDig of ["artifact_digest", "sdk_manifest_digest", "resolver_digest"] as const) {
      if (hasOwn(d, optDig) && d[optDig] !== null && !isTypedDigest(d[optDig])) {
        errors.add(`invalid-decision-${optDig}`);
      }
    }
  }

  return { errors: sortedUnique(errors), policyId };
}

function deduplicateAndDetectConflicts(
  decisions: readonly Decision[],
): { canonical: Decision[]; conflictIds: string[] } {
  const byId = new Map<string, Decision>();
  const conflicts = new Set<string>();
  for (const d of decisions) {
    const existing = byId.get(d.decision_id);
    if (existing === undefined) {
      byId.set(d.decision_id, d);
    } else if (!decisionsEqual(existing, d)) {
      conflicts.add(d.decision_id);
    }
  }
  const sortedKeys = Array.from(byId.keys()).sort(compareCodePoints);
  const canonical = sortedKeys.map((k) => byId.get(k)!);
  return { canonical, conflictIds: sortedUnique(conflicts) };
}

function matchesExactBinding(
  d: Decision,
  request: Request,
  resolverRequired: boolean,
): { exact: boolean; reasons: string[] } {
  const reasons: string[] = [];
  const requiredPairs: readonly [string, string | null, string][] = [
    ["path", d.path, request.path],
    ["revision", d.revision, request.revision],
    ["publisher", d.publisher, request.publisher],
    ["artifact_digest", d.artifact_digest, request.artifact_digest],
    ["sdk_manifest_digest", d.sdk_manifest_digest, request.sdk_manifest_digest],
    ["consumer", d.consumer, request.consumer],
    ["scope", d.scope, request.scope],
    ["purpose", d.purpose, request.purpose],
  ];
  for (const [name, decVal, reqVal] of requiredPairs) {
    if (decVal === null) {
      reasons.push(`incomplete-binding:${name}`);
    } else if (decVal !== reqVal) {
      reasons.push(`binding-mismatch:${name}`);
    }
  }

  if (d.format_profile !== null && d.format_profile !== request.format_profile) {
    reasons.push("binding-mismatch:format_profile");
  }

  if (resolverRequired) {
    if (d.resolver_digest === null) {
      reasons.push("incomplete-binding:resolver_digest");
    } else if (d.resolver_digest !== request.resolver_digest) {
      reasons.push("binding-mismatch:resolver_digest");
    }
  } else if (d.resolver_digest !== null && d.resolver_digest !== request.resolver_digest) {
    reasons.push("binding-mismatch:resolver_digest");
  }

  return { exact: reasons.length === 0, reasons };
}

function matchesDenyScope(d: Decision, request: Request): boolean {
  const checks: readonly [string | null, string | null][] = [
    [d.path, request.path],
    [d.revision, request.revision],
    [d.publisher, request.publisher],
    [d.artifact_digest, request.artifact_digest],
    [d.sdk_manifest_digest, request.sdk_manifest_digest],
    [d.resolver_digest, request.resolver_digest],
    [d.consumer, request.consumer],
    [d.scope, request.scope],
    [d.purpose, request.purpose],
  ];
  for (const [decVal, reqVal] of checks) {
    if (decVal !== null && decVal !== reqVal) {
      return false;
    }
  }
  if (d.format_profile !== null && d.format_profile !== request.format_profile) {
    return false;
  }
  return true;
}

/** Synchronous pure consumer trust evaluator conforming to Q04-RC.21. */
export function evaluate(input: unknown): EvaluationResult {
  // 1. Strict shape, own-key, type, container, and digest validation.
  const { errors, policyId } = validateInput(input);
  if (errors.length > 0) {
    return makeResult("invalid-input", errors, [], [], policyId);
  }

  const typed = input as EvaluationInput;
  const {
    now,
    request,
    facts,
    context,
    decisions,
    policy,
    revocation_state: state,
  } = typed;

  // 2. Deduplicate exact duplicate decisions and reject conflicting IDs.
  const { canonical: canonicalDecisions, conflictIds } = deduplicateAndDetectConflicts(decisions);
  if (conflictIds.length > 0) {
    return makeResult(
      "conflict",
      conflictIds.map((cid) => `conflicting-decision-id:${cid}`),
      [],
      [],
      policyId,
    );
  }

  const revokedDecisions = new Set<string>(state.revoked_decisions);
  const revokedMandates = new Set<string>(state.revoked_mandates);
  const revokedRevisions = new Set<string>(state.revoked_revisions.map(revisionKeyString));
  const allowedLocators = facts.allowed_locators === null ? null : new Set<string>(facts.allowed_locators);

  const authorities = new Map<string, AuthorityRule>();
  for (const rule of context.authorized_authorities) {
    authorities.set(rule.authority_id, rule);
  }

  const resolverRequired =
    request.format_profile === RESOLVER_REQUIRED_PROFILE || policy.require_resolver_digest;

  const reqRevKey = revisionKeyString({
    path: request.path,
    revision: request.revision,
    publisher: request.publisher,
    artifact_digest: request.artifact_digest,
  });

  const reasons = new Set<string>();
  const ignored = new Set<string>();

  for (const sig of facts.evidence_signals) {
    reasons.add(`non-trust-signal:${sig}`);
  }

  // 3. Object-level revocation and state integrity checks (highest priority).
  if (state.state_version < state.min_known_version) {
    return makeResult(
      "stop-and-review",
      [...reasons, "state-rollback-detected"],
      [],
      [],
      policyId,
      true,
    );
  }

  if (revokedRevisions.has(reqRevKey)) {
    return makeResult(
      "stop-and-review",
      [...reasons, "revision-revoked"],
      [],
      [],
      policyId,
    );
  }

  if (facts.mandate_id !== null && revokedMandates.has(facts.mandate_id)) {
    return makeResult(
      "stop-and-review",
      [...reasons, "mandate-revoked"],
      [],
      [],
      policyId,
    );
  }

  // 4. State availability and external verification checks.
  if (!state.state_source_verified) {
    return makeResult(
      "unconfirmed",
      [...reasons, "state-source-unverified"],
      [],
      [],
      policyId,
      true,
    );
  }

  if (!state.known) {
    return makeResult(
      "unconfirmed",
      [...reasons, "local-state-lost"],
      [],
      [],
      policyId,
      true,
    );
  }

  if (facts.historical_replay_only) {
    return makeResult(
      "unconfirmed",
      [...reasons, "historical-replay-does-not-authorize"],
      [],
      [],
      policyId,
    );
  }

  // 5. Consumer context match and explicit host-verified artifact/mandate/source facts.
  if (request.consumer !== context.consumer) {
    return makeResult(
      "unconfirmed",
      [...reasons, "consumer-context-mismatch"],
      [],
      [],
      policyId,
    );
  }

  if (!facts.artifact_verified) {
    return makeResult(
      "unconfirmed",
      [...reasons, "artifact-not-verified"],
      [],
      [],
      policyId,
    );
  }

  const missingFacts = new Set<string>();
  if (facts.publisher === null) {
    missingFacts.add("missing-fact:publisher");
  }
  if (facts.artifact_digest === null) {
    missingFacts.add("missing-fact:artifact_digest");
  }
  if (facts.sdk_manifest_digest === null) {
    missingFacts.add("missing-fact:sdk_manifest_digest");
  }
  if (facts.mandate_id === null) {
    missingFacts.add("missing-fact:mandate_id");
    if (revokedMandates.size > 0) {
      missingFacts.add("cannot-check-mandate-revocation");
    }
  }
  if (missingFacts.size > 0) {
    return makeResult("unconfirmed", [...reasons, ...missingFacts], [], [], policyId);
  }

  if (facts.publisher !== request.publisher) {
    return makeResult("unconfirmed", [...reasons, "facts-publisher-mismatch"], [], [], policyId);
  }
  if (facts.artifact_digest !== request.artifact_digest) {
    return makeResult("unconfirmed", [...reasons, "facts-artifact-digest-mismatch"], [], [], policyId);
  }
  if (facts.sdk_manifest_digest !== request.sdk_manifest_digest) {
    return makeResult("unconfirmed", [...reasons, "facts-sdk-manifest-digest-mismatch"], [], [], policyId);
  }

  if (resolverRequired) {
    if (request.resolver_digest === null) {
      return makeResult("required-input-missing", [...reasons, "missing-resolver-digest"], [], [], policyId);
    }
    if (facts.resolver_digest === null) {
      return makeResult("unconfirmed", [...reasons, "missing-fact:resolver_digest"], [], [], policyId);
    }
    if (facts.resolver_digest !== request.resolver_digest) {
      return makeResult("unconfirmed", [...reasons, "facts-resolver-digest-mismatch"], [], [], policyId);
    }
  } else if (facts.resolver_digest !== null && facts.resolver_digest !== request.resolver_digest) {
    return makeResult("unconfirmed", [...reasons, "facts-resolver-digest-mismatch"], [], [], policyId);
  }

  if (allowedLocators !== null) {
    if (request.locator === null) {
      return makeResult("unconfirmed", [...reasons, "missing-locator"], [], [], policyId);
    }
    if (!allowedLocators.has(request.locator)) {
      return makeResult("unconfirmed", [...reasons, "locator-not-allowed"], [], [], policyId);
    }
  }

  // 6. Classify decisions against consumer authorities, revocations, and bindings.
  const activeDenies: Decision[] = [];
  const matchingAllowsBeforeTime: Decision[] = [];
  const revokedMatchingAllows: string[] = [];
  const mismatchReasons = new Set<string>();
  let unauthorizedSeen = false;

  for (const d of canonicalDecisions) {
    const auth = authorities.get(d.authority_id);
    if (auth === undefined) {
      ignored.add(d.decision_id);
      unauthorizedSeen = true;
      mismatchReasons.add("unauthorized-authority");
      continue;
    }

    if (!auth.allowed_scopes.includes(request.scope)) {
      ignored.add(d.decision_id);
      mismatchReasons.add("authority-scope-not-allowed");
      continue;
    }

    if (!auth.allowed_purposes.includes(request.purpose)) {
      ignored.add(d.decision_id);
      mismatchReasons.add("authority-purpose-not-allowed");
      continue;
    }

    if (d.effect === "deny") {
      if (!auth.can_deny) {
        ignored.add(d.decision_id);
        mismatchReasons.add("authority-cannot-deny");
        continue;
      }
      if (revokedDecisions.has(d.decision_id)) {
        ignored.add(d.decision_id);
        continue;
      }
      if (!matchesDenyScope(d, request)) {
        ignored.add(d.decision_id);
        continue;
      }
      if (now < d.issued) {
        ignored.add(d.decision_id);
        continue;
      }
      if (d.expiry !== null && now >= d.expiry) {
        ignored.add(d.decision_id);
        continue;
      }
      activeDenies.push(d);
      continue;
    }

    // effect === "allow"
    if (!auth.can_allow) {
      ignored.add(d.decision_id);
      mismatchReasons.add("authority-cannot-allow");
      continue;
    }

    const bind = matchesExactBinding(d, request, resolverRequired);
    if (!bind.exact) {
      ignored.add(d.decision_id);
      for (const r of bind.reasons) mismatchReasons.add(r);
      continue;
    }

    if (revokedDecisions.has(d.decision_id)) {
      revokedMatchingAllows.push(d.decision_id);
      ignored.add(d.decision_id);
      continue;
    }

    matchingAllowsBeforeTime.push(d);
  }

  // 7. Active explicit deny from an authorized source overrides allows.
  if (activeDenies.length > 0) {
    return makeResult(
      "denied",
      [...reasons, "explicit-deny"],
      activeDenies.map((d) => d.decision_id),
      ignored,
      policyId,
    );
  }

  // 8. If all exact-matching allows were individually revoked, stop and review.
  if (matchingAllowsBeforeTime.length === 0 && revokedMatchingAllows.length > 0) {
    return makeResult(
      "stop-and-review",
      [...reasons, "decision-revoked"],
      revokedMatchingAllows,
      ignored,
      policyId,
    );
  }

  // 9. Missing exact-matching allow vs missing required authority.
  const requiredAuthIds = sortedUnique(
    context.authorized_authorities
      .filter(
        (rule) =>
          rule.required &&
          rule.allowed_scopes.includes(request.scope) &&
          rule.allowed_purposes.includes(request.purpose),
      )
      .map((rule) => rule.authority_id),
  );
  const reqAuthIdSet = new Set<string>(requiredAuthIds);
  const reqCannotAllowReasons = context.authorized_authorities
    .filter((rule) => reqAuthIdSet.has(rule.authority_id) && !rule.can_allow)
    .map((rule) => `required-authority-cannot-allow:${rule.authority_id}`);

  if (matchingAllowsBeforeTime.length === 0) {
    if (requiredAuthIds.length > 0) {
      const missingReq = requiredAuthIds;
      if (reqCannotAllowReasons.length > 0) {
        return makeResult(
          "required-input-missing",
          [
            ...reasons,
            ...mismatchReasons,
            ...reqCannotAllowReasons,
            ...missingReq.map((aid) => `missing-required-authority:${aid}`),
          ],
          [],
          ignored,
          policyId,
        );
      }
      if (mismatchReasons.size === 0) {
        return makeResult(
          "required-input-missing",
          [
            ...reasons,
            ...reqCannotAllowReasons,
            ...missingReq.map((aid) => `missing-required-authority:${aid}`),
          ],
          [],
          ignored,
          policyId,
        );
      }
      const hasBindOrIncomplete = Array.from(mismatchReasons).some(
        (r) => r.startsWith("binding-mismatch:") || r.startsWith("incomplete-binding:"),
      );
      if (unauthorizedSeen && !hasBindOrIncomplete) {
        return makeResult(
          "required-input-missing",
          [
            ...reasons,
            ...mismatchReasons,
            ...reqCannotAllowReasons,
            ...missingReq.map((aid) => `missing-required-authority:${aid}`),
          ],
          [],
          ignored,
          policyId,
        );
      }
    }
    const finalReasons = new Set<string>(reasons);
    if (mismatchReasons.size > 0) {
      for (const r of mismatchReasons) finalReasons.add(r);
    } else {
      finalReasons.add("no-explicit-grant");
    }
    if (request.is_dependency) {
      finalReasons.add("dependency-requires-own-grant");
    }
    return makeResult("unconfirmed", finalReasons, [], ignored, policyId);
  }

  // 10. Check required authorities are satisfied by valid matching allows.
  if (requiredAuthIds.length > 0) {
    const covered = new Set<string>(matchingAllowsBeforeTime.map((d) => d.authority_id));
    const missingReq = requiredAuthIds.filter((aid) => !covered.has(aid));
    if (missingReq.length > 0) {
      const nextIgnored = new Set<string>(ignored);
      for (const d of matchingAllowsBeforeTime) nextIgnored.add(d.decision_id);
      return makeResult(
        "required-input-missing",
        [
          ...reasons,
          ...reqCannotAllowReasons,
          ...missingReq.map((aid) => `missing-required-authority:${aid}`),
        ],
        [],
        nextIgnored,
        policyId,
      );
    }
  }

  // 11. Never grant execution or non-review purposes from this laboratory model.
  if (request.purpose !== "review") {
    return makeResult(
      "denied",
      [...reasons, "execution-not-permitted-in-lab-review"],
      matchingAllowsBeforeTime.map((d) => d.decision_id),
      ignored,
      policyId,
    );
  }

  // 12. Mandate and policy gates.
  if (!facts.mandate_active) {
    return makeResult(
      "denied",
      [...reasons, "mandate-inactive"],
      matchingAllowsBeforeTime.map((d) => d.decision_id),
      ignored,
      policyId,
    );
  }
  if (!policy.permits) {
    return makeResult(
      "denied",
      [...reasons, "policy-blocks"],
      matchingAllowsBeforeTime.map((d) => d.decision_id),
      ignored,
      policyId,
    );
  }

  // 13. Temporal checks per decision (Q04-RC.2.1 exact boundary semantics).
  const validAllows: Decision[] = [];
  const beforeGrantIds: string[] = [];
  const expiredIds: string[] = [];
  const expiredReasons = new Set<string>();

  for (const d of matchingAllowsBeforeTime) {
    if (now < d.issued) {
      beforeGrantIds.push(d.decision_id);
      ignored.add(d.decision_id);
      continue;
    }
    if (d.expiry !== null && now >= d.expiry) {
      expiredIds.push(d.decision_id);
      expiredReasons.add("explicit-expiry");
      ignored.add(d.decision_id);
      continue;
    }
    if (policy.lifetime !== null && now - d.issued >= policy.lifetime) {
      expiredIds.push(d.decision_id);
      expiredReasons.add("lifetime-exceeded");
      ignored.add(d.decision_id);
      continue;
    }
    validAllows.push(d);
  }

  if (validAllows.length === 0) {
    if (beforeGrantIds.length > 0 && expiredIds.length === 0) {
      return makeResult("denied", [...reasons, "before-grant"], beforeGrantIds, ignored, policyId);
    }
    const exp = expiredReasons.size > 0 ? expiredReasons : new Set<string>(["expired"]);
    return makeResult("expired", [...reasons, ...exp], expiredIds, ignored, policyId);
  }

  // Required authorities must remain covered AFTER temporal filtering.
  if (requiredAuthIds.length > 0) {
    const coveredValid = new Set<string>(validAllows.map((d) => d.authority_id));
    const missingValidReq = requiredAuthIds.filter((aid) => !coveredValid.has(aid));
    if (missingValidReq.length > 0) {
      const nextIgnored = new Set<string>(ignored);
      for (const d of validAllows) nextIgnored.add(d.decision_id);
      return makeResult(
        "required-input-missing",
        [
          ...reasons,
          ...reqCannotAllowReasons,
          ...missingValidReq.map((aid) => `missing-required-authority:${aid}`),
        ],
        [],
        nextIgnored,
        policyId,
      );
    }
  }

  // 14. Mandate expiry check.
  if (facts.mandate_expiry !== null && now >= facts.mandate_expiry) {
    return makeResult(
      "expired",
      [...reasons, "mandate-expired"],
      validAllows.map((d) => d.decision_id),
      ignored,
      policyId,
    );
  }

  // 15. Status freshness check (Q04-RC.2.1 exact boundary semantics).
  const stamp = state.verified_active_at;
  if (policy.freshness !== null) {
    if (stamp === null) {
      return makeResult(
        "status-required",
        [...reasons, "status-missing"],
        validAllows.map((d) => d.decision_id),
        ignored,
        policyId,
        true,
      );
    }
    if (stamp > now) {
      return makeResult(
        "status-required",
        [...reasons, "status-in-future"],
        validAllows.map((d) => d.decision_id),
        ignored,
        policyId,
        true,
      );
    }
    if (now - stamp >= policy.freshness) {
      return makeResult(
        "status-required",
        [...reasons, "status-stale"],
        validAllows.map((d) => d.decision_id),
        ignored,
        policyId,
        true,
      );
    }
  }

  const finalReasons = new Set<string>(reasons);
  finalReasons.add("exact-match-verified");
  if (revokedMatchingAllows.length > 0) {
    finalReasons.add("independent-valid-decision-used");
  }
  return makeResult(
    "lab-review-only",
    finalReasons,
    validAllows.map((d) => d.decision_id),
    ignored,
    policyId,
  );
}
