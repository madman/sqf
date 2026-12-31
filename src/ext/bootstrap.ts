import { lstatSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  canonicalDigest,
  canonicalJsonBytes,
  compareAscii,
  isDigest,
  parseStrictExtJsonBytes,
  readSafeRegularFile,
} from "./canonical.js";
import { replayLocalLock, resolveLocalLock } from "./lock.js";
import type {
  AnyPolicyBundleSpec,
  ActivationSpec,
  AdoptionSpec,
  BootstrapSpec,
  BootstrapTrustAnchor,
  DependencyGraph,
  EffectiveContext,
  ExtFailure,
  FactoryPackSpec,
  LanguageSource,
  LockRecord,
  MarkerRule,
  SupportedLanguage,
} from "./types.js";
import {
  validateActivation,
  validateAdoption,
  validateBootstrap,
  validateFactoryPack,
  validateLocalOptions,
  validateMarker,
  validatePolicyBundle,
} from "./validate.js";

const MAX_LOCAL_CONFIG_BYTES = 2048;

function fail(reason: string, detail?: string): ExtFailure {
  return detail !== undefined ? { ok: false, reason, detail } : { ok: false, reason };
}

export interface BootstrapInput {
  /** Independent caller-provided trust anchors (never read from untrusted repo files). */
  readonly trust: BootstrapTrustAnchor;
  /** Raw bytes of bootstrap/1. */
  readonly bootstrapBytes: Uint8Array;
  /** Raw bytes of factory-pack/1. */
  readonly packBytes: Uint8Array;
  /** Raw bytes of policy-bundle/1 or policy-bundle/2 (quality policy, separate from resolution policy/1). */
  readonly policyBundleBytes: Uint8Array;
  /** Raw bytes of marker/1[] array. */
  readonly markersBytes: Uint8Array;
  /** Raw bytes of adoption/1. */
  readonly adoptionBytes: Uint8Array;
  /** Raw bytes of activation/1 (absent if product has no activation). */
  readonly activationBytes: Uint8Array | null;
  /** E-03 resolution inputs. */
  readonly desiredBytes: Uint8Array;
  readonly resolutionPolicyBytes: Uint8Array;
  readonly catalogBytes: Uint8Array;
  readonly blobs: ReadonlyMap<string, Uint8Array>;
  /** Optional product worktree root (checked read-only for optional .sqf/lock.json & .sqf/config.yaml). */
  readonly worktreeRoot?: string;
  /**
   * Context digest bound into effective/1.
   * For this local profile, this MUST be the captured LocalSubject's `manifestDigest`
   * (enforced by `buildReplayExtraFiles` and `replayFromFiles`).
   */
  readonly contextDigest: string;
  /** Optional plan digest to bind into effective/1; defaults to canonical digest of obligations. */
  readonly planDigest?: string;
}

export interface BootstrapSuccess {
  readonly ok: true;
  readonly effective: EffectiveContext;
  readonly effectiveDigest: string;
  readonly bootstrap: BootstrapSpec;
  readonly bootstrapDigest: string;
  readonly pack: FactoryPackSpec;
  readonly packDigest: string;
  readonly policyBundle: AnyPolicyBundleSpec;
  readonly policyBundleDigest: string;
  readonly adoption: AdoptionSpec;
  readonly adoptionDigest: string;
  readonly activation: ActivationSpec;
  readonly activationDigest: string;
  readonly markers: readonly MarkerRule[];
  readonly lock: LockRecord;
  readonly lockDigest: string;
  readonly graph: DependencyGraph;
  readonly graphDigest: string;
  readonly objects: Map<string, Uint8Array>;
  readonly language: SupportedLanguage;
  readonly languageSource: LanguageSource;
  /** No evidence has been evaluated during bootstrap; never emit Pass/Fail/Gate. */
  readonly assessmentStatus: "not-assessed";
}

export type BootstrapResult = BootstrapSuccess | ExtFailure;

function readLocalOverrides(
  worktreeRoot: string,
  bootstrap: BootstrapSpec,
  expectedLockDigest: string,
): { readonly ok: true; readonly language: SupportedLanguage; readonly languageSource: LanguageSource } | ExtFailure {
  const rootAbs = resolve(worktreeRoot);
  // Reject unsupported root .sqf.yaml (whether regular file or symlink).
  const rootYaml = join(rootAbs, ".sqf.yaml");
  try {
    lstatSync(rootYaml);
    return fail("unsupported-location", ".sqf.yaml");
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      return fail("unreadable", ".sqf.yaml");
    }
  }

  // Optional .sqf/lock.json may only confirm the factory-resolved lock digest; never written automatically.
  const pinRead = readSafeRegularFile(rootAbs, ".sqf/lock.json");
  if (pinRead.ok) {
    const pinParsed = parseStrictExtJsonBytes(pinRead.bytes);
    if (!pinParsed.ok) return pinParsed;
    let pinDigest: string;
    try {
      pinDigest = canonicalDigest(pinParsed.value);
    } catch {
      return fail("local-lock", "non-canonical");
    }
    if (pinDigest !== expectedLockDigest) {
      return fail("local-lock", `${pinDigest} !== ${expectedLockDigest}`);
    }
  } else if (pinRead.reason !== "missing-bytes") {
    return fail(pinRead.reason, ".sqf/lock.json");
  }

  // Optional .sqf/config.yaml: deliberately restricted YAML subset (only language: uk|en).
  const cfgRead = readSafeRegularFile(rootAbs, ".sqf/config.yaml", MAX_LOCAL_CONFIG_BYTES);
  if (!cfgRead.ok) {
    if (cfgRead.reason === "missing-bytes") {
      return { ok: true, language: bootstrap.language, languageSource: "factory" };
    }
    return fail(cfgRead.reason === "size" ? "local-file" : cfgRead.reason, ".sqf/config.yaml");
  }

  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(cfgRead.bytes).trim();
  } catch {
    return fail("invalid-utf8", ".sqf/config.yaml");
  }

  if (text !== "schema: local-options/1\nlanguage: uk" && text !== "schema: local-options/1\nlanguage: en") {
    return fail("local-field", ".sqf/config.yaml");
  }
  const lang = text.slice(-2) as SupportedLanguage;
  const optParsed = parseStrictExtJsonBytes(
    canonicalJsonBytes({ schema: "local-options/1", language: lang }),
  );
  if (!optParsed.ok) return optParsed;
  const optVal = validateLocalOptions(optParsed.value);
  if (!optVal.ok) return optVal;

  if (!bootstrap.allowLocal.includes("language")) {
    return fail("local-forbidden", "language");
  }

  return { ok: true, language: optVal.value.language, languageSource: "project" };
}

/**
 * Verify E-07 bootstrap, pack, policy-bundle, adoption, activation, marker pins,
 * E-03 local lock resolution, and optional local overrides.
 *
 * Notice:
 * - Zero hardcoded test owners, product names, digests, or expected answers.
 * - Never reads or modifies real ~/.sqf.
 * - Never creates or rewrites .sqf/config.yaml or .sqf/lock.json.
 * - Criticality stays "Unknown"; baseline and decision stay null.
 */
export function verifyAndPrepareBootstrap(input: BootstrapInput): BootstrapResult {
  if (typeof input.contextDigest !== "string" || !isDigest(input.contextDigest)) return fail("invalid-context");
  if (input.planDigest !== undefined && (typeof input.planDigest !== "string" || !isDigest(input.planDigest))) {
    return fail("invalid-plan");
  }
  const bParsed = parseStrictExtJsonBytes(input.bootstrapBytes);
  if (!bParsed.ok) return bParsed;
  const bVal = validateBootstrap(bParsed.value);
  if (!bVal.ok) return bVal;
  const bootstrap = bVal.value;
  const bootstrapDigest = canonicalDigest(bootstrap);

  if (bootstrapDigest !== input.trust.trustedBootstrapDigest) {
    return fail("untrusted-bootstrap", `${bootstrapDigest} !== ${input.trust.trustedBootstrapDigest}`);
  }

  const pParsed = parseStrictExtJsonBytes(input.packBytes);
  if (!pParsed.ok) return pParsed;
  const pVal = validateFactoryPack(pParsed.value);
  if (!pVal.ok) return pVal;
  const pack = pVal.value;
  const packDigest = canonicalDigest(pack);

  if (packDigest !== bootstrap.pack) {
    return fail("pack-pin", `${packDigest} !== ${bootstrap.pack}`);
  }

  const polParsed = parseStrictExtJsonBytes(input.policyBundleBytes);
  if (!polParsed.ok) return polParsed;
  const polVal = validatePolicyBundle(polParsed.value);
  if (!polVal.ok) return polVal;
  const policyBundle = polVal.value;
  const policyBundleDigest = canonicalDigest(policyBundle);

  if (policyBundleDigest !== pack.policy) {
    return fail("policy-pin", `${policyBundleDigest} !== ${pack.policy}`);
  }

  const aParsed = parseStrictExtJsonBytes(input.adoptionBytes);
  if (!aParsed.ok) return aParsed;
  const aVal = validateAdoption(aParsed.value);
  if (!aVal.ok) return aVal;
  const adoption = aVal.value;
  const adoptionDigest = canonicalDigest(adoption);

  if (
    adoption.state !== "adopted" ||
    !input.trust.authorizedAdopters.includes(adoption.issuer) ||
    adoptionDigest !== bootstrap.adoption ||
    adoption.pack !== packDigest ||
    adoption.policy !== policyBundleDigest
  ) {
    return fail("adoption", adoption.id);
  }

  if (input.activationBytes === null) {
    return fail("missing-activation", input.trust.expectedProduct);
  }

  const actParsed = parseStrictExtJsonBytes(input.activationBytes);
  if (!actParsed.ok) return actParsed;
  const actVal = validateActivation(actParsed.value);
  if (!actVal.ok) return actVal;
  const activation = actVal.value;
  const activationDigest = canonicalDigest(activation);

  if (
    activation.state !== "active" ||
    activation.adoption !== adoptionDigest ||
    activation.product !== input.trust.expectedProduct ||
    activation.id !== input.trust.expectedActivationId
  ) {
    return fail("activation", activation.id);
  }

  if (
    activation.scope !== input.trust.expectedScope ||
    adoption.scope !== bootstrap.scope ||
    activation.scope !== adoption.scope
  ) {
    return fail("scope", `${activation.scope}/${adoption.scope}/${bootstrap.scope}`);
  }

  const mParsed = parseStrictExtJsonBytes(input.markersBytes);
  if (!mParsed.ok) return mParsed;
  if (!Array.isArray(mParsed.value)) return fail("schema-marker");
  const markers: MarkerRule[] = [];
  for (const item of mParsed.value) {
    const mv = validateMarker(item);
    if (!mv.ok) return mv;
    markers.push(mv.value);
  }
  markers.sort((a, b) => compareAscii(a.type, b.type));
  const actualPins = markers.map((m) => ({
    type: m.type,
    revision: m.revision,
    digest: canonicalDigest(m),
  }));
  if (
    actualPins.length !== pack.markers.length ||
    canonicalDigest(actualPins) !== canonicalDigest(pack.markers)
  ) {
    return fail("marker-pin");
  }

  // Resolve and verify exact E-03 local lock.
  const resolved = resolveLocalLock({
    desiredBytes: input.desiredBytes,
    policyBytes: input.resolutionPolicyBytes,
    catalogBytes: input.catalogBytes,
    blobs: input.blobs,
  });
  if (!resolved.ok) return resolved;

  if (
    resolved.lockDigest !== pack.lock ||
    resolved.desiredDigest !== pack.desired ||
    resolved.lock.scope !== bootstrap.scope
  ) {
    return fail("lock-pin", `${resolved.lockDigest} !== ${pack.lock}`);
  }

  const replayed = replayLocalLock(resolved.lockDigest, resolved.objects);
  if (!replayed.ok) return replayed;

  let language: SupportedLanguage = bootstrap.language;
  let languageSource: LanguageSource = "factory";
  if (input.worktreeRoot !== undefined) {
    const localRes = readLocalOverrides(input.worktreeRoot, bootstrap, resolved.lockDigest);
    if (!localRes.ok) return localRes;
    language = localRes.language;
    languageSource = localRes.languageSource;
  }

  const planDigest = input.planDigest ?? canonicalDigest({
    schema: "policy-obligations-ref/1",
    policy: policyBundleDigest,
    obligations: policyBundle.obligations,
  });

  const effective: EffectiveContext = {
    schema: "effective/1",
    product: input.trust.expectedProduct,
    pack: packDigest,
    bootstrap: bootstrapDigest,
    adoption: adoptionDigest,
    activation: activationDigest,
    lock: resolved.lockDigest,
    context: input.contextDigest,
    policy: policyBundleDigest,
    plan: planDigest,
    language,
    languageSource,
    verifier: "import-only",
    criticality: "Unknown",
    baseline: null,
    decision: null,
  };
  const effectiveDigest = canonicalDigest(effective);

  return {
    ok: true,
    effective,
    effectiveDigest,
    bootstrap,
    bootstrapDigest,
    pack,
    packDigest,
    policyBundle,
    policyBundleDigest,
    adoption,
    adoptionDigest,
    activation,
    activationDigest,
    markers,
    lock: resolved.lock,
    lockDigest: resolved.lockDigest,
    graph: resolved.graph,
    graphDigest: resolved.graphDigest,
    objects: resolved.objects,
    language,
    languageSource,
    assessmentStatus: "not-assessed",
  };
}
