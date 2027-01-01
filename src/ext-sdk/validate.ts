/**
 * Strict validator and offline verifier for `ext-package/1` and `ext-package-envelope/1`.
 *
 * Pure zero-I/O, zero-network, zero-execution validation:
 * - Never executes code from any package.
 * - Never grants trust, rights, policy activation, lock changes, or Pass.
 * - Rejects unknown keys and explicitly flags forbidden authority fields.
 */

import {
  canonicalizeSdkJson,
  canonicalizeSdkJsonBytes,
  computeSdkDigest,
  isAsciiString,
  isSdkDigest,
  isSdkPathId,
  isSdkSafeRelPath,
  isSdkSemver,
  isSdkSimpleId,
  parseStrictSdkJsonBytes,
  type SdkJsonValue,
} from "./canonical.js";
import {
  EXT_SDK_CONTRACT_VERSION,
  EXT_SDK_ENVELOPE_SCHEMA,
  EXT_SDK_MARKER_SCHEMA,
  EXT_SDK_PACKAGE_SCHEMA,
  EXT_SDK_SUPPORTED_RUNTIME,
  type ExtSdkAuthorityState,
  type ExtSdkCollectionEntry,
  type ExtSdkCollectionResult,
  type ExtSdkCompatibility,
  type ExtSdkFailure,
  type ExtSdkFailureReason,
  type ExtSdkMarkerCapability,
  type ExtSdkMarkerRule,
  type ExtSdkMaterialRef,
  type ExtSdkMaterialRole,
  type ExtSdkOfflineCheckResult,
  type ExtSdkOfflineMaterialCheck,
  type ExtSdkPackageManifest,
  type ExtSdkValidationResult,
  type ExtSdkValidationSuccess,
} from "./types.js";

const DEFAULT_LIMITATIONS: readonly string[] = Object.freeze([
  "declarative-marker-only",
  "no-interpreter-execution",
  "no-policy-activation",
  "no-trust-grant",
]);

const DEFAULT_AUTHORITY: ExtSdkAuthorityState = Object.freeze({
  trusted: false,
  executable: false,
  activated: false,
  grantedRights: Object.freeze([] as const),
  assessmentStatus: "not-assessed",
  outcome: null,
});

const FORBIDDEN_AUTHORITY_KEYS = new Set<string>([
  "trusted",
  "selfTrusted",
  "trustAnchor",
  "authorized",
  "authorizedBy",
  "authorization",
  "authorizationRef",
  "lock",
  "lockDigest",
  "policy",
  "policyDigest",
  "activate",
  "activated",
  "activation",
  "adoption",
  "grantedRights",
  "permissions",
  "outcome",
  "decision",
  "verdict",
  "pass",
  "fail",
  "gate",
  "assessmentStatus",
  "executionStatus",
  "manifestDigest",
]);

const VALID_MATERIAL_ROLES = new Set<string>(["marker-spec", "documentation", "test-vector"]);
const PLATFORM_PAIR_RE = /^[a-z0-9_-]+(?:\x2f[a-z0-9_-]+)?$/;
const MEDIA_TYPE_RE = /^[a-z0-9][a-z0-9.+-]*\x2f[a-z0-9][a-z0-9.+-]*$/;

function fail(reason: ExtSdkFailureReason, detail: string): ExtSdkFailure {
  return { ok: false, reason, detail };
}

function asMap(value: SdkJsonValue): Map<string, SdkJsonValue> | null {
  return value instanceof Map ? value : null;
}

function checkForbiddenKeys(
  obj: Map<string, SdkJsonValue>,
  allowed: ReadonlySet<string>,
  context: string,
): ExtSdkFailure | null {
  for (const key of obj.keys()) {
    if (!allowed.has(key) && FORBIDDEN_AUTHORITY_KEYS.has(key)) {
      return fail(
        "authority-field-forbidden",
        `${context} must not declare authority/self-digest field '${key}'`,
      );
    }
  }
  return null;
}

function hasExactKeys(
  obj: Map<string, SdkJsonValue>,
  keys: readonly string[],
  context: string,
): ExtSdkFailure | null {
  const allowed = new Set(keys);
  const authErr = checkForbiddenKeys(obj, allowed, context);
  if (authErr) return authErr;

  for (const key of obj.keys()) {
    if (!allowed.has(key)) {
      return fail("schema-invalid", `${context} contains unknown key '${key}'`);
    }
  }
  for (const key of keys) {
    if (!obj.has(key)) {
      return fail("schema-invalid", `${context} is missing required key '${key}'`);
    }
  }
  return null;
}

function getString(obj: Map<string, SdkJsonValue>, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" ? v : null;
}

function getArray(obj: Map<string, SdkJsonValue>, key: string): SdkJsonValue[] | null {
  const v = obj.get(key);
  return Array.isArray(v) ? v : null;
}

function getNonNegSafeInt(obj: Map<string, SdkJsonValue>, key: string): number | null {
  const v = obj.get(key);
  if (typeof v !== "bigint") return null;
  if (v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(v);
}

export function validateMarkerRule(
  raw: SdkJsonValue,
  context = "marker",
): { readonly ok: true; readonly value: ExtSdkMarkerRule } | ExtSdkFailure {
  const obj = asMap(raw);
  if (!obj) return fail("schema-invalid", `${context} must be an object`);
  const keyErr = hasExactKeys(
    obj,
    ["schema", "type", "revision", "filename", "label", "operator"],
    context,
  );
  if (keyErr) return keyErr;

  const schema = getString(obj, "schema");
  if (schema !== EXT_SDK_MARKER_SCHEMA) {
    return fail("unsupported-schema", `${context}.schema must be '${EXT_SDK_MARKER_SCHEMA}'`);
  }
  const type = getString(obj, "type");
  const revision = getString(obj, "revision");
  const filename = getString(obj, "filename");
  const label = getString(obj, "label");
  const operator = getString(obj, "operator");

  if (type === null || !isSdkPathId(type)) {
    return fail("invalid-path", `${context}.type must be a valid canonical path`);
  }
  if (revision === null || !isSdkSemver(revision)) {
    return fail("invalid-revision", `${context}.revision must be valid semver`);
  }
  if (
    filename === null ||
    filename.length === 0 ||
    filename.length > 128 ||
    filename.includes("/") ||
    filename.includes("\\") ||
    !isAsciiString(filename) ||
    filename === "." ||
    filename === ".."
  ) {
    return fail("schema-invalid", `${context}.filename must be a single safe basename`);
  }
  if (label === null || !isSdkSimpleId(label)) {
    return fail("invalid-id", `${context}.label must be a valid simple identifier`);
  }
  if (operator !== "regular-file-name") {
    return fail("schema-invalid", `${context}.operator must be 'regular-file-name'`);
  }

  return {
    ok: true,
    value: { schema: "marker/1", type, revision, filename, label, operator },
  };
}

function validateCompatibility(
  raw: SdkJsonValue,
): { readonly ok: true; readonly value: ExtSdkCompatibility } | ExtSdkFailure {
  const obj = asMap(raw);
  if (!obj) return fail("schema-invalid", "compatibility must be an object");
  const keyErr = hasExactKeys(
    obj,
    ["minContract", "maxContract", "runtime", "platforms"],
    "compatibility",
  );
  if (keyErr) return keyErr;

  const minContract = getString(obj, "minContract");
  const maxContract = getString(obj, "maxContract");
  const runtime = getString(obj, "runtime");
  const rawPlatforms = getArray(obj, "platforms");

  if (minContract !== EXT_SDK_CONTRACT_VERSION || maxContract !== EXT_SDK_CONTRACT_VERSION) {
    return fail(
      "unsupported-contract",
      `compatibility contract range must match '${EXT_SDK_CONTRACT_VERSION}'`,
    );
  }
  if (runtime !== EXT_SDK_SUPPORTED_RUNTIME) {
    return fail(
      "unsupported-runtime",
      `compatibility.runtime must be '${EXT_SDK_SUPPORTED_RUNTIME}'`,
    );
  }
  if (!rawPlatforms || rawPlatforms.length < 1 || rawPlatforms.length > 32) {
    return fail("schema-invalid", "compatibility.platforms must contain 1..32 entries");
  }
  const platforms: string[] = [];
  const seen = new Set<string>();
  for (const item of rawPlatforms) {
    if (typeof item !== "string" || !PLATFORM_PAIR_RE.test(item)) {
      return fail("schema-invalid", "compatibility.platforms entry is invalid");
    }
    if (seen.has(item)) {
      return fail("schema-invalid", `duplicate platform '${item}'`);
    }
    seen.add(item);
    platforms.push(item);
  }

  return {
    ok: true,
    value: {
      minContract: EXT_SDK_CONTRACT_VERSION,
      maxContract: EXT_SDK_CONTRACT_VERSION,
      runtime: EXT_SDK_SUPPORTED_RUNTIME,
      platforms,
    },
  };
}

function validateCapability(
  raw: SdkJsonValue,
  idx: number,
): { readonly ok: true; readonly value: ExtSdkMarkerCapability } | ExtSdkFailure {
  const ctx = `capabilities[${idx}]`;
  const obj = asMap(raw);
  if (!obj) return fail("schema-invalid", `${ctx} must be an object`);
  const keyErr = hasExactKeys(obj, ["localId", "kind", "contract", "revision", "marker"], ctx);
  if (keyErr) return keyErr;

  const localId = getString(obj, "localId");
  const kind = getString(obj, "kind");
  const contract = getString(obj, "contract");
  const revision = getString(obj, "revision");
  const rawMarker = obj.get("marker");

  if (localId === null || !isSdkSimpleId(localId)) {
    return fail("invalid-id", `${ctx}.localId must be a valid simple identifier`);
  }
  if (kind !== "discovery-marker") {
    return fail("unsupported-runtime", `${ctx}.kind '${String(kind)}' is not supported`);
  }
  if (contract !== EXT_SDK_CONTRACT_VERSION) {
    return fail("unsupported-contract", `${ctx}.contract must be '${EXT_SDK_CONTRACT_VERSION}'`);
  }
  if (revision === null || !isSdkSemver(revision)) {
    return fail("invalid-revision", `${ctx}.revision must be valid semver`);
  }
  if (rawMarker === undefined) {
    return fail("schema-invalid", `${ctx}.marker is required`);
  }
  const marker = validateMarkerRule(rawMarker, `${ctx}.marker`);
  if (!marker.ok) return marker;

  return {
    ok: true,
    value: {
      localId,
      kind: "discovery-marker",
      contract: EXT_SDK_CONTRACT_VERSION,
      revision,
      marker: marker.value,
    },
  };
}

function validateMaterialRef(
  raw: SdkJsonValue,
  idx: number,
): { readonly ok: true; readonly value: ExtSdkMaterialRef } | ExtSdkFailure {
  const ctx = `materials[${idx}]`;
  const obj = asMap(raw);
  if (!obj) return fail("schema-invalid", `${ctx} must be an object`);
  const keyErr = hasExactKeys(obj, ["id", "role", "mediaType", "path", "size", "digest"], ctx);
  if (keyErr) return keyErr;

  const id = getString(obj, "id");
  const role = getString(obj, "role");
  const mediaType = getString(obj, "mediaType");
  const path = getString(obj, "path");
  const size = getNonNegSafeInt(obj, "size");
  const digest = getString(obj, "digest");

  if (id === null || !isSdkSimpleId(id)) {
    return fail("invalid-id", `${ctx}.id must be a valid simple identifier`);
  }
  if (role === null || !VALID_MATERIAL_ROLES.has(role)) {
    return fail("schema-invalid", `${ctx}.role is invalid`);
  }
  if (mediaType === null || !MEDIA_TYPE_RE.test(mediaType)) {
    return fail("schema-invalid", `${ctx}.mediaType is invalid`);
  }
  if (path === null || !isSdkSafeRelPath(path)) {
    return fail("invalid-path", `${ctx}.path must be a safe relative POSIX path`);
  }
  if (size === null) {
    return fail("schema-invalid", `${ctx}.size must be a non-negative safe integer`);
  }
  if (digest === null || !isSdkDigest(digest)) {
    return fail("invalid-digest", `${ctx}.digest must be sha256:<64-lowercase-hex>`);
  }

  return {
    ok: true,
    value: {
      id,
      role: role as ExtSdkMaterialRole,
      mediaType,
      path,
      size,
      digest,
    },
  };
}

function validateManifestObject(obj: Map<string, SdkJsonValue>): ExtSdkValidationResult {
  const keyErr = hasExactKeys(
    obj,
    [
      "schema",
      "path",
      "packageRevision",
      "contract",
      "author",
      "compatibility",
      "capabilities",
      "materials",
    ],
    "manifest",
  );
  if (keyErr) return keyErr;

  const schema = getString(obj, "schema");
  if (schema !== EXT_SDK_PACKAGE_SCHEMA) {
    return fail("unsupported-schema", `manifest.schema must be '${EXT_SDK_PACKAGE_SCHEMA}'`);
  }

  const path = getString(obj, "path");
  const packageRevision = getString(obj, "packageRevision");
  const contract = getString(obj, "contract");
  const author = getString(obj, "author");
  const rawCompat = obj.get("compatibility");
  const rawCaps = getArray(obj, "capabilities");
  const rawMats = getArray(obj, "materials");

  if (path === null || !isSdkPathId(path)) {
    return fail("invalid-path", "manifest.path must be a valid canonical namespace path");
  }
  if (packageRevision === null || !isSdkSemver(packageRevision)) {
    return fail("invalid-revision", "manifest.packageRevision must be valid semver");
  }
  if (contract !== EXT_SDK_CONTRACT_VERSION) {
    return fail("unsupported-contract", `manifest.contract must be '${EXT_SDK_CONTRACT_VERSION}'`);
  }
  if (author === null || !isSdkSimpleId(author)) {
    return fail("invalid-id", "manifest.author must be a valid simple identifier");
  }
  if (rawCompat === undefined) {
    return fail("schema-invalid", "manifest.compatibility is required");
  }
  const compat = validateCompatibility(rawCompat);
  if (!compat.ok) return compat;

  if (!rawCaps || rawCaps.length < 1 || rawCaps.length > 64) {
    return fail("schema-invalid", "manifest.capabilities must contain 1..64 entries");
  }
  const capabilities: ExtSdkMarkerCapability[] = [];
  const seenCapIds = new Set<string>();
  const canonicalIds: string[] = [];
  for (let i = 0; i < rawCaps.length; i += 1) {
    const cap = validateCapability(rawCaps[i]!, i);
    if (!cap.ok) return cap;
    if (seenCapIds.has(cap.value.localId)) {
      return fail(
        "duplicate-capability-id",
        `duplicate localId '${cap.value.localId}' in package '${path}'`,
      );
    }
    seenCapIds.add(cap.value.localId);
    capabilities.push(cap.value);
    canonicalIds.push(`${path}/${cap.value.localId}@${cap.value.revision}`);
  }

  if (!rawMats || rawMats.length > 64) {
    return fail("schema-invalid", "manifest.materials must contain 0..64 entries");
  }
  const materials: ExtSdkMaterialRef[] = [];
  const seenMatIds = new Set<string>();
  const seenMatPaths = new Set<string>();
  for (let i = 0; i < rawMats.length; i += 1) {
    const mat = validateMaterialRef(rawMats[i]!, i);
    if (!mat.ok) return mat;
    if (seenMatIds.has(mat.value.id) || seenMatPaths.has(mat.value.path)) {
      return fail(
        "duplicate-material",
        `duplicate material id '${mat.value.id}' or path '${mat.value.path}'`,
      );
    }
    seenMatIds.add(mat.value.id);
    seenMatPaths.add(mat.value.path);
    materials.push(mat.value);
  }

  const manifest: ExtSdkPackageManifest = {
    schema: "ext-package/1",
    path,
    packageRevision,
    contract: EXT_SDK_CONTRACT_VERSION,
    author,
    compatibility: compat.value,
    capabilities,
    materials,
  };

  const canonicalJson = canonicalizeSdkJson(manifest);
  const canonicalBytes = canonicalizeSdkJsonBytes(manifest);
  const manifestDigest = computeSdkDigest(canonicalBytes);

  return {
    ok: true,
    status: "accepted-structure",
    manifest,
    manifestDigest,
    canonicalJson,
    canonicalBytes,
    canonicalIds,
    executionAvailable: false,
    authority: DEFAULT_AUTHORITY,
    limitations: DEFAULT_LIMITATIONS,
  };
}

function toBytes(input: Uint8Array | string): Uint8Array {
  return typeof input === "string" ? new TextEncoder().encode(input) : input;
}

/**
 * Validate raw UTF-8 JSON bytes or string representing either an
 * `ext-package/1` manifest or an `ext-package-envelope/1` wrapper.
 */
export function validateExtensionPackage(
  input: Uint8Array | string,
  options?: { readonly expectedManifestDigest?: string },
): ExtSdkValidationResult {
  const bytes = toBytes(input);
  const parsed = parseStrictSdkJsonBytes(bytes);
  if (!parsed.ok) return parsed;
  const obj = asMap(parsed.value);
  if (!obj) return fail("schema-invalid", "package root must be a JSON object");

  const schema = getString(obj, "schema");
  if (schema === EXT_SDK_ENVELOPE_SCHEMA) {
    const allowed = new Set(["schema", "manifestDigest", "manifest"]);
    const authErr = checkForbiddenKeys(obj, allowed, "envelope");
    if (authErr) return authErr;
    for (const k of obj.keys()) {
      if (!allowed.has(k)) return fail("schema-invalid", `envelope contains unknown key '${k}'`);
    }
    const declaredDigest = getString(obj, "manifestDigest");
    const rawManifest = obj.get("manifest");
    if (declaredDigest === null || !isSdkDigest(declaredDigest)) {
      return fail("invalid-digest", "envelope.manifestDigest must be sha256:<64-lowercase-hex>");
    }
    if (rawManifest === undefined) {
      return fail("schema-invalid", "envelope.manifest is required");
    }
    const manifestObj = asMap(rawManifest);
    if (!manifestObj) {
      return fail("schema-invalid", "envelope.manifest must be a JSON object");
    }
    const res = validateManifestObject(manifestObj);
    if (!res.ok) return res;
    if (res.manifestDigest !== declaredDigest) {
      return fail(
        "manifest-digest-mismatch",
        `envelope manifestDigest ${declaredDigest} does not match computed ${res.manifestDigest}`,
      );
    }
    if (
      options?.expectedManifestDigest !== undefined &&
      res.manifestDigest !== options.expectedManifestDigest
    ) {
      return fail(
        "manifest-digest-mismatch",
        `expected ${options.expectedManifestDigest} does not match computed ${res.manifestDigest}`,
      );
    }
    return res;
  }

  if (schema === EXT_SDK_PACKAGE_SCHEMA) {
    const res = validateManifestObject(obj);
    if (!res.ok) return res;
    if (
      options?.expectedManifestDigest !== undefined &&
      res.manifestDigest !== options.expectedManifestDigest
    ) {
      return fail(
        "manifest-digest-mismatch",
        `expected ${options.expectedManifestDigest} does not match computed ${res.manifestDigest}`,
      );
    }
    return res;
  }

  return fail(
    "unsupported-schema",
    `unsupported schema '${String(schema)}'; expected '${EXT_SDK_PACKAGE_SCHEMA}' or '${EXT_SDK_ENVELOPE_SCHEMA}'`,
  );
}

/**
 * Offline structural + digest + material verification.
 * Accepts material bytes solely in-memory (no filesystem, no network, no code execution).
 */
export function verifyExtensionPackageOffline(
  input: Uint8Array | string,
  materials: Readonly<Record<string, Uint8Array>> | ReadonlyMap<string, Uint8Array> = {},
  options?: { readonly expectedManifestDigest?: string },
): ExtSdkOfflineCheckResult {
  const validated = validateExtensionPackage(input, options);
  if (!validated.ok) return validated;

  const lookup = (path: string): Uint8Array | undefined => {
    if (materials instanceof Map) return materials.get(path);
    return Object.prototype.hasOwnProperty.call(materials, path)
      ? (materials as Readonly<Record<string, Uint8Array>>)[path]
      : undefined;
  };

  const checkedMaterials: ExtSdkOfflineMaterialCheck[] = [];
  for (const ref of validated.manifest.materials) {
    const bytes = lookup(ref.path);
    if (bytes === undefined) {
      return fail("missing-material", `missing material '${ref.id}' at path '${ref.path}'`);
    }
    if (bytes.byteLength !== ref.size) {
      return fail(
        "material-size-mismatch",
        `material '${ref.id}' size ${bytes.byteLength} != expected ${ref.size}`,
      );
    }
    const actualDigest = computeSdkDigest(bytes);
    if (actualDigest !== ref.digest) {
      return fail(
        "material-digest-mismatch",
        `material '${ref.id}' digest ${actualDigest} != expected ${ref.digest}`,
      );
    }
    checkedMaterials.push({
      id: ref.id,
      path: ref.path,
      size: ref.size,
      digest: ref.digest,
      verified: true,
    });
  }

  return {
    ok: true,
    status: "accepted-structure",
    manifest: validated.manifest,
    manifestDigest: validated.manifestDigest,
    canonicalBytes: validated.canonicalBytes,
    canonicalIds: validated.canonicalIds,
    materials: checkedMaterials,
    networkUsed: false,
    codeExecuted: false,
    executionAvailable: false,
    authority: DEFAULT_AUTHORITY,
    limitations: DEFAULT_LIMITATIONS,
  };
}

/**
 * Validate a collection of packages together (S03):
 * - Two different canonical `path` values sharing the same `localId` are allowed and distinct.
 * - Duplicate full canonical identity (`path/localId@revision` or `path@packageRevision`) is rejected.
 */
export function validatePackageCollection(
  inputs: readonly (Uint8Array | string)[],
): ExtSdkCollectionResult {
  const packages: ExtSdkValidationSuccess[] = [];
  const entries: ExtSdkCollectionEntry[] = [];
  const seenPackageKeys = new Map<string, string>();
  const seenCapRefs = new Set<string>();

  for (const input of inputs) {
    const res = validateExtensionPackage(input);
    if (!res.ok) return res;

    const pkgKey = `${res.manifest.path}@${res.manifest.packageRevision}`;
    const prevDigest = seenPackageKeys.get(pkgKey);
    if (prevDigest !== undefined) {
      if (prevDigest === res.manifestDigest) {
        return fail("duplicate-identity", `duplicate package identity '${pkgKey}'`);
      }
      return fail(
        "ambiguous-identity",
        `conflicting manifests for package identity '${pkgKey}'`,
      );
    }
    seenPackageKeys.set(pkgKey, res.manifestDigest);

    for (const cap of res.manifest.capabilities) {
      const canonicalRef = `${res.manifest.path}/${cap.localId}@${cap.revision}`;
      if (seenCapRefs.has(canonicalRef)) {
        return fail("duplicate-identity", `duplicate capability identity '${canonicalRef}'`);
      }
      seenCapRefs.add(canonicalRef);
      entries.push({
        path: res.manifest.path,
        packageRevision: res.manifest.packageRevision,
        localId: cap.localId,
        canonicalRef,
        manifestDigest: res.manifestDigest,
      });
    }

    packages.push(res);
  }

  return {
    ok: true,
    packages,
    entries,
    authority: DEFAULT_AUTHORITY,
  };
}
