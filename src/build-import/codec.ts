/**
 * Strict decoder and canonical digest helpers for sqf.build.import-manifest/1
 * and sqf.build.import-replay-bundle/1.
 *
 * Explicitly forbids source-supplied `usable`, `outcome`, `mandate`, `policy`,
 * `env`, `secrets`, and metric fields (`rps`, `limitMs`, `p95`).
 * Always preserves exact raw bytes & rawDigest prior to parsing alongside
 * canonical structuralDigest.
 */

import type { JsonObject, JsonValue } from "../json/parse.js";
import {
  canonicalBuildDigest,
  parseStrictBuildJsonBytes,
  sha256PrefixedBytes,
  utf8Encode,
} from "../build-success/json.js";
import type { BuildContext, BuildOutputState } from "../build-success/types.js";
import {
  BuildImportError,
  assertNoPrivatePath,
  assertNoSecretLikeString,
  fromBuildContractError,
  isSafeImportFileName,
  parseUtcTimestampMs,
} from "./json.js";
import {
  BUILD_IMPORT_MANIFEST_SCHEMA,
  type BuildImportBudgets,
  type BuildImportClaim,
  type BuildImportFileRef,
  type BuildImportManifest,
  type BuildImportOrigin,
  type BuildImportOriginBindings,
  type BuildImportRole,
  type BuildImportScope,
  DEFAULT_BUILD_IMPORT_BUDGETS,
} from "./types.js";

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;

const FORBIDDEN_EXTERNAL_KEYS = new Set([
  "usable",
  "outcome",
  "mandate",
  "policy",
  "env",
  "secrets",
  "secret",
  "rps",
  "limitMs",
  "p95",
]);

const ROLES = new Set<string>(["facts", "stdout", "stderr", "artifact", "provenance", "inspection", "other"]);
const TERMINAL = new Set<string>(["exit", "timeout"]);
const OUTPUT_STATE = new Set<string>(["present", "partial", "absent", "lost", "not-inspected"]);

function expectObject(v: JsonValue | undefined, ctx: string): JsonObject {
  if (!(v instanceof Map)) {
    throw new BuildImportError("TYPE_ERROR", `${ctx}: expected object`);
  }
  return v;
}

function assertExactKeys(
  obj: JsonObject,
  required: readonly string[],
  ctx: string,
  optional: readonly string[] = [],
): void {
  const allowed = new Set([...required, ...optional]);
  for (const k of obj.keys()) {
    if (FORBIDDEN_EXTERNAL_KEYS.has(k)) {
      throw new BuildImportError(
        "FORBIDDEN_FIELD",
        `${ctx}: external field "${k}" is forbidden (cannot supply usable, outcome, mandate, policy, env, secrets, or metrics)`,
      );
    }
    if (!allowed.has(k)) {
      throw new BuildImportError("UNKNOWN_FIELD", `${ctx}: unexpected field "${k}"`);
    }
  }
  for (const k of required) {
    if (!obj.has(k)) {
      throw new BuildImportError("MISSING_FIELD", `${ctx}: missing field "${k}"`);
    }
  }
}

function expectString(obj: JsonObject, key: string, ctx: string, allowEmpty = true): string {
  const v = obj.get(key);
  if (typeof v !== "string") {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}: expected string`);
  }
  if (!allowEmpty && v.length === 0) {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}: must be non-empty`);
  }
  assertNoPrivatePath(v, `${ctx}.${key}`);
  assertNoSecretLikeString(v, `${ctx}.${key}`);
  return v;
}

function expectNullableString(obj: JsonObject, key: string, ctx: string): string | null {
  const v = obj.get(key);
  if (v === null) return null;
  return expectString(obj, key, ctx, true);
}

function expectBoolean(obj: JsonObject, key: string, ctx: string): boolean {
  const v = obj.get(key);
  if (typeof v !== "boolean") {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}: expected boolean`);
  }
  return v;
}

function expectSafeInt(obj: JsonObject, key: string, ctx: string): number {
  const v = obj.get(key);
  if (typeof v !== "bigint" || v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}: expected non-negative safe integer`);
  }
  return Number(v);
}

function expectNullableSafeInt(obj: JsonObject, key: string, ctx: string): number | null {
  const v = obj.get(key);
  if (v === null) return null;
  return expectSafeInt(obj, key, ctx);
}

function expectSha256(obj: JsonObject, key: string, ctx: string): string {
  const s = expectString(obj, key, ctx, false);
  if (!SHA256_RE.test(s)) {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}: expected sha256:<64 hex>`);
  }
  return s;
}

function expectStringArray(obj: JsonObject, key: string, ctx: string): readonly string[] {
  const v = obj.get(key);
  if (!Array.isArray(v)) {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}: expected array`);
  }
  return v.map((item, i) => {
    if (typeof item !== "string") {
      throw new BuildImportError("TYPE_ERROR", `${ctx}.${key}[${i}]: expected string`);
    }
    assertNoPrivatePath(item, `${ctx}.${key}[${i}]`);
    assertNoSecretLikeString(item, `${ctx}.${key}[${i}]`);
    return item;
  });
}

function expectEnum<T extends string>(
  obj: JsonObject,
  key: string,
  allowed: ReadonlySet<string>,
  ctx: string,
): T {
  const s = expectString(obj, key, ctx, false);
  if (!allowed.has(s)) {
    throw new BuildImportError("ENUM_ERROR", `${ctx}.${key}: invalid value "${s}"`);
  }
  return s as T;
}

function decodeOriginBindings(v: JsonValue | undefined, ctx: string): BuildImportOriginBindings {
  const obj = expectObject(v, ctx);
  assertExactKeys(obj, ["run", "requestId", "attempt", "provider"], ctx);
  return {
    run: expectNullableString(obj, "run", ctx),
    requestId: expectNullableString(obj, "requestId", ctx),
    attempt: expectNullableSafeInt(obj, "attempt", ctx),
    provider: expectNullableString(obj, "provider", ctx),
  };
}

function decodeContext(v: JsonValue | undefined, ctx: string): BuildContext {
  const obj = expectObject(v, ctx);
  assertExactKeys(
    obj,
    [
      "platform",
      "cgo",
      "tags",
      "flags",
      "toolchain",
      "moduleDigest",
      "network",
      "cache",
      "boundary",
      "path",
      "output",
      "requires",
      "limitSeconds",
    ],
    ctx,
  );
  return {
    platform: expectString(obj, "platform", ctx, false),
    cgo: expectSafeInt(obj, "cgo", ctx),
    tags: expectStringArray(obj, "tags", ctx),
    flags: expectStringArray(obj, "flags", ctx),
    toolchain: expectString(obj, "toolchain", ctx, false),
    moduleDigest: expectSha256(obj, "moduleDigest", ctx),
    network: expectString(obj, "network", ctx, false),
    cache: expectString(obj, "cache", ctx, false),
    boundary: expectString(obj, "boundary", ctx, false),
    path: expectString(obj, "path", ctx, false),
    output: expectString(obj, "output", ctx, false),
    requires: expectString(obj, "requires", ctx, false),
    limitSeconds: expectSafeInt(obj, "limitSeconds", ctx),
  };
}

function decodeOrigin(v: JsonValue | undefined, ctx: string): BuildImportOrigin {
  const obj = expectObject(v, ctx);
  assertExactKeys(
    obj,
    [
      "originId",
      "originDigest",
      "tool",
      "toolVersion",
      "host",
      "provenanceRefs",
      "observedAt",
      "redactions",
      "losses",
      "originBindings",
    ],
    ctx,
  );
  const observedAt = expectString(obj, "observedAt", ctx, false);
  parseUtcTimestampMs(observedAt, `${ctx}.observedAt`);
  return {
    originId: expectString(obj, "originId", ctx, false),
    originDigest: expectSha256(obj, "originDigest", ctx),
    tool: expectString(obj, "tool", ctx, false),
    toolVersion: expectString(obj, "toolVersion", ctx, false),
    host: expectString(obj, "host", ctx, false),
    provenanceRefs: expectStringArray(obj, "provenanceRefs", ctx),
    observedAt,
    redactions: expectStringArray(obj, "redactions", ctx),
    losses: expectStringArray(obj, "losses", ctx),
    originBindings: decodeOriginBindings(obj.get("originBindings"), `${ctx}.originBindings`),
  };
}

function decodeScope(v: JsonValue | undefined, ctx: string): BuildImportScope {
  const obj = expectObject(v, ctx);
  assertExactKeys(
    obj,
    [
      "productId",
      "objectFormat",
      "headState",
      "headOid",
      "manifestDigest",
      "baseOid",
      "target",
      "scope",
      "ruleId",
      "ruleRevision",
      "methodId",
      "methodRevision",
      "policyDigest",
      "lockDigest",
    ],
    ctx,
  );
  const objectFormat = expectEnum<"sha1" | "sha256">(obj, "objectFormat", new Set(["sha1", "sha256"]), ctx);
  const headState = expectEnum<"commit" | "unborn">(obj, "headState", new Set(["commit", "unborn"]), ctx);
  const headOid = expectNullableString(obj, "headOid", ctx);
  if (headState === "unborn" && headOid !== null) {
    throw new BuildImportError("TYPE_ERROR", `${ctx}.headOid: must be null when headState is unborn`);
  }
  if (headState === "commit") {
    const valid = headOid !== null && (objectFormat === "sha256" ? HEX64_RE.test(headOid) : HEX40_RE.test(headOid));
    if (!valid) {
      throw new BuildImportError("TYPE_ERROR", `${ctx}.headOid: invalid ${objectFormat} Git OID`);
    }
  }
  const baseOid = expectNullableString(obj, "baseOid", ctx);
  if (baseOid !== null) {
    const valid = objectFormat === "sha256" ? HEX64_RE.test(baseOid) : HEX40_RE.test(baseOid);
    if (!valid) {
      throw new BuildImportError("TYPE_ERROR", `${ctx}.baseOid: invalid ${objectFormat} Git OID`);
    }
  }
  return {
    productId: expectString(obj, "productId", ctx, false),
    objectFormat,
    headState,
    headOid,
    manifestDigest: expectSha256(obj, "manifestDigest", ctx),
    baseOid,
    target: expectString(obj, "target", ctx, false),
    scope: expectString(obj, "scope", ctx, false),
    ruleId: expectString(obj, "ruleId", ctx, false),
    ruleRevision: expectString(obj, "ruleRevision", ctx, false),
    methodId: expectString(obj, "methodId", ctx, false),
    methodRevision: expectString(obj, "methodRevision", ctx, false),
    policyDigest: expectSha256(obj, "policyDigest", ctx),
    lockDigest: expectSha256(obj, "lockDigest", ctx),
  };
}

function decodeFileRef(v: JsonValue | undefined, ctx: string): BuildImportFileRef {
  const obj = expectObject(v, ctx);
  assertExactKeys(obj, ["role", "name", "mediaType", "size", "sha256"], ctx);
  const name = expectString(obj, "name", ctx, false);
  if (!isSafeImportFileName(name)) {
    throw new BuildImportError("PATH_TRAVERSAL", `${ctx}.name: unsafe filename "${name}"`);
  }
  return {
    role: expectEnum<BuildImportRole>(obj, "role", ROLES, ctx),
    name,
    mediaType: expectString(obj, "mediaType", ctx, false),
    size: expectSafeInt(obj, "size", ctx),
    sha256: expectSha256(obj, "sha256", ctx),
  };
}

function decodeClaim(v: JsonValue | undefined, ctx: string): BuildImportClaim {
  const obj = expectObject(v, ctx);
  assertExactKeys(
    obj,
    [
      "claimId",
      "messageId",
      "obligationId",
      "target",
      "actualSubject",
      "actualTarget",
      "actualContext",
      "host",
      "methodRevision",
      "started",
      "terminalState",
      "exitCode",
      "signal",
      "timeout",
      "wrapperExit",
      "diagnostic",
      "output",
      "materialRef",
      "materialComplete",
      "originRef",
    ],
    ctx,
  );
  return {
    claimId: expectString(obj, "claimId", ctx, false),
    messageId: expectString(obj, "messageId", ctx, false),
    obligationId: expectString(obj, "obligationId", ctx, false),
    target: expectString(obj, "target", ctx, false),
    actualSubject: expectSha256(obj, "actualSubject", ctx),
    actualTarget: expectString(obj, "actualTarget", ctx, false),
    actualContext: decodeContext(obj.get("actualContext"), `${ctx}.actualContext`),
    host: expectString(obj, "host", ctx, false),
    methodRevision: expectString(obj, "methodRevision", ctx, false),
    started: expectBoolean(obj, "started", ctx),
    terminalState: expectEnum<"exit" | "timeout">(obj, "terminalState", TERMINAL, ctx),
    exitCode: expectNullableSafeInt(obj, "exitCode", ctx),
    signal: expectNullableString(obj, "signal", ctx),
    timeout: expectBoolean(obj, "timeout", ctx),
    wrapperExit: expectSafeInt(obj, "wrapperExit", ctx),
    diagnostic: expectNullableString(obj, "diagnostic", ctx),
    output: expectEnum<BuildOutputState>(obj, "output", OUTPUT_STATE, ctx),
    materialRef: expectSha256(obj, "materialRef", ctx),
    materialComplete: expectBoolean(obj, "materialComplete", ctx),
    originRef: decodeOriginBindings(obj.get("originRef"), `${ctx}.originRef`),
  };
}

export interface DecodedImportManifestEnvelope {
  readonly value: BuildImportManifest;
  /** Exact untouched input bytes prior to parsing. */
  readonly rawBytes: Uint8Array;
  /** SHA-256 of untouched input bytes prior to parsing. */
  readonly rawDigest: string;
  /** Canonical structural SHA-256 (sorted keys, no whitespace). */
  readonly structuralDigest: string;
}

export function decodeBuildImportManifestBytes(
  bytes: Uint8Array,
  budgets: Partial<BuildImportBudgets> = {},
): DecodedImportManifestEnvelope {
  const maxManifestBytes = budgets.maxManifestBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxManifestBytes;
  const maxDepth = budgets.maxDepth ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxDepth;
  const maxFileCount = budgets.maxFileCount ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxFileCount;

  const copy = new Uint8Array(bytes);
  let parsed: JsonValue;
  try {
    parsed = parseStrictBuildJsonBytes(copy, { maxBytes: maxManifestBytes, maxDepth });
  } catch (err) {
    throw fromBuildContractError(err);
  }

  const rawDigest = sha256PrefixedBytes(copy);
  const structuralDigest = canonicalBuildDigest(parsed);

  const obj = expectObject(parsed, "manifest");
  for (const k of obj.keys()) {
    if (FORBIDDEN_EXTERNAL_KEYS.has(k)) {
      throw new BuildImportError(
        "FORBIDDEN_FIELD",
        `manifest: external field "${k}" is forbidden (cannot supply usable, outcome, mandate, policy, env, secrets, or metrics)`,
      );
    }
  }
  const schema = obj.get("schema");
  if (schema !== BUILD_IMPORT_MANIFEST_SCHEMA) {
    throw new BuildImportError(
      "SCHEMA_VERSION",
      `manifest.schema: expected "${BUILD_IMPORT_MANIFEST_SCHEMA}", got "${String(schema)}"`,
    );
  }
  assertExactKeys(
    obj,
    ["schema", "importId", "importedAt", "purpose", "origin", "scope", "files", "claims"],
    "manifest",
  );

  const importedAt = expectString(obj, "importedAt", "manifest", false);
  parseUtcTimestampMs(importedAt, "manifest.importedAt");

  const rawFiles = obj.get("files");
  if (!Array.isArray(rawFiles)) {
    throw new BuildImportError("TYPE_ERROR", "manifest.files: expected array");
  }
  if (rawFiles.length > maxFileCount) {
    throw new BuildImportError(
      "COUNT_LIMIT",
      `manifest.files count ${rawFiles.length} exceeds limit ${maxFileCount}`,
    );
  }

  const seenNames = new Set<string>();
  const files: BuildImportFileRef[] = rawFiles.map((item, i) => {
    const f = decodeFileRef(item, `manifest.files[${i}]`);
    if (seenNames.has(f.name)) {
      throw new BuildImportError("DUPLICATE_FILE", `manifest.files[${i}]: duplicate filename "${f.name}"`);
    }
    seenNames.add(f.name);
    return f;
  });

  const rawClaims = obj.get("claims");
  if (!Array.isArray(rawClaims)) {
    throw new BuildImportError("TYPE_ERROR", "manifest.claims: expected array");
  }
  const claims = rawClaims.map((item, i) => decodeClaim(item, `manifest.claims[${i}]`));

  return {
    value: {
      schema: BUILD_IMPORT_MANIFEST_SCHEMA,
      importId: expectString(obj, "importId", "manifest", false),
      importedAt,
      purpose: expectString(obj, "purpose", "manifest", false),
      origin: decodeOrigin(obj.get("origin"), "manifest.origin"),
      scope: decodeScope(obj.get("scope"), "manifest.scope"),
      files,
      claims,
    },
    rawBytes: copy,
    rawDigest,
    structuralDigest,
  };
}

/**
 * Deterministic canonical digest of an imported claim (distinct from raw manifest bytes).
 */
export function computeImportClaimDigest(claim: BuildImportClaim): string {
  return canonicalBuildDigest(claim);
}

export function encodeBuildImportManifest(manifest: BuildImportManifest): Uint8Array {
  return utf8Encode(JSON.stringify(manifest));
}
