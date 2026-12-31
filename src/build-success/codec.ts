/**
 * Strict encoders and decoders for build.success contract records.
 *
 * Wire encoding preserves exact field order of the lab.build.*\/1 profile and
 * keeps original untouched input bytes inside BuildDecodedEnvelope<T>.
 * Forbidden metric fields (`rps`, `limitMs`, `p95`) are explicitly rejected.
 */

import type { JsonObject, JsonValue } from "../json/parse.js";
import {
  BuildContractError,
  type BuildJsonParseOptions,
  parseStrictBuildJsonBytes,
  sha256PrefixedBytes,
  utf8Encode,
} from "./json.js";
import type {
  BuildActivation,
  BuildApplicability,
  BuildArtifactEntry,
  BuildBinding,
  BuildBundle,
  BuildContext,
  BuildDecodedEnvelope,
  BuildDelivery,
  BuildEvaluationState,
  BuildFact,
  BuildInspection,
  BuildMaterial,
  BuildMethod,
  BuildOutcome,
  BuildOutputState,
  BuildReport,
  BuildRequest,
  BuildRequirement,
  BuildResolution,
  BuildRule,
  BuildStopReason,
  BuildSubjectV1,
  BuildSubjectV2,
  BuildSubjectV2Entry,
  BuildUse,
  BuildUseState,
  IndependentBuildReview,
  TrustedBuildPlan,
} from "./types.js";

const SHA256_RE = /^sha256:[0-9a-f]{64}$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX40_RE = /^[0-9a-f]{40}$/;

const FORBIDDEN_METRIC_KEYS = new Set(["rps", "limitMs", "p95"]);

const APPLICABILITY = new Set<string>(["Applicable", "Not Applicable", "Unknown"]);
const ACTIVATION = new Set<string>(["Active", "Inactive"]);
const RESOLUTION = new Set<string>(["Resolved", "Unresolved"]);
const EVAL_STATE = new Set<string>(["Completed", "Not Evaluated"]);
const OUTCOME = new Set<string>(["Pass", "Fail", "Inconclusive"]);
const TERMINAL = new Set<string>(["exit", "timeout"]);
const OUTPUT_STATE = new Set<string>(["present", "partial", "absent", "lost", "not-inspected"]);
const USE_STATE = new Set<string>(["usable", "insufficient", "rejected", "conflict"]);
const STOP_REASONS = new Set<string>([
  "tool-unavailable",
  "no-obligation",
  "unknown-target",
  "inventory-unbound",
  "inactive",
  "authorization-denied",
]);
const FILE_CHANGE_STATES = new Set<string>(["tracked", "staged", "unstaged", "deleted", "untracked"]);
const MANIFEST_KINDS = new Set<string>(["file", "symlink", "missing", "other"]);
const OMISSION_REASONS = new Set<string>([
  "unreadable",
  "permission_denied",
  "symlink_not_followed",
  "non_regular_file",
  "size_limit_exceeded",
  "changed_during_read",
  "disappeared_during_read",
]);
const EXCLUSION_REASONS = new Set<string>(["service_path", "local_ignore_file"]);

// ---------- Encoders (exact lab.build.*/1 field ordering) ----------

export function encodeBuildRule(r: BuildRule): Uint8Array {
  return utf8Encode(JSON.stringify({
    schema: r.schema,
    ruleId: r.ruleId,
    revision: r.revision,
    semantics: r.semantics,
    criterion: r.criterion,
  }));
}

export function encodeBuildMethod(m: BuildMethod): Uint8Array {
  return utf8Encode(JSON.stringify({
    schema: m.schema,
    methodId: m.methodId,
    revision: m.revision,
    input: m.input,
    output: m.output,
    unit: m.unit,
    host: m.host,
    platform: m.platform,
    capabilities: m.capabilities,
    limitations: m.limitations,
  }));
}

export function encodeBuildRequirement(r: BuildRequirement): Uint8Array {
  return utf8Encode(JSON.stringify({
    schema: r.schema,
    requirementId: r.requirementId,
    definitionDigest: r.definitionDigest,
    policyDigest: r.policyDigest,
    scope: r.scope,
    applicability: r.applicability,
    activation: r.activation,
    resolution: r.resolution,
    targets: r.targets,
  }));
}

export function encodeBuildSubject(s: BuildSubjectV1): Uint8Array {
  return utf8Encode(JSON.stringify({
    schema: s.schema,
    productId: s.productId,
    objectFormat: s.objectFormat,
    fullOid: s.fullOid,
    manifestDigest: s.manifestDigest,
    stable: s.stable,
    omissions: s.omissions,
    exclusions: s.exclusions,
    actualChanges: s.actualChanges,
  }));
}

export function encodeBuildSubjectV2(s: BuildSubjectV2): Uint8Array {
  return utf8Encode(JSON.stringify(s));
}

export function encodeBuildContext(c: BuildContext): string {
  return JSON.stringify({
    platform: c.platform,
    cgo: c.cgo,
    tags: c.tags,
    flags: c.flags,
    toolchain: c.toolchain,
    moduleDigest: c.moduleDigest,
    network: c.network,
    cache: c.cache,
    boundary: c.boundary,
    path: c.path,
    output: c.output,
    requires: c.requires,
    limitSeconds: c.limitSeconds,
  });
}

export function encodeBuildContextBytes(c: BuildContext): Uint8Array {
  return utf8Encode(encodeBuildContext(c));
}

export function encodeBuildBinding(b: BuildBinding): string {
  return JSON.stringify({
    run: b.run,
    requestId: b.requestId,
    attempt: b.attempt,
    pointVersion: b.pointVersion,
    obligationId: b.obligationId,
    target: b.target,
    subjectDigest: b.subjectDigest,
    expectedInventoryDigest: b.expectedInventoryDigest,
    contextDigest: b.contextDigest,
    methodRef: b.methodRef,
    requirementRef: b.requirementRef,
    providerBinding: b.providerBinding,
    lockDigest: b.lockDigest,
    authorizationRef: b.authorizationRef,
  });
}

export function encodeBuildFact(f: BuildFact): Uint8Array {
  return utf8Encode(JSON.stringify({
    schema: f.schema,
    binding: JSON.parse(encodeBuildBinding(f.binding)) as BuildBinding,
    messageId: f.messageId,
    origin: f.origin,
    actualSubject: f.actualSubject,
    actualTarget: f.actualTarget,
    actualContext: JSON.parse(encodeBuildContext(f.actualContext)) as BuildContext,
    host: f.host,
    methodRevision: f.methodRevision,
    started: f.started,
    terminalState: f.terminalState,
    exitCode: f.exitCode,
    signal: f.signal,
    timeout: f.timeout,
    wrapperExit: f.wrapperExit,
    diagnostic: f.diagnostic,
    output: f.output,
    materialRef: f.materialRef,
  }));
}

export function encodeBuildReport(r: BuildReport): Uint8Array {
  const base: Record<string, unknown> = {
    schema: r.schema,
    applicability: r.applicability,
    activation: r.activation,
    resolution: r.resolution,
    expected: r.expected,
    observed: r.observed,
    missing: r.missing,
    unexpected: r.unexpected,
    duplicates: r.duplicates,
    conflicts: r.conflicts,
    useRefs: r.useRefs,
    productCompleteness: r.productCompleteness,
    reconciliation: r.reconciliation,
    evaluationState: r.evaluationState,
  };
  if (r.evaluationState === "Completed" && r.outcome !== undefined) {
    base.outcome = r.outcome;
  }
  return utf8Encode(JSON.stringify(base));
}

export function encodeBuildUse(u: BuildUse): Uint8Array {
  return utf8Encode(JSON.stringify(u));
}

// ---------- Strict field helpers ----------

function expectObject(v: JsonValue | undefined, ctx: string): JsonObject {
  if (!(v instanceof Map)) {
    throw new BuildContractError("TYPE_ERROR", `${ctx}: expected object`);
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
    if (FORBIDDEN_METRIC_KEYS.has(k)) {
      throw new BuildContractError("FORBIDDEN_METRIC_FIELD", `${ctx}: metric field "${k}" is forbidden in build.success`);
    }
    if (!allowed.has(k)) {
      throw new BuildContractError("UNKNOWN_FIELD", `${ctx}: unexpected field "${k}"`);
    }
  }
  for (const k of required) {
    if (!obj.has(k)) {
      throw new BuildContractError("MISSING_FIELD", `${ctx}: missing field "${k}"`);
    }
  }
}

function expectSchema<T extends string>(obj: JsonObject, expected: T, ctx: string): T {
  const val = obj.get("schema");
  if (typeof val !== "string" || val !== expected) {
    throw new BuildContractError("SCHEMA_VERSION", `${ctx}: expected schema "${expected}", got "${String(val)}"`);
  }
  return expected;
}

function expectString(obj: JsonObject, key: string, ctx: string): string {
  const v = obj.get(key);
  if (typeof v !== "string") {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected string`);
  }
  return v;
}

function expectNullableString(obj: JsonObject, key: string, ctx: string): string | null {
  const v = obj.get(key);
  if (v === null) return null;
  if (typeof v !== "string") {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected string or null`);
  }
  return v;
}

function expectBoolean(obj: JsonObject, key: string, ctx: string): boolean {
  const v = obj.get(key);
  if (typeof v !== "boolean") {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected boolean`);
  }
  return v;
}

function expectSafeInt(obj: JsonObject, key: string, ctx: string): number {
  const v = obj.get(key);
  if (typeof v !== "bigint" || v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected non-negative safe integer`);
  }
  return Number(v);
}

function expectNullableSafeInt(obj: JsonObject, key: string, ctx: string): number | null {
  const v = obj.get(key);
  if (v === null) return null;
  if (typeof v !== "bigint" || v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected non-negative safe integer or null`);
  }
  return Number(v);
}

function expectStringArray(obj: JsonObject, key: string, ctx: string): readonly string[] {
  const v = obj.get(key);
  if (!Array.isArray(v)) {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected array`);
  }
  return v.map((item, i) => {
    if (typeof item !== "string") {
      throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}[${i}]: expected string`);
    }
    return item;
  });
}

function expectNullableStringArray(obj: JsonObject, key: string, ctx: string): readonly string[] | null {
  const v = obj.get(key);
  if (v === null) return null;
  return expectStringArray(obj, key, ctx);
}

function expectSha256(obj: JsonObject, key: string, ctx: string): string {
  const s = expectString(obj, key, ctx);
  if (!SHA256_RE.test(s)) {
    throw new BuildContractError("TYPE_ERROR", `${ctx}.${key}: expected sha256:<64 hex>`);
  }
  return s;
}

function expectNullableSha256(obj: JsonObject, key: string, ctx: string): string | null {
  const v = obj.get(key);
  if (v === null) return null;
  return expectSha256(obj, key, ctx);
}

function expectEnum<T extends string>(
  obj: JsonObject,
  key: string,
  allowed: ReadonlySet<string>,
  ctx: string,
): T {
  const s = expectString(obj, key, ctx);
  if (!allowed.has(s)) {
    throw new BuildContractError("ENUM_ERROR", `${ctx}.${key}: invalid value "${s}"`);
  }
  return s as T;
}

function wrapEnvelope<T>(
  bytes: Uint8Array,
  decodeFn: (v: JsonValue) => T,
  options?: BuildJsonParseOptions,
): BuildDecodedEnvelope<T> {
  const copy = new Uint8Array(bytes);
  const parsed = parseStrictBuildJsonBytes(copy, options);
  return {
    value: decodeFn(parsed),
    rawBytes: copy,
    rawDigest: sha256PrefixedBytes(copy),
  };
}

// ---------- Value decoders ----------

function decodeContextObj(v: JsonValue | undefined, ctx: string): BuildContext {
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
    platform: expectString(obj, "platform", ctx),
    cgo: expectSafeInt(obj, "cgo", ctx),
    tags: expectStringArray(obj, "tags", ctx),
    flags: expectStringArray(obj, "flags", ctx),
    toolchain: expectString(obj, "toolchain", ctx),
    moduleDigest: expectSha256(obj, "moduleDigest", ctx),
    network: expectString(obj, "network", ctx),
    cache: expectString(obj, "cache", ctx),
    boundary: expectString(obj, "boundary", ctx),
    path: expectString(obj, "path", ctx),
    output: expectString(obj, "output", ctx),
    requires: expectString(obj, "requires", ctx),
    limitSeconds: expectSafeInt(obj, "limitSeconds", ctx),
  };
}

function decodeBindingObj(v: JsonValue | undefined, ctx: string): BuildBinding {
  const obj = expectObject(v, ctx);
  assertExactKeys(
    obj,
    [
      "run",
      "requestId",
      "attempt",
      "pointVersion",
      "obligationId",
      "target",
      "subjectDigest",
      "expectedInventoryDigest",
      "contextDigest",
      "methodRef",
      "requirementRef",
      "providerBinding",
      "lockDigest",
      "authorizationRef",
    ],
    ctx,
  );
  return {
    run: expectString(obj, "run", ctx),
    requestId: expectString(obj, "requestId", ctx),
    attempt: expectSafeInt(obj, "attempt", ctx),
    pointVersion: expectString(obj, "pointVersion", ctx),
    obligationId: expectString(obj, "obligationId", ctx),
    target: expectString(obj, "target", ctx),
    subjectDigest: expectSha256(obj, "subjectDigest", ctx),
    expectedInventoryDigest: expectSha256(obj, "expectedInventoryDigest", ctx),
    contextDigest: expectSha256(obj, "contextDigest", ctx),
    methodRef: expectSha256(obj, "methodRef", ctx),
    requirementRef: expectSha256(obj, "requirementRef", ctx),
    providerBinding: expectString(obj, "providerBinding", ctx),
    lockDigest: expectSha256(obj, "lockDigest", ctx),
    authorizationRef: expectString(obj, "authorizationRef", ctx),
  };
}

function decodeArtifactEntry(v: JsonValue | undefined, ctx: string): BuildArtifactEntry {
  const obj = expectObject(v, ctx);
  assertExactKeys(
    obj,
    ["path", "kind", "mode", "size", "digest", "fresh", "format", "arch", "goMetadata"],
    ctx,
  );
  return {
    path: expectString(obj, "path", ctx),
    kind: expectString(obj, "kind", ctx),
    mode: expectString(obj, "mode", ctx),
    size: expectSafeInt(obj, "size", ctx),
    digest: expectSha256(obj, "digest", ctx),
    fresh: expectBoolean(obj, "fresh", ctx),
    format: expectString(obj, "format", ctx),
    arch: expectString(obj, "arch", ctx),
    goMetadata: expectString(obj, "goMetadata", ctx),
  };
}

export function decodeBuildRuleValue(v: JsonValue | undefined): BuildRule {
  const obj = expectObject(v, "rule");
  assertExactKeys(obj, ["schema", "ruleId", "revision", "semantics", "criterion"], "rule");
  return {
    schema: expectSchema(obj, "lab.build.rule/1", "rule"),
    ruleId: expectString(obj, "ruleId", "rule"),
    revision: expectString(obj, "revision", "rule"),
    semantics: expectString(obj, "semantics", "rule"),
    criterion: expectString(obj, "criterion", "rule"),
  };
}

export function decodeBuildMethodValue(v: JsonValue | undefined): BuildMethod {
  const obj = expectObject(v, "method");
  assertExactKeys(
    obj,
    ["schema", "methodId", "revision", "input", "output", "unit", "host", "platform", "capabilities", "limitations"],
    "method",
  );
  return {
    schema: expectSchema(obj, "lab.build.method/1", "method"),
    methodId: expectString(obj, "methodId", "method"),
    revision: expectString(obj, "revision", "method"),
    input: expectString(obj, "input", "method"),
    output: expectString(obj, "output", "method"),
    unit: expectString(obj, "unit", "method"),
    host: expectString(obj, "host", "method"),
    platform: expectString(obj, "platform", "method"),
    capabilities: expectStringArray(obj, "capabilities", "method"),
    limitations: expectStringArray(obj, "limitations", "method"),
  };
}

export function decodeBuildRequirementValue(v: JsonValue | undefined): BuildRequirement {
  const obj = expectObject(v, "requirement");
  assertExactKeys(
    obj,
    [
      "schema",
      "requirementId",
      "definitionDigest",
      "policyDigest",
      "scope",
      "applicability",
      "activation",
      "resolution",
      "targets",
    ],
    "requirement",
  );
  return {
    schema: expectSchema(obj, "lab.build.requirement/1", "requirement"),
    requirementId: expectString(obj, "requirementId", "requirement"),
    definitionDigest: expectSha256(obj, "definitionDigest", "requirement"),
    policyDigest: expectSha256(obj, "policyDigest", "requirement"),
    scope: expectString(obj, "scope", "requirement"),
    applicability: expectEnum<BuildApplicability>(obj, "applicability", APPLICABILITY, "requirement"),
    activation: expectEnum<BuildActivation>(obj, "activation", ACTIVATION, "requirement"),
    resolution: expectEnum<BuildResolution>(obj, "resolution", RESOLUTION, "requirement"),
    targets: expectNullableStringArray(obj, "targets", "requirement"),
  };
}

export function decodeBuildSubjectValue(v: JsonValue | undefined): BuildSubjectV1 {
  const obj = expectObject(v, "subject");
  assertExactKeys(
    obj,
    ["schema", "productId", "objectFormat", "fullOid", "manifestDigest", "stable", "omissions", "exclusions", "actualChanges"],
    "subject",
  );
  const objectFormat = expectEnum<"sha256" | "sha1">(obj, "objectFormat", new Set(["sha256", "sha1"]), "subject");
  const fullOid = expectString(obj, "fullOid", "subject");
  const validOid = objectFormat === "sha256" ? HEX64_RE.test(fullOid) : HEX40_RE.test(fullOid);
  if (!validOid) {
    throw new BuildContractError("TYPE_ERROR", `subject.fullOid: invalid ${objectFormat} Git OID`);
  }
  return {
    schema: expectSchema(obj, "lab.build.subject/1", "subject"),
    productId: expectString(obj, "productId", "subject"),
    objectFormat,
    fullOid,
    manifestDigest: expectSha256(obj, "manifestDigest", "subject"),
    stable: expectBoolean(obj, "stable", "subject"),
    omissions: expectStringArray(obj, "omissions", "subject"),
    exclusions: expectStringArray(obj, "exclusions", "subject"),
    actualChanges: expectStringArray(obj, "actualChanges", "subject"),
  };
}

export function decodeBuildSubjectV2Value(v: JsonValue | undefined): BuildSubjectV2 {
  const obj = expectObject(v, "subjectV2");
  assertExactKeys(
    obj,
    [
      "schema",
      "product",
      "objectFormat",
      "headState",
      "headOid",
      "configPresent",
      "goMod",
      "clean",
      "stable",
      "complete",
      "manifestDigest",
      "entries",
      "omissions",
      "exclusions",
    ],
    "subjectV2",
  );
  const schema = expectSchema(obj, "sqf.build.subject/2", "subjectV2");
  const prodObj = expectObject(obj.get("product"), "subjectV2.product");
  assertExactKeys(prodObj, ["id", "source"], "subjectV2.product");
  const objectFormat = expectEnum<"sha256" | "sha1">(obj, "objectFormat", new Set(["sha256", "sha1"]), "subjectV2");
  const headState = expectEnum<"commit" | "unborn">(obj, "headState", new Set(["commit", "unborn"]), "subjectV2");
  const headOid = expectNullableString(obj, "headOid", "subjectV2");
  if (headState === "unborn" && headOid !== null) {
    throw new BuildContractError("TYPE_ERROR", "subjectV2.headOid must be null when headState is unborn");
  }
  if (headState === "commit") {
    const valid = headOid !== null && (objectFormat === "sha256" ? HEX64_RE.test(headOid) : HEX40_RE.test(headOid));
    if (!valid) {
      throw new BuildContractError("TYPE_ERROR", `subjectV2.headOid: invalid ${objectFormat} Git OID`);
    }
  }
  const goModObj = expectObject(obj.get("goMod"), "subjectV2.goMod");
  assertExactKeys(goModObj, ["present", "path", "readable", "module", "sha256"], "subjectV2.goMod", ["reason"]);
  const goModPath = expectString(goModObj, "path", "subjectV2.goMod");
  if (goModPath !== "go.mod") {
    throw new BuildContractError("ENUM_ERROR", "subjectV2.goMod.path must be go.mod");
  }
  const goModReason = goModObj.has("reason") ? expectString(goModObj, "reason", "subjectV2.goMod") : undefined;

  const rawEntries = obj.get("entries");
  if (!Array.isArray(rawEntries)) throw new BuildContractError("TYPE_ERROR", "subjectV2.entries: expected array");
  const entries: BuildSubjectV2Entry[] = rawEntries.map((item, i) => {
    const e = expectObject(item, `subjectV2.entries[${i}]`);
    assertExactKeys(e, ["path", "state", "kind", "mode", "size", "sha256"], `subjectV2.entries[${i}]`);
    return {
      path: expectString(e, "path", `subjectV2.entries[${i}]`),
      state: expectEnum(e, "state", FILE_CHANGE_STATES, `subjectV2.entries[${i}]`),
      kind: expectEnum(e, "kind", MANIFEST_KINDS, `subjectV2.entries[${i}]`),
      mode: expectNullableString(e, "mode", `subjectV2.entries[${i}]`),
      size: expectNullableSafeInt(e, "size", `subjectV2.entries[${i}]`),
      sha256: expectNullableSha256(e, "sha256", `subjectV2.entries[${i}]`),
    };
  });

  const rawOmissions = obj.get("omissions");
  if (!Array.isArray(rawOmissions)) throw new BuildContractError("TYPE_ERROR", "subjectV2.omissions: expected array");
  const omissions = rawOmissions.map((item, i) => {
    const o = expectObject(item, `subjectV2.omissions[${i}]`);
    assertExactKeys(o, ["path", "reason"], `subjectV2.omissions[${i}]`);
    return {
      path: expectString(o, "path", `subjectV2.omissions[${i}]`),
      reason: expectEnum<BuildSubjectV2["omissions"][number]["reason"]>(o, "reason", OMISSION_REASONS, `subjectV2.omissions[${i}]`),
    };
  });

  const rawExclusions = obj.get("exclusions");
  if (!Array.isArray(rawExclusions)) throw new BuildContractError("TYPE_ERROR", "subjectV2.exclusions: expected array");
  const exclusions = rawExclusions.map((item, i) => {
    const ex = expectObject(item, `subjectV2.exclusions[${i}]`);
    assertExactKeys(ex, ["path", "reason"], `subjectV2.exclusions[${i}]`);
    return {
      path: expectString(ex, "path", `subjectV2.exclusions[${i}]`),
      reason: expectEnum<BuildSubjectV2["exclusions"][number]["reason"]>(ex, "reason", EXCLUSION_REASONS, `subjectV2.exclusions[${i}]`),
    };
  });

  return {
    schema,
    product: {
      id: expectString(prodObj, "id", "subjectV2.product"),
      source: expectEnum(prodObj, "source", new Set(["caller", "go-mod", "directory-name"]), "subjectV2.product"),
    },
    objectFormat,
    headState,
    headOid,
    configPresent: expectBoolean(obj, "configPresent", "subjectV2"),
    goMod: {
      present: expectBoolean(goModObj, "present", "subjectV2.goMod"),
      path: "go.mod",
      readable: expectBoolean(goModObj, "readable", "subjectV2.goMod"),
      module: expectNullableString(goModObj, "module", "subjectV2.goMod"),
      sha256: expectNullableSha256(goModObj, "sha256", "subjectV2.goMod"),
      ...(goModReason !== undefined ? { reason: goModReason } : {}),
    },
    clean: expectBoolean(obj, "clean", "subjectV2"),
    stable: expectBoolean(obj, "stable", "subjectV2"),
    complete: expectBoolean(obj, "complete", "subjectV2"),
    manifestDigest: expectSha256(obj, "manifestDigest", "subjectV2"),
    entries,
    omissions,
    exclusions,
  };
}

export function decodeBuildRequestValue(v: JsonValue | undefined): BuildRequest {
  const obj = expectObject(v, "request");
  assertExactKeys(obj, ["schema", "binding", "context"], "request");
  return {
    schema: expectSchema(obj, "lab.build.request/1", "request"),
    binding: decodeBindingObj(obj.get("binding"), "request.binding"),
    context: decodeContextObj(obj.get("context"), "request.context"),
  };
}

export function decodeBuildFactValue(v: JsonValue | undefined): BuildFact {
  const obj = expectObject(v, "fact");
  assertExactKeys(
    obj,
    [
      "schema",
      "binding",
      "messageId",
      "origin",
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
    ],
    "fact",
  );
  return {
    schema: expectSchema(obj, "lab.build.fact/1", "fact"),
    binding: decodeBindingObj(obj.get("binding"), "fact.binding"),
    messageId: expectString(obj, "messageId", "fact"),
    origin: expectString(obj, "origin", "fact"),
    actualSubject: expectSha256(obj, "actualSubject", "fact"),
    actualTarget: expectString(obj, "actualTarget", "fact"),
    actualContext: decodeContextObj(obj.get("actualContext"), "fact.actualContext"),
    host: expectString(obj, "host", "fact"),
    methodRevision: expectString(obj, "methodRevision", "fact"),
    started: expectBoolean(obj, "started", "fact"),
    terminalState: expectEnum<"exit" | "timeout">(obj, "terminalState", TERMINAL, "fact"),
    exitCode: expectNullableSafeInt(obj, "exitCode", "fact"),
    signal: expectNullableString(obj, "signal", "fact"),
    timeout: expectBoolean(obj, "timeout", "fact"),
    wrapperExit: expectSafeInt(obj, "wrapperExit", "fact"),
    diagnostic: expectNullableString(obj, "diagnostic", "fact"),
    output: expectEnum<BuildOutputState>(obj, "output", OUTPUT_STATE, "fact"),
    materialRef: expectSha256(obj, "materialRef", "fact"),
  };
}

export function decodeBuildMaterialValue(v: JsonValue | undefined): BuildMaterial {
  const obj = expectObject(v, "material");
  assertExactKeys(
    obj,
    [
      "schema",
      "digest",
      "size",
      "mediaType",
      "producer",
      "sourceAttempt",
      "complete",
      "redactions",
      "derivedFrom",
      "retention",
      "storageRef",
      "base64",
    ],
    "material",
  );
  return {
    schema: expectSchema(obj, "lab.build.material/1", "material"),
    digest: expectSha256(obj, "digest", "material"),
    size: expectSafeInt(obj, "size", "material"),
    mediaType: expectString(obj, "mediaType", "material"),
    producer: expectString(obj, "producer", "material"),
    sourceAttempt: expectSafeInt(obj, "sourceAttempt", "material"),
    complete: expectBoolean(obj, "complete", "material"),
    redactions: expectStringArray(obj, "redactions", "material"),
    derivedFrom: expectStringArray(obj, "derivedFrom", "material"),
    retention: expectString(obj, "retention", "material"),
    storageRef: expectString(obj, "storageRef", "material"),
    base64: expectString(obj, "base64", "material"),
  };
}

export function decodeBuildDeliveryValue(v: JsonValue | undefined): BuildDelivery {
  const obj = expectObject(v, "delivery");
  assertExactKeys(obj, ["fact", "payloadDigest", "material"], "delivery");
  return {
    fact: decodeBuildFactValue(obj.get("fact")),
    payloadDigest: expectSha256(obj, "payloadDigest", "delivery"),
    material: decodeBuildMaterialValue(obj.get("material")),
  };
}

export function decodeBuildInspectionValue(v: JsonValue | undefined): BuildInspection {
  const obj = expectObject(v, "inspection");
  assertExactKeys(
    obj,
    ["schema", "payloadDigest", "before", "after", "complete", "beforeCleanup", "cause"],
    "inspection",
  );
  const beforeRaw = obj.get("before");
  if (!Array.isArray(beforeRaw)) {
    throw new BuildContractError("TYPE_ERROR", "inspection.before: expected array");
  }
  const afterRaw = obj.get("after");
  let after: readonly BuildArtifactEntry[] | null;
  if (afterRaw === null) {
    after = null;
  } else if (Array.isArray(afterRaw)) {
    after = afterRaw.map((item, i) => decodeArtifactEntry(item, `inspection.after[${i}]`));
  } else {
    throw new BuildContractError("TYPE_ERROR", "inspection.after: expected array or null");
  }
  return {
    schema: expectSchema(obj, "lab.build.inspection/1", "inspection"),
    payloadDigest: expectSha256(obj, "payloadDigest", "inspection"),
    before: beforeRaw.map((item, i) => decodeArtifactEntry(item, `inspection.before[${i}]`)),
    after,
    complete: expectBoolean(obj, "complete", "inspection"),
    beforeCleanup: expectBoolean(obj, "beforeCleanup", "inspection"),
    cause: expectNullableString(obj, "cause", "inspection"),
  };
}

export function decodeBuildUseValue(v: JsonValue | undefined): BuildUse {
  const obj = expectObject(v, "use");
  assertExactKeys(
    obj,
    [
      "schema",
      "useId",
      "claimRef",
      "obligationId",
      "messageId",
      "payloadDigest",
      "materialRefs",
      "integrity",
      "assurance",
      "freshness",
      "bindingChecks",
      "state",
      "reason",
    ],
    "use",
  );
  const bc = expectObject(obj.get("bindingChecks"), "use.bindingChecks");
  assertExactKeys(bc, ["subject", "request"], "use.bindingChecks");
  return {
    schema: expectSchema(obj, "lab.build.use/1", "use"),
    useId: expectString(obj, "useId", "use"),
    claimRef: expectString(obj, "claimRef", "use"),
    obligationId: expectString(obj, "obligationId", "use"),
    messageId: expectString(obj, "messageId", "use"),
    payloadDigest: expectSha256(obj, "payloadDigest", "use"),
    materialRefs: expectStringArray(obj, "materialRefs", "use"),
    integrity: expectString(obj, "integrity", "use"),
    assurance: expectString(obj, "assurance", "use"),
    freshness: expectString(obj, "freshness", "use"),
    bindingChecks: {
      subject: expectBoolean(bc, "subject", "use.bindingChecks"),
      request: expectBoolean(bc, "request", "use.bindingChecks"),
    },
    state: expectEnum<BuildUseState>(obj, "state", USE_STATE, "use"),
    reason: expectString(obj, "reason", "use"),
  };
}

export function decodeBuildReportValue(v: JsonValue | undefined): BuildReport {
  const obj = expectObject(v, "report");
  assertExactKeys(
    obj,
    [
      "schema",
      "applicability",
      "activation",
      "resolution",
      "expected",
      "observed",
      "missing",
      "unexpected",
      "duplicates",
      "conflicts",
      "useRefs",
      "productCompleteness",
      "reconciliation",
      "evaluationState",
    ],
    "report",
    ["outcome"],
  );
  const evaluationState = expectEnum<BuildEvaluationState>(obj, "evaluationState", EVAL_STATE, "report");
  const hasOutcome = obj.has("outcome");
  if (evaluationState === "Not Evaluated" && hasOutcome) {
    throw new BuildContractError("OUTCOME_RULE", "report: Not Evaluated must not include outcome");
  }
  if (evaluationState === "Completed" && !hasOutcome) {
    throw new BuildContractError("OUTCOME_RULE", "report: Completed must include outcome");
  }
  const productCompleteness = expectString(obj, "productCompleteness", "report");
  if (productCompleteness !== "undetermined") {
    throw new BuildContractError("ENUM_ERROR", 'report.productCompleteness: expected "undetermined"');
  }
  const base: BuildReport = {
    schema: expectSchema(obj, "lab.build.report/1", "report"),
    applicability: expectEnum<BuildApplicability>(obj, "applicability", APPLICABILITY, "report"),
    activation: expectEnum<BuildActivation>(obj, "activation", ACTIVATION, "report"),
    resolution: expectEnum<BuildResolution>(obj, "resolution", RESOLUTION, "report"),
    expected: expectNullableStringArray(obj, "expected", "report"),
    observed: expectStringArray(obj, "observed", "report"),
    missing: expectNullableStringArray(obj, "missing", "report"),
    unexpected: expectStringArray(obj, "unexpected", "report"),
    duplicates: expectStringArray(obj, "duplicates", "report"),
    conflicts: expectStringArray(obj, "conflicts", "report"),
    useRefs: expectStringArray(obj, "useRefs", "report"),
    productCompleteness: "undetermined",
    reconciliation: expectString(obj, "reconciliation", "report"),
    evaluationState,
  };
  if (hasOutcome) {
    return {
      ...base,
      outcome: expectEnum<BuildOutcome>(obj, "outcome", OUTCOME, "report"),
    };
  }
  return base;
}

export function decodeTrustedBuildPlanValue(v: JsonValue | undefined): TrustedBuildPlan {
  const obj = expectObject(v, "trustedPlan");
  assertExactKeys(obj, ["rule", "method", "requirement", "subject", "stop", "requests"], "trustedPlan");
  const stopRaw = expectNullableString(obj, "stop", "trustedPlan");
  if (stopRaw !== null && !STOP_REASONS.has(stopRaw)) {
    throw new BuildContractError("ENUM_ERROR", `trustedPlan.stop: invalid value "${stopRaw}"`);
  }
  const reqRaw = obj.get("requests");
  if (!Array.isArray(reqRaw)) throw new BuildContractError("TYPE_ERROR", "trustedPlan.requests: expected array");
  return {
    rule: decodeBuildRuleValue(obj.get("rule")),
    method: decodeBuildMethodValue(obj.get("method")),
    requirement: decodeBuildRequirementValue(obj.get("requirement")),
    subject: decodeBuildSubjectValue(obj.get("subject")),
    stop: stopRaw as BuildStopReason | null,
    requests: reqRaw.map((item) => decodeBuildRequestValue(item)),
  };
}

export function decodeIndependentBuildReviewValue(v: JsonValue | undefined): IndependentBuildReview {
  const obj = expectObject(v, "independentReview");
  assertExactKeys(obj, ["inspections"], "independentReview");
  const inspRaw = obj.get("inspections");
  if (!Array.isArray(inspRaw)) throw new BuildContractError("TYPE_ERROR", "independentReview.inspections: expected array");
  return {
    inspections: inspRaw.map((item) => decodeBuildInspectionValue(item)),
  };
}

// ---------- Byte envelope decoders ----------

export function decodeBuildRuleBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildRule> {
  return wrapEnvelope(bytes, decodeBuildRuleValue, options);
}

export function decodeBuildMethodBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildMethod> {
  return wrapEnvelope(bytes, decodeBuildMethodValue, options);
}

export function decodeBuildRequirementBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildRequirement> {
  return wrapEnvelope(bytes, decodeBuildRequirementValue, options);
}

export function decodeBuildSubjectBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildSubjectV1> {
  return wrapEnvelope(bytes, decodeBuildSubjectValue, options);
}

export function decodeBuildSubjectV2Bytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildSubjectV2> {
  return wrapEnvelope(bytes, decodeBuildSubjectV2Value, options);
}

export function decodeBuildRequestBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildRequest> {
  return wrapEnvelope(bytes, decodeBuildRequestValue, options);
}

export function decodeBuildFactBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildFact> {
  return wrapEnvelope(bytes, decodeBuildFactValue, options);
}

export function decodeBuildMaterialBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildMaterial> {
  return wrapEnvelope(bytes, decodeBuildMaterialValue, options);
}

export function decodeBuildDeliveryBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildDelivery> {
  return wrapEnvelope(bytes, decodeBuildDeliveryValue, options);
}

export function decodeBuildInspectionBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildInspection> {
  return wrapEnvelope(bytes, decodeBuildInspectionValue, options);
}

export function decodeBuildUseBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildUse> {
  return wrapEnvelope(bytes, decodeBuildUseValue, options);
}

export function decodeBuildReportBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildReport> {
  return wrapEnvelope(bytes, decodeBuildReportValue, options);
}

export function decodeBuildBundleBytes(bytes: Uint8Array, options?: BuildJsonParseOptions): BuildDecodedEnvelope<BuildBundle> {
  return wrapEnvelope(bytes, (v) => {
    const obj = expectObject(v, "bundle");
    assertExactKeys(
      obj,
      ["schema", "rule", "method", "requirement", "subject", "stop", "requests", "deliveries", "inspections"],
      "bundle",
    );
    const schema = expectSchema(obj, "lab.build.bundle/1", "bundle");
    const stopRaw = expectNullableString(obj, "stop", "bundle");
    if (stopRaw !== null && !STOP_REASONS.has(stopRaw)) {
      throw new BuildContractError("ENUM_ERROR", `bundle.stop: invalid value "${stopRaw}"`);
    }
    const requestsRaw = obj.get("requests");
    const deliveriesRaw = obj.get("deliveries");
    const inspectionsRaw = obj.get("inspections");
    if (!Array.isArray(requestsRaw) || !Array.isArray(deliveriesRaw) || !Array.isArray(inspectionsRaw)) {
      throw new BuildContractError("TYPE_ERROR", "bundle: requests, deliveries, inspections must be arrays");
    }
    return {
      schema,
      rule: decodeBuildRuleValue(obj.get("rule")),
      method: decodeBuildMethodValue(obj.get("method")),
      requirement: decodeBuildRequirementValue(obj.get("requirement")),
      subject: decodeBuildSubjectValue(obj.get("subject")),
      stop: stopRaw as BuildStopReason | null,
      requests: requestsRaw.map((item) => decodeBuildRequestValue(item)),
      deliveries: deliveriesRaw.map((item) => decodeBuildDeliveryValue(item)),
      inspections: inspectionsRaw.map((item) => decodeBuildInspectionValue(item)),
    };
  }, options);
}
