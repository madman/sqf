import { JsonParseError, parseStrictJsonBytes, type JsonObject, type JsonValue } from "../json/parse.js";
import {
  CAPTURE_ORIGIN,
  CAPTURE_SCHEMA,
  INT64_MAX,
  MAX_ENTRY_BYTES,
  PLAN_PROFILE,
  PLAN_SCHEMA,
  type ArtifactRole,
  type ExpectedArtifact,
  type ReplayArtifact,
  type ReplayCapture,
  type ReplayDispatch,
  type ReplayJob,
  type ReplayPlan,
  type ReplayRun,
} from "./types.js";

const SHA256_RE = /^[0-9a-f]{64}$/;
const HEAD_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const PREFIXED_DIGEST_RE = /^sha256:([0-9a-f]{64})$/;

const FIXED_ROLE_PATHS: Readonly<Record<ArtifactRole, string>> = {
  build: "build.json",
  raw: "rows.txt",
};

export class ReplayDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReplayDecodeError";
  }
}

function asObject(val: JsonValue, ctx: string): JsonObject {
  if (!(val instanceof Map)) {
    throw new ReplayDecodeError(`${ctx}: expected JSON object`);
  }
  return val;
}

function assertExactKeys(obj: JsonObject, allowed: readonly string[], ctx: string): void {
  const allowedSet = new Set(allowed);
  for (const key of obj.keys()) {
    if (!allowedSet.has(key)) {
      throw new ReplayDecodeError(`${ctx}: unknown field '${key}'`);
    }
  }
  for (const key of allowed) {
    if (!obj.has(key)) {
      throw new ReplayDecodeError(`${ctx}: missing required field '${key}'`);
    }
  }
}

function reqString(obj: JsonObject, key: string, ctx: string): string {
  const v = obj.get(key);
  if (typeof v !== "string" || v.length === 0) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected non-empty string`);
  }
  return v;
}

function reqNullableString(obj: JsonObject, key: string, ctx: string): string | null {
  const v = obj.get(key);
  if (v === null) {
    return null;
  }
  if (typeof v !== "string" || v.length === 0) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected non-empty string or null`);
  }
  return v;
}

function reqBoolean(obj: JsonObject, key: string, ctx: string): boolean {
  const v = obj.get(key);
  if (typeof v !== "boolean") {
    throw new ReplayDecodeError(`${ctx}.${key}: expected boolean`);
  }
  return v;
}

function reqPositiveInt64(obj: JsonObject, key: string, ctx: string): bigint {
  const v = obj.get(key);
  if (typeof v !== "bigint" || v <= 0n || v > INT64_MAX) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected positive signed int64`);
  }
  return v;
}

function reqNonNegativeInt64(obj: JsonObject, key: string, ctx: string): bigint {
  const v = obj.get(key);
  if (typeof v !== "bigint" || v < 0n || v > INT64_MAX) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected non-negative signed int64`);
  }
  return v;
}

function reqSha256(obj: JsonObject, key: string, ctx: string): string {
  const v = reqString(obj, key, ctx);
  if (!SHA256_RE.test(v)) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected 64-char lowercase hex sha256`);
  }
  return v;
}

function reqHeadSha(obj: JsonObject, key: string, ctx: string): string {
  const v = reqString(obj, key, ctx);
  if (!HEAD_SHA_RE.test(v)) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected 40- or 64-char lowercase hex head_sha`);
  }
  return v;
}

function reqArray(obj: JsonObject, key: string, ctx: string): readonly JsonValue[] {
  const v = obj.get(key);
  if (!Array.isArray(v)) {
    throw new ReplayDecodeError(`${ctx}.${key}: expected array`);
  }
  return v;
}

function parseRootObject(bytes: Uint8Array, ctx: string): JsonObject {
  let raw: JsonValue;
  try {
    raw = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new ReplayDecodeError(`${ctx}: ${err.message}`);
    }
    throw err;
  }
  return asObject(raw, ctx);
}

const PLAN_KEYS = [
  "schema",
  "profile",
  "repository",
  "repository_id",
  "workflow_id",
  "path",
  "ref",
  "head_sha",
  "actor_id",
  "request_id",
  "expected",
] as const;

const EXPECTED_ITEM_KEYS = ["role", "path", "size", "sha256"] as const;

export function decodePlanBytes(bytes: Uint8Array): ReplayPlan {
  const obj = parseRootObject(bytes, "plan");
  assertExactKeys(obj, PLAN_KEYS, "plan");

  const schema = reqString(obj, "schema", "plan");
  if (schema !== PLAN_SCHEMA) {
    throw new ReplayDecodeError(`plan.schema: unsupported schema '${schema}'`);
  }
  const profile = reqString(obj, "profile", "plan");
  if (profile !== PLAN_PROFILE) {
    throw new ReplayDecodeError(`plan.profile: unsupported profile '${profile}'`);
  }

  const expectedRaw = reqArray(obj, "expected", "plan");
  if (expectedRaw.length !== 2) {
    throw new ReplayDecodeError("plan.expected: must contain exactly 2 entries");
  }

  const seenRoles = new Set<ArtifactRole>();
  const expectedItems: ExpectedArtifact[] = [];
  for (let i = 0; i < expectedRaw.length; i += 1) {
    const itemCtx = `plan.expected[${i}]`;
    const item = asObject(expectedRaw[i]!, itemCtx);
    assertExactKeys(item, EXPECTED_ITEM_KEYS, itemCtx);
    const role = reqString(item, "role", itemCtx);
    if (role !== "build" && role !== "raw") {
      throw new ReplayDecodeError(`${itemCtx}.role: must be 'build' or 'raw'`);
    }
    if (seenRoles.has(role)) {
      throw new ReplayDecodeError(`${itemCtx}.role: duplicate role '${role}'`);
    }
    seenRoles.add(role);
    const path = reqString(item, "path", itemCtx);
    if (path !== FIXED_ROLE_PATHS[role]) {
      throw new ReplayDecodeError(
        `${itemCtx}.path: expected '${FIXED_ROLE_PATHS[role]}' for role '${role}'`,
      );
    }
    const size = reqNonNegativeInt64(item, "size", itemCtx);
    if (size > BigInt(MAX_ENTRY_BYTES)) {
      throw new ReplayDecodeError(`${itemCtx}.size: exceeds ${MAX_ENTRY_BYTES} byte limit`);
    }
    const sha256 = reqSha256(item, "sha256", itemCtx);
    expectedItems.push({ role, path, size, sha256 });
  }

  return {
    schema: PLAN_SCHEMA,
    profile: PLAN_PROFILE,
    repository: reqString(obj, "repository", "plan"),
    repository_id: reqPositiveInt64(obj, "repository_id", "plan"),
    workflow_id: reqPositiveInt64(obj, "workflow_id", "plan"),
    path: reqString(obj, "path", "plan"),
    ref: reqString(obj, "ref", "plan"),
    head_sha: reqHeadSha(obj, "head_sha", "plan"),
    actor_id: reqPositiveInt64(obj, "actor_id", "plan"),
    request_id: reqString(obj, "request_id", "plan"),
    expected: [expectedItems[0]!, expectedItems[1]!],
  };
}

const DISPATCH_KEYS = ["status", "workflow_run_id", "request_id", "plan_sha256"] as const;

export function decodeDispatchBytes(bytes: Uint8Array): ReplayDispatch {
  const obj = parseRootObject(bytes, "dispatch");
  assertExactKeys(obj, DISPATCH_KEYS, "dispatch");

  const statusRaw = obj.get("status");
  let status: 200n | 204n | null;
  if (statusRaw === null) {
    status = null;
  } else if (statusRaw === 200n) {
    status = 200n;
  } else if (statusRaw === 204n) {
    status = 204n;
  } else {
    throw new ReplayDecodeError("dispatch.status: expected 200, 204, or null");
  }

  const runIdRaw = obj.get("workflow_run_id");
  let workflowRunId: bigint | null;
  if (runIdRaw === null) {
    workflowRunId = null;
  } else if (typeof runIdRaw === "bigint" && runIdRaw > 0n && runIdRaw <= INT64_MAX) {
    workflowRunId = runIdRaw;
  } else {
    throw new ReplayDecodeError("dispatch.workflow_run_id: expected positive signed int64 or null");
  }

  if (status === 200n && workflowRunId === null) {
    throw new ReplayDecodeError("dispatch: status=200 requires non-null workflow_run_id");
  }
  if (status !== 200n && workflowRunId !== null) {
    throw new ReplayDecodeError("dispatch: status=204/null requires workflow_run_id=null");
  }

  return {
    status,
    workflow_run_id: workflowRunId,
    request_id: reqString(obj, "request_id", "dispatch"),
    plan_sha256: reqSha256(obj, "plan_sha256", "dispatch"),
  };
}

const RUN_KEYS = [
  "repository",
  "repository_id",
  "workflow_id",
  "path",
  "head_sha",
  "actor_id",
  "id",
  "head_branch",
  "event",
  "display_title",
  "run_attempt",
  "status",
  "conclusion",
] as const;

function decodeRunObject(obj: JsonObject, ctx: string): ReplayRun {
  assertExactKeys(obj, RUN_KEYS, ctx);
  return {
    repository: reqString(obj, "repository", ctx),
    repository_id: reqPositiveInt64(obj, "repository_id", ctx),
    workflow_id: reqPositiveInt64(obj, "workflow_id", ctx),
    path: reqString(obj, "path", ctx),
    head_sha: reqHeadSha(obj, "head_sha", ctx),
    actor_id: reqPositiveInt64(obj, "actor_id", ctx),
    id: reqPositiveInt64(obj, "id", ctx),
    head_branch: reqString(obj, "head_branch", ctx),
    event: reqString(obj, "event", ctx),
    display_title: reqString(obj, "display_title", ctx),
    run_attempt: reqPositiveInt64(obj, "run_attempt", ctx),
    status: reqString(obj, "status", ctx),
    conclusion: reqNullableString(obj, "conclusion", ctx),
  };
}

export function decodeFinalRunBytes(bytes: Uint8Array): ReplayRun {
  const obj = parseRootObject(bytes, "final-run");
  return decodeRunObject(obj, "final-run");
}

const CAPTURE_KEYS = [
  "schema",
  "origin",
  "run",
  "jobs",
  "artifacts",
  "jobs_total",
  "artifacts_total",
  "complete",
] as const;

const JOB_KEYS = ["id", "run_id", "run_attempt", "name", "status", "conclusion"] as const;
const ARTIFACT_KEYS = ["id", "run_id", "name", "expired", "digest"] as const;

export function decodeCaptureBytes(bytes: Uint8Array): ReplayCapture {
  const obj = parseRootObject(bytes, "capture");
  assertExactKeys(obj, CAPTURE_KEYS, "capture");

  const schema = reqString(obj, "schema", "capture");
  if (schema !== CAPTURE_SCHEMA) {
    throw new ReplayDecodeError(`capture.schema: unsupported schema '${schema}'`);
  }
  const origin = reqString(obj, "origin", "capture");
  if (origin !== CAPTURE_ORIGIN) {
    throw new ReplayDecodeError(`capture.origin: expected '${CAPTURE_ORIGIN}', got '${origin}'`);
  }

  const run = decodeRunObject(asObject(obj.get("run")!, "capture.run"), "capture.run");

  const jobsRaw = reqArray(obj, "jobs", "capture");
  const jobs: ReplayJob[] = [];
  for (let i = 0; i < jobsRaw.length; i += 1) {
    const jCtx = `capture.jobs[${i}]`;
    const jObj = asObject(jobsRaw[i]!, jCtx);
    assertExactKeys(jObj, JOB_KEYS, jCtx);
    jobs.push({
      id: reqPositiveInt64(jObj, "id", jCtx),
      run_id: reqPositiveInt64(jObj, "run_id", jCtx),
      run_attempt: reqPositiveInt64(jObj, "run_attempt", jCtx),
      name: reqString(jObj, "name", jCtx),
      status: reqString(jObj, "status", jCtx),
      conclusion: reqNullableString(jObj, "conclusion", jCtx),
    });
  }

  const artifactsRaw = reqArray(obj, "artifacts", "capture");
  const artifacts: ReplayArtifact[] = [];
  for (let i = 0; i < artifactsRaw.length; i += 1) {
    const aCtx = `capture.artifacts[${i}]`;
    const aObj = asObject(artifactsRaw[i]!, aCtx);
    assertExactKeys(aObj, ARTIFACT_KEYS, aCtx);
    const digestRaw = aObj.get("digest");
    let digest: string | null;
    if (digestRaw === null) {
      digest = null;
    } else if (typeof digestRaw === "string" && PREFIXED_DIGEST_RE.test(digestRaw)) {
      digest = digestRaw;
    } else {
      throw new ReplayDecodeError(`${aCtx}.digest: expected 'sha256:<64 hex>' or null`);
    }
    artifacts.push({
      id: reqPositiveInt64(aObj, "id", aCtx),
      run_id: reqPositiveInt64(aObj, "run_id", aCtx),
      name: reqString(aObj, "name", aCtx),
      expired: reqBoolean(aObj, "expired", aCtx),
      digest,
    });
  }

  return {
    schema: CAPTURE_SCHEMA,
    origin: CAPTURE_ORIGIN,
    run,
    jobs,
    artifacts,
    jobs_total: reqNonNegativeInt64(obj, "jobs_total", "capture"),
    artifacts_total: reqNonNegativeInt64(obj, "artifacts_total", "capture"),
    complete: reqBoolean(obj, "complete", "capture"),
  };
}
