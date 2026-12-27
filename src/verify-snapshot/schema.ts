import {
  isJsonObject,
  type ExtJsonObject,
  type ExtJsonValue,
} from "../validate-external/json.js";
import { parseExactUtcDateTime } from "../validate-external/time.js";
import {
  B13_ROLE_NAMES,
  type B13ArtifactItem,
  type B13Attempt,
  type B13C0,
  type B13CommitFormat,
  type B13Dispatch,
  type B13JobItem,
  type B13JobUpload,
  type B13Obligation,
  type B13ObservedRole,
  type B13Page,
  type B13Plan,
  type B13PlanRole,
  type B13Profile,
  type B13Receipt,
  type B13RoleFormat,
  type B13RoleName,
  type B13Roles,
  type B13RunItem,
  type B13Snapshot,
  type B13SnapshotFileEntry,
} from "./types.js";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA256_PREFIXED_RE = /^sha256:[0-9a-f]{64}$/;
const OID_40_RE = /^[0-9a-f]{40}$/;
const OID_64_RE = /^[0-9a-f]{64}$/;
const POS_ID_RE = /^[1-9][0-9]*$/;
const REQUEST_ID_RE = /^[A-Za-z0-9_-]+$/;
const UTC_SECOND_RE = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const SNAPSHOT_PATH_RE =
  /^(?:workflow\.txt|(?:dispatch|runs|attempt|roles|jobs|artifacts|receipt)\.json|[1-9][0-9]*\.zip)$/;

export function isSafeSnapshotPath(path: string): boolean {
  return SNAPSHOT_PATH_RE.test(path);
}

export function isStrictUtcSecond(value: unknown): value is string {
  if (typeof value !== "string" || !UTC_SECOND_RE.test(value)) {
    return false;
  }
  return parseExactUtcDateTime(value) !== null;
}

function hasExactKeys(obj: ExtJsonObject, expected: readonly string[]): boolean {
  if (obj.size !== expected.length) {
    return false;
  }
  for (const key of expected) {
    if (!obj.has(key)) {
      return false;
    }
  }
  return true;
}

function getString(obj: ExtJsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" ? v : null;
}

function getNonEmptyString(obj: ExtJsonObject, key: string): string | null {
  const v = getString(obj, key);
  return v !== null && v.length >= 1 ? v : null;
}

function getRegexString(obj: ExtJsonObject, key: string, re: RegExp): string | null {
  const v = getString(obj, key);
  return v !== null && re.test(v) ? v : null;
}

function getUtcSecond(obj: ExtJsonObject, key: string): string | null {
  const v = obj.get(key);
  return isStrictUtcSecond(v) ? v : null;
}

function getNonNegBigInt(obj: ExtJsonObject, key: string): bigint | null {
  const v = obj.get(key);
  return typeof v === "bigint" && v >= 0n ? v : null;
}

function getPosBigInt(obj: ExtJsonObject, key: string): bigint | null {
  const v = obj.get(key);
  return typeof v === "bigint" && v >= 1n ? v : null;
}

function getBoolean(obj: ExtJsonObject, key: string): boolean | null {
  const v = obj.get(key);
  return typeof v === "boolean" ? v : null;
}

function getObject(obj: ExtJsonObject, key: string): ExtJsonObject | null {
  const v = obj.get(key);
  return isJsonObject(v) ? v : null;
}

function getArray(obj: ExtJsonObject, key: string): readonly ExtJsonValue[] | null {
  const v = obj.get(key);
  return Array.isArray(v) ? v : null;
}

function parseCommitRole<F extends B13RoleFormat>(
  value: ExtJsonValue,
  allowUnknown: boolean,
): {
  readonly host: string;
  readonly name: string;
  readonly repository_id: string;
  readonly object_type: "commit";
  readonly format: F;
  readonly oid: string;
} | null {
  if (!isJsonObject(value)) {
    return null;
  }
  if (!hasExactKeys(value, ["host", "name", "repository_id", "object_type", "format", "oid"])) {
    return null;
  }
  const host = getNonEmptyString(value, "host");
  const name = getNonEmptyString(value, "name");
  const repository_id = getRegexString(value, "repository_id", POS_ID_RE);
  const object_type = value.get("object_type");
  const format = value.get("format");
  const oid = getString(value, "oid");
  if (
    host === null ||
    name === null ||
    repository_id === null ||
    object_type !== "commit" ||
    oid === null
  ) {
    return null;
  }
  if (format === "git-sha1") {
    if (!OID_40_RE.test(oid)) return null;
  } else if (format === "git-sha256") {
    if (!OID_64_RE.test(oid)) return null;
  } else if (allowUnknown && format === "unknown") {
    if (!OID_40_RE.test(oid) && !OID_64_RE.test(oid)) return null;
  } else {
    return null;
  }
  return {
    host,
    name,
    repository_id,
    object_type: "commit",
    format: format as F,
    oid,
  };
}

export function validateC0(value: ExtJsonValue): B13C0 | null {
  if (!isJsonObject(value)) return null;
  if (
    !hasExactKeys(value, [
      "version",
      "origin",
      "plan_sha256",
      "operation",
      "trusted_clock",
      "policy",
    ])
  ) {
    return null;
  }
  const version = value.get("version");
  const origin = value.get("origin");
  const plan_sha256 = getRegexString(value, "plan_sha256", SHA256_HEX_RE);
  const operation = value.get("operation");
  const trusted_clock = getNonEmptyString(value, "trusted_clock");
  const policy = value.get("policy");
  if (
    version !== "b13-c0/1" ||
    origin !== "fixture" ||
    plan_sha256 === null ||
    operation !== "assessment" ||
    trusted_clock === null ||
    policy !== "reporting-only"
  ) {
    return null;
  }
  return { version, origin, plan_sha256, operation, trusted_clock, policy };
}

function validateObligation(value: ExtJsonValue): B13Obligation | null {
  if (!isJsonObject(value)) return null;
  if (!hasExactKeys(value, ["id", "limit_ms", "revision", "rps", "rule", "target"])) {
    return null;
  }
  if (
    value.get("id") !== "goshort-redirect-p95" ||
    value.get("limit_ms") !== 100n ||
    value.get("revision") !== "1" ||
    value.get("rps") !== 10n ||
    value.get("rule") !== "demo.p95" ||
    value.get("target") !== "GET /{code}"
  ) {
    return null;
  }
  return {
    id: "goshort-redirect-p95",
    limit_ms: 100n,
    revision: "1",
    rps: 10n,
    rule: "demo.p95",
    target: "GET /{code}",
  };
}

export function validatePlan(value: ExtJsonValue): B13Plan | null {
  if (!isJsonObject(value)) return null;
  if (
    !hasExactKeys(value, [
      "version",
      "origin",
      "provider",
      "request_id",
      "workflow_id",
      "path",
      "workflow_sha256",
      "actor_id",
      "ref",
      "event",
      "mode",
      "attempt",
      "start",
      "end",
      "deadline",
      "roles",
      "profile_sha256",
      "obligation",
      "allow_unverified",
    ])
  ) {
    return null;
  }
  const version = value.get("version");
  const origin = value.get("origin");
  const provider = value.get("provider");
  const request_id = getRegexString(value, "request_id", REQUEST_ID_RE);
  const workflow_id = getRegexString(value, "workflow_id", POS_ID_RE);
  const path = getNonEmptyString(value, "path");
  const workflow_sha256 = getRegexString(value, "workflow_sha256", SHA256_HEX_RE);
  const actor_id = getRegexString(value, "actor_id", POS_ID_RE);
  const ref = getNonEmptyString(value, "ref");
  const event = value.get("event");
  const mode = value.get("mode");
  const attempt = value.get("attempt");
  const start = getUtcSecond(value, "start");
  const end = getUtcSecond(value, "end");
  const deadline = getUtcSecond(value, "deadline");
  const rolesObj = getObject(value, "roles");
  const profile_sha256 = getRegexString(value, "profile_sha256", SHA256_HEX_RE);
  const obligationRaw = value.get("obligation");
  const obligation = obligationRaw === undefined ? null : validateObligation(obligationRaw);
  const allow_unverified = value.get("allow_unverified");

  if (
    version !== "b13-plan/1" ||
    origin !== "fixture" ||
    provider !== "github-actions-mock" ||
    request_id === null ||
    workflow_id === null ||
    path === null ||
    workflow_sha256 === null ||
    actor_id === null ||
    ref === null ||
    event !== "workflow_dispatch" ||
    mode !== "reporting" ||
    attempt !== "1" ||
    start === null ||
    end === null ||
    deadline === null ||
    rolesObj === null ||
    profile_sha256 === null ||
    obligation === null ||
    allow_unverified !== true
  ) {
    return null;
  }

  if (!hasExactKeys(rolesObj, B13_ROLE_NAMES)) {
    return null;
  }
  const roles = {} as Record<B13RoleName, B13PlanRole>;
  for (const r of B13_ROLE_NAMES) {
    const raw = rolesObj.get(r);
    const parsed = raw === undefined ? null : parseCommitRole<B13CommitFormat>(raw, false);
    if (parsed === null) return null;
    roles[r] = parsed;
  }

  return {
    version,
    origin,
    provider,
    request_id,
    workflow_id,
    path,
    workflow_sha256,
    actor_id,
    ref,
    event,
    mode,
    attempt,
    start,
    end,
    deadline,
    roles,
    profile_sha256,
    obligation,
    allow_unverified,
  };
}

export function validateProfile(value: ExtJsonValue): B13Profile | null {
  if (!isJsonObject(value)) return null;
  if (
    !hasExactKeys(value, [
      "finished",
      "id",
      "method",
      "percentile",
      "primary",
      "producer",
      "recipe",
      "repeat",
      "rounding",
      "seconds",
      "slots",
      "startup_failed",
      "verification",
      "version",
      "warmup",
    ])
  ) {
    return null;
  }
  const finished = getArray(value, "finished");
  const primary = getArray(value, "primary");
  const repeat = getArray(value, "repeat");
  const startupFailed = getArray(value, "startup_failed");
  if (
    finished === null ||
    finished.length !== 2 ||
    finished[0] !== "build" ||
    finished[1] !== "raw" ||
    value.get("id") !== "goshort-redirect" ||
    value.get("method") !== "GET /{code}" ||
    value.get("percentile") !== 95n ||
    primary === null ||
    primary.length !== 1 ||
    primary[0] !== "goshort-redirect-p95" ||
    value.get("producer") !== "fixture-worker" ||
    value.get("recipe") !== "mock-build-1" ||
    repeat === null ||
    repeat.length !== 0 ||
    value.get("rounding") !== "ceil_ms" ||
    value.get("seconds") !== 30n ||
    value.get("slots") !== 300n ||
    startupFailed === null ||
    startupFailed.length !== 2 ||
    startupFailed[0] !== "build" ||
    startupFailed[1] !== "startup" ||
    value.get("verification") !== "job+digest" ||
    value.get("version") !== "mock-1" ||
    value.get("warmup") !== 50n
  ) {
    return null;
  }
  return {
    finished: ["build", "raw"],
    id: "goshort-redirect",
    method: "GET /{code}",
    percentile: 95n,
    primary: ["goshort-redirect-p95"],
    producer: "fixture-worker",
    recipe: "mock-build-1",
    repeat: [],
    rounding: "ceil_ms",
    seconds: 30n,
    slots: 300n,
    startup_failed: ["build", "startup"],
    verification: "job+digest",
    version: "mock-1",
    warmup: 50n,
  };
}

export function validateSnapshot(value: ExtJsonValue): B13Snapshot | null {
  if (!isJsonObject(value)) return null;
  if (!hasExactKeys(value, ["version", "origin", "captured_at", "stable", "query", "files"])) {
    return null;
  }
  const version = value.get("version");
  const origin = value.get("origin");
  const captured_at = getUtcSecond(value, "captured_at");
  const stable = getBoolean(value, "stable");
  const queryObj = getObject(value, "query");
  const filesArr = getArray(value, "files");
  if (
    version !== "b13-snapshot/1" ||
    origin !== "fixture" ||
    captured_at === null ||
    stable === null ||
    queryObj === null ||
    filesArr === null ||
    filesArr.length < 1
  ) {
    return null;
  }
  if (!hasExactKeys(queryObj, ["repository_id", "start", "end"])) {
    return null;
  }
  const qRepo = getRegexString(queryObj, "repository_id", POS_ID_RE);
  const qStart = getUtcSecond(queryObj, "start");
  const qEnd = getUtcSecond(queryObj, "end");
  if (qRepo === null || qStart === null || qEnd === null) {
    return null;
  }
  const files: B13SnapshotFileEntry[] = [];
  for (const item of filesArr) {
    if (!isJsonObject(item) || !hasExactKeys(item, ["path", "sha256", "size"])) {
      return null;
    }
    const p = getString(item, "path");
    const sha256 = getRegexString(item, "sha256", SHA256_HEX_RE);
    const size = getNonNegBigInt(item, "size");
    if (p === null || !isSafeSnapshotPath(p) || sha256 === null || size === null) {
      return null;
    }
    files.push({ path: p, sha256, size });
  }
  return {
    version,
    origin,
    captured_at,
    stable,
    query: { repository_id: qRepo, start: qStart, end: qEnd },
    files,
  };
}

export function validateDispatch(value: ExtJsonValue): B13Dispatch | null {
  if (!isJsonObject(value)) return null;
  if (!hasExactKeys(value, ["request_id", "plan_sha256", "ref", "mode", "sent_at", "response_id"])) {
    return null;
  }
  const request_id = getNonEmptyString(value, "request_id");
  const plan_sha256 = getRegexString(value, "plan_sha256", SHA256_HEX_RE);
  const ref = getNonEmptyString(value, "ref");
  const mode = getNonEmptyString(value, "mode");
  const sent_at = getUtcSecond(value, "sent_at");
  const respRaw = value.get("response_id");
  let response_id: string | null;
  if (respRaw === null) {
    response_id = null;
  } else if (typeof respRaw === "string" && POS_ID_RE.test(respRaw)) {
    response_id = respRaw;
  } else {
    return null;
  }
  if (request_id === null || plan_sha256 === null || ref === null || mode === null || sent_at === null) {
    return null;
  }
  return { request_id, plan_sha256, ref, mode, sent_at, response_id };
}

export function validateReceipt(value: ExtJsonValue): B13Receipt | null {
  if (!isJsonObject(value)) return null;
  if (!hasExactKeys(value, ["clock", "digest", "registered", "mock"])) {
    return null;
  }
  const clock = getNonEmptyString(value, "clock");
  const digest = getRegexString(value, "digest", SHA256_HEX_RE);
  const registered = getUtcSecond(value, "registered");
  const mock = value.get("mock");
  if (clock === null || digest === null || registered === null || mock !== true) {
    return null;
  }
  return { clock, digest, registered, mock };
}

export function validateRoles(value: ExtJsonValue): B13Roles | null {
  if (!isJsonObject(value) || !hasExactKeys(value, B13_ROLE_NAMES)) {
    return null;
  }
  const roles = {} as Record<B13RoleName, B13ObservedRole>;
  for (const r of B13_ROLE_NAMES) {
    const raw = value.get(r);
    const parsed = raw === undefined ? null : parseCommitRole<B13RoleFormat>(raw, true);
    if (parsed === null) return null;
    roles[r] = parsed;
  }
  return roles;
}

function validateRunItemFields(obj: ExtJsonObject): B13RunItem | null {
  const id = getRegexString(obj, "id", POS_ID_RE);
  const repository_id = getRegexString(obj, "repository_id", POS_ID_RE);
  const workflow_id = getRegexString(obj, "workflow_id", POS_ID_RE);
  const path = getNonEmptyString(obj, "path");
  const event = getNonEmptyString(obj, "event");
  const head_branch = getNonEmptyString(obj, "head_branch");
  const head_sha = getString(obj, "head_sha");
  const actor_id = getRegexString(obj, "actor_id", POS_ID_RE);
  const created_at = getUtcSecond(obj, "created_at");
  const run_attempt = getRegexString(obj, "run_attempt", POS_ID_RE);
  const titleRaw = obj.get("display_title");
  let display_title: string | null;
  if (titleRaw === null) {
    display_title = null;
  } else if (typeof titleRaw === "string" && titleRaw.length >= 1) {
    display_title = titleRaw;
  } else {
    return null;
  }
  if (
    id === null ||
    repository_id === null ||
    workflow_id === null ||
    path === null ||
    event === null ||
    head_branch === null ||
    head_sha === null ||
    (!OID_40_RE.test(head_sha) && !OID_64_RE.test(head_sha)) ||
    actor_id === null ||
    created_at === null ||
    run_attempt === null
  ) {
    return null;
  }
  return {
    id,
    repository_id,
    workflow_id,
    path,
    event,
    head_branch,
    head_sha,
    actor_id,
    created_at,
    run_attempt,
    display_title,
  };
}

function validatePages<T>(
  value: ExtJsonValue,
  itemValidator: (item: ExtJsonValue) => T | null,
): readonly B13Page<T>[] | null {
  if (!Array.isArray(value) || value.length < 1) {
    return null;
  }
  const pages: B13Page<T>[] = [];
  for (const p of value) {
    if (!isJsonObject(p) || !hasExactKeys(p, ["page", "next", "total_count", "items"])) {
      return null;
    }
    const page = getPosBigInt(p, "page");
    const nextRaw = p.get("next");
    let next: bigint | null;
    if (nextRaw === null) {
      next = null;
    } else if (typeof nextRaw === "bigint" && nextRaw >= 1n) {
      next = nextRaw;
    } else {
      return null;
    }
    const total_count = getNonNegBigInt(p, "total_count");
    const rawItems = getArray(p, "items");
    if (page === null || total_count === null || rawItems === null) {
      return null;
    }
    const items: T[] = [];
    for (const ri of rawItems) {
      const parsed = itemValidator(ri);
      if (parsed === null) return null;
      items.push(parsed);
    }
    pages.push({ page, next, total_count, items });
  }
  return pages;
}

export function validateRuns(value: ExtJsonValue): readonly B13Page<B13RunItem>[] | null {
  return validatePages(value, (item) => {
    if (!isJsonObject(item)) return null;
    if (
      !hasExactKeys(item, [
        "id",
        "repository_id",
        "workflow_id",
        "path",
        "event",
        "head_branch",
        "head_sha",
        "actor_id",
        "created_at",
        "run_attempt",
        "display_title",
      ])
    ) {
      return null;
    }
    return validateRunItemFields(item);
  });
}

export function validateAttempt(value: ExtJsonValue): B13Attempt | null {
  if (!isJsonObject(value)) return null;
  if (
    !hasExactKeys(value, [
      "id",
      "repository_id",
      "workflow_id",
      "path",
      "event",
      "head_branch",
      "head_sha",
      "actor_id",
      "created_at",
      "run_attempt",
      "display_title",
      "run_started_at",
      "status",
    ])
  ) {
    return null;
  }
  const base = validateRunItemFields(value);
  const run_started_at = getUtcSecond(value, "run_started_at");
  const status = value.get("status");
  if (base === null || run_started_at === null || (status !== "completed" && status !== "in_progress")) {
    return null;
  }
  return { ...base, run_started_at, status };
}

export function validateJobs(value: ExtJsonValue): readonly B13Page<B13JobItem>[] | null {
  return validatePages(value, (item) => {
    if (!isJsonObject(item)) return null;
    if (
      !hasExactKeys(item, [
        "id",
        "run_id",
        "run_attempt",
        "started_at",
        "completed_at",
        "phase",
        "uploads",
      ])
    ) {
      return null;
    }
    const id = getRegexString(item, "id", POS_ID_RE);
    const run_id = getRegexString(item, "run_id", POS_ID_RE);
    const run_attempt = getRegexString(item, "run_attempt", POS_ID_RE);
    const started_at = getUtcSecond(item, "started_at");
    const completedRaw = item.get("completed_at");
    let completed_at: string | null;
    if (completedRaw === null) {
      completed_at = null;
    } else if (isStrictUtcSecond(completedRaw)) {
      completed_at = completedRaw;
    } else {
      return null;
    }
    const phase = item.get("phase");
    const rawUploads = getArray(item, "uploads");
    if (
      id === null ||
      run_id === null ||
      run_attempt === null ||
      started_at === null ||
      (phase !== "finished" && phase !== "startup_failed") ||
      rawUploads === null
    ) {
      return null;
    }
    const uploads: B13JobUpload[] = [];
    for (const u of rawUploads) {
      if (!isJsonObject(u) || !hasExactKeys(u, ["artifact_id", "digest"])) {
        return null;
      }
      const artifact_id = getRegexString(u, "artifact_id", POS_ID_RE);
      const digest = getRegexString(u, "digest", SHA256_PREFIXED_RE);
      if (artifact_id === null || digest === null) {
        return null;
      }
      uploads.push({ artifact_id, digest });
    }
    return { id, run_id, run_attempt, started_at, completed_at, phase, uploads };
  });
}

export function validateArtifacts(value: ExtJsonValue): readonly B13Page<B13ArtifactItem>[] | null {
  return validatePages(value, (item) => {
    if (!isJsonObject(item)) return null;
    if (
      !hasExactKeys(item, [
        "id",
        "name",
        "workflow_run_id",
        "expired",
        "size_in_bytes",
        "digest",
      ])
    ) {
      return null;
    }
    const id = getRegexString(item, "id", POS_ID_RE);
    const name = getNonEmptyString(item, "name");
    const workflow_run_id = getRegexString(item, "workflow_run_id", POS_ID_RE);
    const expired = getBoolean(item, "expired");
    const size_in_bytes = getNonNegBigInt(item, "size_in_bytes");
    const digest = getRegexString(item, "digest", SHA256_PREFIXED_RE);
    if (
      id === null ||
      name === null ||
      workflow_run_id === null ||
      expired === null ||
      size_in_bytes === null ||
      digest === null
    ) {
      return null;
    }
    return { id, name, workflow_run_id, expired, size_in_bytes, digest };
  });
}
