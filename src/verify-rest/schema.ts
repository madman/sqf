import { isJsonObject, type ExtJsonObject, type ExtJsonValue } from "../validate-external/json.js";
import type {
  B138ArtifactItem,
  B138ArtifactsPage,
  B138Attempt,
  B138BlobRef,
  B138C0,
  B138Channel,
  B138Dispatch,
  B138Index,
  B138IndexRecord,
  B138JobItem,
  B138JobsPage,
  B138Plan,
  B138RecordKind,
  B138Request,
  B138Response,
  B138RunItem,
  B138RunsPage,
  B138Statement,
  B138Subject,
  B138Upload,
} from "./types.js";

const RE_HEX64 = /^[0-9a-f]{64}$/;
const RE_HEX40 = /^[0-9a-f]{40}$/;
const RE_DIGEST = /^sha256:[0-9a-f]{64}$/;
const RE_POS_DEC = /^[1-9][0-9]*$/;
const RE_REQ_ID = /^[a-z0-9-]+$/;
const RE_FILE = /^[a-z0-9-]+\.(json|bin)$/;
const RE_RFC3339_SEC = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/;

const RECORD_KINDS = new Set<string>([
  "runs",
  "attempt",
  "jobs",
  "artifacts",
  "zip801",
  "zip802",
  "log",
  "self",
  "statement",
]);

export function isSafeCaptureFileName(name: string): boolean {
  if (name.length === 0 || name.includes("/") || name.includes("\\") || name.includes("\0")) {
    return false;
  }
  if (name === "." || name === ".." || name.startsWith(".")) {
    return false;
  }
  return RE_FILE.test(name);
}

export function isValidRfc3339UtcSeconds(value: string): boolean {
  const m = RE_RFC3339_SEC.exec(value);
  if (m === null) {
    return false;
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  if (month < 1 || month > 12 || hour > 23 || minute > 59 || second > 59) {
    return false;
  }
  const d = new Date(Date.UTC(year, month - 1, day, hour, minute, second));
  return (
    d.getUTCFullYear() === year &&
    d.getUTCMonth() === month - 1 &&
    d.getUTCDate() === day &&
    d.getUTCHours() === hour &&
    d.getUTCMinutes() === minute &&
    d.getUTCSeconds() === second
  );
}

export function parseTimestampMs(value: string): number {
  return Date.parse(value);
}

function hasExactKeys(obj: ExtJsonObject, keys: readonly string[]): boolean {
  if (obj.size !== keys.length) {
    return false;
  }
  for (const k of keys) {
    if (!obj.has(k)) {
      return false;
    }
  }
  return true;
}

function reqStr(obj: ExtJsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" && v.length >= 1 ? v : null;
}

function reqStrPattern(obj: ExtJsonObject, key: string, re: RegExp): string | null {
  const v = obj.get(key);
  return typeof v === "string" && re.test(v) ? v : null;
}

function reqStrConst<T extends string>(obj: ExtJsonObject, key: string, expected: T): T | null {
  const v = obj.get(key);
  return v === expected ? expected : null;
}

function reqNullOrStr(obj: ExtJsonObject, key: string): string | null | undefined {
  const v = obj.get(key);
  if (v === null) {
    return null;
  }
  return typeof v === "string" && v.length >= 1 ? v : undefined;
}

function reqDateTime(obj: ExtJsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" && isValidRfc3339UtcSeconds(v) ? v : null;
}

function reqNullOrDateTime(obj: ExtJsonObject, key: string): string | null | undefined {
  const v = obj.get(key);
  if (v === null) {
    return null;
  }
  return typeof v === "string" && isValidRfc3339UtcSeconds(v) ? v : undefined;
}

function reqIntMin(obj: ExtJsonObject, key: string, min: bigint): bigint | null {
  const v = obj.get(key);
  return typeof v === "bigint" && v >= min ? v : null;
}

function reqNullOrIntMin(obj: ExtJsonObject, key: string, min: bigint): bigint | null | undefined {
  const v = obj.get(key);
  if (v === null) {
    return null;
  }
  return typeof v === "bigint" && v >= min ? v : undefined;
}

function reqPosDecId(obj: ExtJsonObject, key: string): string | null {
  const v = reqIntMin(obj, key, 1n);
  return v === null ? null : v.toString(10);
}

function reqBool(obj: ExtJsonObject, key: string): boolean | null {
  const v = obj.get(key);
  return typeof v === "boolean" ? v : null;
}

function validateSubject(val: ExtJsonValue | undefined): B138Subject | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["kind", "head", "base", "product_oid"])) {
    return null;
  }
  const kind = val.get("kind");
  const product_oid = reqStrPattern(val, "product_oid", RE_HEX40);
  if (product_oid === null) {
    return null;
  }
  if (kind === "revision") {
    if (val.get("head") !== null || val.get("base") !== null) {
      return null;
    }
    return { kind: "revision", head: null, base: null, product_oid };
  }
  if (kind === "integration") {
    const head = reqStrPattern(val, "head", RE_HEX40);
    const base = reqStrPattern(val, "base", RE_HEX40);
    if (head === null || base === null) {
      return null;
    }
    return { kind: "integration", head, base, product_oid };
  }
  return null;
}

export function validatePlan(val: ExtJsonValue): B138Plan | null {
  const keys = [
    "actor_id",
    "api_version",
    "attempt",
    "deadline",
    "end",
    "event",
    "host",
    "job_name",
    "method",
    "mode",
    "obligation",
    "origin",
    "phase_roles",
    "publisher",
    "ref",
    "repository",
    "repository_id",
    "request_id",
    "start",
    "subject",
    "version",
    "workflow_id",
    "workflow_oid",
    "workflow_path",
  ];
  if (!isJsonObject(val) || !hasExactKeys(val, keys)) {
    return null;
  }
  const actor_id = reqStrPattern(val, "actor_id", RE_POS_DEC);
  const api_version = reqStrConst(val, "api_version", "2026-03-10");
  const attempt = reqStrConst(val, "attempt", "1");
  const deadline = reqDateTime(val, "deadline");
  const end = reqDateTime(val, "end");
  const event = reqStrConst(val, "event", "workflow_dispatch");
  const host = reqStrConst(val, "host", "example.invalid");
  const job_name = reqStrConst(val, "job_name", "Measure");
  const method = reqStrConst(val, "method", "redirect-probe@1");
  const mode = reqStrConst(val, "mode", "reporting");
  const obligation = reqStrConst(val, "obligation", "goshort-redirect-p95");
  const origin = reqStrConst(val, "origin", "fixture");
  const publisher = reqStrConst(val, "publisher", "issuer-A");
  const ref = reqStrConst(val, "ref", "refs/heads/main");
  const repository = reqStrConst(val, "repository", "example/redirect");
  const repository_id = reqStrConst(val, "repository_id", "101");
  const request_id = reqStrPattern(val, "request_id", RE_REQ_ID);
  const start = reqDateTime(val, "start");
  const subject = validateSubject(val.get("subject"));
  const version = reqStrConst(val, "version", "b13.8-plan/1");
  const workflow_id = reqStrConst(val, "workflow_id", "71");
  const workflow_oid = reqStrPattern(val, "workflow_oid", RE_HEX40);
  const workflow_path = reqStrConst(val, "workflow_path", ".github/workflows/probe.yml");

  const phaseRolesVal = val.get("phase_roles");
  if (!isJsonObject(phaseRolesVal) || !hasExactKeys(phaseRolesVal, ["finished", "startup_failed"])) {
    return null;
  }
  const fin = phaseRolesVal.get("finished");
  const st = phaseRolesVal.get("startup_failed");
  if (
    !Array.isArray(fin) ||
    fin.length !== 2 ||
    fin[0] !== "build" ||
    fin[1] !== "raw" ||
    !Array.isArray(st) ||
    st.length !== 2 ||
    st[0] !== "build" ||
    st[1] !== "startup"
  ) {
    return null;
  }

  if (
    actor_id === null ||
    api_version === null ||
    attempt === null ||
    deadline === null ||
    end === null ||
    event === null ||
    host === null ||
    job_name === null ||
    method === null ||
    mode === null ||
    obligation === null ||
    origin === null ||
    publisher === null ||
    ref === null ||
    repository === null ||
    repository_id === null ||
    request_id === null ||
    start === null ||
    subject === null ||
    version === null ||
    workflow_id === null ||
    workflow_oid === null ||
    workflow_path === null
  ) {
    return null;
  }

  return {
    version,
    origin,
    host,
    api_version,
    repository,
    repository_id,
    workflow_id,
    workflow_path,
    workflow_oid,
    actor_id,
    ref,
    event,
    mode,
    attempt,
    job_name,
    method,
    obligation,
    publisher,
    request_id,
    start,
    end,
    deadline,
    phase_roles: {
      finished: ["build", "raw"],
      startup_failed: ["build", "startup"],
    },
    subject,
  };
}

export function validateC0(val: ExtJsonValue): B138C0 | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["version", "origin", "plan_sha256", "time_binding"])) {
    return null;
  }
  const version = reqStrConst(val, "version", "b13.8-c0/1");
  const origin = reqStrConst(val, "origin", "fixture");
  const plan_sha256 = reqStrPattern(val, "plan_sha256", RE_HEX64);
  const time_binding = reqStrConst(val, "time_binding", "unverified");
  if (version === null || origin === null || plan_sha256 === null || time_binding === null) {
    return null;
  }
  return { version, origin, plan_sha256, time_binding };
}

export function validateRequest(val: ExtJsonValue): B138Request | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["ref", "inputs"])) {
    return null;
  }
  const ref = reqStr(val, "ref");
  const inputs = val.get("inputs");
  if (ref === null || !isJsonObject(inputs) || !hasExactKeys(inputs, ["request_id", "mode", "plan_sha256"])) {
    return null;
  }
  const request_id = reqStr(inputs, "request_id");
  const mode = reqStr(inputs, "mode");
  const plan_sha256 = reqStrPattern(inputs, "plan_sha256", RE_HEX64);
  if (request_id === null || mode === null || plan_sha256 === null) {
    return null;
  }
  return { ref, inputs: { request_id, mode, plan_sha256 } };
}

function validateBlobRef(val: ExtJsonValue | undefined): B138BlobRef | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["sha256", "size"])) {
    return null;
  }
  const sha256 = reqStrPattern(val, "sha256", RE_HEX64);
  const size = reqIntMin(val, "size", 0n);
  if (sha256 === null || size === null) {
    return null;
  }
  return { sha256, size };
}

export function validateDispatch(val: ExtJsonValue): B138Dispatch | null {
  const keys = ["version", "path", "method", "status", "api_version", "sent_at", "request", "response"];
  if (!isJsonObject(val) || !hasExactKeys(val, keys)) {
    return null;
  }
  const version = reqStrConst(val, "version", "b13.8-dispatch/1");
  const path = reqStr(val, "path");
  const method = reqStrConst(val, "method", "POST");
  const status = reqNullOrIntMin(val, "status", 1n);
  const api_version = reqStr(val, "api_version");
  const sent_at = reqDateTime(val, "sent_at");
  const request = validateBlobRef(val.get("request"));
  const response = validateBlobRef(val.get("response"));
  if (
    version === null ||
    path === null ||
    method === null ||
    status === undefined ||
    api_version === null ||
    sent_at === null ||
    request === null ||
    response === null
  ) {
    return null;
  }
  return { version, path, method, status, api_version, sent_at, request, response };
}

export function validateResponse(val: ExtJsonValue): B138Response | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["workflow_run_id", "run_url", "html_url"])) {
    return null;
  }
  const workflow_run_id = reqPosDecId(val, "workflow_run_id");
  const run_url = reqStr(val, "run_url");
  const html_url = reqStr(val, "html_url");
  if (workflow_run_id === null || run_url === null || html_url === null) {
    return null;
  }
  return { workflow_run_id, run_url, html_url };
}

export function validateChannel(val: ExtJsonValue): B138Channel | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["version", "source", "statement_sha256"])) {
    return null;
  }
  const version = reqStrConst(val, "version", "b13.8-channel/1");
  const source = reqStrConst(val, "source", "external-test-harness");
  const rawPin = val.get("statement_sha256");
  let statement_sha256: string | null;
  if (rawPin === null) {
    statement_sha256 = null;
  } else if (typeof rawPin === "string" && RE_HEX64.test(rawPin)) {
    statement_sha256 = rawPin;
  } else {
    return null;
  }
  if (version === null || source === null) {
    return null;
  }
  return { version, source, statement_sha256 };
}

export function validateIndex(val: ExtJsonValue): B138Index | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["version", "origin", "closed_at", "records"])) {
    return null;
  }
  const version = reqStrConst(val, "version", "b13.8-capture/1");
  const origin = reqStrConst(val, "origin", "fixture");
  const closed_at = reqDateTime(val, "closed_at");
  const rawRecords = val.get("records");
  if (version === null || origin === null || closed_at === null || !Array.isArray(rawRecords) || rawRecords.length < 1) {
    return null;
  }
  const recKeys = [
    "kind",
    "round",
    "page",
    "method",
    "path",
    "status",
    "api_version",
    "at",
    "link",
    "file",
    "sha256",
    "size",
  ];
  const records: B138IndexRecord[] = [];
  for (const r of rawRecords) {
    if (!isJsonObject(r) || !hasExactKeys(r, recKeys)) {
      return null;
    }
    const kind = r.get("kind");
    if (typeof kind !== "string" || !RECORD_KINDS.has(kind)) {
      return null;
    }
    const round = r.get("round");
    if (round !== 0n && round !== 1n && round !== 2n) {
      return null;
    }
    const page = reqIntMin(r, "page", 1n);
    const method = r.get("method");
    if (method !== "GET" && method !== "LOCAL") {
      return null;
    }
    const path = reqNullOrStr(r, "path");
    const status = reqNullOrIntMin(r, "status", 1n);
    const api_version = reqNullOrStr(r, "api_version");
    const at = reqDateTime(r, "at");
    const link = reqNullOrStr(r, "link");
    const file = reqStrPattern(r, "file", RE_FILE);
    const sha256 = reqStrPattern(r, "sha256", RE_HEX64);
    const size = reqIntMin(r, "size", 0n);
    if (
      page === null ||
      path === undefined ||
      status === undefined ||
      api_version === undefined ||
      at === null ||
      link === undefined ||
      file === null ||
      sha256 === null ||
      size === null
    ) {
      return null;
    }
    records.push({
      kind: kind as B138RecordKind,
      round: Number(round) as 0 | 1 | 2,
      page,
      method,
      path,
      status,
      api_version,
      at,
      link,
      file,
      sha256,
      size,
    });
  }
  return { version, origin, closed_at, records };
}

function validateRunItem(val: ExtJsonValue | undefined): B138RunItem | null {
  const keys = [
    "id",
    "repository",
    "workflow_id",
    "path",
    "head_sha",
    "actor",
    "event",
    "head_branch",
    "display_title",
    "created_at",
    "run_attempt",
  ];
  if (!isJsonObject(val) || !hasExactKeys(val, keys)) {
    return null;
  }
  const id = reqPosDecId(val, "id");
  const repo = val.get("repository");
  if (!isJsonObject(repo) || !hasExactKeys(repo, ["id", "full_name"])) {
    return null;
  }
  const repository_id = reqPosDecId(repo, "id");
  const repository_full_name = reqStr(repo, "full_name");
  const workflow_id = reqPosDecId(val, "workflow_id");
  const path = reqStr(val, "path");
  const head_sha = reqStrPattern(val, "head_sha", RE_HEX40);
  const actor = val.get("actor");
  if (!isJsonObject(actor) || !hasExactKeys(actor, ["id"])) {
    return null;
  }
  const actor_id = reqPosDecId(actor, "id");
  const event = reqStr(val, "event");
  const head_branch = reqStr(val, "head_branch");
  const display_title = reqNullOrStr(val, "display_title");
  const created_at = reqDateTime(val, "created_at");
  const run_attempt = reqPosDecId(val, "run_attempt");
  if (
    id === null ||
    repository_id === null ||
    repository_full_name === null ||
    workflow_id === null ||
    path === null ||
    head_sha === null ||
    actor_id === null ||
    event === null ||
    head_branch === null ||
    display_title === undefined ||
    created_at === null ||
    run_attempt === null
  ) {
    return null;
  }
  return {
    id,
    repository_id,
    repository_full_name,
    workflow_id,
    path,
    head_sha,
    actor_id,
    event,
    head_branch,
    display_title,
    created_at,
    run_attempt,
  };
}

export function validateRunsPage(val: ExtJsonValue): B138RunsPage | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["total_count", "workflow_runs"])) {
    return null;
  }
  const total_count = reqIntMin(val, "total_count", 0n);
  const rawRuns = val.get("workflow_runs");
  if (total_count === null || !Array.isArray(rawRuns)) {
    return null;
  }
  const workflow_runs: B138RunItem[] = [];
  for (const r of rawRuns) {
    const item = validateRunItem(r);
    if (item === null) {
      return null;
    }
    workflow_runs.push(item);
  }
  return { total_count, workflow_runs };
}

export function validateAttempt(val: ExtJsonValue): B138Attempt | null {
  const keys = [
    "id",
    "repository",
    "workflow_id",
    "path",
    "head_sha",
    "actor",
    "event",
    "head_branch",
    "display_title",
    "created_at",
    "run_attempt",
    "run_started_at",
    "status",
    "conclusion",
  ];
  if (!isJsonObject(val) || !hasExactKeys(val, keys)) {
    return null;
  }
  const id = reqPosDecId(val, "id");
  const repo = val.get("repository");
  if (!isJsonObject(repo) || !hasExactKeys(repo, ["id", "full_name"])) {
    return null;
  }
  const repository_id = reqPosDecId(repo, "id");
  const repository_full_name = reqStr(repo, "full_name");
  const workflow_id = reqPosDecId(val, "workflow_id");
  const path = reqStr(val, "path");
  const head_sha = reqStrPattern(val, "head_sha", RE_HEX40);
  const actor = val.get("actor");
  if (!isJsonObject(actor) || !hasExactKeys(actor, ["id"])) {
    return null;
  }
  const actor_id = reqPosDecId(actor, "id");
  const event = reqStr(val, "event");
  const head_branch = reqStr(val, "head_branch");
  const display_title = reqNullOrStr(val, "display_title");
  const created_at = reqDateTime(val, "created_at");
  const run_attempt = reqPosDecId(val, "run_attempt");
  const run_started_at = reqDateTime(val, "run_started_at");
  const status = reqStr(val, "status");
  const conclusion = reqNullOrStr(val, "conclusion");
  if (
    id === null ||
    repository_id === null ||
    repository_full_name === null ||
    workflow_id === null ||
    path === null ||
    head_sha === null ||
    actor_id === null ||
    event === null ||
    head_branch === null ||
    display_title === undefined ||
    created_at === null ||
    run_attempt === null ||
    run_started_at === null ||
    status === null ||
    conclusion === undefined
  ) {
    return null;
  }
  return {
    id,
    repository_id,
    repository_full_name,
    workflow_id,
    path,
    head_sha,
    actor_id,
    event,
    head_branch,
    display_title,
    created_at,
    run_attempt,
    run_started_at,
    status,
    conclusion,
  };
}

export function validateJobsPage(val: ExtJsonValue): B138JobsPage | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["total_count", "jobs"])) {
    return null;
  }
  const total_count = reqIntMin(val, "total_count", 0n);
  const rawJobs = val.get("jobs");
  if (total_count === null || !Array.isArray(rawJobs)) {
    return null;
  }
  const jobs: B138JobItem[] = [];
  for (const j of rawJobs) {
    if (
      !isJsonObject(j) ||
      !hasExactKeys(j, ["id", "run_id", "run_attempt", "name", "started_at", "completed_at", "status", "conclusion"])
    ) {
      return null;
    }
    const id = reqPosDecId(j, "id");
    const run_id = reqPosDecId(j, "run_id");
    const run_attempt = reqPosDecId(j, "run_attempt");
    const name = reqStr(j, "name");
    const started_at = reqDateTime(j, "started_at");
    const completed_at = reqNullOrDateTime(j, "completed_at");
    const status = reqStr(j, "status");
    const conclusion = reqNullOrStr(j, "conclusion");
    if (
      id === null ||
      run_id === null ||
      run_attempt === null ||
      name === null ||
      started_at === null ||
      completed_at === undefined ||
      status === null ||
      conclusion === undefined
    ) {
      return null;
    }
    jobs.push({ id, run_id, run_attempt, name, started_at, completed_at, status, conclusion });
  }
  return { total_count, jobs };
}

export function validateArtifactsPage(val: ExtJsonValue): B138ArtifactsPage | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["total_count", "artifacts"])) {
    return null;
  }
  const total_count = reqIntMin(val, "total_count", 0n);
  const rawArtifacts = val.get("artifacts");
  if (total_count === null || !Array.isArray(rawArtifacts)) {
    return null;
  }
  const artifacts: B138ArtifactItem[] = [];
  for (const a of rawArtifacts) {
    if (
      !isJsonObject(a) ||
      !hasExactKeys(a, ["id", "name", "digest", "size_in_bytes", "expired", "workflow_run"])
    ) {
      return null;
    }
    const id = reqPosDecId(a, "id");
    const name = reqStr(a, "name");
    const digest = reqStrPattern(a, "digest", RE_DIGEST);
    const size_in_bytes = reqIntMin(a, "size_in_bytes", 0n);
    const expired = reqBool(a, "expired");
    const wr = a.get("workflow_run");
    if (!isJsonObject(wr) || !hasExactKeys(wr, ["id", "repository_id", "head_sha"])) {
      return null;
    }
    const wr_id = reqPosDecId(wr, "id");
    const wr_repo = reqPosDecId(wr, "repository_id");
    const wr_head = reqStrPattern(wr, "head_sha", RE_HEX40);
    if (
      id === null ||
      name === null ||
      digest === null ||
      size_in_bytes === null ||
      expired === null ||
      wr_id === null ||
      wr_repo === null ||
      wr_head === null
    ) {
      return null;
    }
    artifacts.push({
      id,
      name,
      digest,
      size_in_bytes,
      expired,
      workflow_run: { id: wr_id, repository_id: wr_repo, head_sha: wr_head },
    });
  }
  return { total_count, artifacts };
}

export function validateStatement(val: ExtJsonValue): B138Statement | null {
  const keys = [
    "version",
    "issuer",
    "plan_sha256",
    "request_id",
    "repository_id",
    "workflow_oid",
    "run_id",
    "attempt",
    "job_id",
    "phase",
    "subject",
    "uploads",
  ];
  if (!isJsonObject(val) || !hasExactKeys(val, keys)) {
    return null;
  }
  const version = reqStrConst(val, "version", "b13.8-statement/1");
  const issuer = reqStr(val, "issuer");
  const plan_sha256 = reqStrPattern(val, "plan_sha256", RE_HEX64);
  const request_id = reqStr(val, "request_id");
  const repository_id = reqStrPattern(val, "repository_id", RE_POS_DEC);
  const workflow_oid = reqStrPattern(val, "workflow_oid", RE_HEX40);
  const run_id = reqStrPattern(val, "run_id", RE_POS_DEC);
  const attempt = reqStrPattern(val, "attempt", RE_POS_DEC);
  const job_id = reqStrPattern(val, "job_id", RE_POS_DEC);
  const rawPhase = val.get("phase");
  if (rawPhase !== "finished" && rawPhase !== "startup_failed") {
    return null;
  }
  const subject = validateSubject(val.get("subject"));
  const rawUploads = val.get("uploads");
  if (
    version === null ||
    issuer === null ||
    plan_sha256 === null ||
    request_id === null ||
    repository_id === null ||
    workflow_oid === null ||
    run_id === null ||
    attempt === null ||
    job_id === null ||
    subject === null ||
    !Array.isArray(rawUploads)
  ) {
    return null;
  }
  const uploads: B138Upload[] = [];
  for (const u of rawUploads) {
    if (!isJsonObject(u) || !hasExactKeys(u, ["role", "artifact_id", "digest"])) {
      return null;
    }
    const role = reqStr(u, "role");
    const artifact_id = reqStrPattern(u, "artifact_id", RE_POS_DEC);
    const digest = reqStrPattern(u, "digest", RE_DIGEST);
    if (role === null || artifact_id === null || digest === null) {
      return null;
    }
    uploads.push({ role, artifact_id, digest });
  }
  return {
    version,
    issuer,
    plan_sha256,
    request_id,
    repository_id,
    workflow_oid,
    run_id,
    attempt,
    job_id,
    phase: rawPhase,
    subject,
    uploads,
  };
}

export function validateSelf(val: ExtJsonValue): { readonly statement_sha256: string } | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["statement_sha256"])) {
    return null;
  }
  const statement_sha256 = reqStrPattern(val, "statement_sha256", RE_HEX64);
  return statement_sha256 === null ? null : { statement_sha256 };
}

export function validateErrorBody(val: ExtJsonValue): { readonly message: string } | null {
  if (!isJsonObject(val) || !hasExactKeys(val, ["message"])) {
    return null;
  }
  const message = reqStr(val, "message");
  return message === null ? null : { message };
}
