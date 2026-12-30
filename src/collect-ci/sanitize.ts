import { JsonParseError, parseStrictJsonBytes, type JsonObject, type JsonValue } from "../json/parse.js";
import type { ExpectedArtifact, ReplayJob, ReplayRun } from "../replay-ci/types.js";
import {
  DOWNLOAD_REJECTION_SCHEMA,
  GITHUB_API_HOST,
  GITHUB_JSON_ACCEPT,
  INT64_MAX,
  MAX_ENTRY_BYTES,
  PLAN_LIVE_PROFILE,
  PLAN_V2_SCHEMA,
  REDIRECT_REJECTION_REASONS,
  type CollectionComplete,
  type CollectionEvidence,
  type CollectionIntent,
  type CollectionRunState,
  type CollectionSubject,
  type CompleteFileEntry,
  type DownloadRejectionProjection,
  type PaginationPageRecord,
  type PaginationStreamRecord,
  type PlanV2,
  type ProjectionEntry,
  type RedirectRejectionReason,
  type RestArtifact,
  type RestArtifactsPage,
  type RestJobsPage,
  type SanitizedCallRecord,
  type SourceOrigin,
} from "./types.js";

const SHA256_RE = /^[0-9a-f]{64}$/;
const HEAD_SHA_RE = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const PREFIXED_DIGEST_RE = /^sha256:([0-9a-f]{64})$/;
const UUID_V4_LOWER_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const UTC_ISO_MS_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const DNS_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const IPV4_LITERAL_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;

const FIXED_ROLE_PATHS: Readonly<Record<"build" | "raw", string>> = {
  build: "build.json",
  raw: "rows.txt",
};

export class CollectDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CollectDecodeError";
  }
}

export function isLowerUuidV4(value: string): boolean {
  return UUID_V4_LOWER_RE.test(value);
}

export function isSha256Hex(value: string): boolean {
  return SHA256_RE.test(value);
}

/**
 * Parse a strict planner UTC timestamp (`YYYY-MM-DDTHH:mm:ss.sssZ`).
 * Rejects impossible calendar dates (e.g., Feb 30), timezone offsets, and missing ms.
 */
export function parsePlannerUtcTimestamp(value: string): number | null {
  if (!UTC_ISO_MS_RE.test(value)) {
    return null;
  }
  const ms = Date.parse(value);
  if (!Number.isFinite(ms)) {
    return null;
  }
  if (new Date(ms).toISOString() !== value) {
    return null;
  }
  return ms;
}

/**
 * Validate a single exact lowercase DNS hostname for artifact storage allowlisting.
 * Rejects wildcards, IP literals, ports, schemes, paths, trailing dots, and whitespace.
 */
export function isValidAllowedStorageHost(host: string): boolean {
  if (typeof host !== "string" || host.length === 0 || host.length > 253) {
    return false;
  }
  if (host !== host.toLowerCase()) {
    return false;
  }
  if (IPV4_LITERAL_RE.test(host) || host.includes(":") || host.includes("[") || host.includes("]")) {
    return false;
  }
  return DNS_HOST_RE.test(host);
}

export function areAllowedStorageHostsValid(hosts: readonly string[]): boolean {
  if (!Array.isArray(hosts) || hosts.length === 0) {
    return false;
  }
  for (const h of hosts) {
    if (!isValidAllowedStorageHost(h)) {
      return false;
    }
  }
  return true;
}

function asObject(val: JsonValue, ctx: string): JsonObject {
  if (!(val instanceof Map)) {
    throw new CollectDecodeError(`${ctx}: expected JSON object`);
  }
  return val;
}

function reqString(obj: JsonObject, key: string, ctx: string): string {
  const v = obj.get(key);
  if (typeof v !== "string" || v.length === 0) {
    throw new CollectDecodeError(`${ctx}.${key}: expected non-empty string`);
  }
  return v;
}

function reqNullableString(obj: JsonObject, key: string, ctx: string): string | null {
  const v = obj.get(key);
  if (v === null) return null;
  if (typeof v !== "string" || v.length === 0) {
    throw new CollectDecodeError(`${ctx}.${key}: expected non-empty string or null`);
  }
  return v;
}

function reqBoolean(obj: JsonObject, key: string, ctx: string): boolean {
  const v = obj.get(key);
  if (typeof v !== "boolean") {
    throw new CollectDecodeError(`${ctx}.${key}: expected boolean`);
  }
  return v;
}

function reqPositiveInt64(obj: JsonObject, key: string, ctx: string): bigint {
  const v = obj.get(key);
  if (typeof v !== "bigint" || v <= 0n || v > INT64_MAX) {
    throw new CollectDecodeError(`${ctx}.${key}: expected positive signed int64`);
  }
  return v;
}

function reqNonNegativeInt64(obj: JsonObject, key: string, ctx: string): bigint {
  const v = obj.get(key);
  if (typeof v !== "bigint" || v < 0n || v > INT64_MAX) {
    throw new CollectDecodeError(`${ctx}.${key}: expected non-negative signed int64`);
  }
  return v;
}

function reqSha256(obj: JsonObject, key: string, ctx: string): string {
  const v = reqString(obj, key, ctx);
  if (!SHA256_RE.test(v)) {
    throw new CollectDecodeError(`${ctx}.${key}: expected 64-char lowercase hex sha256`);
  }
  return v;
}

function reqHeadSha(obj: JsonObject, key: string, ctx: string): string {
  const v = reqString(obj, key, ctx);
  if (!HEAD_SHA_RE.test(v)) {
    throw new CollectDecodeError(`${ctx}.${key}: expected 40- or 64-char lowercase hex sha`);
  }
  return v;
}

function reqArray(obj: JsonObject, key: string, ctx: string): readonly JsonValue[] {
  const v = obj.get(key);
  if (!Array.isArray(v)) {
    throw new CollectDecodeError(`${ctx}.${key}: expected array`);
  }
  return v;
}

function assertExactKeys(obj: JsonObject, allowed: readonly string[], ctx: string): void {
  const allowedSet = new Set(allowed);
  for (const key of obj.keys()) {
    if (!allowedSet.has(key)) {
      throw new CollectDecodeError(`${ctx}: unknown field '${key}'`);
    }
  }
  for (const key of allowed) {
    if (!obj.has(key)) {
      throw new CollectDecodeError(`${ctx}: missing required field '${key}'`);
    }
  }
}

export function parseRootJsonObject(bytes: Uint8Array, ctx: string): JsonObject {
  let raw: JsonValue;
  try {
    raw = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new CollectDecodeError(`${ctx}: ${err.message}`);
    }
    throw err;
  }
  return asObject(raw, ctx);
}

/**
 * Serialize a JS object graph containing bigint values as exact JSON integer tokens
 * (never passing through JS Number).
 */
export function stringifyExactJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "bigint") return value.toString(10);
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new CollectDecodeError("unsafe JS number in JSON serialization");
    }
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map((item) => stringifyExactJson(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries: string[] = [];
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (v === undefined) continue;
      entries.push(`${JSON.stringify(k)}:${stringifyExactJson(v)}`);
    }
    return `{${entries.join(",")}}`;
  }
  throw new CollectDecodeError(`unsupported value type in JSON serialization: ${typeof value}`);
}

export function encodeExactJsonBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(`${stringifyExactJson(value)}\n`);
}

export function makeGitHubApiHeaders(
  apiVersion: string,
  accept: string = GITHUB_JSON_ACCEPT,
): Readonly<Record<string, string>> {
  return {
    accept,
    "x-github-api-version": apiVersion,
  };
}

export function normalizeUserResponse(bytes: Uint8Array): { readonly id: bigint } {
  const obj = parseRootJsonObject(bytes, "user");
  return { id: reqPositiveInt64(obj, "id", "user") };
}

export function normalizeRepoResponse(bytes: Uint8Array): {
  readonly id: bigint;
  readonly full_name: string;
  readonly default_branch: string;
} {
  const obj = parseRootJsonObject(bytes, "repo");
  return {
    id: reqPositiveInt64(obj, "id", "repo"),
    full_name: reqString(obj, "full_name", "repo"),
    default_branch: reqString(obj, "default_branch", "repo"),
  };
}

export function normalizeRefResponse(bytes: Uint8Array): { readonly sha: string } {
  const obj = parseRootJsonObject(bytes, "ref");
  const refObj = asObject(obj.get("object")!, "ref.object");
  return { sha: reqHeadSha(refObj, "sha", "ref.object") };
}

export function normalizeWorkflowResponse(bytes: Uint8Array): {
  readonly id: bigint;
  readonly path: string;
  readonly state: string;
} {
  const obj = parseRootJsonObject(bytes, "workflow");
  return {
    id: reqPositiveInt64(obj, "id", "workflow"),
    path: reqString(obj, "path", "workflow"),
    state: reqString(obj, "state", "workflow"),
  };
}

export function normalizeDispatchResponse(
  status: number,
  bytes: Uint8Array,
): { readonly status: number; readonly workflow_run_id: bigint | null } {
  if (status !== 200) {
    return { status, workflow_run_id: null };
  }
  const obj = parseRootJsonObject(bytes, "dispatch");
  const idRaw = obj.get("workflow_run_id");
  if (typeof idRaw !== "bigint" || idRaw <= 0n || idRaw > INT64_MAX) {
    return { status, workflow_run_id: null };
  }
  return { status, workflow_run_id: idRaw };
}

export function normalizeRunResponse(bytes: Uint8Array): ReplayRun {
  const obj = parseRootJsonObject(bytes, "run");
  const repoObj = asObject(obj.get("repository")!, "run.repository");
  const actorObj = asObject(obj.get("actor")!, "run.actor");
  return {
    repository: reqString(repoObj, "full_name", "run.repository"),
    repository_id: reqPositiveInt64(repoObj, "id", "run.repository"),
    workflow_id: reqPositiveInt64(obj, "workflow_id", "run"),
    path: reqString(obj, "path", "run"),
    head_sha: reqHeadSha(obj, "head_sha", "run"),
    actor_id: reqPositiveInt64(actorObj, "id", "run.actor"),
    id: reqPositiveInt64(obj, "id", "run"),
    head_branch: reqString(obj, "head_branch", "run"),
    event: reqString(obj, "event", "run"),
    display_title: reqString(obj, "display_title", "run"),
    run_attempt: reqPositiveInt64(obj, "run_attempt", "run"),
    status: reqString(obj, "status", "run"),
    conclusion: reqNullableString(obj, "conclusion", "run"),
  };
}

export function normalizeJobsPageResponse(bytes: Uint8Array): RestJobsPage {
  const obj = parseRootJsonObject(bytes, "jobs_page");
  const total = reqNonNegativeInt64(obj, "total_count", "jobs_page");
  const arr = reqArray(obj, "jobs", "jobs_page");
  const jobs: ReplayJob[] = [];
  for (let i = 0; i < arr.length; i += 1) {
    const jCtx = `jobs_page.jobs[${i}]`;
    const jObj = asObject(arr[i]!, jCtx);
    jobs.push({
      id: reqPositiveInt64(jObj, "id", jCtx),
      run_id: reqPositiveInt64(jObj, "run_id", jCtx),
      run_attempt: reqPositiveInt64(jObj, "run_attempt", jCtx),
      name: reqString(jObj, "name", jCtx),
      status: reqString(jObj, "status", jCtx),
      conclusion: reqNullableString(jObj, "conclusion", jCtx),
    });
  }
  return { total_count: total, jobs };
}

export function normalizeArtifactsPageResponse(bytes: Uint8Array): RestArtifactsPage {
  const obj = parseRootJsonObject(bytes, "artifacts_page");
  const total = reqNonNegativeInt64(obj, "total_count", "artifacts_page");
  const arr = reqArray(obj, "artifacts", "artifacts_page");
  const artifacts: RestArtifact[] = [];
  for (let i = 0; i < arr.length; i += 1) {
    const aCtx = `artifacts_page.artifacts[${i}]`;
    const aObj = asObject(arr[i]!, aCtx);
    const wrObj = asObject(aObj.get("workflow_run")!, `${aCtx}.workflow_run`);
    const digestRaw = aObj.get("digest");
    let digest: string | null;
    if (digestRaw === null || digestRaw === undefined) {
      digest = null;
    } else if (typeof digestRaw === "string" && PREFIXED_DIGEST_RE.test(digestRaw)) {
      digest = digestRaw;
    } else {
      throw new CollectDecodeError(`${aCtx}.digest: expected 'sha256:<64 hex>' or null`);
    }
    artifacts.push({
      id: reqPositiveInt64(aObj, "id", aCtx),
      run_id: reqPositiveInt64(wrObj, "id", `${aCtx}.workflow_run`),
      repository_id: reqPositiveInt64(wrObj, "repository_id", `${aCtx}.workflow_run`),
      head_sha: reqHeadSha(wrObj, "head_sha", `${aCtx}.workflow_run`),
      name: reqString(aObj, "name", aCtx),
      expired: reqBoolean(aObj, "expired", aCtx),
      digest,
      size_in_bytes: reqNonNegativeInt64(aObj, "size_in_bytes", aCtx),
    });
  }
  return { total_count: total, artifacts };
}

export function getHeaderInsensitive(
  headers: Readonly<Record<string, string>>,
  name: string,
): string | undefined {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return v;
    }
  }
  return undefined;
}

/**
 * Parse a GitHub Link header and return the validated next page URL (or null if no rel="next").
 * Rejects foreign hosts, non-HTTPS, mismatched paths, userinfo, non-standard ports, and bad page params.
 */
export function parseNextLinkUrl(
  linkHeader: string | undefined,
  expectedPath: string,
  seenUrls: ReadonlySet<string>,
  expectedPage: number,
): { readonly ok: true; readonly nextUrl: string | null } | { readonly ok: false; readonly reason: string } {
  if (!linkHeader || linkHeader.trim() === "") {
    return { ok: true, nextUrl: null };
  }
  const parts = linkHeader.split(",");
  let nextRaw: string | null = null;
  for (const part of parts) {
    // Only the GitHub Link subset is understood. Unknown syntax is not end-of-list.
    const match = /^\s*<([^>]+)>\s*;\s*rel\s*=\s*(?:"(next|prev|first|last)"|(next|prev|first|last))\s*$/i.exec(part);
    if (!match) return { ok: false, reason: "pagination_link_unverified" };
    if ((match[2] ?? match[3])!.toLowerCase() === "next") {
      if (nextRaw !== null) {
        return { ok: false, reason: "duplicate_next_link" };
      }
      nextRaw = match[1]!;
    }
  }
  if (nextRaw === null) {
    return { ok: true, nextUrl: null };
  }

  let parsed: URL;
  try {
    parsed = new URL(nextRaw);
  } catch {
    return { ok: false, reason: "invalid_next_link_url" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "foreign_link_protocol" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "foreign_link_userinfo" };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, reason: "foreign_link_port" };
  }
  if (parsed.hostname.toLowerCase() !== GITHUB_API_HOST) {
    return { ok: false, reason: "foreign_link_host" };
  }
  if (parsed.pathname !== expectedPath) {
    return { ok: false, reason: "foreign_link_path" };
  }
  if (parsed.hash !== "") {
    return { ok: false, reason: "foreign_link_fragment" };
  }
  const canonical = parsed.toString();
  if (seenUrls.has(canonical)) {
    return { ok: false, reason: "pagination_cycle_detected" };
  }
  const pageParam = parsed.searchParams.get("page");
  if (pageParam === null || !/^[1-9][0-9]{0,5}$/.test(pageParam)) {
    return { ok: false, reason: "invalid_link_page_param" };
  }
  if (parsed.searchParams.getAll("page").length !== 1 ||
      pageParam !== String(expectedPage) ||
      parsed.searchParams.getAll("per_page").length > 1) {
    return { ok: false, reason: "pagination_link_unverified" };
  }
  for (const key of parsed.searchParams.keys()) {
    if (key !== "page" && key !== "per_page") {
      return { ok: false, reason: "foreign_link_query_param" };
    }
  }
  return { ok: true, nextUrl: canonical };
}

/**
 * Validate a 302 redirect target URL for artifact ZIP downloads.
 * Never returns the raw URL in error messages (no signed URL leaks).
 */
export function validateRedirectUrl(
  locationHeader: string | undefined,
  allowedHosts: readonly string[],
  mode: "simulation" | "live",
): { readonly ok: true; readonly url: URL } | { readonly ok: false; readonly reason: string } {
  if (!areAllowedStorageHostsValid(allowedHosts)) {
    return { ok: false, reason: "storage_policy_unconfigured" };
  }
  if (!locationHeader || locationHeader.trim() === "") {
    return { ok: false, reason: "redirect_location_missing" };
  }
  if (/[\r\n\u0000]/.test(locationHeader) || /,\s*https?:\/\//i.test(locationHeader)) {
    return { ok: false, reason: "redirect_location_invalid" };
  }
  let parsed: URL;
  try {
    parsed = new URL(locationHeader);
  } catch {
    return { ok: false, reason: "redirect_location_invalid" };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, reason: "redirect_protocol_not_https" };
  }
  if (parsed.username !== "" || parsed.password !== "") {
    return { ok: false, reason: "redirect_userinfo_forbidden" };
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    return { ok: false, reason: "redirect_port_forbidden" };
  }
  if (parsed.hash !== "") {
    return { ok: false, reason: "redirect_fragment_forbidden" };
  }
  const host = parsed.hostname.toLowerCase();
  if (!isValidAllowedStorageHost(host)) {
    return { ok: false, reason: "redirect_host_not_allowed" };
  }
  const normalizedAllowed = new Set(allowedHosts.map((h) => h.toLowerCase()));
  if (!normalizedAllowed.has(host)) {
    return { ok: false, reason: "redirect_host_not_allowed" };
  }
  if (mode === "simulation" && !host.endsWith(".invalid")) {
    return { ok: false, reason: "simulation_redirect_must_use_invalid_host" };
  }
  return { ok: true, url: parsed };
}

const PLAN_V2_KEYS = [
  "schema",
  "profile",
  "origin",
  "mode",
  "api_version",
  "repository",
  "repository_id",
  "workflow_id",
  "path",
  "ref",
  "head_sha",
  "workflow_sha256",
  "actor_id",
  "request_id",
  "created_at",
  "expires_at",
  "expected",
] as const;

const EXPECTED_KEYS = ["role", "path", "size", "sha256"] as const;

export function decodePlanV2Bytes(bytes: Uint8Array): PlanV2 {
  const obj = parseRootJsonObject(bytes, "plan");
  assertExactKeys(obj, PLAN_V2_KEYS, "plan");

  const schema = reqString(obj, "schema", "plan");
  if (schema !== PLAN_V2_SCHEMA) {
    throw new CollectDecodeError(`plan.schema: unsupported schema '${schema}'`);
  }
  const profile = reqString(obj, "profile", "plan");
  if (profile !== PLAN_LIVE_PROFILE) {
    throw new CollectDecodeError(`plan.profile: unsupported profile '${profile}'`);
  }
  const origin = reqString(obj, "origin", "plan");
  if (origin !== "fixture" && origin !== "github_rest") {
    throw new CollectDecodeError(`plan.origin: invalid origin '${origin}'`);
  }
  const mode = reqString(obj, "mode", "plan");
  if (mode !== "simulation" && mode !== "live") {
    throw new CollectDecodeError(`plan.mode: invalid mode '${mode}'`);
  }
  if (origin === "fixture" && mode === "live") {
    throw new CollectDecodeError("plan: fixture origin cannot claim live mode");
  }
  const requestId = reqString(obj, "request_id", "plan");
  if (!isLowerUuidV4(requestId)) {
    throw new CollectDecodeError("plan.request_id: expected lowercase UUID v4");
  }

  const expectedRaw = reqArray(obj, "expected", "plan");
  if (expectedRaw.length !== 2) {
    throw new CollectDecodeError("plan.expected: must contain exactly 2 entries");
  }
  const seenRoles = new Set<"build" | "raw">();
  const expectedItems: ExpectedArtifact[] = [];
  for (let i = 0; i < expectedRaw.length; i += 1) {
    const itemCtx = `plan.expected[${i}]`;
    const item = asObject(expectedRaw[i]!, itemCtx);
    assertExactKeys(item, EXPECTED_KEYS, itemCtx);
    const role = reqString(item, "role", itemCtx);
    if (role !== "build" && role !== "raw") {
      throw new CollectDecodeError(`${itemCtx}.role: must be 'build' or 'raw'`);
    }
    if (seenRoles.has(role)) {
      throw new CollectDecodeError(`${itemCtx}.role: duplicate role '${role}'`);
    }
    seenRoles.add(role);
    const path = reqString(item, "path", itemCtx);
    if (path !== FIXED_ROLE_PATHS[role]) {
      throw new CollectDecodeError(`${itemCtx}.path: expected '${FIXED_ROLE_PATHS[role]}'`);
    }
    const size = reqNonNegativeInt64(item, "size", itemCtx);
    if (size > BigInt(MAX_ENTRY_BYTES)) {
      throw new CollectDecodeError(`${itemCtx}.size: exceeds ${MAX_ENTRY_BYTES} bytes`);
    }
    expectedItems.push({ role, path, size, sha256: reqSha256(item, "sha256", itemCtx) });
  }

  return {
    schema: PLAN_V2_SCHEMA,
    profile: PLAN_LIVE_PROFILE,
    origin: origin as SourceOrigin,
    mode,
    api_version: reqString(obj, "api_version", "plan"),
    repository: reqString(obj, "repository", "plan"),
    repository_id: reqPositiveInt64(obj, "repository_id", "plan"),
    workflow_id: reqPositiveInt64(obj, "workflow_id", "plan"),
    path: reqString(obj, "path", "plan"),
    ref: reqString(obj, "ref", "plan"),
    head_sha: reqHeadSha(obj, "head_sha", "plan"),
    workflow_sha256: reqSha256(obj, "workflow_sha256", "plan"),
    actor_id: reqPositiveInt64(obj, "actor_id", "plan"),
    request_id: requestId,
    created_at: reqString(obj, "created_at", "plan"),
    expires_at: reqString(obj, "expires_at", "plan"),
    expected: [expectedItems[0]!, expectedItems[1]!],
  };
}

export function decodeCompleteBytes(bytes: Uint8Array): CollectionComplete {
  const obj = parseRootJsonObject(bytes, "complete");
  assertExactKeys(obj, ["schema", "collection_schema", "origin", "mode", "request_id", "result", "files"], "complete");
  const filesRaw = reqArray(obj, "files", "complete");
  const files: CompleteFileEntry[] = [];
  for (let i = 0; i < filesRaw.length; i += 1) {
    const fCtx = `complete.files[${i}]`;
    const fObj = asObject(filesRaw[i]!, fCtx);
    assertExactKeys(fObj, ["path", "size", "sha256"], fCtx);
    const size = reqNonNegativeInt64(fObj, "size", fCtx);
    if (size > 10n * 1024n * 1024n) {
      throw new CollectDecodeError(`${fCtx}.size: too large`);
    }
    files.push({
      path: reqString(fObj, "path", fCtx),
      size: Number(size),
      sha256: reqSha256(fObj, "sha256", fCtx),
    });
  }
  const result = reqString(obj, "result", "complete");
  if (result !== "consistent" && result !== "mismatch" && result !== "incomplete" && result !== "invalid") {
    throw new CollectDecodeError("complete.result: invalid status");
  }
  const origin = reqString(obj, "origin", "complete");
  if (origin !== "fixture" && origin !== "github_rest") {
    throw new CollectDecodeError("complete.origin: invalid origin");
  }
  const mode = reqString(obj, "mode", "complete");
  if (mode !== "simulation" && mode !== "live") {
    throw new CollectDecodeError("complete.mode: invalid mode");
  }
  return {
    schema: reqString(obj, "schema", "complete") as CollectionComplete["schema"],
    collection_schema: reqString(obj, "collection_schema", "complete") as CollectionComplete["collection_schema"],
    origin,
    mode,
    request_id: reqString(obj, "request_id", "complete"),
    result,
    files,
  };
}

export function decodeEvidenceBytes(bytes: Uint8Array): CollectionEvidence {
  const obj = parseRootJsonObject(bytes, "evidence");
  const allowedKeys = new Set([
    "schema",
    "origin",
    "mode",
    "request_id",
    "plan_sha256",
    "run_id",
    "projections",
    "calls",
    "pagination",
  ]);
  for (const key of obj.keys()) {
    if (!allowedKeys.has(key)) {
      throw new CollectDecodeError(`evidence: unknown field '${key}'`);
    }
  }
  for (const req of ["schema", "origin", "mode", "request_id", "plan_sha256", "run_id", "projections", "calls"]) {
    if (!obj.has(req)) {
      throw new CollectDecodeError(`evidence: missing required field '${req}'`);
    }
  }
  const projectionsRaw = reqArray(obj, "projections", "evidence");
  const projections: ProjectionEntry[] = [];
  for (let i = 0; i < projectionsRaw.length; i += 1) {
    const pCtx = `evidence.projections[${i}]`;
    const pObj = asObject(projectionsRaw[i]!, pCtx);
    assertExactKeys(pObj, ["id", "source", "pointer", "sha256", "transform"], pCtx);
    const pointerRaw = pObj.get("pointer");
    if (typeof pointerRaw !== "string") {
      throw new CollectDecodeError(`${pCtx}.pointer: expected string`);
    }
    projections.push({
      id: reqString(pObj, "id", pCtx),
      source: reqString(pObj, "source", pCtx),
      pointer: pointerRaw,
      sha256: reqSha256(pObj, "sha256", pCtx),
      transform: reqString(pObj, "transform", pCtx) as ProjectionEntry["transform"],
    });
  }
  const callsRaw = reqArray(obj, "calls", "evidence");
  const calls: SanitizedCallRecord[] = [];
  for (let i = 0; i < callsRaw.length; i += 1) {
    const cCtx = `evidence.calls[${i}]`;
    const cObj = asObject(callsRaw[i]!, cCtx);
    const statusRaw = cObj.get("status");
    const status = statusRaw === null ? null : Number(reqNonNegativeInt64(cObj, "status", cCtx));
    calls.push({
      seq: Number(reqNonNegativeInt64(cObj, "seq", cCtx)),
      phase: reqString(cObj, "phase", cCtx),
      method: reqString(cObj, "method", cCtx) as "GET" | "POST",
      host: reqString(cObj, "host", cCtx),
      path: reqString(cObj, "path", cCtx),
      status,
      timed_out: reqBoolean(cObj, "timed_out", cCtx),
      started_at: reqString(cObj, "started_at", cCtx),
      elapsed_ms: Number(reqNonNegativeInt64(cObj, "elapsed_ms", cCtx)),
      response_file: reqNullableString(cObj, "response_file", cCtx),
      response_sha256: reqNullableString(cObj, "response_sha256", cCtx),
    });
  }
  const origin = reqString(obj, "origin", "evidence");
  if (origin !== "fixture" && origin !== "github_rest") {
    throw new CollectDecodeError("evidence.origin: invalid origin");
  }
  const mode = reqString(obj, "mode", "evidence");
  if (mode !== "simulation" && mode !== "live") {
    throw new CollectDecodeError("evidence.mode: invalid mode");
  }
  let pagination: PaginationStreamRecord[] | undefined;
  if (obj.has("pagination")) {
    const pgRaw = reqArray(obj, "pagination", "evidence");
    pagination = [];
    for (let i = 0; i < pgRaw.length; i += 1) {
      const sCtx = `evidence.pagination[${i}]`;
      const sObj = asObject(pgRaw[i]!, sCtx);
      assertExactKeys(sObj, ["stream", "pages", "complete"], sCtx);
      const stream = reqString(sObj, "stream", sCtx);
      if (stream !== "jobs" && stream !== "artifacts") {
        throw new CollectDecodeError(`${sCtx}.stream: expected 'jobs' or 'artifacts'`);
      }
      const pagesRaw = reqArray(sObj, "pages", sCtx);
      const pages: PaginationPageRecord[] = [];
      for (let j = 0; j < pagesRaw.length; j += 1) {
        const pCtx = `${sCtx}.pages[${j}]`;
        const pObj = asObject(pagesRaw[j]!, pCtx);
        assertExactKeys(pObj, ["seq", "has_next", "status", "projection_id"], pCtx);
        const stRaw = pObj.get("status");
        const status = stRaw === null ? null : Number(reqNonNegativeInt64(pObj, "status", pCtx));
        pages.push({
          seq: Number(reqPositiveInt64(pObj, "seq", pCtx)),
          has_next: reqBoolean(pObj, "has_next", pCtx),
          status,
          projection_id: reqNullableString(pObj, "projection_id", pCtx),
        });
      }
      pagination.push({
        stream,
        pages,
        complete: reqBoolean(sObj, "complete", sCtx),
      });
    }
  }
  return {
    schema: reqString(obj, "schema", "evidence") as CollectionEvidence["schema"],
    origin,
    mode,
    request_id: reqString(obj, "request_id", "evidence"),
    plan_sha256: reqSha256(obj, "plan_sha256", "evidence"),
    run_id: reqNullableString(obj, "run_id", "evidence"),
    projections,
    calls,
    ...(pagination !== undefined ? { pagination } : {}),
  };
}

export function decodeIntentBytes(bytes: Uint8Array): CollectionIntent {
  const obj = parseRootJsonObject(bytes, "intent");
  assertExactKeys(
    obj,
    ["schema", "request_id", "plan_sha256", "workflow_id", "repository_id", "ref", "head_sha", "origin", "mode", "created_at"],
    "intent",
  );
  const origin = reqString(obj, "origin", "intent");
  if (origin !== "fixture" && origin !== "github_rest") {
    throw new CollectDecodeError("intent.origin: invalid origin");
  }
  const mode = reqString(obj, "mode", "intent");
  if (mode !== "simulation" && mode !== "live") {
    throw new CollectDecodeError("intent.mode: invalid mode");
  }
  return {
    schema: reqString(obj, "schema", "intent") as CollectionIntent["schema"],
    request_id: reqString(obj, "request_id", "intent"),
    plan_sha256: reqSha256(obj, "plan_sha256", "intent"),
    workflow_id: reqPositiveInt64(obj, "workflow_id", "intent"),
    repository_id: reqPositiveInt64(obj, "repository_id", "intent"),
    ref: reqString(obj, "ref", "intent"),
    head_sha: reqHeadSha(obj, "head_sha", "intent"),
    origin,
    mode,
    created_at: reqString(obj, "created_at", "intent"),
  };
}

export function decodeRunStateBytes(bytes: Uint8Array): CollectionRunState {
  const obj = parseRootJsonObject(bytes, "run");
  assertExactKeys(
    obj,
    ["schema", "collection_schema", "request_id", "run_id", "state", "origin", "mode", "method", "updated_at"],
    "run",
  );
  const origin = reqString(obj, "origin", "run");
  if (origin !== "fixture" && origin !== "github_rest") {
    throw new CollectDecodeError("run.origin: invalid origin");
  }
  const mode = reqString(obj, "mode", "run");
  if (mode !== "simulation" && mode !== "live") {
    throw new CollectDecodeError("run.mode: invalid mode");
  }
  return {
    schema: reqString(obj, "schema", "run") as CollectionRunState["schema"],
    collection_schema: reqString(obj, "collection_schema", "run") as CollectionRunState["collection_schema"],
    request_id: reqString(obj, "request_id", "run"),
    run_id: reqNullableString(obj, "run_id", "run"),
    state: reqString(obj, "state", "run") as CollectionRunState["state"],
    origin,
    mode,
    method: reqString(obj, "method", "run") as CollectionRunState["method"],
    updated_at: reqString(obj, "updated_at", "run"),
  };
}

export function decodeSubjectBytes(bytes: Uint8Array): CollectionSubject {
  const obj = parseRootJsonObject(bytes, "subject");
  assertExactKeys(
    obj,
    ["schema", "repository", "repository_id", "workflow_id", "path", "ref", "head_sha", "workflow_sha256", "api_version"],
    "subject",
  );
  return {
    schema: reqString(obj, "schema", "subject") as CollectionSubject["schema"],
    repository: reqString(obj, "repository", "subject"),
    repository_id: reqPositiveInt64(obj, "repository_id", "subject"),
    workflow_id: reqPositiveInt64(obj, "workflow_id", "subject"),
    path: reqString(obj, "path", "subject"),
    ref: reqString(obj, "ref", "subject"),
    head_sha: reqHeadSha(obj, "head_sha", "subject"),
    workflow_sha256: reqSha256(obj, "workflow_sha256", "subject"),
    api_version: reqString(obj, "api_version", "subject"),
  };
}

export function decodeReplayRunProjection(bytes: Uint8Array): ReplayRun {
  const obj = parseRootJsonObject(bytes, "run_projection");
  return {
    repository: reqString(obj, "repository", "run_projection"),
    repository_id: reqPositiveInt64(obj, "repository_id", "run_projection"),
    workflow_id: reqPositiveInt64(obj, "workflow_id", "run_projection"),
    path: reqString(obj, "path", "run_projection"),
    head_sha: reqHeadSha(obj, "head_sha", "run_projection"),
    actor_id: reqPositiveInt64(obj, "actor_id", "run_projection"),
    id: reqPositiveInt64(obj, "id", "run_projection"),
    head_branch: reqString(obj, "head_branch", "run_projection"),
    event: reqString(obj, "event", "run_projection"),
    display_title: reqString(obj, "display_title", "run_projection"),
    run_attempt: reqPositiveInt64(obj, "run_attempt", "run_projection"),
    status: reqString(obj, "status", "run_projection"),
    conclusion: reqNullableString(obj, "conclusion", "run_projection"),
  };
}

export function decodeJobsProjection(bytes: Uint8Array): RestJobsPage {
  return normalizeJobsPageResponse(bytes);
}

export function decodeArtifactsProjection(bytes: Uint8Array): {
  readonly total_count: bigint;
  readonly artifacts: readonly RestArtifact[];
} {
  const obj = parseRootJsonObject(bytes, "artifacts_projection");
  const total = reqNonNegativeInt64(obj, "total_count", "artifacts_projection");
  const arr = reqArray(obj, "artifacts", "artifacts_projection");
  const artifacts: RestArtifact[] = [];
  for (let i = 0; i < arr.length; i += 1) {
    const aCtx = `artifacts_projection.artifacts[${i}]`;
    const aObj = asObject(arr[i]!, aCtx);
    const digestRaw = aObj.get("digest");
    let digest: string | null;
    if (digestRaw === null || digestRaw === undefined) {
      digest = null;
    } else if (typeof digestRaw === "string" && PREFIXED_DIGEST_RE.test(digestRaw)) {
      digest = digestRaw;
    } else {
      throw new CollectDecodeError(`${aCtx}.digest: expected 'sha256:<64 hex>' or null`);
    }
    artifacts.push({
      id: reqPositiveInt64(aObj, "id", aCtx),
      run_id: reqPositiveInt64(aObj, "run_id", aCtx),
      repository_id: reqPositiveInt64(aObj, "repository_id", aCtx),
      head_sha: reqHeadSha(aObj, "head_sha", aCtx),
      name: reqString(aObj, "name", aCtx),
      expired: reqBoolean(aObj, "expired", aCtx),
      digest,
      size_in_bytes: reqNonNegativeInt64(aObj, "size_in_bytes", aCtx),
    });
  }
  return { total_count: total, artifacts };
}

const REDIRECT_REJECTION_REASON_SET = new Set<string>(REDIRECT_REJECTION_REASONS);
const DECIMAL_POSITIVE_INT_RE = /^[1-9][0-9]*$/;

export function decodeDownloadRejectionBytes(bytes: Uint8Array): DownloadRejectionProjection {
  const obj = parseRootJsonObject(bytes, "download_rejection");
  assertExactKeys(
    obj,
    ["schema", "role", "artifact_id", "phase", "http_status", "reason"],
    "download_rejection",
  );
  const schema = reqString(obj, "schema", "download_rejection");
  if (schema !== DOWNLOAD_REJECTION_SCHEMA) {
    throw new CollectDecodeError(`download_rejection.schema: unsupported '${schema}'`);
  }
  const role = reqString(obj, "role", "download_rejection");
  if (role !== "build" && role !== "raw") {
    throw new CollectDecodeError(`download_rejection.role: invalid '${role}'`);
  }
  const artifactId = reqString(obj, "artifact_id", "download_rejection");
  if (!DECIMAL_POSITIVE_INT_RE.test(artifactId)) {
    throw new CollectDecodeError("download_rejection.artifact_id: expected positive decimal string");
  }
  const phase = reqString(obj, "phase", "download_rejection");
  if (phase !== `download_${role}_init` && phase !== `download_${role}_blob`) {
    throw new CollectDecodeError(`download_rejection.phase: unexpected '${phase}'`);
  }
  const httpStatus = reqPositiveInt64(obj, "http_status", "download_rejection");
  if (
    httpStatus !== 301n &&
    httpStatus !== 302n &&
    httpStatus !== 303n &&
    httpStatus !== 307n &&
    httpStatus !== 308n
  ) {
    throw new CollectDecodeError("download_rejection.http_status: expected 3xx redirect status");
  }
  const reason = reqString(obj, "reason", "download_rejection");
  if (!REDIRECT_REJECTION_REASON_SET.has(reason)) {
    throw new CollectDecodeError(`download_rejection.reason: invalid '${reason}'`);
  }
  return {
    schema: DOWNLOAD_REJECTION_SCHEMA,
    role,
    artifact_id: artifactId,
    phase,
    http_status: Number(httpStatus),
    reason: reason as RedirectRejectionReason,
  };
}
