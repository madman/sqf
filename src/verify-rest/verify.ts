import { decodeB138, type DecodedRecord } from "./decode.js";
import { buildB138Facts } from "./normalize.js";
import {
  artifactsRoundsMatch,
  filtersEqual,
  jobsRoundsMatch,
  parseStrictPathQuery,
  runsRoundsMatch,
  serializeRun,
  validateArtifactsRound,
  validateJobsRound,
  validateRunsRound,
  type LocatedItem,
} from "./pagination.js";
import { parseTimestampMs } from "./schema.js";
import type {
  B138ArtifactItem,
  B138Binding,
  B138CaptureBytes,
  B138ControlBytes,
  B138Diagnostic,
  B138DispatchBytes,
  B138Fact,
  B138IndexRecord,
  B138Outcome,
  B138Reason,
  B138Result,
  B138Selection,
  B138Stage,
  B138Subject,
} from "./types.js";

function makeResult(
  stage: B138Stage,
  reason: B138Reason,
  binding: B138Binding,
  selection: B138Selection | null,
): B138Result {
  const gaps: readonly B138Reason[] = stage === "rejected" ? [reason] : [];
  return {
    version: "b13.8-result/1",
    origin: "fixture",
    stage,
    reason,
    binding,
    time_binding: "unverified",
    gaps,
    selection,
    native_c1: null,
    delivery: null,
    decision: null,
    executed_actions: [],
    scope: "listed_obligations_only",
    product_completeness: "not_established",
    new_measurements: 0,
  };
}

function subjectsEqual(a: B138Subject, b: B138Subject): boolean {
  return a.kind === b.kind && a.head === b.head && a.base === b.base && a.product_oid === b.product_oid;
}

function escapeRegex(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function isValidPerPage(v: string | undefined): boolean {
  if (v === undefined || !/^[1-9][0-9]*$/.test(v)) return false;
  const n = BigInt(v);
  return n >= 1n && n <= 100n;
}

/**
 * Validates allowed (kind, method, round, page, path, status, api_version, link) combinations.
 * Every record in index.json must fit an exact permitted role; no record may be silently ignored.
 */
function validateRecordShape(rec: B138IndexRecord): string | null {
  if (rec.kind === "runs" || rec.kind === "attempt" || rec.kind === "jobs" || rec.kind === "artifacts") {
    if (rec.method !== "GET") return `${rec.file}: kind=${rec.kind} requires method=GET`;
    if (rec.round !== 1 && rec.round !== 2) return `${rec.file}: kind=${rec.kind} requires round 1 or 2`;
    if (rec.path === null || rec.status === null || rec.api_version === null) {
      return `${rec.file}: kind=${rec.kind} requires non-null path, status, and api_version`;
    }
    if (rec.kind === "attempt" && (rec.page !== 1n || rec.link !== null)) {
      return `${rec.file}: kind=attempt requires page=1 and link=null`;
    }
    return null;
  }
  if (rec.kind === "zip801" || rec.kind === "zip802") {
    if (rec.method !== "GET") return `${rec.file}: kind=${rec.kind} requires method=GET`;
    if (rec.round !== 0) return `${rec.file}: kind=${rec.kind} requires round=0`;
    if (rec.page !== 1n || rec.link !== null) return `${rec.file}: kind=${rec.kind} requires page=1 and link=null`;
    if (rec.path === null || rec.status === null || rec.api_version === null) {
      return `${rec.file}: kind=${rec.kind} requires non-null path, status, and api_version`;
    }
    return null;
  }
  if (rec.kind === "statement" || rec.kind === "self") {
    if (rec.method !== "LOCAL") return `${rec.file}: kind=${rec.kind} requires method=LOCAL`;
    if (rec.round !== 0) return `${rec.file}: kind=${rec.kind} requires round=0`;
    if (rec.page !== 1n || rec.link !== null) return `${rec.file}: kind=${rec.kind} requires page=1 and link=null`;
    if (rec.path !== null || rec.status !== null || rec.api_version !== null) {
      return `${rec.file}: kind=${rec.kind} requires null path, status, and api_version`;
    }
    return null;
  }
  if (rec.kind === "log") {
    if (rec.round !== 0 || rec.page !== 1n || rec.link !== null) {
      return `${rec.file}: kind=log requires round=0, page=1, and link=null`;
    }
    if (rec.method === "GET") {
      if (rec.path === null || rec.status === null || rec.api_version === null) {
        return `${rec.file}: GET log requires non-null path, status, and api_version`;
      }
      return null;
    }
    if (rec.path !== null || rec.status !== null || rec.api_version !== null) {
      return `${rec.file}: LOCAL log requires null path, status, and api_version`;
    }
    return null;
  }
  return `${rec.file}: unrecognized record kind`;
}

/**
 * Validates `runs` request URL path and query semantics against plan (order-independent params).
 * Rejects wrong workflow, narrowed/incomplete created window, duplicate keys, or extra filters.
 */
function validateRunsQuery(
  pathWithQuery: string,
  page: bigint,
  expectedPath: string,
  expectedEvent: string,
  expectedCreated: string,
): string | null {
  const parsed = parseStrictPathQuery(pathWithQuery);
  if (parsed === null) {
    return `Invalid or duplicate query parameter in runs URL: ${pathWithQuery}`;
  }
  if (parsed.pathname !== expectedPath) {
    return `Runs path mismatch: ${parsed.pathname} != ${expectedPath}`;
  }
  if (parsed.params.get("event") !== expectedEvent) {
    return `Runs event filter mismatch: ${parsed.params.get("event") ?? "missing"}`;
  }
  if (parsed.params.get("created") !== expectedCreated) {
    return `Runs created window mismatch: ${parsed.params.get("created") ?? "missing"} != ${expectedCreated}`;
  }
  if (!isValidPerPage(parsed.params.get("per_page"))) {
    return `Invalid runs per_page: ${parsed.params.get("per_page") ?? "missing"}`;
  }
  if (parsed.params.get("page") !== page.toString(10)) {
    return `Runs page mismatch: ${parsed.params.get("page") ?? "missing"} != ${page}`;
  }
  for (const key of parsed.params.keys()) {
    if (key !== "event" && key !== "created" && key !== "per_page" && key !== "page") {
      return `Forbidden extra runs query parameter: ${key}`;
    }
  }
  return null;
}

/**
 * Validates `jobs` / `artifacts` list URL path and query parameters strictly.
 */
function validateScopedListQuery(
  pathWithQuery: string,
  page: bigint,
  expectedPath: string,
  label: string,
): string | null {
  const parsed = parseStrictPathQuery(pathWithQuery);
  if (parsed === null) {
    return `Invalid or duplicate query parameter in ${label} URL: ${pathWithQuery}`;
  }
  if (parsed.pathname !== expectedPath) {
    return `${label} path mismatch: ${parsed.pathname} != ${expectedPath}`;
  }
  const perPage = parsed.params.get("per_page");
  if (perPage !== undefined && !isValidPerPage(perPage)) {
    return `Invalid ${label} per_page: ${perPage}`;
  }
  const urlPage = parsed.params.get("page");
  if (urlPage !== undefined && urlPage !== page.toString(10)) {
    return `${label} page mismatch: ${urlPage} != ${page}`;
  }
  for (const key of parsed.params.keys()) {
    if (key !== "per_page" && key !== "page") {
      return `Forbidden extra ${label} query parameter: ${key}`;
    }
  }
  return null;
}

/**
 * Pure B13.8 model verifier accepting strictly separate inputs:
 * control (plan + c0), dispatch (request + dispatch + response), capture (index + files),
 * and channel (external test harness pin). Never reads `channel` from `capture`.
 * Never makes network requests, writes files, or branches on case names or expected IDs.
 */
export function verifyB138(
  control: B138ControlBytes,
  dispatchBytes: B138DispatchBytes,
  capture: B138CaptureBytes,
  channelBytes: Uint8Array,
): B138Outcome {
  const decodedRes = decodeB138(control, dispatchBytes, capture, channelBytes);
  if (!decodedRes.ok) {
    return decodedRes;
  }
  const d = decodedRes.value;
  const diagnostics: B138Diagnostic[] = [...d.diagnostics];
  const reject = (
    step: number,
    reason: B138Reason,
    binding: B138Binding,
    message: string,
    facts: readonly B138Fact[] = [],
  ): B138Outcome => {
    diagnostics.push({ step, code: reason, message });
    return { ok: true, result: makeResult("rejected", reason, binding, null), facts, diagnostics };
  };

  // Step 1: Inventory / C0 / dispatch byte integrity & strict record role shapes
  if (d.inventoryMismatch) {
    return reject(1, "digest_mismatch", "none", "Inventory, C0, or dispatch hash/size mismatch");
  }
  for (const rec of d.records) {
    const shapeErr = validateRecordShape(rec);
    if (shapeErr !== null) {
      diagnostics.push({ step: 1, code: "invalid_record_shape", message: shapeErr });
      return { ok: false, error: shapeErr, diagnostics };
    }
  }

  // Step 2: API version, dispatch identity, status, and source availability
  const expectedDispatchPath = `/repos/${d.plan.repository}/actions/workflows/${d.plan.workflow_id}/dispatches`;
  if (d.dispatch.api_version !== d.plan.api_version) {
    return reject(2, "version_mismatch", "none", `dispatch api_version=${d.dispatch.api_version} != ${d.plan.api_version}`);
  }
  if (
    d.dispatch.path !== expectedDispatchPath ||
    d.request.ref !== d.plan.ref.replace(/^refs\/heads\//, "") ||
    `refs/heads/${d.request.ref}` !== d.plan.ref ||
    d.request.inputs.request_id !== d.plan.request_id ||
    d.request.inputs.mode !== d.plan.mode ||
    d.request.inputs.plan_sha256 !== d.planSha256
  ) {
    return reject(2, "dispatch_mismatch", "none", "Dispatch path or request inputs do not match plan");
  }
  if (d.dispatch.status === null) {
    return reject(2, "dispatch_unknown", "none", "Dispatch timed out with unknown status");
  }
  if (d.dispatch.status === 204n) {
    return reject(2, "dispatch_invalid", "none", "Unexpected HTTP 204 in B13.8 profile");
  }
  if (d.dispatch.status !== 200n) {
    return reject(2, "source_unavailable", "none", `Dispatch returned status=${d.dispatch.status}`);
  }
  if (d.response === null) {
    return reject(2, "dispatch_invalid", "none", "HTTP 200 dispatch response missing valid workflow_run_id");
  }
  const responseId = d.response.workflow_run_id;

  // Check capture HTTP records for API version and HTTP status errors
  for (const rec of d.records) {
    if (rec.method === "GET") {
      if (rec.api_version !== d.plan.api_version) {
        return reject(2, "version_mismatch", "none", `Record ${rec.file} api_version=${rec.api_version}`);
      }
      if (rec.status !== 200n) {
        return reject(2, "source_unavailable", "none", `Record ${rec.file} returned HTTP status=${rec.status}`);
      }
    }
  }

  // Step 3: Window bounds, capture timing, and runs request semantic coverage
  const startMs = parseTimestampMs(d.plan.start);
  const endMs = parseTimestampMs(d.plan.end);
  const deadlineMs = parseTimestampMs(d.plan.deadline);
  const sentMs = parseTimestampMs(d.dispatch.sent_at);
  const closedMs = parseTimestampMs(d.index.closed_at);

  if (closedMs < endMs || closedMs > deadlineMs) {
    return reject(3, "capture_early", "none", `closed_at=${d.index.closed_at} outside [end, deadline]`);
  }
  for (const rec of d.records) {
    if (rec.round === 1 || rec.round === 2) {
      const atMs = parseTimestampMs(rec.at);
      if (atMs < endMs || atMs > closedMs) {
        return reject(3, "capture_early", "none", `Record ${rec.file} captured at ${rec.at} outside [end, closed_at]`);
      }
    }
  }

  const expectedRunsPath = `/repos/${d.plan.repository}/actions/workflows/${d.plan.workflow_id}/runs`;
  const expectedCreated = `${d.plan.start}..${d.plan.end}`;
  for (const rr of d.runs) {
    const queryErr = validateRunsQuery(
      rr.record.path ?? "",
      rr.record.page,
      expectedRunsPath,
      d.plan.event,
      expectedCreated,
    );
    if (queryErr !== null) {
      return reject(3, "source_mismatch", "none", queryErr);
    }
  }

  // Step 4: Pagination, cap-1000, filter consistency across rounds, and round 1 vs round 2 stability
  const runsR1 = d.runs.filter((r) => r.record.round === 1);
  const runsR2 = d.runs.filter((r) => r.record.round === 2);
  const jobsR1 = d.jobs.filter((r) => r.record.round === 1);
  const jobsR2 = d.jobs.filter((r) => r.record.round === 2);
  const artsR1 = d.artifacts.filter((r) => r.record.round === 1);
  const artsR2 = d.artifacts.filter((r) => r.record.round === 2);

  const runsVal1 = validateRunsRound(runsR1, d.plan.host);
  if (!runsVal1.ok) return reject(4, runsVal1.reason, "none", `runs round 1: ${runsVal1.message}`);
  const runsVal2 = validateRunsRound(runsR2, d.plan.host);
  if (!runsVal2.ok) return reject(4, runsVal2.reason, "none", `runs round 2: ${runsVal2.message}`);
  if (!filtersEqual(runsVal1.normalizedFilters, runsVal2.normalizedFilters)) {
    return reject(4, "unstable_capture", "none", "Round 1 and Round 2 runs filters differ");
  }

  const jobsVal1 = validateJobsRound(jobsR1, d.plan.host);
  if (!jobsVal1.ok) return reject(4, jobsVal1.reason, "none", `jobs round 1: ${jobsVal1.message}`);
  const jobsVal2 = validateJobsRound(jobsR2, d.plan.host);
  if (!jobsVal2.ok) return reject(4, jobsVal2.reason, "none", `jobs round 2: ${jobsVal2.message}`);

  const artsVal1 = validateArtifactsRound(artsR1, d.plan.host);
  if (!artsVal1.ok) return reject(4, artsVal1.reason, "none", `artifacts round 1: ${artsVal1.message}`);
  const artsVal2 = validateArtifactsRound(artsR2, d.plan.host);
  if (!artsVal2.ok) return reject(4, artsVal2.reason, "none", `artifacts round 2: ${artsVal2.message}`);

  const attemptR1 = d.attempts.filter((a) => a.record.round === 1);
  const attemptR2 = d.attempts.filter((a) => a.record.round === 2);
  if (attemptR1.length !== 1 || attemptR2.length !== 1) {
    return reject(4, "pagination_incomplete", "none", "Expected exactly one attempt record per round");
  }
  const att1 = attemptR1[0]!;
  const att2 = attemptR2[0]!;
  if (att1.data === null || att2.data === null) {
    return reject(4, "source_unavailable", "none", "Missing attempt body");
  }

  if (
    !runsRoundsMatch(runsVal1.items, runsVal2.items) ||
    !jobsRoundsMatch(jobsVal1.items, jobsVal2.items) ||
    !artifactsRoundsMatch(artsVal1.items, artsVal2.items) ||
    serializeRun(att1.data) !== serializeRun(att2.data) ||
    att1.data.run_started_at !== att2.data.run_started_at ||
    att1.data.status !== att2.data.status ||
    att1.data.conclusion !== att2.data.conclusion
  ) {
    return reject(4, "unstable_capture", "none", "Round 1 and Round 2 capture contents differ");
  }

  // Step 5: Direct ID + marker correlation & selector filtering
  const expectedMarker = `${d.plan.request_id}/${d.plan.mode}/${d.planSha256}`;
  const runsById = new Map<string, LocatedItem<typeof runsVal2.items[number]["item"]>>();
  for (const loc of runsVal2.items) {
    runsById.set(loc.item.id, loc);
  }

  const directRun = runsById.get(responseId);
  if (directRun === undefined) {
    return reject(5, "source_mismatch", "none", `Direct run_id=${responseId} absent from runs list`);
  }
  if (
    directRun.item.repository_id !== d.plan.repository_id ||
    directRun.item.repository_full_name !== d.plan.repository ||
    directRun.item.workflow_id !== d.plan.workflow_id ||
    directRun.item.path !== d.plan.workflow_path ||
    directRun.item.actor_id !== d.plan.actor_id ||
    directRun.item.event !== d.plan.event ||
    `refs/heads/${directRun.item.head_branch}` !== d.plan.ref ||
    directRun.item.head_sha !== d.plan.workflow_oid
  ) {
    return reject(5, "source_mismatch", "none", `Direct run_id=${responseId} does not match plan selector`);
  }

  // Filter runs by full selector (excluding foreign actors before counting)
  const selectorRuns = runsVal2.items.filter((loc) => {
    const r = loc.item;
    return (
      r.repository_id === d.plan.repository_id &&
      r.repository_full_name === d.plan.repository &&
      r.workflow_id === d.plan.workflow_id &&
      r.path === d.plan.workflow_path &&
      r.actor_id === d.plan.actor_id &&
      r.event === d.plan.event &&
      `refs/heads/${r.head_branch}` === d.plan.ref &&
      r.head_sha === d.plan.workflow_oid
    );
  });

  const exactMatches = selectorRuns.filter((loc) => loc.item.display_title === expectedMarker);
  const unknownTitleCandidates = selectorRuns.filter((loc) => loc.item.display_title === null);

  if (exactMatches.length > 1) {
    return reject(5, "ambiguous_run", "none", `Multiple runs match marker (${exactMatches.length})`);
  }
  if (unknownTitleCandidates.length > 0) {
    return reject(5, "selection_unverified", "none", "Candidate run has null display_title");
  }
  if (exactMatches.length !== 1 || exactMatches[0]!.item.id !== responseId) {
    return reject(5, "source_mismatch", "none", "Direct run does not uniquely match expected marker");
  }

  const selectedRun = exactMatches[0]!;

  // Step 6: Attempt consistency (R == A), attempt-scoped jobs URL, and timestamps
  const expectedAttemptPath = `/repos/${d.plan.repository}/actions/runs/${responseId}/attempts/1`;
  const expectedJobsBasePath = `/repos/${d.plan.repository}/actions/runs/${responseId}/attempts/1/jobs`;
  const att = att2.data;

  if (
    att2.record.path !== expectedAttemptPath ||
    att1.record.path !== expectedAttemptPath ||
    selectedRun.item.run_attempt !== d.plan.attempt ||
    att.run_attempt !== d.plan.attempt ||
    att.id !== responseId ||
    att.repository_id !== d.plan.repository_id ||
    att.repository_full_name !== d.plan.repository ||
    att.workflow_id !== d.plan.workflow_id ||
    att.path !== d.plan.workflow_path ||
    att.actor_id !== d.plan.actor_id ||
    att.event !== d.plan.event ||
    `refs/heads/${att.head_branch}` !== d.plan.ref ||
    att.head_sha !== d.plan.workflow_oid ||
    att.display_title !== expectedMarker
  ) {
    return reject(6, "attempt_mismatch", "none", "Run/attempt mismatch or non-first attempt");
  }

  // Require full equality of all shared fields between selected R and A (including created_at).
  if (serializeRun(selectedRun.item) !== serializeRun(att)) {
    return reject(6, "source_mismatch", "none", "Selected run R and attempt A disagree on shared fields (e.g. created_at)");
  }

  for (const jr of d.jobs) {
    const p = jr.record.path ?? "";
    const parsed = parseStrictPathQuery(p);
    if (parsed === null || parsed.pathname !== expectedJobsBasePath) {
      return reject(6, "attempt_mismatch", "none", `Jobs URL not attempt-scoped: ${p}`);
    }
    const queryErr = validateScopedListQuery(p, jr.record.page, expectedJobsBasePath, "jobs");
    if (queryErr !== null) {
      return reject(6, "attempt_mismatch", "none", queryErr);
    }
  }

  // Model profile refinement B3: require exactly one job in total.
  if (jobsVal2.items.length !== 1) {
    return reject(6, "job_mismatch", "none", `Expected exactly 1 job in model profile, found ${jobsVal2.items.length}`);
  }
  const jobLoc = jobsVal2.items[0]!;
  const job = jobLoc.item;
  if (job.name !== d.plan.job_name) {
    return reject(6, "job_mismatch", "none", `Expected job named ${d.plan.job_name}, found ${job.name}`);
  }

  if (job.run_id !== responseId || job.run_attempt !== d.plan.attempt) {
    return reject(6, "attempt_mismatch", "none", "Job run_id or run_attempt mismatch");
  }

  const createdMs = parseTimestampMs(att.created_at);
  const runStartMs = parseTimestampMs(att.run_started_at);
  const jobStartMs = parseTimestampMs(job.started_at);
  if (job.completed_at === null) {
    return reject(6, "outside_window", "none", "Job has not completed");
  }
  const jobEndMs = parseTimestampMs(job.completed_at);

  if (
    createdMs < startMs ||
    createdMs >= endMs ||
    runStartMs < startMs ||
    runStartMs >= endMs
  ) {
    return reject(6, "outside_window", "none", "Run created_at or run_started_at outside [start, end)");
  }
  if (
    !(sentMs <= createdMs && createdMs <= runStartMs && runStartMs <= jobStartMs && jobStartMs <= jobEndMs && jobEndMs <= closedMs)
  ) {
    return reject(6, "outside_window", "none", "Timestamp ordering violation");
  }

  // Model profile refinement B2: for synchronized mock clock, completed_at <= at of every jobs response claiming completion.
  for (const jr of d.jobs) {
    const readAtMs = parseTimestampMs(jr.record.at);
    if (jobEndMs > readAtMs) {
      return reject(6, "outside_window", "none", `Job completed_at=${job.completed_at} is after read time at=${jr.record.at} in ${jr.record.file}`);
    }
  }

  // Step 7: Artifacts ownership, expiration, ZIP presence & uniqueness.
  // Compute actual ZIP byte mismatches now, but defer returning `artifact_bytes` until after step 9
  // verifies statement-vs-API `artifact_digest` (contract §5 steps 7 and 9 priority).
  const expectedArtifactsBasePath = `/repos/${d.plan.repository}/actions/runs/${responseId}/artifacts`;
  for (const ar of d.artifacts) {
    const queryErr = validateScopedListQuery(ar.record.path ?? "", ar.record.page, expectedArtifactsBasePath, "artifacts");
    if (queryErr !== null) {
      return reject(7, "artifact_foreign", "none", queryErr);
    }
  }

  const zipPathRe = new RegExp(`^/repos/${escapeRegex(d.plan.repository)}/actions/artifacts/([1-9][0-9]*)/zip$`);
  const zipRecByArtifactId = new Map<string, DecodedRecord<null>>();
  for (const zr of d.zips) {
    const m = zipPathRe.exec(zr.record.path ?? "");
    if (m === null || m[1] === undefined) {
      return reject(7, "artifact_foreign", "none", `Invalid or foreign-repo ZIP download path: ${zr.record.path}`);
    }
    const artId = m[1];
    if (zipRecByArtifactId.has(artId)) {
      return reject(7, "artifact_foreign", "none", `Duplicate ZIP record for artifact_id=${artId}`);
    }
    zipRecByArtifactId.set(artId, zr);
  }

  const artById = new Map<string, LocatedItem<B138ArtifactItem>>();
  for (const artLoc of artsVal2.items) {
    artById.set(artLoc.item.id, artLoc);
  }
  for (const zipArtId of zipRecByArtifactId.keys()) {
    if (!artById.has(zipArtId)) {
      return reject(7, "artifact_foreign", "none", `Unreferenced ZIP record for artifact_id=${zipArtId}`);
    }
  }

  let zipBytesMismatchMsg: string | null = null;
  for (const artLoc of artsVal2.items) {
    const a = artLoc.item;
    if (
      a.workflow_run.id !== responseId ||
      a.workflow_run.repository_id !== d.plan.repository_id ||
      a.workflow_run.head_sha !== d.plan.workflow_oid
    ) {
      return reject(7, "artifact_foreign", "none", `Artifact ${a.id} belongs to foreign run/repo/head`);
    }
    if (a.expired) {
      return reject(7, "artifact_expired", "none", `Artifact ${a.id} is expired`);
    }
    const zipRec = zipRecByArtifactId.get(a.id);
    if (zipRec === undefined) {
      return reject(7, "artifact_missing_file", "none", `Missing ZIP file for artifact ${a.id}`);
    }
    const expectedSha = a.digest.slice("sha256:".length);
    if (BigInt(zipRec.bytes.byteLength) !== a.size_in_bytes || zipRec.sha256 !== expectedSha) {
      zipBytesMismatchMsg = `Artifact ${a.id} ZIP bytes do not match API digest/size`;
      diagnostics.push({ step: 7, code: "artifact_bytes_deferred", message: zipBytesMismatchMsg });
    }
  }

  // Step 8: Statement, external channel pin, issuer, and binding checks
  if (d.statements.length !== 1) {
    return reject(8, "channel_unverified", "reported", `Expected 1 statement.json, found ${d.statements.length}`);
  }
  const stmtRec = d.statements[0]!;
  const stmt = stmtRec.data;
  if (stmt === null) {
    return reject(8, "channel_unverified", "reported", "Missing statement data");
  }

  const channelVerified =
    d.channel.statement_sha256 !== null && d.channel.statement_sha256 === stmtRec.sha256;

  // Build artifact lookup maps for facts.
  // CRITICAL (B13.10-03): never elevate any fact to `model_bound` unless ALL binding checks pass!
  const phaseRoles = d.plan.phase_roles[stmt.phase];
  const artifactsByRole = new Map<string, LocatedItem<B138ArtifactItem>>();
  for (const artLoc of artsVal2.items) {
    artifactsByRole.set(artLoc.item.name, artLoc);
  }
  const uploadIndexByRole = new Map<string, number>();
  for (let i = 0; i < stmt.uploads.length; i += 1) {
    const u = stmt.uploads[i]!;
    if (!uploadIndexByRole.has(u.role)) {
      uploadIndexByRole.set(u.role, i);
    }
  }

  const makeFacts = (digestModelBound: boolean): readonly B138Fact[] =>
    buildB138Facts({
      run: selectedRun,
      attemptRec: att2,
      responseSha256: d.responseSha256,
      responseId,
      job: jobLoc,
      statementRec: stmtRec,
      phaseRoles,
      artifactsByRole,
      uploadIndexByRole,
      zipRecByArtifactId,
      digestModelBound,
    });

  if (!channelVerified) {
    return reject(8, "channel_unverified", "reported", "External channel does not confirm statement sha256", makeFacts(false));
  }
  if (stmt.issuer !== d.plan.publisher) {
    return reject(8, "publisher_mismatch", "reported", `Statement issuer=${stmt.issuer} != ${d.plan.publisher}`, makeFacts(false));
  }
  if (
    stmt.plan_sha256 !== d.planSha256 ||
    stmt.request_id !== d.plan.request_id ||
    stmt.repository_id !== d.plan.repository_id ||
    stmt.workflow_oid !== d.plan.workflow_oid ||
    stmt.run_id !== responseId ||
    stmt.attempt !== d.plan.attempt
  ) {
    return reject(8, "attempt_mismatch", "reported", "Statement identity/attempt fields do not match", makeFacts(false));
  }
  if (stmt.job_id !== job.id) {
    return reject(8, "job_mismatch", "reported", `Statement job_id=${stmt.job_id} != ${job.id}`, makeFacts(false));
  }
  if (stmt.subject.kind !== d.plan.subject.kind) {
    return reject(8, "revision_mismatch", "reported", "Statement subject kind mismatch", makeFacts(false));
  }
  if (stmt.subject.kind === "integration" && d.plan.subject.kind === "integration") {
    if (stmt.subject.base !== d.plan.subject.base || stmt.subject.head !== d.plan.subject.head) {
      return reject(8, "integration_mismatch", "reported", "Integration base/head mismatch", makeFacts(false));
    }
  }
  if (!subjectsEqual(stmt.subject, d.plan.subject)) {
    return reject(8, "revision_mismatch", "reported", "Statement product_oid mismatch", makeFacts(false));
  }

  // Step 9: Bidirectional upload set & role correspondence + digest consistency + deferred artifact_bytes + phase outcome
  const expectedRoleSet = new Set<string>(phaseRoles);
  const uploadById = new Map<string, (typeof stmt.uploads)[number]>();
  const uploadByRole = new Map<string, (typeof stmt.uploads)[number]>();

  for (const u of stmt.uploads) {
    if (!expectedRoleSet.has(u.role)) {
      return reject(9, "upload_set_mismatch", "reported", `Unexpected upload role: ${u.role}`, makeFacts(false));
    }
    if (uploadById.has(u.artifact_id) || uploadByRole.has(u.role)) {
      return reject(9, "upload_set_mismatch", "reported", `Duplicate upload entry for role=${u.role} id=${u.artifact_id}`, makeFacts(false));
    }
    uploadById.set(u.artifact_id, u);
    uploadByRole.set(u.role, u);
  }

  if (uploadById.size !== expectedRoleSet.size || artById.size !== expectedRoleSet.size) {
    return reject(9, "upload_set_mismatch", "reported", "Upload/artifact set cardinality mismatch", makeFacts(false));
  }

  for (const role of phaseRoles) {
    const u = uploadByRole.get(role);
    const a = artifactsByRole.get(role);
    if (u === undefined || a === undefined || u.artifact_id !== a.item.id) {
      return reject(9, "upload_set_mismatch", "reported", `Bidirectional mismatch for role=${role}`, makeFacts(false));
    }
  }

  for (const role of phaseRoles) {
    const u = uploadByRole.get(role)!;
    const a = artifactsByRole.get(role)!;
    if (u.digest !== a.item.digest) {
      return reject(
        9,
        "artifact_digest",
        "reported",
        `Statement digest != API digest for role=${role} (statement=${u.digest}, api=${a.item.digest})`,
        makeFacts(false),
      );
    }
  }

  // Deferred Step 7 ZIP byte check now runs AFTER all statement digest sources are verified.
  if (zipBytesMismatchMsg !== null) {
    return reject(7, "artifact_bytes", "none", zipBytesMismatchMsg, makeFacts(false));
  }

  const orderedIds: [string, string] = [
    artifactsByRole.get(phaseRoles[0])!.item.id,
    artifactsByRole.get(phaseRoles[1])!.item.id,
  ];

  const selection: B138Selection = {
    repository_id: d.plan.repository_id,
    run_id: responseId,
    attempt: "1",
    job_id: job.id,
    phase: stmt.phase,
    subject: stmt.subject,
    artifact_ids: orderedIds,
  };

  if (stmt.phase === "startup_failed") {
    if (att.status !== "completed" || job.status !== "completed" || att.conclusion !== "failure" || job.conclusion !== "failure") {
      return reject(9, "source_mismatch", "reported", "startup_failed requires completed/failure on attempt and job", makeFacts(false));
    }
    return {
      ok: true,
      result: makeResult("stopped", "startup_failed", "model_bound", selection),
      facts: makeFacts(true),
      diagnostics,
    };
  }

  if (att.status !== "completed" || job.status !== "completed" || att.conclusion !== "success" || job.conclusion !== "success") {
    return reject(9, "source_mismatch", "reported", "finished phase requires completed/success on attempt and job", makeFacts(false));
  }

  return {
    ok: true,
    result: makeResult("ready", "ok", "model_bound", selection),
    facts: makeFacts(true),
    diagnostics,
  };
}
