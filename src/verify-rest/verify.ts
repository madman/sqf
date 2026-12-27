import { decodeB138, type DecodedRecord } from "./decode.js";
import { buildB138Facts } from "./normalize.js";
import {
  artifactsRoundsMatch,
  jobsRoundsMatch,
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

  // Step 1: Inventory / C0 / dispatch byte integrity
  if (d.inventoryMismatch) {
    return reject(1, "digest_mismatch", "none", "Inventory, C0, or dispatch hash/size mismatch");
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

  // Step 3: Window bounds and capture timing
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

  // Step 4: Pagination, cap-1000, and round 1 vs round 2 stability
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

  // Step 6: Attempt consistency, attempt-scoped jobs URL, and timestamps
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

  for (const jr of d.jobs) {
    const p = jr.record.path ?? "";
    if (!p.startsWith(expectedJobsBasePath + "?") && p !== expectedJobsBasePath) {
      return reject(6, "attempt_mismatch", "none", `Jobs URL not attempt-scoped: ${p}`);
    }
  }

  const measureJobs = jobsVal2.items.filter((j) => j.item.name === d.plan.job_name);
  if (measureJobs.length !== 1) {
    return reject(6, "job_mismatch", "none", `Expected 1 job named ${d.plan.job_name}, found ${measureJobs.length}`);
  }
  const jobLoc = measureJobs[0]!;
  const job = jobLoc.item;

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

  // Step 7: Artifacts ownership, expiration, ZIP presence, and actual ZIP bytes
  const expectedArtifactsBasePath = `/repos/${d.plan.repository}/actions/runs/${responseId}/artifacts`;
  for (const ar of d.artifacts) {
    const p = ar.record.path ?? "";
    if (!p.startsWith(expectedArtifactsBasePath + "?") && p !== expectedArtifactsBasePath) {
      return reject(7, "artifact_foreign", "none", `Artifacts URL mismatch: ${p}`);
    }
  }

  const zipRecByArtifactId = new Map<string, DecodedRecord<null>>();
  for (const zr of d.zips) {
    const m = /^\/repos\/[^/]+\/[^/]+\/actions\/artifacts\/([1-9][0-9]*)\/zip$/.exec(zr.record.path ?? "");
    if (m === null || m[1] === undefined) {
      return reject(7, "artifact_foreign", "none", `Invalid ZIP download path: ${zr.record.path}`);
    }
    zipRecByArtifactId.set(m[1], zr);
  }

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
      return reject(7, "artifact_bytes", "none", `Artifact ${a.id} ZIP bytes do not match API digest/size`);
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

  // Build artifact lookup maps for facts before returning any step 8/9 rejection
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

  const facts = buildB138Facts({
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
    channelVerified,
  });

  if (!channelVerified) {
    return reject(8, "channel_unverified", "reported", "External channel does not confirm statement sha256", facts);
  }
  if (stmt.issuer !== d.plan.publisher) {
    return reject(8, "publisher_mismatch", "reported", `Statement issuer=${stmt.issuer} != ${d.plan.publisher}`, facts);
  }
  if (
    stmt.plan_sha256 !== d.planSha256 ||
    stmt.request_id !== d.plan.request_id ||
    stmt.repository_id !== d.plan.repository_id ||
    stmt.workflow_oid !== d.plan.workflow_oid ||
    stmt.run_id !== responseId ||
    stmt.attempt !== d.plan.attempt
  ) {
    return reject(8, "attempt_mismatch", "reported", "Statement identity/attempt fields do not match", facts);
  }
  if (stmt.job_id !== job.id) {
    return reject(8, "job_mismatch", "reported", `Statement job_id=${stmt.job_id} != ${job.id}`, facts);
  }
  if (stmt.subject.kind !== d.plan.subject.kind) {
    return reject(8, "revision_mismatch", "reported", "Statement subject kind mismatch", facts);
  }
  if (stmt.subject.kind === "integration" && d.plan.subject.kind === "integration") {
    if (stmt.subject.base !== d.plan.subject.base || stmt.subject.head !== d.plan.subject.head) {
      return reject(8, "integration_mismatch", "reported", "Integration base/head mismatch", facts);
    }
  }
  if (!subjectsEqual(stmt.subject, d.plan.subject)) {
    return reject(8, "revision_mismatch", "reported", "Statement product_oid mismatch", facts);
  }

  // Step 9: Bidirectional upload set & role correspondence + digest consistency + phase outcome
  const expectedRoleSet = new Set<string>(phaseRoles);
  const uploadById = new Map<string, (typeof stmt.uploads)[number]>();
  const uploadByRole = new Map<string, (typeof stmt.uploads)[number]>();

  for (const u of stmt.uploads) {
    if (!expectedRoleSet.has(u.role)) {
      return reject(9, "upload_set_mismatch", "reported", `Unexpected upload role: ${u.role}`, facts);
    }
    if (uploadById.has(u.artifact_id) || uploadByRole.has(u.role)) {
      return reject(9, "upload_set_mismatch", "reported", `Duplicate upload entry for role=${u.role} id=${u.artifact_id}`, facts);
    }
    uploadById.set(u.artifact_id, u);
    uploadByRole.set(u.role, u);
  }

  const artById = new Map<string, LocatedItem<B138ArtifactItem>>();
  for (const artLoc of artsVal2.items) {
    artById.set(artLoc.item.id, artLoc);
  }

  if (uploadById.size !== expectedRoleSet.size || artById.size !== expectedRoleSet.size) {
    return reject(9, "upload_set_mismatch", "reported", "Upload/artifact set cardinality mismatch", facts);
  }

  for (const role of phaseRoles) {
    const u = uploadByRole.get(role);
    const a = artifactsByRole.get(role);
    if (u === undefined || a === undefined || u.artifact_id !== a.item.id) {
      return reject(9, "upload_set_mismatch", "reported", `Bidirectional mismatch for role=${role}`, facts);
    }
  }

  for (const role of phaseRoles) {
    const u = uploadByRole.get(role)!;
    const a = artifactsByRole.get(role)!;
    if (u.digest !== a.item.digest) {
      return reject(9, "artifact_digest", "reported", `Statement digest != API digest for role=${role}`, facts);
    }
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
      return reject(9, "source_mismatch", "reported", "startup_failed requires completed/failure on attempt and job", facts);
    }
    return {
      ok: true,
      result: makeResult("stopped", "startup_failed", "model_bound", selection),
      facts,
      diagnostics,
    };
  }

  if (att.status !== "completed" || job.status !== "completed" || att.conclusion !== "success" || job.conclusion !== "success") {
    return reject(9, "source_mismatch", "reported", "finished phase requires completed/success on attempt and job", facts);
  }

  return {
    ok: true,
    result: makeResult("ready", "ok", "model_bound", selection),
    facts,
    diagnostics,
  };
}
