import { checkPollIdentity } from "./poll-identity.js";
import { lstatSync, readdirSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { extractZipBuffer, ZipExtractError } from "../prepare-ci/zip.js";
import {
  aggregateStatus,
  checkArtifactsRecords,
  checkJobsRecords,
  checkRestArtifactsBinding,
  checkRunIdentity,
  computeDataComplete,
  runsEqual,
  sha256Hex,
  statusPriority,
} from "../replay-ci/checks.js";
import type {
  ArtifactRole,
  CheckSource,
  ExpectedArtifact,
  ReplayArtifact,
  ReplayCheck,
  ReplayJob,
  ReplayRun,
  ReplayStatus,
} from "../replay-ci/types.js";
import { pickWorstCheck } from "./pagination.js";
import { formatCollectionReportJson, formatCollectionReportMd } from "./report.js";
import {
  areAllowedStorageHostsValid,
  CollectDecodeError,
  decodePlanV2Bytes,
  decodeRunStateBytes,
  decodeSubjectBytes,
  encodeExactJsonBytes,
  getHeaderInsensitive,
  isSha256Hex,
  makeGitHubApiHeaders,
  normalizeArtifactsPageResponse,
  normalizeDispatchResponse,
  normalizeJobsPageResponse,
  normalizeRefResponse,
  normalizeRepoResponse,
  normalizeRunResponse,
  normalizeUserResponse,
  normalizeWorkflowResponse,
  parseNextLinkUrl,
  parsePlannerUtcTimestamp,
  validateRedirectUrl,
} from "./sanitize.js";
import {
  checkNoSymlinkPath,
  checkNotGitTracked,
  createIntentExclusive,
  ensureRunsGitIgnored,
  publishCompleteJson,
  readBoundedFileNoFollow,
  writeFileAtomic,
  writeFileExclusiveAtomic,
} from "./storage.js";
import {
  COLLECTION_EVIDENCE_SCHEMA,
  COLLECTION_INTENT_SCHEMA,
  COLLECTION_REPORT_SCHEMA,
  COLLECTION_RUN_SCHEMA,
  COLLECTION_SCHEMA,
  COLLECTION_SUBJECT_SCHEMA,
  DEFAULT_DEADLINE_MS,
  DEFAULT_MAX_PAGES,
  DEFAULT_PLAN_TTL_MS,
  DEFAULT_POLL_INTERVAL_MS,
  DOWNLOAD_REJECTION_SCHEMA,
  GITHUB_API_HOST,
  GITHUB_JSON_ACCEPT,
  GITHUB_RAW_ACCEPT,
  MAX_ENTRY_BYTES,
  MAX_JSON_BYTES,
  MAX_ZIP_BYTES,
  REDACTED_STORAGE_PATH,
  REDIRECT_REJECTION_REASONS,
  type CollectionEvidence,
  type CollectionIntent,
  type CollectionReport,
  type CollectionRunState,
  type DownloadRejectionProjection,
  type ExecuteCiOptions,
  type ExecuteCiResult,
  type PaginationPageRecord,
  type PaginationStreamRecord,
  type PlanV2,
  type ProjectionEntry,
  type RedirectRejectionReason,
  type RestArtifact,
  type SanitizedCallRecord,
} from "./types.js";

function isoUtc(ms: number): string {
  return new Date(ms).toISOString();
}

function makeReport(
  plan: PlanV2,
  planSha: string,
  runIdStr: string | null,
  checks: readonly ReplayCheck[],
  recordComplete: boolean,
): CollectionReport {
  const result = aggregateStatus(checks);
  return {
    schema: COLLECTION_SCHEMA,
    report_schema: COLLECTION_REPORT_SCHEMA,
    result,
    scope: plan.origin === "fixture" ? "fixture" : "live",
    origin: plan.origin,
    mode: plan.mode,
    method: plan.mode === "simulation" ? "simulation" : "live_collection",
    purpose: plan.mode === "simulation" ? "synthetic_ci_consistency" : "live_ci_collection",
    request_id: plan.request_id,
    run_id: runIdStr,
    plan_sha256: planSha,
    record_complete: recordComplete,
    data_complete: computeDataComplete(checks),
    history: "visible_only",
    independent_witness: false,
    trusted_time: false,
    job_upload_binding: "unverified",
    native_c1: null,
    delivery: null,
    decision: null,
    executed_actions: [],
    checks,
  };
}

function skipped(id: string, reason: string): ReplayCheck {
  return { id, status: "skipped", reason, sources: [] };
}

function toReplayArtifact(a: RestArtifact): ReplayArtifact {
  return {
    id: a.id,
    run_id: a.run_id,
    name: a.name,
    expired: a.expired,
    digest: a.digest,
  };
}

function isLinkSecurityError(r: string | null): boolean {
  return (
    r !== null &&
    (r === "pagination_cycle_detected" ||
      r === "invalid_link_page_param" ||
      r === "duplicate_next_link" ||
      r === "invalid_next_link_url" ||
      r.startsWith("foreign_link"))
  );
}

function verifyPlannedDirectoryClean(planDirAbs: string): { ok: true } | { ok: false; reason: string } {
  let names: string[];
  try {
    names = readdirSync(planDirAbs).sort();
  } catch {
    return { ok: false, reason: "storage_unreadable" };
  }
  const expected = ["plan.json", "run.json", "subject.json"];
  if (names.length !== expected.length || names.some((n, i) => n !== expected[i])) {
    if (names.includes("intent.json")) {
      return { ok: false, reason: "intent_already_exists" };
    }
    return { ok: false, reason: "plan_directory_unexpected_entries" };
  }
  for (const name of names) {
    let st;
    try {
      st = lstatSync(join(planDirAbs, name));
    } catch {
      return { ok: false, reason: "storage_unreadable" };
    }
    if (st.isSymbolicLink()) return { ok: false, reason: "storage_symlink_forbidden" };
    if (!st.isFile()) return { ok: false, reason: "plan_directory_unexpected_entries" };
  }
  return { ok: true };
}

export async function executeCiCollection(opts: ExecuteCiOptions): Promise<ExecuteCiResult> {
  const {
    worktreeRoot,
    target,
    planDir,
    approvedPlanSha256,
    transport,
    clock,
  } = opts;
  const executorMode = opts.executorMode ?? (transport.kind === "fixture" ? "simulation" : "live");
  const pollIntervalMs = opts.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const maxPages = opts.maxPages ?? DEFAULT_MAX_PAGES;
  const interruptBeforeComplete = opts.interruptBeforeComplete === true;

  const calls: SanitizedCallRecord[] = [];
  const projections: ProjectionEntry[] = [];
  const paginationStreams: PaginationStreamRecord[] = [];
  let seq = 0;
  let postCount = 0;

  const stopBeforePost = (reason: string): ExecuteCiResult => ({
    ok: false,
    outcome: "stop",
    reason,
    requestId: null,
    runId: null,
    postCount: 0,
    report: null,
    calls,
    recordComplete: false,
  });

  const isLive = executorMode === "live";

  // 0. Guard: synthetic/fixture transport cannot claim live_collection.
  if (isLive && transport.kind === "fixture") {
    return stopBeforePost("fixture_transport_cannot_run_live");
  }

  // 0b. Guard: empty or invalid storage policy ALWAYS blocks live mode before intent and HTTP.
  if (isLive && !areAllowedStorageHostsValid(target.allowed_storage_hosts)) {
    return stopBeforePost("storage_policy_unconfigured");
  }

  // 1. Storage safety before reading/writing
  const planDirAbs = resolve(planDir);
  const worktreeAbs = resolve(worktreeRoot);
  const symCheck = checkNoSymlinkPath(planDirAbs);
  if (!symCheck.ok) return stopBeforePost(symCheck.reason);

  const relPlan = planDirAbs.startsWith(`${worktreeAbs}/`)
    ? planDirAbs.slice(worktreeAbs.length + 1)
    : planDirAbs;
  const trackCheck = checkNotGitTracked(worktreeAbs, relPlan);
  if (!trackCheck.ok) return stopBeforePost(trackCheck.reason);

  if (isLive) {
    const dirName = basename(planDirAbs);
    const expectedDir = join(worktreeAbs, ".sqf", "runs", dirName);
    if (planDirAbs !== expectedDir) {
      return stopBeforePost("invalid_run_directory_boundary");
    }
    try {
      const dirSt = lstatSync(planDirAbs);
      if (dirSt.isSymbolicLink()) return stopBeforePost("storage_symlink_forbidden");
      if (!dirSt.isDirectory()) return stopBeforePost("storage_not_directory");
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") return stopBeforePost("plan_directory_missing");
      return stopBeforePost("storage_unreadable");
    }
    // B13.88 #1: Verify ONLY exact planned entries exist (plan.json, run.json, subject.json).
    // Rejects pre-existing report.json, complete.json, attempts, symlinks, or extra files before any HTTP.
    const cleanDir = verifyPlannedDirectoryClean(planDirAbs);
    if (!cleanDir.ok) {
      return stopBeforePost(cleanDir.reason);
    }
  }

  const ignoreCheck = ensureRunsGitIgnored(worktreeAbs);
  if (!ignoreCheck.ok) return stopBeforePost(ignoreCheck.reason);

  // Check if an attempt already started (intent.json exists or is a symlink) BEFORE preflight.
  const intentPath = join(planDirAbs, "intent.json");
  try {
    lstatSync(intentPath);
    return stopBeforePost("intent_already_exists");
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      return stopBeforePost("storage_unreadable");
    }
  }

  // 2. Read & verify plan.json boundedly through a verified fd without following symlinks.
  if (!isSha256Hex(approvedPlanSha256)) {
    return stopBeforePost("invalid_approved_plan_sha256");
  }
  const planFilePath = join(planDirAbs, "plan.json");
  const planRead = readBoundedFileNoFollow(planFilePath, MAX_JSON_BYTES, "plan_file");
  if (!planRead.ok) {
    return stopBeforePost(planRead.reason);
  }
  const planBytes = planRead.bytes;
  const actualPlanSha = sha256Hex(planBytes);
  if (actualPlanSha !== approvedPlanSha256) {
    return stopBeforePost("plan_digest_mismatch");
  }

  let plan: PlanV2;
  try {
    plan = decodePlanV2Bytes(planBytes);
  } catch (err) {
    return stopBeforePost(err instanceof CollectDecodeError ? "plan_schema_invalid" : "plan_decode_error");
  }

  // Case 29: synthetic plan offered to live executor -> stop before any network call.
  if (isLive && (plan.origin !== "github_rest" || plan.mode !== "live")) {
    return stopBeforePost("synthetic_plan_rejected_for_live");
  }

  // In live mode, verify directory basename, run.json, subject.json, target bindings, and expected artifacts.
  let initialSubjectSha: string | null = null;
  let initialRunStateSha: string | null = null;
  if (isLive) {
    if (plan.request_id !== basename(planDirAbs)) {
      return stopBeforePost("request_id_directory_mismatch");
    }

    const runRead = readBoundedFileNoFollow(join(planDirAbs, "run.json"), MAX_JSON_BYTES, "run_file");
    if (!runRead.ok) {
      return stopBeforePost(runRead.reason);
    }
    initialRunStateSha = sha256Hex(runRead.bytes);
    let runState;
    try {
      runState = decodeRunStateBytes(runRead.bytes);
    } catch {
      return stopBeforePost("run_state_invalid");
    }
    if (
      runState.schema !== COLLECTION_RUN_SCHEMA ||
      runState.collection_schema !== COLLECTION_SCHEMA ||
      runState.request_id !== plan.request_id ||
      runState.run_id !== null ||
      runState.state !== "planned" ||
      runState.origin !== "github_rest" ||
      runState.mode !== "live" ||
      runState.method !== "live_collection"
    ) {
      return stopBeforePost("run_state_not_planned");
    }

    const subjectRead = readBoundedFileNoFollow(join(planDirAbs, "subject.json"), MAX_JSON_BYTES, "subject_file");
    if (!subjectRead.ok) {
      return stopBeforePost(subjectRead.reason);
    }
    initialSubjectSha = sha256Hex(subjectRead.bytes);
    let subject;
    try {
      subject = decodeSubjectBytes(subjectRead.bytes);
    } catch {
      return stopBeforePost("subject_invalid");
    }
    if (
      subject.schema !== COLLECTION_SUBJECT_SCHEMA ||
      subject.repository !== target.repository ||
      subject.repository_id !== target.repository_id ||
      subject.workflow_id !== target.workflow_id ||
      subject.path !== target.path ||
      subject.ref !== target.ref ||
      subject.head_sha !== target.head_sha ||
      subject.workflow_sha256 !== target.workflow_sha256 ||
      subject.api_version !== target.api_version ||
      subject.repository !== plan.repository ||
      subject.repository_id !== plan.repository_id ||
      subject.workflow_id !== plan.workflow_id ||
      subject.path !== plan.path ||
      subject.ref !== plan.ref ||
      subject.head_sha !== plan.head_sha ||
      subject.workflow_sha256 !== plan.workflow_sha256 ||
      subject.api_version !== plan.api_version
    ) {
      return stopBeforePost("subject_binding_mismatch");
    }

    if (
      plan.repository !== target.repository ||
      plan.repository_id !== target.repository_id ||
      plan.workflow_id !== target.workflow_id ||
      plan.path !== target.path ||
      plan.ref !== target.ref ||
      plan.head_sha !== target.head_sha ||
      plan.workflow_sha256 !== target.workflow_sha256 ||
      plan.api_version !== target.api_version
    ) {
      return stopBeforePost("target_binding_mismatch");
    }

    if (opts.expected !== undefined) {
      const expMap = new Map<ArtifactRole, ExpectedArtifact>();
      for (const e of opts.expected) expMap.set(e.role, e);
      for (const p of plan.expected) {
        const expected = expMap.get(p.role);
        if (
          expected === undefined ||
          p.path !== expected.path ||
          p.size !== expected.size ||
          p.sha256 !== expected.sha256
        ) {
          return stopBeforePost("expected_artifact_mismatch");
        }
      }
    }
  }

  // Check plan timestamp window before preflight.
  const createdMs = isLive ? parsePlannerUtcTimestamp(plan.created_at) : Date.parse(plan.created_at);
  const expiresMs = isLive ? parsePlannerUtcTimestamp(plan.expires_at) : Date.parse(plan.expires_at);
  if (createdMs === null || expiresMs === null || !Number.isFinite(createdMs) || !Number.isFinite(expiresMs)) {
    return stopBeforePost("plan_timestamp_invalid");
  }
  if (isLive && expiresMs - createdMs !== DEFAULT_PLAN_TTL_MS) {
    return stopBeforePost("plan_ttl_invalid");
  }
  const isPlanWindowValid = (nowMs: number): boolean => {
    if (isLive) {
      return nowMs >= createdMs && nowMs < expiresMs;
    }
    return nowMs <= expiresMs;
  };
  if (!isPlanWindowValid(clock.nowMs())) {
    return stopBeforePost("plan_expired");
  }

  const isTransportStopped = (): boolean => transport.stopped === true;
  const redirectRejectionSet = new Set<string>(REDIRECT_REJECTION_REASONS);
  const doGetRaw = async (
    phase: string,
    urlStr: string,
    sendCredentials: boolean,
    accept: string = GITHUB_JSON_ACCEPT,
  ): Promise<
    | { ok: true; status: number; headers: Readonly<Record<string, string>>; body: Uint8Array; parsedUrl: URL; redirectError?: RedirectRejectionReason }
    | { ok: false; status: number | null; timedOut: boolean; reason: string; parsedUrl: URL; transportStopped: boolean }
  > => {
    const parsedUrl = new URL(urlStr);
    // B13.88 #4: Do not record or attempt calls once transport has entered terminal stopped state.
    if (isTransportStopped()) {
      return { ok: false, status: null, timedOut: false, reason: `${phase}_transport_stopped`, parsedUrl, transportStopped: true };
    }
    const isBlobDownload = phase.endsWith("_blob");
    const loggedPath = isBlobDownload ? REDACTED_STORAGE_PATH : parsedUrl.pathname;
    const startedAt = clock.nowMs();
    const monoStart = clock.monotonicMs();
    let res;
    try {
      res = await transport.request({
        method: "GET",
        url: urlStr,
        headers: sendCredentials ? makeGitHubApiHeaders(target.api_version, accept) : {},
        sendCredentials,
      });
    } catch (err) {
      const code = err instanceof Error ? err.message : "";
      const isPreFetchRejection =
        code === "transport_stopped" ||
        code === "unexpected_method" ||
        code === "unexpected_order" ||
        code === "invalid_url" ||
        code === "forbidden_host" ||
        code === "unexpected_path" ||
        code === "unexpected_header" ||
        code === "unexpected_request_shape" ||
        code === "deadline_exceeded";
      if (!isPreFetchRejection) {
        seq += 1;
        const elapsed = Math.max(0, clock.monotonicMs() - monoStart);
        calls.push({
          seq,
          phase,
          method: "GET",
          host: parsedUrl.hostname.toLowerCase(),
          path: loggedPath,
          status: null,
          timed_out: false,
          started_at: isoUtc(startedAt),
          elapsed_ms: elapsed,
          response_file: null,
          response_sha256: null,
        });
      }
      return {
        ok: false,
        status: null,
        timedOut: false,
        reason: `${phase}_transport_error`,
        parsedUrl,
        transportStopped: isTransportStopped() || isPreFetchRejection,
      };
    }
    seq += 1;
    const elapsed = Math.max(0, clock.monotonicMs() - monoStart);
    // Never record signed URL paths or query strings!
    calls.push({
      seq,
      phase,
      method: "GET",
      host: parsedUrl.hostname.toLowerCase(),
      path: loggedPath,
      status: res.timeout ? null : res.status,
      timed_out: res.timeout === true,
      started_at: isoUtc(startedAt),
      elapsed_ms: elapsed,
      response_file: null,
      response_sha256: null,
    });
    if (res.timeout) {
      return { ok: false, status: null, timedOut: true, reason: `${phase}_timeout`, parsedUrl, transportStopped: isTransportStopped() };
    }
    return {
      ok: true,
      status: res.status,
      headers: res.headers,
      body: res.body,
      parsedUrl,
      ...(res.redirectError !== undefined && redirectRejectionSet.has(res.redirectError)
        ? { redirectError: res.redirectError }
        : {}),
    };
  };

  // 3. Re-verify live bindings via GET before creating intent or sending POST.
  const userRes = await doGetRaw("preflight_user", `https://${GITHUB_API_HOST}/user`, true);
  if (!userRes.ok || userRes.status !== 200) return stopBeforePost("preflight_user_failed");
  let actorId: bigint;
  try {
    actorId = normalizeUserResponse(userRes.body).id;
  } catch {
    return stopBeforePost("preflight_user_invalid");
  }
  if (actorId !== plan.actor_id) return stopBeforePost("actor_changed_after_plan");

  const repoRes = await doGetRaw("preflight_repo", `https://${GITHUB_API_HOST}/repos/${plan.repository}`, true);
  if (!repoRes.ok || repoRes.status !== 200) return stopBeforePost("preflight_repo_failed");
  let repo;
  try {
    repo = normalizeRepoResponse(repoRes.body);
  } catch {
    return stopBeforePost("preflight_repo_invalid");
  }
  if (repo.id !== plan.repository_id || repo.full_name !== plan.repository || repo.id !== target.repository_id) {
    return stopBeforePost("repository_changed_after_plan");
  }

  const refRes = await doGetRaw("preflight_ref", `https://${GITHUB_API_HOST}/repos/${plan.repository}/git/ref/heads/${plan.ref}`, true);
  if (!refRes.ok || refRes.status !== 200) return stopBeforePost("preflight_ref_failed");
  let refSha: string;
  try {
    refSha = normalizeRefResponse(refRes.body).sha;
  } catch {
    return stopBeforePost("preflight_ref_invalid");
  }
  if (refSha !== plan.head_sha || refSha !== target.head_sha) {
    return stopBeforePost("main_changed_after_plan");
  }

  const wfRes = await doGetRaw(
    "preflight_workflow",
    `https://${GITHUB_API_HOST}/repos/${plan.repository}/actions/workflows/${plan.workflow_id.toString(10)}`,
    true,
  );
  if (!wfRes.ok || wfRes.status !== 200) return stopBeforePost("preflight_workflow_failed");
  let wf;
  try {
    wf = normalizeWorkflowResponse(wfRes.body);
  } catch {
    return stopBeforePost("preflight_workflow_invalid");
  }
  if (wf.id !== plan.workflow_id || wf.path !== plan.path || wf.state !== "active" || wf.id !== target.workflow_id || wf.path !== target.path) {
    return stopBeforePost("workflow_changed_after_plan");
  }

  const yamlRes = await doGetRaw(
    "preflight_workflow_yaml",
    `https://${GITHUB_API_HOST}/repos/${plan.repository}/contents/${plan.path}?ref=${plan.head_sha}`,
    true,
    GITHUB_RAW_ACCEPT,
  );
  if (!yamlRes.ok || yamlRes.status !== 200) return stopBeforePost("preflight_workflow_yaml_failed");
  if (sha256Hex(yamlRes.body) !== plan.workflow_sha256 || sha256Hex(yamlRes.body) !== target.workflow_sha256) {
    return stopBeforePost("workflow_yaml_changed_after_plan");
  }

  // Finding 3 + B13.88 #2: Re-verify full initial local state (directory cleanliness, plan.json,
  // subject.json, run.json) and expiry AFTER preflight and BEFORE irreversible intent/POST!
  if (isLive) {
    const cleanAfter = verifyPlannedDirectoryClean(planDirAbs);
    if (!cleanAfter.ok) {
      return stopBeforePost(cleanAfter.reason);
    }
  }
  const planReRead = readBoundedFileNoFollow(planFilePath, MAX_JSON_BYTES, "plan_file");
  if (!planReRead.ok) {
    return stopBeforePost(planReRead.reason);
  }
  if (sha256Hex(planReRead.bytes) !== approvedPlanSha256) {
    return stopBeforePost("plan_changed_during_preflight");
  }
  if (isLive) {
    const subjectReRead = readBoundedFileNoFollow(join(planDirAbs, "subject.json"), MAX_JSON_BYTES, "subject_file");
    if (!subjectReRead.ok) {
      return stopBeforePost(subjectReRead.reason);
    }
    if (sha256Hex(subjectReRead.bytes) !== initialSubjectSha) {
      return stopBeforePost("subject_changed_during_preflight");
    }
    const runReRead = readBoundedFileNoFollow(join(planDirAbs, "run.json"), MAX_JSON_BYTES, "run_file");
    if (!runReRead.ok) {
      return stopBeforePost(runReRead.reason);
    }
    if (sha256Hex(runReRead.bytes) !== initialRunStateSha) {
      return stopBeforePost("run_state_changed_during_preflight");
    }
  }
  if (!isPlanWindowValid(clock.nowMs())) {
    return stopBeforePost("plan_expired");
  }

  // 4. Exclusive intent.json creation (O_CREAT | O_EXCL + fsync). Only the winner may POST!
  const intent: CollectionIntent = {
    schema: COLLECTION_INTENT_SCHEMA,
    request_id: plan.request_id,
    plan_sha256: actualPlanSha,
    workflow_id: plan.workflow_id,
    repository_id: plan.repository_id,
    ref: plan.ref,
    head_sha: plan.head_sha,
    origin: plan.origin,
    mode: plan.mode,
    created_at: isoUtc(clock.nowMs()),
  };
  const intentBytes = encodeExactJsonBytes(intent);
  let createdIntent: boolean;
  try {
    createdIntent = createIntentExclusive(intentPath, intentBytes, isLive);
  } catch {
    return stopBeforePost("intent_fsync_failed");
  }
  if (!createdIntent) {
    return stopBeforePost("intent_already_exists");
  }
  const intentSha = sha256Hex(intentBytes);
  // Immediately before POST: re-check expiry. If expired after intent creation, preserve intent and emit 0 POST!
  if (!isPlanWindowValid(clock.nowMs())) {
    return {
      ok: false,
      outcome: "stop",
      reason: "plan_expired_before_post",
      requestId: plan.request_id,
      runId: null,
      postCount: 0,
      report: null,
      calls,
      recordComplete: false,
    };
  }
  projections.push({
    id: "plan_file",
    source: "plan.json",
    pointer: "",
    sha256: actualPlanSha,
    transform: "plan_file",
  });
  projections.push({
    id: "intent_file",
    source: "intent.json",
    pointer: "",
    sha256: intentSha,
    transform: "intent_file",
  });

  const writeNewOutputFile = (filePath: string, bytes: Uint8Array): void => {
    if (isLive) {
      writeFileExclusiveAtomic(filePath, bytes, true);
    } else {
      writeFileAtomic(filePath, bytes, false);
    }
  };

  const attemptDir = join(planDirAbs, "attempts", "1");
  const writeProjection = (
    relPath: string,
    id: string,
    bytes: Uint8Array,
    transform: ProjectionEntry["transform"] = "allowlist_projection",
    pointer = "",
  ): string => {
    writeNewOutputFile(join(attemptDir, relPath), bytes);
    const digest = sha256Hex(bytes);
    projections.push({
      id,
      source: `attempts/1/${relPath}`,
      pointer,
      sha256: digest,
      transform,
    });
    return digest;
  };

  const finalize = (
    runIdBig: bigint | null,
    checks: readonly ReplayCheck[],
    reason: string,
    runStateName: CollectionRunState["state"],
  ): ExecuteCiResult => {
    const runIdStr = runIdBig !== null ? runIdBig.toString(10) : null;
    const recordComplete = !interruptBeforeComplete;
    const report = makeReport(plan, actualPlanSha, runIdStr, checks, recordComplete);

    const runState: CollectionRunState = {
      schema: COLLECTION_RUN_SCHEMA,
      collection_schema: COLLECTION_SCHEMA,
      request_id: plan.request_id,
      run_id: runIdStr,
      state: runStateName,
      origin: plan.origin,
      mode: plan.mode,
      method: plan.mode === "simulation" ? "simulation" : "live_collection",
      updated_at: isoUtc(clock.nowMs()),
    };
    writeFileAtomic(join(planDirAbs, "run.json"), encodeExactJsonBytes(runState), isLive);

    const evidence: CollectionEvidence = {
      schema: COLLECTION_EVIDENCE_SCHEMA,
      origin: plan.origin,
      mode: plan.mode,
      request_id: plan.request_id,
      plan_sha256: actualPlanSha,
      run_id: runIdStr,
      projections,
      calls,
      ...(paginationStreams.length > 0 ? { pagination: paginationStreams } : {}),
    };
    writeNewOutputFile(join(planDirAbs, "evidence.json"), encodeExactJsonBytes(evidence));
    writeNewOutputFile(join(planDirAbs, "report.json"), new TextEncoder().encode(formatCollectionReportJson(report)));
    writeNewOutputFile(join(planDirAbs, "report.md"), new TextEncoder().encode(formatCollectionReportMd(report)));

    if (recordComplete) {
      publishCompleteJson(
        planDirAbs,
        {
          origin: plan.origin,
          mode: plan.mode,
          request_id: plan.request_id,
          result: report.result,
        },
        isLive,
      );
    }

    return {
      ok: report.result === "consistent",
      outcome: report.result,
      reason,
      requestId: plan.request_id,
      runId: runIdStr,
      postCount,
      report,
      calls,
      recordComplete,
    };
  };

  // 5. Exactly ONE POST dispatch (no redirect, no auto-retry).
  const checks: ReplayCheck[] = [
    {
      id: "plan_file",
      status: "consistent",
      reason: "ok",
      sources: [{ file: "plan.json", sha256: actualPlanSha }],
    },
    {
      id: "intent_file",
      status: "consistent",
      reason: "ok",
      sources: [{ file: "intent.json", sha256: intentSha }],
    },
  ];

  const dispatchPath = `/repos/${plan.repository}/actions/workflows/${plan.workflow_id.toString(10)}/dispatches`;
  const dispatchBodyObj = {
    ref: plan.ref,
    inputs: {
      request_id: plan.request_id,
      plan_sha256: actualPlanSha,
    },
  };
  const dispatchBodyBytes = encodeExactJsonBytes(dispatchBodyObj);
  const dispatchStartMs = clock.nowMs();
  const dispatchMonoStart = clock.monotonicMs();
  const isDeadlineExceeded = (): boolean => clock.monotonicMs() - dispatchMonoStart >= deadlineMs;

  postCount += 1;
  seq += 1;
  let dispatchRes;
  try {
    dispatchRes = await transport.request({
      method: "POST",
      url: `https://${GITHUB_API_HOST}${dispatchPath}`,
      headers: {
        ...makeGitHubApiHeaders(target.api_version),
        "content-type": "application/json",
      },
      body: dispatchBodyBytes,
      sendCredentials: true,
    });
  } catch {
    const dispatchElapsed = Math.max(0, clock.monotonicMs() - dispatchMonoStart);
    const dispatchProjBytes = encodeExactJsonBytes({
      status: null,
      workflow_run_id: null,
      request_id: plan.request_id,
      plan_sha256: actualPlanSha,
      timed_out: false,
    });
    const dSha = writeProjection("dispatch.json", "dispatch_response", dispatchProjBytes);
    calls.push({
      seq,
      phase: "dispatch",
      method: "POST",
      host: GITHUB_API_HOST,
      path: dispatchPath,
      status: null,
      timed_out: false,
      started_at: isoUtc(dispatchStartMs),
      elapsed_ms: dispatchElapsed,
      response_file: "attempts/1/dispatch.json",
      response_sha256: dSha,
    });
    checks.push({
      id: "dispatch_response",
      status: "incomplete",
      reason: "dispatch_transport_error",
      sources: [{ file: "attempts/1/dispatch.json", sha256: dSha }],
    });
    return finalize(null, checks, "dispatch_transport_error", "incomplete");
  }
  const dispatchElapsed = Math.max(0, clock.monotonicMs() - dispatchMonoStart);

  if (dispatchRes.timeout) {
    const dispatchProjBytes = encodeExactJsonBytes({
      status: null,
      workflow_run_id: null,
      request_id: plan.request_id,
      plan_sha256: actualPlanSha,
      timed_out: true,
    });
    const dSha = writeProjection("dispatch.json", "dispatch_response", dispatchProjBytes);
    calls.push({
      seq,
      phase: "dispatch",
      method: "POST",
      host: GITHUB_API_HOST,
      path: dispatchPath,
      status: null,
      timed_out: true,
      started_at: isoUtc(dispatchStartMs),
      elapsed_ms: dispatchElapsed,
      response_file: "attempts/1/dispatch.json",
      response_sha256: dSha,
    });
    checks.push({
      id: "dispatch_response",
      status: "incomplete",
      reason: "dispatch_timeout",
      sources: [{ file: "attempts/1/dispatch.json", sha256: dSha }],
    });
    return finalize(null, checks, "dispatch_timeout", "incomplete");
  }

  let normalizedDispatch;
  try {
    normalizedDispatch = normalizeDispatchResponse(dispatchRes.status, dispatchRes.body);
  } catch {
    normalizedDispatch = { status: dispatchRes.status, workflow_run_id: null };
  }
  const dispatchProjBytes = encodeExactJsonBytes({
    status: BigInt(normalizedDispatch.status),
    workflow_run_id: normalizedDispatch.workflow_run_id,
    request_id: plan.request_id,
    plan_sha256: actualPlanSha,
    timed_out: false,
  });
  const dispatchSha = writeProjection("dispatch.json", "dispatch_response", dispatchProjBytes);
  calls.push({
    seq,
    phase: "dispatch",
    method: "POST",
    host: GITHUB_API_HOST,
    path: dispatchPath,
    status: dispatchRes.status,
    timed_out: false,
    started_at: isoUtc(dispatchStartMs),
    elapsed_ms: dispatchElapsed,
    response_file: "attempts/1/dispatch.json",
    response_sha256: dispatchSha,
  });

  if (dispatchRes.status !== 200 || normalizedDispatch.workflow_run_id === null) {
    checks.push({
      id: "dispatch_response",
      status: "incomplete",
      reason: dispatchRes.status === 204 ? "dispatch_no_run_id_204" : "dispatch_no_direct_run_id",
      sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
    });
    return finalize(null, checks, "dispatch_no_direct_run_id", "incomplete");
  }

  const runId = normalizedDispatch.workflow_run_id;
  checks.push({
    id: "dispatch_response",
    status: "consistent",
    reason: "ok",
    sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
  });

  // 6. Poll GET /runs/{id} until completed or deadline/403/429
  const runUrl = `https://${GITHUB_API_HOST}/repos/${plan.repository}/actions/runs/${runId.toString(10)}`;
  let titleSeen = false;
  let completedRun: ReplayRun | null = null;
  let completedRunSha: string | null = null;
  let pollIndex = 0;

  while (true) {
    if (isDeadlineExceeded()) {
      checks.push({ id: "poll_run", status: "incomplete", reason: "poll_deadline_exceeded", sources: [] });
      return finalize(runId, checks, "poll_deadline_exceeded", "incomplete");
    }
    if (pollIndex > 0) {
      await clock.sleep(pollIntervalMs);
      if (isDeadlineExceeded()) {
        checks.push({ id: "poll_run", status: "incomplete", reason: "poll_deadline_exceeded", sources: [] });
        return finalize(runId, checks, "poll_deadline_exceeded", "incomplete");
      }
    }
    pollIndex += 1;
    const pollRes = await doGetRaw(`poll_run_${pollIndex}`, runUrl, true);
    if (isDeadlineExceeded()) {
      checks.push({ id: "poll_run", status: "incomplete", reason: "deadline_exceeded", sources: [] });
      return finalize(runId, checks, "deadline_exceeded", "incomplete");
    }
    if (!pollRes.ok) {
      checks.push({ id: "poll_run", status: "incomplete", reason: pollRes.reason, sources: [] });
      return finalize(runId, checks, pollRes.reason, "incomplete");
    }
    if (pollRes.status === 403 || pollRes.status === 429 || pollRes.status !== 200) {
      const reason = `poll_http_${pollRes.status}`;
      checks.push({ id: "poll_run", status: "incomplete", reason, sources: [] });
      return finalize(runId, checks, reason, "incomplete");
    }

    let run: ReplayRun;
    try {
      run = normalizeRunResponse(pollRes.body);
    } catch {
      checks.push({ id: "poll_run", status: "invalid", reason: "poll_run_invalid", sources: [] });
      return finalize(runId, checks, "poll_run_invalid", "incomplete");
    }

    const pollProjBytes = encodeExactJsonBytes(run);
    const pollFile = `poll-${pollIndex}.json`;
    const pollSha = writeProjection(pollFile, `poll_run_${pollIndex}`, pollProjBytes);
    const lastCall = calls[calls.length - 1]!;
    calls[calls.length - 1] = {
      ...lastCall,
      response_file: `attempts/1/${pollFile}`,
      response_sha256: pollSha,
    };

    const identityCheck = checkPollIdentity(run, plan, runId, actualPlanSha, titleSeen);
    if (identityCheck.status === "pending") continue;
    titleSeen = true;
    if (identityCheck.status !== "consistent") {
      checks.push({
        id: "poll_run",
        status: "mismatch",
        reason: identityCheck.reason,
        sources: [{ file: `attempts/1/${pollFile}`, sha256: pollSha }],
      });
      return finalize(runId, checks, identityCheck.reason, "completed");
    }

    if (run.status === "completed") {
      completedRun = run;
      completedRunSha = pollSha;
      const finalCheck = checkRunIdentity(run, plan, runId, actualPlanSha, true);
      checks.push({
        id: "poll_run",
        status: finalCheck.status,
        reason: finalCheck.reason,
        sources: [{ file: `attempts/1/${pollFile}`, sha256: pollSha }],
      });
      if (finalCheck.status !== "consistent") {
        return finalize(runId, checks, finalCheck.reason, "completed");
      }
      break;
    }
  }

  // 7. Collect all pages of jobs (stop immediately on 403/429 or deadline exceeded!)
  const jobsBasePath = `/repos/${plan.repository}/actions/runs/${runId.toString(10)}/attempts/1/jobs`;
  let nextJobsUrl: string | null = `https://${GITHUB_API_HOST}${jobsBasePath}`;
  const seenJobsUrls = new Set<string>();
  const allJobs: ReplayJob[] = [];
  let jobsTotal: bigint | null = null;
  let jobsComplete = true;
  let jobsPageNum = 0;
  let jobsErrorReason: string | null = null;
  let jobsTotalChanged = false;
  let jobsHardStop = false;
  const jobsSources: CheckSource[] = [];
  const jobsPagesMeta: PaginationPageRecord[] = [];

  while (nextJobsUrl !== null) {
    if (isDeadlineExceeded()) {
      jobsComplete = false;
      jobsErrorReason = "deadline_exceeded";
      jobsHardStop = true;
      break;
    }
    jobsPageNum += 1;
    if (jobsPageNum > maxPages) {
      jobsComplete = false;
      jobsErrorReason = "jobs_max_pages_exceeded";
      break;
    }
    seenJobsUrls.add(nextJobsUrl);
    const jRes = await doGetRaw(`jobs_page_${jobsPageNum}`, nextJobsUrl, true);
    if (isDeadlineExceeded()) {
      jobsPagesMeta.push({ seq: jobsPageNum, has_next: false, status: jRes.ok ? jRes.status : null, projection_id: null });
      jobsComplete = false;
      jobsErrorReason = "deadline_exceeded";
      jobsHardStop = true;
      break;
    }
    if (!jRes.ok) {
      jobsPagesMeta.push({ seq: jobsPageNum, has_next: false, status: null, projection_id: null });
      jobsComplete = false;
      jobsErrorReason = jRes.reason;
      jobsHardStop = true;
      break;
    }
    if (jRes.status === 403 || jRes.status === 429) {
      jobsPagesMeta.push({ seq: jobsPageNum, has_next: false, status: jRes.status, projection_id: null });
      jobsComplete = false;
      jobsErrorReason = `jobs_http_${jRes.status}`;
      jobsHardStop = true;
      break;
    }
    if (jRes.status !== 200) {
      jobsPagesMeta.push({ seq: jobsPageNum, has_next: false, status: jRes.status, projection_id: null });
      jobsComplete = false;
      jobsErrorReason = `jobs_http_${jRes.status}`;
      break;
    }
    let jPage;
    try {
      jPage = normalizeJobsPageResponse(jRes.body);
    } catch {
      jobsPagesMeta.push({ seq: jobsPageNum, has_next: false, status: jRes.status, projection_id: null });
      jobsComplete = false;
      jobsErrorReason = "jobs_page_invalid";
      break;
    }
    const jFile = `jobs-page-${jobsPageNum}.json`;
    const jProjId = `jobs_page_${jobsPageNum}`;
    const jSha = writeProjection(jFile, jProjId, encodeExactJsonBytes(jPage));
    const lastCall = calls[calls.length - 1]!;
    calls[calls.length - 1] = { ...lastCall, response_file: `attempts/1/${jFile}`, response_sha256: jSha };
    jobsSources.push({ file: `attempts/1/${jFile}`, sha256: jSha });

    if (jobsTotal === null) {
      jobsTotal = jPage.total_count;
    } else if (jPage.total_count !== jobsTotal) {
      jobsComplete = false;
      jobsTotalChanged = true;
    }
    allJobs.push(...jPage.jobs);

    const linkHeader = getHeaderInsensitive(jRes.headers, "link");
    const linkRes = parseNextLinkUrl(linkHeader, jobsBasePath, seenJobsUrls, jobsPageNum + 1);
    if (!linkRes.ok) {
      jobsPagesMeta.push({ seq: jobsPageNum, has_next: true, status: jRes.status, projection_id: jProjId });
      jobsComplete = false;
      if (linkRes.reason === "pagination_link_unverified") jobsHardStop = true;
      jobsErrorReason = linkRes.reason;
      break;
    }
    jobsPagesMeta.push({ seq: jobsPageNum, has_next: linkRes.nextUrl !== null, status: jRes.status, projection_id: jProjId });
    nextJobsUrl = linkRes.nextUrl;
  }

  paginationStreams.push({
    stream: "jobs",
    pages: jobsPagesMeta,
    complete: jobsComplete && jobsErrorReason === null && nextJobsUrl === null,
  });

  if (isLinkSecurityError(jobsErrorReason)) {
    checks.push({ id: "capture_jobs", status: "invalid", reason: jobsErrorReason!, sources: jobsSources });
    return finalize(runId, checks, jobsErrorReason!, "incomplete");
  }
  if (jobsHardStop) {
    checks.push({ id: "capture_jobs", status: "incomplete", reason: jobsErrorReason!, sources: jobsSources });
    return finalize(runId, checks, jobsErrorReason!, "incomplete");
  }
  {
    const jobCandidates: ReplayCheck[] = [];
    if (jobsTotalChanged) {
      jobCandidates.push({ id: "capture_jobs", status: "incomplete", reason: "pagination_total_count_changed", sources: jobsSources });
    }
    jobCandidates.push(checkJobsRecords("capture_jobs", allJobs, jobsTotal ?? 0n, jobsComplete && jobsErrorReason === null, runId, jobsSources));
    checks.push(pickWorstCheck(jobCandidates));
  }

  // 8. Collect all pages of artifacts (stop immediately on 403/429 or deadline exceeded!)
  const artsBasePath = `/repos/${plan.repository}/actions/runs/${runId.toString(10)}/artifacts`;
  let nextArtsUrl: string | null = `https://${GITHUB_API_HOST}${artsBasePath}`;
  const seenArtsUrls = new Set<string>();
  const allArtifacts: RestArtifact[] = [];
  let artsTotal: bigint | null = null;
  let artsComplete = true;
  let artsPageNum = 0;
  let artsErrorReason: string | null = null;
  let artsTotalChanged = false;
  let artsHardStop = false;
  const artsSources: CheckSource[] = [];
  const artsPagesMeta: PaginationPageRecord[] = [];

  while (nextArtsUrl !== null) {
    if (isDeadlineExceeded()) {
      artsComplete = false;
      artsErrorReason = "deadline_exceeded";
      artsHardStop = true;
      break;
    }
    artsPageNum += 1;
    if (artsPageNum > maxPages) {
      artsComplete = false;
      artsErrorReason = "artifacts_max_pages_exceeded";
      break;
    }
    seenArtsUrls.add(nextArtsUrl);
    const aRes = await doGetRaw(`artifacts_page_${artsPageNum}`, nextArtsUrl, true);
    if (isDeadlineExceeded()) {
      artsPagesMeta.push({ seq: artsPageNum, has_next: false, status: aRes.ok ? aRes.status : null, projection_id: null });
      artsComplete = false;
      artsErrorReason = "deadline_exceeded";
      artsHardStop = true;
      break;
    }
    if (!aRes.ok) {
      artsPagesMeta.push({ seq: artsPageNum, has_next: false, status: null, projection_id: null });
      artsComplete = false;
      artsErrorReason = aRes.reason;
      artsHardStop = true;
      break;
    }
    if (aRes.status === 403 || aRes.status === 429) {
      artsPagesMeta.push({ seq: artsPageNum, has_next: false, status: aRes.status, projection_id: null });
      artsComplete = false;
      artsErrorReason = `artifacts_http_${aRes.status}`;
      artsHardStop = true;
      break;
    }
    if (aRes.status !== 200) {
      artsPagesMeta.push({ seq: artsPageNum, has_next: false, status: aRes.status, projection_id: null });
      artsComplete = false;
      artsErrorReason = `artifacts_http_${aRes.status}`;
      break;
    }
    let aPage;
    try {
      aPage = normalizeArtifactsPageResponse(aRes.body);
    } catch {
      artsPagesMeta.push({ seq: artsPageNum, has_next: false, status: aRes.status, projection_id: null });
      artsComplete = false;
      artsErrorReason = "artifacts_page_invalid";
      break;
    }
    const aFile = `artifacts-page-${artsPageNum}.json`;
    const aProjId = `artifacts_page_${artsPageNum}`;
    const aSha = writeProjection(aFile, aProjId, encodeExactJsonBytes(aPage));
    const lastCall = calls[calls.length - 1]!;
    calls[calls.length - 1] = { ...lastCall, response_file: `attempts/1/${aFile}`, response_sha256: aSha };
    artsSources.push({ file: `attempts/1/${aFile}`, sha256: aSha });

    if (artsTotal === null) {
      artsTotal = aPage.total_count;
    } else if (aPage.total_count !== artsTotal) {
      artsComplete = false;
      artsTotalChanged = true;
    }
    allArtifacts.push(...aPage.artifacts);

    const linkHeader = getHeaderInsensitive(aRes.headers, "link");
    const linkRes = parseNextLinkUrl(linkHeader, artsBasePath, seenArtsUrls, artsPageNum + 1);
    if (!linkRes.ok) {
      artsPagesMeta.push({ seq: artsPageNum, has_next: true, status: aRes.status, projection_id: aProjId });
      artsComplete = false;
      if (linkRes.reason === "pagination_link_unverified") artsHardStop = true;
      artsErrorReason = linkRes.reason;
      break;
    }
    artsPagesMeta.push({ seq: artsPageNum, has_next: linkRes.nextUrl !== null, status: aRes.status, projection_id: aProjId });
    nextArtsUrl = linkRes.nextUrl;
  }

  paginationStreams.push({
    stream: "artifacts",
    pages: artsPagesMeta,
    complete: artsComplete && artsErrorReason === null && nextArtsUrl === null,
  });

  if (isLinkSecurityError(artsErrorReason)) {
    checks.push({ id: "capture_artifacts", status: "invalid", reason: artsErrorReason!, sources: artsSources });
    return finalize(runId, checks, artsErrorReason!, "incomplete");
  }
  if (artsHardStop) {
    checks.push({ id: "capture_artifacts", status: "incomplete", reason: artsErrorReason!, sources: artsSources });
    return finalize(runId, checks, artsErrorReason!, "incomplete");
  }

  // Finding 3: Merge binding check, artifact record check, and total_count drift using
  // invalid > mismatch > incomplete > consistent priority!
  const bindingRes = checkRestArtifactsBinding(allArtifacts, plan.repository_id, plan.head_sha);
  const artCheckRes = checkArtifactsRecords(
    "capture_artifacts",
    allArtifacts.map(toReplayArtifact),
    artsTotal ?? 0n,
    artsComplete && artsErrorReason === null,
    runId,
    artsSources,
  );
  const artCandidates: ReplayCheck[] = [];
  if (artsTotalChanged) {
    artCandidates.push({ id: "capture_artifacts", status: "incomplete", reason: "pagination_total_count_changed", sources: artsSources });
  }
  artCandidates.push(artCheckRes.check);
  if (!bindingRes.ok) {
    artCandidates.push({ id: "capture_artifacts", status: "mismatch", reason: bindingRes.reason, sources: artsSources });
  }
  checks.push(pickWorstCheck(artCandidates));

  // Map full RestArtifact by role for downloading
  const restByRole: Partial<Record<ArtifactRole, RestArtifact>> = {};
  if (artCheckRes.matched !== null) {
    for (const art of allArtifacts) {
      if (art.id === artCheckRes.matched.byRole.build?.id) restByRole.build = art;
      if (art.id === artCheckRes.matched.byRole.raw?.id) restByRole.raw = art;
    }
  }

  // 9. Download available non-expired artifacts (one 302 allowed to approved storage host without credentials)
  const rolesOrdered: readonly ArtifactRole[] = ["build", "raw"];
  const downloadedZips = new Map<ArtifactRole, { bytes: Uint8Array; relPath: string; sha256: string }>();
  let digestProblem: ReplayCheck | null = null;
  let hardStopReason: string | null = null;
  const recordDigestProblem = (check: ReplayCheck): void => {
    if (digestProblem === null || statusPriority(check.status as ReplayStatus) > statusPriority(digestProblem.status as ReplayStatus)) {
      digestProblem = check;
    }
  };

  for (const role of rolesOrdered) {
    if (isDeadlineExceeded()) {
      hardStopReason = "deadline_exceeded";
      recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: "deadline_exceeded", sources: artsSources });
      break;
    }
    const art = restByRole[role];
    if (art === undefined) {
      recordDigestProblem({
        id: "archive_digests",
        status: "incomplete",
        reason: "artifact_record_missing",
        sources: artsSources,
      });
      continue;
    }
    if (art.expired) {
      recordDigestProblem({
        id: "archive_digests",
        status: "incomplete",
        reason: "artifact_expired",
        sources: artsSources,
      });
      continue;
    }
    if (art.digest === null) {
      recordDigestProblem({
        id: "archive_digests",
        status: "incomplete",
        reason: "artifact_digest_missing",
        sources: artsSources,
      });
      continue;
    }
    if (art.repository_id !== plan.repository_id || art.head_sha !== plan.head_sha || art.run_id !== runId) {
      recordDigestProblem({
        id: "archive_digests",
        status: "mismatch",
        reason: "artifact_binding_mismatch_no_download",
        sources: artsSources,
      });
      continue;
    }

    const recordRedirectRejection = (
      phase: string,
      httpStatus: number,
      reason: RedirectRejectionReason,
    ): CheckSource => {
      const relReject = `archives/${art.id.toString(10)}-rejected.json`;
      const payload: DownloadRejectionProjection = {
        schema: DOWNLOAD_REJECTION_SCHEMA,
        role,
        artifact_id: art.id.toString(10),
        phase,
        http_status: httpStatus,
        reason,
      };
      const rSha = writeProjection(relReject, `download_rejection_${role}`, encodeExactJsonBytes(payload));
      const lastCall = calls[calls.length - 1];
      if (lastCall !== undefined && lastCall.phase === phase) {
        calls[calls.length - 1] = {
          ...lastCall,
          response_file: `attempts/1/${relReject}`,
          response_sha256: rSha,
        };
      }
      return { file: `attempts/1/${relReject}`, sha256: rSha };
    };

    const dlUrl = `https://${GITHUB_API_HOST}/repos/${plan.repository}/actions/artifacts/${art.id.toString(10)}/zip`;
    const firstRes = await doGetRaw(`download_${role}_init`, dlUrl, true);
    if (isDeadlineExceeded()) {
      hardStopReason = "deadline_exceeded";
      recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: "deadline_exceeded", sources: artsSources });
      break;
    }
    if (!firstRes.ok) {
      recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: firstRes.reason, sources: artsSources });
      if (firstRes.transportStopped) {
        hardStopReason = firstRes.reason;
        break;
      }
      continue;
    }
    if (firstRes.status === 403 || firstRes.status === 429) {
      hardStopReason = `download_http_${firstRes.status}`;
      recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: hardStopReason, sources: artsSources });
      break;
    }
    let zipBody: Uint8Array;
    if (firstRes.status === 302) {
      if (firstRes.redirectError !== undefined) {
        const rejectSrc = recordRedirectRejection(
          `download_${role}_init`,
          firstRes.status,
          firstRes.redirectError,
        );
        recordDigestProblem({
          id: "archive_digests",
          status: "invalid",
          reason: firstRes.redirectError,
          sources: [...artsSources, rejectSrc],
        });
        continue;
      }
      const location = getHeaderInsensitive(firstRes.headers, "location");
      const validated = validateRedirectUrl(location, target.allowed_storage_hosts, plan.mode);
      if (!validated.ok) {
        const rejectSrc = recordRedirectRejection(
          `download_${role}_init`,
          firstRes.status,
          validated.reason as RedirectRejectionReason,
        );
        recordDigestProblem({
          id: "archive_digests",
          status: "invalid",
          reason: validated.reason,
          sources: [...artsSources, rejectSrc],
        });
        continue;
      }
      // Follow redirect WITHOUT Authorization, Cookie, or GitHub headers!
      const secondRes = await doGetRaw(`download_${role}_blob`, validated.url.toString(), false);
      if (isDeadlineExceeded()) {
        hardStopReason = "deadline_exceeded";
        recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: "deadline_exceeded", sources: artsSources });
        break;
      }
      if (!secondRes.ok) {
        recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: secondRes.reason, sources: artsSources });
        if (secondRes.transportStopped) {
          hardStopReason = secondRes.reason;
          break;
        }
        continue;
      }
      // Finding 2: Unified hard stop on 403/429 for redirect blob GET (0 subsequent calls!).
      if (secondRes.status === 403 || secondRes.status === 429) {
        hardStopReason = `download_http_${secondRes.status}`;
        recordDigestProblem({ id: "archive_digests", status: "incomplete", reason: hardStopReason, sources: artsSources });
        break;
      }
      if (secondRes.status === 301 || secondRes.status === 302 || secondRes.status === 303 || secondRes.status === 307 || secondRes.status === 308) {
        const rejectSrc = recordRedirectRejection(
          `download_${role}_blob`,
          secondRes.status,
          "second_redirect_forbidden",
        );
        recordDigestProblem({
          id: "archive_digests",
          status: "invalid",
          reason: "second_redirect_forbidden",
          sources: [...artsSources, rejectSrc],
        });
        continue;
      }
      if (secondRes.status !== 200) {
        recordDigestProblem({
          id: "archive_digests",
          status: "incomplete",
          reason: `download_http_${secondRes.status}`,
          sources: artsSources,
        });
        continue;
      }
      zipBody = secondRes.body;
    } else if (firstRes.status === 200 && !isLive) {
      zipBody = firstRes.body;
    } else {
      recordDigestProblem({
        id: "archive_digests",
        status: "incomplete",
        reason: isLive && firstRes.status === 200 ? "download_redirect_required_live" : `download_http_${firstRes.status}`,
        sources: artsSources,
      });
      continue;
    }

    if (zipBody.byteLength > MAX_ZIP_BYTES) {
      recordDigestProblem({
        id: "archive_digests",
        status: "invalid",
        reason: "archive_size_exceeded",
        sources: artsSources,
      });
      continue;
    }

    const relZip = `archives/${art.id.toString(10)}.zip`;
    const actualZipSha = writeProjection(relZip, `archive_${role}`, zipBody, "raw_zip_stream");
    downloadedZips.set(role, { bytes: zipBody, relPath: `attempts/1/${relZip}`, sha256: actualZipSha });
    const lastCall = calls[calls.length - 1]!;
    calls[calls.length - 1] = {
      ...lastCall,
      response_file: `attempts/1/${relZip}`,
      response_sha256: actualZipSha,
    };

    if (`sha256:${actualZipSha}` !== art.digest) {
      recordDigestProblem({
        id: "archive_digests",
        status: "mismatch",
        reason: "archive_digest_mismatch",
        sources: [
          ...artsSources,
          { file: `attempts/1/${relZip}`, sha256: actualZipSha },
        ],
      });
    }
  }

  if (digestProblem !== null) {
    checks.push(digestProblem);
    checks.push(skipped("archive_contents", "archive_digests_not_consistent"));
    if (hardStopReason !== null) {
      return finalize(runId, checks, hardStopReason, "incomplete");
    }
  } else {
    checks.push({
      id: "archive_digests",
      status: "consistent",
      reason: "ok",
      sources: [
        ...artsSources,
        { file: downloadedZips.get("build")!.relPath, sha256: downloadedZips.get("build")!.sha256 },
        { file: downloadedZips.get("raw")!.relPath, sha256: downloadedZips.get("raw")!.sha256 },
      ],
    });

    // Only inspect ZIP contents when BOTH digests match AND capture_artifacts is consistent.
    const artCheck = checks.find((c) => c.id === "capture_artifacts");
    if (artCheck === undefined || artCheck.status !== "consistent") {
      checks.push(skipped("archive_contents", "artifacts_not_consistent"));
    } else {
      const expectedByRole = new Map<ArtifactRole, ExpectedArtifact>();
      for (const exp of plan.expected) expectedByRole.set(exp.role, exp);
      const contentSources: CheckSource[] = [];
      let contentProblem: ReplayCheck | null = null;
      const recordContentProblem = (check: ReplayCheck): void => {
        if (contentProblem === null || statusPriority(check.status as ReplayStatus) > statusPriority(contentProblem.status as ReplayStatus)) {
          contentProblem = check;
        }
      };
      const limits = { maxEntries: 1, maxEntryBytes: MAX_ENTRY_BYTES, maxTotalBytes: MAX_ENTRY_BYTES };

      for (const role of rolesOrdered) {
        const zipInfo = downloadedZips.get(role)!;
        const expected = expectedByRole.get(role)!;
        let extracted;
        try {
          extracted = extractZipBuffer(zipInfo.bytes, limits);
        } catch (err) {
          const code = err instanceof ZipExtractError ? err.code : "zip_extract_failed";
          recordContentProblem({
            id: "archive_contents",
            status: "invalid",
            reason: code,
            sources: [{ file: zipInfo.relPath, sha256: zipInfo.sha256 }],
          });
          continue;
        }
        if (extracted.entries.length !== 1) {
          recordContentProblem({
            id: "archive_contents",
            status: "invalid",
            reason: "archive_entry_count_invalid",
            sources: [{ file: zipInfo.relPath, sha256: zipInfo.sha256 }],
          });
          continue;
        }
        const entry = extracted.entries[0]!;
        const entrySha = sha256Hex(entry.bytes);
        if (entry.path !== expected.path) {
          recordContentProblem({
            id: "archive_contents",
            status: "mismatch",
            reason: "archive_entry_path_mismatch",
            sources: [{ file: zipInfo.relPath, entry: entry.path, sha256: entrySha }],
          });
          continue;
        }
        if (BigInt(entry.bytes.byteLength) !== expected.size) {
          recordContentProblem({
            id: "archive_contents",
            status: "mismatch",
            reason: "archive_entry_size_mismatch",
            sources: [{ file: zipInfo.relPath, entry: entry.path, sha256: entrySha }],
          });
          continue;
        }
        if (entrySha !== expected.sha256) {
          recordContentProblem({
            id: "archive_contents",
            status: "mismatch",
            reason: "archive_entry_digest_mismatch",
            sources: [{ file: zipInfo.relPath, entry: entry.path, sha256: entrySha }],
          });
          continue;
        }
        contentSources.push({ file: zipInfo.relPath, entry: entry.path, sha256: entrySha });
      }
      checks.push(
        contentProblem ?? {
          id: "archive_contents",
          status: "consistent",
          reason: "ok",
          sources: contentSources,
        },
      );
    }
  }

  // 10. Final GET /runs/{id} after downloads (with deadline check before & after)
  if (isDeadlineExceeded()) {
    checks.push({ id: "final_run", status: "incomplete", reason: "deadline_exceeded", sources: [] });
    return finalize(runId, checks, "deadline_exceeded", "incomplete");
  }
  const finalRes = await doGetRaw("final_run", runUrl, true);
  if (isDeadlineExceeded()) {
    checks.push({ id: "final_run", status: "incomplete", reason: "deadline_exceeded", sources: [] });
    return finalize(runId, checks, "deadline_exceeded", "incomplete");
  }
  if (!finalRes.ok || finalRes.status !== 200) {
    checks.push({
      id: "final_run",
      status: "incomplete",
      reason: !finalRes.ok ? finalRes.reason : `final_run_http_${finalRes.status}`,
      sources: [],
    });
  } else {
    try {
      const finalRun = normalizeRunResponse(finalRes.body);
      const finalSha = writeProjection("final-run.json", "final_run", encodeExactJsonBytes(finalRun));
      const lastCall = calls[calls.length - 1]!;
      calls[calls.length - 1] = { ...lastCall, response_file: "attempts/1/final-run.json", response_sha256: finalSha };
      if (completedRun !== null && completedRunSha !== null && runsEqual(completedRun, finalRun)) {
        checks.push({
          id: "final_run",
          status: "consistent",
          reason: "ok",
          sources: [{ file: "attempts/1/final-run.json", sha256: finalSha }],
        });
      } else {
        checks.push({
          id: "final_run",
          status: "mismatch",
          reason: "final_run_changed",
          sources: [{ file: "attempts/1/final-run.json", sha256: finalSha }],
        });
      }
    } catch {
      checks.push({
        id: "final_run",
        status: "invalid",
        reason: "final_run_invalid",
        sources: [],
      });
    }
  }

  const finalResult = aggregateStatus(checks);
  return finalize(
    runId,
    checks,
    finalResult === "consistent" ? "ok" : finalResult,
    finalResult === "incomplete" ? "incomplete" : "completed",
  );
}
