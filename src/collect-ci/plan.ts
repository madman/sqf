import { join } from "node:path";
import { sha256Hex } from "../replay-ci/checks.js";
import {
  CollectDecodeError,
  encodeExactJsonBytes,
  isLowerUuidV4,
  normalizeRefResponse,
  normalizeRepoResponse,
  normalizeUserResponse,
  normalizeWorkflowResponse,
} from "./sanitize.js";
import { prepareRunStorageDir, writeFileAtomic } from "./storage.js";
import {
  COLLECTION_RUN_SCHEMA,
  COLLECTION_SCHEMA,
  COLLECTION_SUBJECT_SCHEMA,
  DEFAULT_PLAN_TTL_MS,
  GITHUB_API_HOST,
  PLAN_LIVE_PROFILE,
  PLAN_V2_SCHEMA,
  type CollectionRunState,
  type CollectionSubject,
  type PlanCiOptions,
  type PlanCiResult,
  type PlanV2,
  type SanitizedCallRecord,
  type SourceOrigin,
} from "./types.js";

function makeApiHeaders(apiVersion: string): Readonly<Record<string, string>> {
  return {
    accept: "application/vnd.github+json",
    "x-github-api-version": apiVersion,
  };
}

function isoUtc(ms: number): string {
  return new Date(ms).toISOString();
}

export async function planCiCollection(opts: PlanCiOptions): Promise<PlanCiResult> {
  const { target, transport, clock, uuid, worktreeRoot, expected } = opts;
  const ttlMs = opts.ttlMs ?? DEFAULT_PLAN_TTL_MS;
  const calls: SanitizedCallRecord[] = [];
  const origin: SourceOrigin = transport.kind === "fixture" ? "fixture" : "github_rest";
  const mode = transport.kind === "fixture" ? "simulation" : "live";
  let seq = 0;

  const stop = (reason: string): PlanCiResult => ({
    ok: false,
    status: "stop",
    reason,
    requestId: null,
    planSha256: null,
    planDir: null,
    planBytes: null,
    plan: null,
    postCount: 0,
    calls,
  });

  const requestId = uuid();
  if (!isLowerUuidV4(requestId)) {
    return stop("invalid_request_uuid");
  }

  const doGet = async (phase: string, path: string): Promise<{ ok: true; body: Uint8Array } | { ok: false; reason: string }> => {
    seq += 1;
    const startedAt = clock.nowMs();
    const monoStart = clock.monotonicMs();
    const url = `https://${GITHUB_API_HOST}${path}`;
    const res = await transport.request({
      method: "GET",
      url,
      headers: makeApiHeaders(target.api_version),
      sendCredentials: true,
    });
    const elapsed = Math.max(0, clock.monotonicMs() - monoStart);
    calls.push({
      seq,
      phase,
      method: "GET",
      host: GITHUB_API_HOST,
      path,
      status: res.timeout ? null : res.status,
      timed_out: res.timeout === true,
      started_at: isoUtc(startedAt),
      elapsed_ms: elapsed,
      response_file: null,
      response_sha256: null,
    });
    if (res.timeout) return { ok: false, reason: `${phase}_timeout` };
    if (res.status !== 200) return { ok: false, reason: `${phase}_status_${res.status}` };
    return { ok: true, body: res.body };
  };

  // 1. GET /user
  const userRes = await doGet("plan_user", "/user");
  if (!userRes.ok) return stop(userRes.reason);
  let actorId: bigint;
  try {
    actorId = normalizeUserResponse(userRes.body).id;
  } catch (err) {
    return stop(err instanceof CollectDecodeError ? "plan_user_invalid" : "plan_user_error");
  }

  // 2. GET /repos/{owner}/{repo}
  const repoPath = `/repos/${target.repository}`;
  const repoRes = await doGet("plan_repo", repoPath);
  if (!repoRes.ok) return stop(repoRes.reason);
  let repo;
  try {
    repo = normalizeRepoResponse(repoRes.body);
  } catch {
    return stop("plan_repo_invalid");
  }
  if (repo.id !== target.repository_id || repo.full_name !== target.repository) {
    return stop("repository_binding_mismatch");
  }

  // 3. GET /repos/{owner}/{repo}/git/ref/heads/{ref}
  const refPath = `/repos/${target.repository}/git/ref/heads/${target.ref}`;
  const refRes = await doGet("plan_ref", refPath);
  if (!refRes.ok) return stop(refRes.reason);
  let refSha: string;
  try {
    refSha = normalizeRefResponse(refRes.body).sha;
  } catch {
    return stop("plan_ref_invalid");
  }
  if (refSha !== target.head_sha) {
    return stop("main_head_mismatch");
  }

  // 4. GET /repos/{owner}/{repo}/actions/workflows/{workflow_id}
  const wfPath = `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}`;
  const wfRes = await doGet("plan_workflow", wfPath);
  if (!wfRes.ok) return stop(wfRes.reason);
  let wf;
  try {
    wf = normalizeWorkflowResponse(wfRes.body);
  } catch {
    return stop("plan_workflow_invalid");
  }
  if (wf.id !== target.workflow_id || wf.path !== target.path || wf.state !== "active") {
    return stop("workflow_binding_mismatch");
  }

  // 5. GET workflow YAML bytes at fixed SHA
  const yamlPath = `/repos/${target.repository}/contents/${target.path}?ref=${target.head_sha}`;
  const yamlRes = await doGet("plan_workflow_yaml", yamlPath);
  if (!yamlRes.ok) return stop(yamlRes.reason);
  if (sha256Hex(yamlRes.body) !== target.workflow_sha256) {
    return stop("workflow_yaml_sha256_mismatch");
  }

  // Prepare safe local storage (.sqf/runs/<request_id>/)
  const storage = prepareRunStorageDir(worktreeRoot, requestId);
  if (!storage.ok) {
    return stop(storage.reason);
  }
  if (!storage.runDir) {
    return stop("storage_unavailable");
  }
  const runDir = storage.runDir;

  const createdMs = clock.nowMs();
  const plan: PlanV2 = {
    schema: PLAN_V2_SCHEMA,
    profile: PLAN_LIVE_PROFILE,
    origin,
    mode,
    api_version: target.api_version,
    repository: target.repository,
    repository_id: target.repository_id,
    workflow_id: target.workflow_id,
    path: target.path,
    ref: target.ref,
    head_sha: target.head_sha,
    workflow_sha256: target.workflow_sha256,
    actor_id: actorId,
    request_id: requestId,
    created_at: isoUtc(createdMs),
    expires_at: isoUtc(createdMs + ttlMs),
    expected,
  };

  // Never include a digest field inside the hashed plan bytes.
  const planBytes = encodeExactJsonBytes(plan);
  const planSha256 = sha256Hex(planBytes);

  const subject: CollectionSubject = {
    schema: COLLECTION_SUBJECT_SCHEMA,
    repository: target.repository,
    repository_id: target.repository_id,
    workflow_id: target.workflow_id,
    path: target.path,
    ref: target.ref,
    head_sha: target.head_sha,
    workflow_sha256: target.workflow_sha256,
    api_version: target.api_version,
  };

  const runState: CollectionRunState = {
    schema: COLLECTION_RUN_SCHEMA,
    collection_schema: COLLECTION_SCHEMA,
    request_id: requestId,
    run_id: null,
    state: "planned",
    origin,
    mode,
    method: mode === "simulation" ? "simulation" : "live_collection",
    updated_at: isoUtc(createdMs),
  };

  writeFileAtomic(join(runDir, "plan.json"), planBytes);
  writeFileAtomic(join(runDir, "subject.json"), encodeExactJsonBytes(subject));
  writeFileAtomic(join(runDir, "run.json"), encodeExactJsonBytes(runState));

  return {
    ok: true,
    status: "planned",
    reason: "ok",
    requestId,
    planSha256,
    planDir: runDir,
    planBytes,
    plan,
    postCount: 0,
    calls,
  };
}
