import { createHash } from "node:crypto";
import type {
  ArtifactRole,
  CheckSource,
  ReplayArtifact,
  ReplayCheck,
  ReplayJob,
  ReplayRun,
  ReplayStatus,
} from "./types.js";

export interface RunExpectation {
  readonly repository: string;
  readonly repository_id: bigint;
  readonly workflow_id: bigint;
  readonly path: string;
  readonly ref: string;
  readonly head_sha: string;
  readonly actor_id: bigint;
  readonly request_id: string;
}

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

export function statusPriority(s: ReplayStatus): number {
  switch (s) {
    case "invalid":
      return 3;
    case "mismatch":
      return 2;
    case "incomplete":
      return 1;
    case "consistent":
      return 0;
  }
}

export function aggregateStatus(checks: readonly ReplayCheck[]): ReplayStatus {
  let worst: ReplayStatus = "consistent";
  for (const c of checks) {
    if (c.status === "skipped") continue;
    if (statusPriority(c.status) > statusPriority(worst)) {
      worst = c.status;
    }
  }
  return worst;
}

export function runsEqual(a: ReplayRun, b: ReplayRun): boolean {
  return (
    a.repository === b.repository &&
    a.repository_id === b.repository_id &&
    a.workflow_id === b.workflow_id &&
    a.path === b.path &&
    a.head_sha === b.head_sha &&
    a.actor_id === b.actor_id &&
    a.id === b.id &&
    a.head_branch === b.head_branch &&
    a.event === b.event &&
    a.display_title === b.display_title &&
    a.run_attempt === b.run_attempt &&
    a.status === b.status &&
    a.conclusion === b.conclusion
  );
}

export function expectedDisplayTitle(requestId: string, planSha: string): string {
  return `sqf-probe ${requestId} ${planSha}`;
}

export function checkRunIdentity(
  run: ReplayRun,
  plan: RunExpectation,
  expectedRunId: bigint,
  planSha: string,
  requireCompletedSuccess: boolean,
): { status: "consistent" | "mismatch"; reason: string; pointer?: string } {
  const expectedTitle = expectedDisplayTitle(plan.request_id, planSha);
  if (run.id !== expectedRunId) {
    return { status: "mismatch", reason: "run_id_mismatch", pointer: "/run/id" };
  }
  if (run.repository !== plan.repository) {
    return { status: "mismatch", reason: "repository_mismatch", pointer: "/run/repository" };
  }
  if (run.repository_id !== plan.repository_id) {
    return { status: "mismatch", reason: "repository_id_mismatch", pointer: "/run/repository_id" };
  }
  if (run.workflow_id !== plan.workflow_id) {
    return { status: "mismatch", reason: "workflow_id_mismatch", pointer: "/run/workflow_id" };
  }
  if (run.path !== plan.path) {
    return { status: "mismatch", reason: "workflow_path_mismatch", pointer: "/run/path" };
  }
  if (run.head_branch !== plan.ref) {
    return { status: "mismatch", reason: "head_branch_mismatch", pointer: "/run/head_branch" };
  }
  if (run.head_sha !== plan.head_sha) {
    return { status: "mismatch", reason: "head_sha_mismatch", pointer: "/run/head_sha" };
  }
  if (run.actor_id !== plan.actor_id) {
    return { status: "mismatch", reason: "actor_id_mismatch", pointer: "/run/actor_id" };
  }
  if (run.event !== "workflow_dispatch") {
    return { status: "mismatch", reason: "event_mismatch", pointer: "/run/event" };
  }
  if (run.display_title !== expectedTitle) {
    return { status: "mismatch", reason: "display_title_mismatch", pointer: "/run/display_title" };
  }
  if (run.run_attempt !== 1n) {
    return { status: "mismatch", reason: "run_attempt_mismatch", pointer: "/run/run_attempt" };
  }
  if (requireCompletedSuccess && (run.status !== "completed" || run.conclusion !== "success")) {
    return { status: "mismatch", reason: "run_not_succeeded", pointer: "/run/conclusion" };
  }
  return { status: "consistent", reason: "ok" };
}

export function checkJobsRecords(
  checkId: string,
  jobs: readonly ReplayJob[],
  jobsTotal: bigint,
  complete: boolean,
  runId: bigint,
  sources: readonly CheckSource[],
): ReplayCheck {
  const incomplete = !complete || BigInt(jobs.length) < jobsTotal;

  // Check present jobs for direct contradictions before reporting incomplete.
  for (const job of jobs) {
    if (job.run_id !== runId) {
      return { id: checkId, status: "mismatch", reason: "job_run_id_mismatch", sources };
    }
    if (job.run_attempt !== 1n) {
      return { id: checkId, status: "mismatch", reason: "job_attempt_mismatch", sources };
    }
    if (job.status === "completed" && job.conclusion !== "success") {
      return { id: checkId, status: "mismatch", reason: "job_not_succeeded", sources };
    }
    if (job.conclusion !== null && job.conclusion !== "success") {
      return { id: checkId, status: "mismatch", reason: "job_not_succeeded", sources };
    }
  }
  if (jobs.length > 1 || jobsTotal > 1n) {
    return { id: checkId, status: "mismatch", reason: "unexpected_job_count", sources };
  }
  for (const job of jobs) {
    if (job.name !== "measure") {
      return { id: checkId, status: "mismatch", reason: "job_name_mismatch", sources };
    }
  }

  if (incomplete) {
    return { id: checkId, status: "incomplete", reason: "jobs_incomplete", sources };
  }
  if (jobsTotal !== 1n || jobs.length !== 1) {
    return { id: checkId, status: "mismatch", reason: "unexpected_job_count", sources };
  }
  const job = jobs[0]!;
  if (job.status !== "completed" || job.conclusion !== "success") {
    return { id: checkId, status: "mismatch", reason: "job_not_succeeded", sources };
  }
  return { id: checkId, status: "consistent", reason: "ok", sources };
}

export interface MatchedArtifacts<T extends ReplayArtifact = ReplayArtifact> {
  readonly byRole: Readonly<Partial<Record<ArtifactRole, T>>>;
}

export function checkArtifactsRecords<T extends ReplayArtifact>(
  checkId: string,
  artifacts: readonly T[],
  artifactsTotal: bigint,
  complete: boolean,
  runId: bigint,
  sources: readonly CheckSource[],
): { check: ReplayCheck; matched: MatchedArtifacts<T> | null } {
  const runIdStr = runId.toString(10);
  const expectedNames: Readonly<Record<ArtifactRole, string>> = {
    build: `sqf-build-${runIdStr}-1`,
    raw: `sqf-raw-${runIdStr}-1`,
  };
  const roleByName = new Map<string, ArtifactRole>([
    [expectedNames.build, "build"],
    [expectedNames.raw, "raw"],
  ]);

  const incomplete = !complete || BigInt(artifacts.length) < artifactsTotal;
  const seenIds = new Set<bigint>();
  const foundByRole: Partial<Record<ArtifactRole, T>> = {};

  // Check present artifacts for direct contradictions before reporting incomplete.
  for (const art of artifacts) {
    if (art.run_id !== runId) {
      return {
        check: { id: checkId, status: "mismatch", reason: "artifact_run_id_mismatch", sources },
        matched: null,
      };
    }
    if (seenIds.has(art.id)) {
      return {
        check: { id: checkId, status: "mismatch", reason: "duplicate_artifact_id", sources },
        matched: null,
      };
    }
    seenIds.add(art.id);
  }

  if (artifacts.length > 2 || artifactsTotal > 2n) {
    return {
      check: { id: checkId, status: "mismatch", reason: "unexpected_artifact_count", sources },
      matched: null,
    };
  }

  for (const art of artifacts) {
    const role = roleByName.get(art.name);
    if (role === undefined) {
      return {
        check: { id: checkId, status: "mismatch", reason: "unexpected_artifact_name", sources },
        matched: null,
      };
    }
    if (foundByRole[role] !== undefined) {
      return {
        check: { id: checkId, status: "mismatch", reason: "duplicate_artifact_role", sources },
        matched: null,
      };
    }
    foundByRole[role] = art;
  }

  if (incomplete) {
    const matched = artifacts.length ? { byRole: foundByRole } : null;
    return {
      check: { id: checkId, status: "incomplete", reason: "artifacts_incomplete", sources },
      matched,
    };
  }
  if (artifactsTotal !== 2n || artifacts.length !== 2) {
    return {
      check: { id: checkId, status: "mismatch", reason: "unexpected_artifact_count", sources },
      matched: null,
    };
  }

  const buildArt = foundByRole.build;
  const rawArt = foundByRole.raw;
  if (buildArt === undefined || rawArt === undefined) {
    return {
      check: { id: checkId, status: "mismatch", reason: "missing_required_role", sources },
      matched: null,
    };
  }

  if (buildArt.expired || rawArt.expired) {
    return {
      check: { id: checkId, status: "incomplete", reason: "artifact_expired", sources },
      matched: { byRole: { build: buildArt, raw: rawArt } },
    };
  }

  return {
    check: { id: checkId, status: "consistent", reason: "ok", sources },
    matched: { byRole: { build: buildArt, raw: rawArt } },
  };
}

export interface BoundRestArtifact {
  readonly repository_id: bigint;
  readonly head_sha: string;
}

/**
 * Shared binding check for REST artifacts (workflow_run.repository_id & head_sha).
 * Used identically by both live collector and offline replay.
 */
export function checkRestArtifactsBinding(
  artifacts: readonly BoundRestArtifact[],
  expectedRepoId: bigint,
  expectedHeadSha: string,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  for (const art of artifacts) {
    if (art.repository_id !== expectedRepoId) {
      return { ok: false, reason: "artifact_repository_id_mismatch" };
    }
    if (art.head_sha !== expectedHeadSha) {
      return { ok: false, reason: "artifact_head_sha_mismatch" };
    }
  }
  return { ok: true };
}

export const REQUIRED_COLLECTION_CHECK_IDS = [
  "plan_file",
  "intent_file",
  "dispatch_response",
  "poll_run",
  "capture_jobs",
  "capture_artifacts",
  "archive_digests",
  "archive_contents",
  "final_run",
] as const;

/**
 * Compute data_complete independently from result: true only when EVERY required
 * stage check is present and none of them are incomplete or skipped.
 */
export function computeDataComplete(checks: readonly ReplayCheck[]): boolean {
  const byId = new Map<string, ReplayCheck>();
  for (const c of checks) {
    byId.set(c.id, c);
  }
  for (const id of REQUIRED_COLLECTION_CHECK_IDS) {
    const c = byId.get(id);
    if (c === undefined || c.status === "incomplete" || c.status === "skipped") {
      return false;
    }
  }
  return true;
}

/**
 * Validate a relative POSIX path inside a bundle manifest (no absolute paths,
 * no '..', no '.', no empty segments, no backslashes, no NUL).
 */
export function isSafeRelativeBundlePath(relPath: string): boolean {
  if (relPath.length === 0 || relPath.startsWith("/") || relPath.includes("\\") || relPath.includes("\0")) {
    return false;
  }
  const parts = relPath.split("/");
  for (const p of parts) {
    if (p.length === 0 || p === "." || p === "..") {
      return false;
    }
  }
  return true;
}
