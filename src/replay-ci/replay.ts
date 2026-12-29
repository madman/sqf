import { createHash } from "node:crypto";
import { join } from "node:path";
import { extractZipBuffer, ZipExtractError } from "../prepare-ci/zip.js";
import {
  ReplayDecodeError,
  decodeCaptureBytes,
  decodeDispatchBytes,
  decodeFinalRunBytes,
  decodePlanBytes,
} from "./decode.js";
import { checkSafeDirectory, listSafeDirectory, readSafeRegularFile } from "./fs.js";
import {
  MAX_ENTRY_BYTES,
  MAX_JSON_BYTES,
  MAX_ZIP_BYTES,
  REPLAY_SCHEMA,
  type ArtifactRole,
  type CheckSource,
  type ExpectedArtifact,
  type ReplayArtifact,
  type ReplayCapture,
  type ReplayCheck,
  type ReplayCiReport,
  type ReplayDispatch,
  type ReplayPlan,
  type ReplayRun,
  type ReplayStatus,
} from "./types.js";

function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function statusPriority(s: ReplayStatus): number {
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

function aggregateStatus(checks: readonly ReplayCheck[]): ReplayStatus {
  let worst: ReplayStatus = "consistent";
  for (const c of checks) {
    if (c.status === "skipped") continue;
    if (statusPriority(c.status) > statusPriority(worst)) {
      worst = c.status;
    }
  }
  return worst;
}

function runsEqual(a: ReplayRun, b: ReplayRun): boolean {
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

function makeReport(runId: string | null, checks: readonly ReplayCheck[]): ReplayCiReport {
  return {
    schema: REPLAY_SCHEMA,
    result: aggregateStatus(checks),
    scope: "fixture",
    origin: "fixture",
    method: "offline_replay",
    purpose: "synthetic_ci_consistency",
    run_id: runId,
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

function checkRunAgainstPlan(
  run: ReplayRun,
  plan: ReplayPlan,
  dispatch: ReplayDispatch,
  planSha: string,
): { status: "consistent" | "mismatch"; reason: string; pointer?: string } {
  const expectedTitle = `sqf-probe ${plan.request_id} ${planSha}`;
  if (run.id !== dispatch.workflow_run_id) {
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
  if (run.status !== "completed" || run.conclusion !== "success") {
    return { status: "mismatch", reason: "run_not_succeeded", pointer: "/run/conclusion" };
  }
  return { status: "consistent", reason: "ok" };
}

function checkJobs(
  capture: ReplayCapture,
  runId: bigint,
  captureSha: string,
): ReplayCheck {
  const src: CheckSource[] = [{ file: "capture.json", pointer: "/jobs", sha256: captureSha }];
  const incomplete = !capture.complete || BigInt(capture.jobs.length) < capture.jobs_total;

  // Check present jobs for direct contradictions before reporting incomplete.
  for (const job of capture.jobs) {
    if (job.run_id !== runId) {
      return { id: "capture_jobs", status: "mismatch", reason: "job_run_id_mismatch", sources: src };
    }
    if (job.run_attempt !== 1n) {
      return { id: "capture_jobs", status: "mismatch", reason: "job_attempt_mismatch", sources: src };
    }
    if (job.status === "completed" && job.conclusion !== "success") {
      return { id: "capture_jobs", status: "mismatch", reason: "job_not_succeeded", sources: src };
    }
    if (job.conclusion !== null && job.conclusion !== "success") {
      return { id: "capture_jobs", status: "mismatch", reason: "job_not_succeeded", sources: src };
    }
  }
  if (capture.jobs.length > 1 || capture.jobs_total > 1n) {
    return { id: "capture_jobs", status: "mismatch", reason: "unexpected_job_count", sources: src };
  }
  for (const job of capture.jobs) {
    if (job.name !== "measure") {
      return { id: "capture_jobs", status: "mismatch", reason: "job_name_mismatch", sources: src };
    }
  }

  if (incomplete) {
    return { id: "capture_jobs", status: "incomplete", reason: "jobs_incomplete", sources: src };
  }
  if (capture.jobs_total !== 1n || capture.jobs.length !== 1) {
    return { id: "capture_jobs", status: "mismatch", reason: "unexpected_job_count", sources: src };
  }
  const job = capture.jobs[0]!;
  if (job.status !== "completed" || job.conclusion !== "success") {
    return { id: "capture_jobs", status: "mismatch", reason: "job_not_succeeded", sources: src };
  }
  return { id: "capture_jobs", status: "consistent", reason: "ok", sources: src };
}

interface MatchedArtifacts {
  readonly byRole: Readonly<Partial<Record<ArtifactRole, ReplayArtifact>>>;
}

function checkArtifacts(
  capture: ReplayCapture,
  runId: bigint,
  captureSha: string,
): { check: ReplayCheck; matched: MatchedArtifacts | null } {
  const src: CheckSource[] = [{ file: "capture.json", pointer: "/artifacts", sha256: captureSha }];
  const runIdStr = runId.toString(10);
  const expectedNames: Readonly<Record<ArtifactRole, string>> = {
    build: `sqf-build-${runIdStr}-1`,
    raw: `sqf-raw-${runIdStr}-1`,
  };
  const roleByName = new Map<string, ArtifactRole>([
    [expectedNames.build, "build"],
    [expectedNames.raw, "raw"],
  ]);

  const incomplete = !capture.complete || BigInt(capture.artifacts.length) < capture.artifacts_total;
  const seenIds = new Set<bigint>();
  const foundByRole: Partial<Record<ArtifactRole, ReplayArtifact>> = {};

  // Check present artifacts for direct contradictions before reporting incomplete.
  for (const art of capture.artifacts) {
    if (art.run_id !== runId) {
      return {
        check: { id: "capture_artifacts", status: "mismatch", reason: "artifact_run_id_mismatch", sources: src },
        matched: null,
      };
    }
    if (seenIds.has(art.id)) {
      return {
        check: { id: "capture_artifacts", status: "mismatch", reason: "duplicate_artifact_id", sources: src },
        matched: null,
      };
    }
    seenIds.add(art.id);
  }

  if (capture.artifacts.length > 2 || capture.artifacts_total > 2n) {
    return {
      check: { id: "capture_artifacts", status: "mismatch", reason: "unexpected_artifact_count", sources: src },
      matched: null,
    };
  }

  for (const art of capture.artifacts) {
    const role = roleByName.get(art.name);
    if (role === undefined) {
      return {
        check: { id: "capture_artifacts", status: "mismatch", reason: "unexpected_artifact_name", sources: src },
        matched: null,
      };
    }
    if (foundByRole[role] !== undefined) {
      return {
        check: { id: "capture_artifacts", status: "mismatch", reason: "duplicate_artifact_role", sources: src },
        matched: null,
      };
    }
    foundByRole[role] = art;
  }

  if (incomplete) {
    const matched = capture.artifacts.length ? { byRole: foundByRole } : null;
    return {
      check: { id: "capture_artifacts", status: "incomplete", reason: "artifacts_incomplete", sources: src },
      matched,
    };
  }
  if (capture.artifacts_total !== 2n || capture.artifacts.length !== 2) {
    return {
      check: { id: "capture_artifacts", status: "mismatch", reason: "unexpected_artifact_count", sources: src },
      matched: null,
    };
  }

  const buildArt = foundByRole.build;
  const rawArt = foundByRole.raw;
  if (buildArt === undefined || rawArt === undefined) {
    return {
      check: { id: "capture_artifacts", status: "mismatch", reason: "missing_required_role", sources: src },
      matched: null,
    };
  }

  if (buildArt.expired || rawArt.expired) {
    return {
      check: { id: "capture_artifacts", status: "incomplete", reason: "artifact_expired", sources: src },
      matched: { byRole: { build: buildArt, raw: rawArt } },
    };
  }

  return {
    check: { id: "capture_artifacts", status: "consistent", reason: "ok", sources: src },
    matched: { byRole: { build: buildArt, raw: rawArt } },
  };
}

export function replayCiPackage(dirPath: string): ReplayCiReport {
  const checks: ReplayCheck[] = [];

  // 1. Package root safety
  const rootCheck = checkSafeDirectory(dirPath, "package_root");
  if (!rootCheck.ok) {
    checks.push({
      id: "package_root",
      status: rootCheck.kind === "missing" ? "incomplete" : "invalid",
      reason: rootCheck.reason,
      sources: [],
    });
    checks.push(skipped("plan_file", "package_root_unavailable"));
    checks.push(skipped("dispatch_file", "package_root_unavailable"));
    checks.push(skipped("dispatch_binding", "package_root_unavailable"));
    checks.push(skipped("capture_file", "package_root_unavailable"));
    checks.push(skipped("capture_run", "package_root_unavailable"));
    checks.push(skipped("capture_jobs", "package_root_unavailable"));
    checks.push(skipped("capture_artifacts", "package_root_unavailable"));
    checks.push(skipped("final_run_file", "package_root_unavailable"));
    checks.push(skipped("final_run", "package_root_unavailable"));
    checks.push(skipped("archive_digests", "package_root_unavailable"));
    checks.push(skipped("archive_contents", "package_root_unavailable"));
    return makeReport(null, checks);
  }
  checks.push({ id: "package_root", status: "consistent", reason: "ok", sources: [] });

  // 2. plan.json
  let plan: ReplayPlan | null = null;
  let planSha: string | null = null;
  const planRead = readSafeRegularFile(join(dirPath, "plan.json"), MAX_JSON_BYTES, "plan");
  if (!planRead.ok) {
    checks.push({
      id: "plan_file",
      status: planRead.kind === "missing" ? "incomplete" : "invalid",
      reason: planRead.reason,
      sources: [{ file: "plan.json" }],
    });
  } else {
    planSha = sha256Hex(planRead.bytes);
    try {
      plan = decodePlanBytes(planRead.bytes);
      checks.push({
        id: "plan_file",
        status: "consistent",
        reason: "ok",
        sources: [{ file: "plan.json", sha256: planSha }],
      });
    } catch (err: unknown) {
      checks.push({
        id: "plan_file",
        status: "invalid",
        reason: err instanceof ReplayDecodeError ? "plan_invalid" : "plan_decode_error",
        sources: [{ file: "plan.json", sha256: planSha }],
      });
    }
  }

  // 3. dispatch.json
  let dispatch: ReplayDispatch | null = null;
  let dispatchSha: string | null = null;
  const dispatchRead = readSafeRegularFile(join(dirPath, "dispatch.json"), MAX_JSON_BYTES, "dispatch");
  if (!dispatchRead.ok) {
    checks.push({
      id: "dispatch_file",
      status: dispatchRead.kind === "missing" ? "incomplete" : "invalid",
      reason: dispatchRead.reason,
      sources: [{ file: "dispatch.json" }],
    });
  } else {
    dispatchSha = sha256Hex(dispatchRead.bytes);
    try {
      dispatch = decodeDispatchBytes(dispatchRead.bytes);
      checks.push({
        id: "dispatch_file",
        status: "consistent",
        reason: "ok",
        sources: [{ file: "dispatch.json", sha256: dispatchSha }],
      });
    } catch (err: unknown) {
      checks.push({
        id: "dispatch_file",
        status: "invalid",
        reason: err instanceof ReplayDecodeError ? "dispatch_invalid" : "dispatch_decode_error",
        sources: [{ file: "dispatch.json", sha256: dispatchSha }],
      });
    }
  }

  const runIdBig = dispatch !== null && dispatch.status === 200n ? dispatch.workflow_run_id : null;
  const runIdStr = runIdBig !== null ? runIdBig.toString(10) : null;

  // 4. dispatch_binding
  if (plan === null || planSha === null || dispatch === null || dispatchSha === null) {
    checks.push(skipped("dispatch_binding", "plan_or_dispatch_unavailable"));
  } else {
    const bindingSources: CheckSource[] = [
      { file: "plan.json", sha256: planSha },
      { file: "dispatch.json", sha256: dispatchSha },
    ];
    if (dispatch.request_id !== plan.request_id) {
      checks.push({
        id: "dispatch_binding",
        status: "mismatch",
        reason: "dispatch_request_id_mismatch",
        sources: [
          { file: "plan.json", pointer: "/request_id", sha256: planSha },
          { file: "dispatch.json", pointer: "/request_id", sha256: dispatchSha },
        ],
      });
    } else if (dispatch.plan_sha256 !== planSha) {
      checks.push({
        id: "dispatch_binding",
        status: "mismatch",
        reason: "dispatch_plan_sha256_mismatch",
        sources: [
          { file: "plan.json", sha256: planSha },
          { file: "dispatch.json", pointer: "/plan_sha256", sha256: dispatchSha },
        ],
      });
    } else if (dispatch.status === 204n) {
      checks.push({
        id: "dispatch_binding",
        status: "incomplete",
        reason: "dispatch_no_run_id_204",
        sources: [{ file: "dispatch.json", pointer: "/status", sha256: dispatchSha }],
      });
    } else if (dispatch.status === null) {
      checks.push({
        id: "dispatch_binding",
        status: "incomplete",
        reason: "dispatch_status_unknown",
        sources: [{ file: "dispatch.json", pointer: "/status", sha256: dispatchSha }],
      });
    } else {
      checks.push({
        id: "dispatch_binding",
        status: "consistent",
        reason: "ok",
        sources: bindingSources,
      });
    }
  }

  // 5. capture.json
  let capture: ReplayCapture | null = null;
  let captureSha: string | null = null;
  const captureRead = readSafeRegularFile(join(dirPath, "capture.json"), MAX_JSON_BYTES, "capture");
  if (!captureRead.ok) {
    checks.push({
      id: "capture_file",
      status: captureRead.kind === "missing" ? "incomplete" : "invalid",
      reason: captureRead.reason,
      sources: [{ file: "capture.json" }],
    });
  } else {
    captureSha = sha256Hex(captureRead.bytes);
    try {
      capture = decodeCaptureBytes(captureRead.bytes);
      checks.push({
        id: "capture_file",
        status: "consistent",
        reason: "ok",
        sources: [{ file: "capture.json", sha256: captureSha }],
      });
    } catch (err: unknown) {
      checks.push({
        id: "capture_file",
        status: "invalid",
        reason: err instanceof ReplayDecodeError ? "capture_invalid" : "capture_decode_error",
        sources: [{ file: "capture.json", sha256: captureSha }],
      });
    }
  }

  // 6. capture_run, capture_jobs, capture_artifacts
  let matchedArtifacts: MatchedArtifacts | null = null;
  if (
    capture === null ||
    captureSha === null ||
    plan === null ||
    planSha === null ||
    dispatch === null ||
    runIdBig === null
  ) {
    const why = runIdBig === null && dispatch !== null ? "dispatch_run_id_unavailable" : "required_input_unavailable";
    checks.push(skipped("capture_run", why));
    checks.push(skipped("capture_jobs", why));
    checks.push(skipped("capture_artifacts", why));
  } else {
    const runRes = checkRunAgainstPlan(capture.run, plan, dispatch, planSha);
    checks.push({
      id: "capture_run",
      status: runRes.status,
      reason: runRes.reason,
      sources:
        runRes.pointer !== undefined
          ? [
              { file: "plan.json", sha256: planSha },
              { file: "capture.json", pointer: runRes.pointer, sha256: captureSha },
            ]
          : [
              { file: "plan.json", sha256: planSha },
              { file: "capture.json", pointer: "/run", sha256: captureSha },
            ],
    });

    checks.push(checkJobs(capture, runIdBig, captureSha));

    const artRes = checkArtifacts(capture, runIdBig, captureSha);
    checks.push(artRes.check);
    matchedArtifacts = artRes.matched;
  }

  // 7. final-run.json
  let finalRun: ReplayRun | null = null;
  let finalRunSha: string | null = null;
  const finalRunRead = readSafeRegularFile(join(dirPath, "final-run.json"), MAX_JSON_BYTES, "final_run");
  if (!finalRunRead.ok) {
    checks.push({
      id: "final_run_file",
      status: finalRunRead.kind === "missing" ? "incomplete" : "invalid",
      reason: finalRunRead.reason,
      sources: [{ file: "final-run.json" }],
    });
  } else {
    finalRunSha = sha256Hex(finalRunRead.bytes);
    try {
      finalRun = decodeFinalRunBytes(finalRunRead.bytes);
      checks.push({
        id: "final_run_file",
        status: "consistent",
        reason: "ok",
        sources: [{ file: "final-run.json", sha256: finalRunSha }],
      });
    } catch (err: unknown) {
      checks.push({
        id: "final_run_file",
        status: "invalid",
        reason: err instanceof ReplayDecodeError ? "final_run_invalid" : "final_run_decode_error",
        sources: [{ file: "final-run.json", sha256: finalRunSha }],
      });
    }
  }

  // 8. final_run structural comparison
  if (capture === null || captureSha === null || finalRun === null || finalRunSha === null) {
    checks.push(skipped("final_run", "capture_or_final_run_unavailable"));
  } else if (runsEqual(capture.run, finalRun)) {
    checks.push({
      id: "final_run",
      status: "consistent",
      reason: "ok",
      sources: [
        { file: "capture.json", pointer: "/run", sha256: captureSha },
        { file: "final-run.json", sha256: finalRunSha },
      ],
    });
  } else {
    checks.push({
      id: "final_run",
      status: "mismatch",
      reason: "final_run_changed",
      sources: [
        { file: "capture.json", pointer: "/run", sha256: captureSha },
        { file: "final-run.json", sha256: finalRunSha },
      ],
    });
  }

  // 9. archive_digests (verify BOTH digests before inspecting any ZIP contents)
  const rolesOrdered: readonly ArtifactRole[] = ["build", "raw"];
  const zipBuffers = new Map<ArtifactRole, { bytes: Uint8Array; relPath: string; sha256: string }>();

  if (matchedArtifacts === null || plan === null || planSha === null || captureSha === null) {
    checks.push(skipped("archive_digests", "artifacts_unavailable"));
    checks.push(skipped("archive_contents", "archive_digests_skipped"));
    return makeReport(runIdStr, checks);
  }

  const archivesDir = join(dirPath, "archives");
  const listing = listSafeDirectory(archivesDir, "archives_dir");
  if (!listing.ok) {
    checks.push({
      id: "archive_digests",
      status: listing.kind === "missing" ? "incomplete" : "invalid",
      reason: listing.reason,
      sources: [{ file: "archives" }],
    });
    checks.push(skipped("archive_contents", "archive_digests_failed"));
    return makeReport(runIdStr, checks);
  }

  const expectedZipNames = new Set(
    Object.values(matchedArtifacts.byRole).map(art => String(art.id) + ".zip"),
  );
  for (const entry of listing.entries) {
    if (entry.isSymbolicLink) {
      checks.push({
        id: "archive_digests",
        status: "invalid",
        reason: "archive_symlink",
        sources: [{ file: `archives/${entry.name}` }],
      });
      checks.push(skipped("archive_contents", "archive_digests_failed"));
      return makeReport(runIdStr, checks);
    }
    if (!entry.isFile) {
      checks.push({
        id: "archive_digests",
        status: "invalid",
        reason: "archive_not_regular_file",
        sources: [{ file: `archives/${entry.name}` }],
      });
      checks.push(skipped("archive_contents", "archive_digests_failed"));
      return makeReport(runIdStr, checks);
    }
    if (expectedZipNames.size === 2 && !expectedZipNames.has(entry.name)) {
      checks.push({
        id: "archive_digests",
        status: "mismatch",
        reason: "unexpected_archive_file",
        sources: [{ file: `archives/${entry.name}` }],
      });
      checks.push(skipped("archive_contents", "archive_digests_failed"));
      return makeReport(runIdStr, checks);
    }
  }

  // Check BOTH artifacts' digests before inspecting any ZIP contents.
  // Never short-circuit on a missing digest so a digest mismatch on the peer is still reported.
  let digestProblem: ReplayCheck | null = null;
  const recordDigestProblem = (check: ReplayCheck): void => {
    if (
      digestProblem === null ||
      statusPriority(check.status as ReplayStatus) > statusPriority(digestProblem.status as ReplayStatus)
    ) {
      digestProblem = check;
    }
  };

  for (const role of rolesOrdered) {
    const art = matchedArtifacts.byRole[role];
    if (art === undefined) {
      // The other role can still have an independently checkable digest.
      recordDigestProblem({
        id: "archive_digests",
        status: "incomplete",
        reason: "artifact_record_missing",
        sources: [{ file: "capture.json", pointer: "/artifacts", sha256: captureSha }],
      });
      continue;
    }
    if (art.digest === null) {
      recordDigestProblem({
        id: "archive_digests",
        status: "incomplete",
        reason: "artifact_digest_missing",
        sources: [{ file: "capture.json", pointer: "/artifacts", sha256: captureSha }],
      });
      continue;
    }
    const relPath = `archives/${art.id.toString(10)}.zip`;
    const readRes = readSafeRegularFile(join(archivesDir, `${art.id.toString(10)}.zip`), MAX_ZIP_BYTES, "archive");
    if (!readRes.ok) {
      recordDigestProblem({
        id: "archive_digests",
        status: readRes.kind === "missing" ? "incomplete" : "invalid",
        reason: readRes.reason,
        sources: [{ file: relPath }],
      });
      continue;
    }
    const actualSha = sha256Hex(readRes.bytes);
    zipBuffers.set(role, { bytes: readRes.bytes, relPath, sha256: actualSha });
    if (`sha256:${actualSha}` !== art.digest) {
      recordDigestProblem({
        id: "archive_digests",
        status: "mismatch",
        reason: "archive_digest_mismatch",
        sources: [
          { file: "capture.json", pointer: "/artifacts", sha256: captureSha },
          { file: relPath, sha256: actualSha },
        ],
      });
    }
  }

  if (digestProblem !== null) {
    checks.push(digestProblem);
    checks.push(skipped("archive_contents", "archive_digests_not_consistent"));
    return makeReport(runIdStr, checks);
  }

  checks.push({
    id: "archive_digests",
    status: "consistent",
    reason: "ok",
    sources: [
      { file: "capture.json", pointer: "/artifacts", sha256: captureSha },
      { file: zipBuffers.get("build")!.relPath, sha256: zipBuffers.get("build")!.sha256 },
      { file: zipBuffers.get("raw")!.relPath, sha256: zipBuffers.get("raw")!.sha256 },
    ],
  });

  // Never open ZIP contents unless capture_artifacts is also consistent (complete and non-expired).
  const artifactsCheck = checks.find((c) => c.id === "capture_artifacts");
  if (artifactsCheck === undefined || artifactsCheck.status !== "consistent") {
    checks.push(skipped("archive_contents", "artifacts_not_consistent"));
    return makeReport(runIdStr, checks);
  }

  // 10. archive_contents (in-memory only, strict limits; evaluate BOTH archives independently)
  const expectedByRole = new Map<ArtifactRole, ExpectedArtifact>();
  for (const exp of plan.expected) {
    expectedByRole.set(exp.role, exp);
  }

  const contentSources: CheckSource[] = [];
  let contentProblem: ReplayCheck | null = null;
  const recordContentProblem = (check: ReplayCheck): void => {
    if (
      contentProblem === null ||
      statusPriority(check.status as ReplayStatus) > statusPriority(contentProblem.status as ReplayStatus)
    ) {
      contentProblem = check;
    }
  };
  const limits = {
    maxEntries: 1,
    maxEntryBytes: MAX_ENTRY_BYTES,
    maxTotalBytes: MAX_ENTRY_BYTES,
  };

  for (const role of rolesOrdered) {
    const zipInfo = zipBuffers.get(role)!;
    const expected = expectedByRole.get(role)!;
    let extracted;
    try {
      extracted = extractZipBuffer(zipInfo.bytes, limits);
    } catch (err: unknown) {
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
        sources: [
          { file: "plan.json", pointer: "/expected", sha256: planSha },
          { file: zipInfo.relPath, entry: entry.path, sha256: entrySha },
        ],
      });
      continue;
    }
    if (BigInt(entry.bytes.byteLength) !== expected.size) {
      recordContentProblem({
        id: "archive_contents",
        status: "mismatch",
        reason: "archive_entry_size_mismatch",
        sources: [
          { file: "plan.json", pointer: "/expected", sha256: planSha },
          { file: zipInfo.relPath, entry: entry.path, sha256: entrySha },
        ],
      });
      continue;
    }
    if (entrySha !== expected.sha256) {
      recordContentProblem({
        id: "archive_contents",
        status: "mismatch",
        reason: "archive_entry_digest_mismatch",
        sources: [
          { file: "plan.json", pointer: "/expected", sha256: planSha },
          { file: zipInfo.relPath, entry: entry.path, sha256: entrySha },
        ],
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

  return makeReport(runIdStr, checks);
}
