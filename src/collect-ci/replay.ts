import { checkPollIdentity } from "./poll-identity.js";
import { join } from "node:path";
import { extractZipBuffer, ZipExtractError } from "../prepare-ci/zip.js";
import {
  aggregateStatus,
  checkArtifactsRecords,
  checkJobsRecords,
  checkRestArtifactsBinding,
  checkRunIdentity,
  computeDataComplete,
  isSafeRelativeBundlePath,
  runsEqual,
  sha256Hex,
  statusPriority,
} from "../replay-ci/checks.js";
import { checkSafeDirectory, listSafeDirectory, readSafeRegularFile } from "../replay-ci/fs.js";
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
import { pickWorstCheck, verifyPaginationStream } from "./pagination.js";
import {
  CollectDecodeError,
  decodeArtifactsProjection,
  decodeCompleteBytes,
  decodeDownloadRejectionBytes,
  decodeEvidenceBytes,
  decodeIntentBytes,
  decodeJobsProjection,
  decodePlanV2Bytes,
  decodeReplayRunProjection,
  decodeRunStateBytes,
  decodeSubjectBytes,
  parseRootJsonObject,
} from "./sanitize.js";
import { collectFilesRecursive } from "./storage.js";
import {
  COLLECTION_SCHEMA,
  MAX_ENTRY_BYTES,
  MAX_JSON_BYTES,
  MAX_ZIP_BYTES,
  type CollectionComplete,
  type CollectionEvidence,
  type CollectionIntent,
  type CollectionReport,
  type CollectionRunState,
  type CompleteFileEntry,
  type PlanV2,
  type RestArtifact,
} from "./types.js";

const REQUIRED_MANIFEST_FILES = [
  "plan.json",
  "subject.json",
  "run.json",
  "intent.json",
  "evidence.json",
  "report.json",
  "report.md",
] as const;

function skipped(id: string, reason: string): ReplayCheck {
  return { id, status: "skipped", reason, sources: [] };
}

function makeOfflineReport(
  plan: PlanV2 | null,
  planSha: string | null,
  runIdStr: string | null,
  checks: readonly ReplayCheck[],
  recordComplete: boolean,
): CollectionReport {
  const result = aggregateStatus(checks);
  const origin = plan?.origin ?? "fixture";
  const mode = plan?.mode ?? "simulation";
  return {
    schema: COLLECTION_SCHEMA,
    report_schema: "sqf-ci-report/1",
    result,
    scope: origin === "fixture" ? "fixture" : "live",
    origin,
    mode,
    method: "offline_replay",
    purpose: mode === "simulation" ? "synthetic_ci_consistency" : "live_ci_collection",
    request_id: plan?.request_id ?? null,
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

function toReplayArtifact(a: RestArtifact): ReplayArtifact {
  return {
    id: a.id,
    run_id: a.run_id,
    name: a.name,
    expired: a.expired,
    digest: a.digest,
  };
}

export function replayCollectionPackage(dirPath: string): CollectionReport {
  const checks: ReplayCheck[] = [];

  const rootCheck = checkSafeDirectory(dirPath, "package_root");
  if (!rootCheck.ok) {
    checks.push({
      id: "package_root",
      status: rootCheck.kind === "missing" ? "incomplete" : "invalid",
      reason: rootCheck.reason,
      sources: [],
    });
    return makeOfflineReport(null, null, null, checks, false);
  }
  checks.push({ id: "package_root", status: "consistent", reason: "ok", sources: [] });

  // List actual regular files on disk once for bidirectional manifest validation.
  const actualDiskFiles: CompleteFileEntry[] = [];
  let diskListOk = true;
  try {
    collectFilesRecursive(dirPath, "", actualDiskFiles);
  } catch {
    diskListOk = false;
  }
  const actualPathSet = new Set(actualDiskFiles.map((f) => f.path));

  // 1. plan.json (strictly sqf-ci-plan/2 — no fallback to legacy)
  let plan: PlanV2 | null = null;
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
      plan = decodePlanV2Bytes(planRead.bytes);
      checks.push({
        id: "plan_file",
        status: "consistent",
        reason: "ok",
        sources: [{ file: "plan.json", sha256: planSha }],
      });
    } catch {
      checks.push({
        id: "plan_file",
        status: "invalid",
        reason: "plan_v2_invalid",
        sources: [{ file: "plan.json", sha256: planSha }],
      });
    }
  }

  // 2. subject.json
  const subjectRead = readSafeRegularFile(join(dirPath, "subject.json"), MAX_JSON_BYTES, "subject");
  if (!subjectRead.ok) {
    checks.push({
      id: "subject_file",
      status: subjectRead.kind === "missing" ? "incomplete" : "invalid",
      reason: subjectRead.reason,
      sources: [{ file: "subject.json" }],
    });
  } else {
    const sSha = sha256Hex(subjectRead.bytes);
    try {
      const subject = decodeSubjectBytes(subjectRead.bytes);
      if (
        plan !== null &&
        (subject.repository !== plan.repository ||
          subject.repository_id !== plan.repository_id ||
          subject.workflow_id !== plan.workflow_id ||
          subject.path !== plan.path ||
          subject.ref !== plan.ref ||
          subject.head_sha !== plan.head_sha ||
          subject.workflow_sha256 !== plan.workflow_sha256 ||
          subject.api_version !== plan.api_version)
      ) {
        checks.push({
          id: "subject_file",
          status: "mismatch",
          reason: "subject_plan_mismatch",
          sources: [{ file: "subject.json", sha256: sSha }],
        });
      } else {
        checks.push({
          id: "subject_file",
          status: "consistent",
          reason: "ok",
          sources: [{ file: "subject.json", sha256: sSha }],
        });
      }
    } catch {
      checks.push({
        id: "subject_file",
        status: "invalid",
        reason: "subject_invalid",
        sources: [{ file: "subject.json", sha256: sSha }],
      });
    }
  }

  // 3. run.json
  let runState: CollectionRunState | null = null;
  const runRead = readSafeRegularFile(join(dirPath, "run.json"), MAX_JSON_BYTES, "run");
  if (!runRead.ok) {
    checks.push({
      id: "run_state_file",
      status: runRead.kind === "missing" ? "incomplete" : "invalid",
      reason: runRead.reason,
      sources: [{ file: "run.json" }],
    });
  } else {
    const rSha = sha256Hex(runRead.bytes);
    try {
      runState = decodeRunStateBytes(runRead.bytes);
      if (runState.collection_schema !== COLLECTION_SCHEMA) {
        checks.push({
          id: "run_state_file",
          status: "invalid",
          reason: "unsupported_collection_schema",
          sources: [{ file: "run.json", sha256: rSha }],
        });
      } else if (plan !== null && (runState.request_id !== plan.request_id || runState.origin !== plan.origin || runState.mode !== plan.mode)) {
        checks.push({
          id: "run_state_file",
          status: "mismatch",
          reason: "run_state_plan_mismatch",
          sources: [{ file: "run.json", sha256: rSha }],
        });
      } else {
        checks.push({
          id: "run_state_file",
          status: "consistent",
          reason: "ok",
          sources: [{ file: "run.json", sha256: rSha }],
        });
      }
    } catch {
      checks.push({
        id: "run_state_file",
        status: "invalid",
        reason: "run_state_invalid",
        sources: [{ file: "run.json", sha256: rSha }],
      });
    }
  }

  // 4. intent.json
  let intent: CollectionIntent | null = null;
  const intentRead = readSafeRegularFile(join(dirPath, "intent.json"), MAX_JSON_BYTES, "intent");
  if (!intentRead.ok) {
    checks.push({
      id: "intent_file",
      status: intentRead.kind === "missing" ? "incomplete" : "invalid",
      reason: intentRead.reason,
      sources: [{ file: "intent.json" }],
    });
  } else {
    const iSha = sha256Hex(intentRead.bytes);
    try {
      intent = decodeIntentBytes(intentRead.bytes);
      if (
        plan !== null &&
        planSha !== null &&
        (intent.request_id !== plan.request_id ||
          intent.plan_sha256 !== planSha ||
          intent.workflow_id !== plan.workflow_id ||
          intent.repository_id !== plan.repository_id ||
          intent.ref !== plan.ref ||
          intent.head_sha !== plan.head_sha)
      ) {
        checks.push({
          id: "intent_file",
          status: "mismatch",
          reason: "intent_plan_mismatch",
          sources: [{ file: "intent.json", sha256: iSha }],
        });
      } else {
        checks.push({
          id: "intent_file",
          status: "consistent",
          reason: "ok",
          sources: [{ file: "intent.json", sha256: iSha }],
        });
      }
    } catch {
      checks.push({
        id: "intent_file",
        status: "invalid",
        reason: "intent_invalid",
        sources: [{ file: "intent.json", sha256: iSha }],
      });
    }
  }

  // 5. complete.json — strict bidirectional validation (Finding 2)
  let complete: CollectionComplete | null = null;
  let recordComplete = false;
  const completeRead = readSafeRegularFile(join(dirPath, "complete.json"), MAX_JSON_BYTES, "complete");
  if (!completeRead.ok) {
    checks.push({
      id: "complete_manifest",
      status: completeRead.kind === "missing" ? "incomplete" : "invalid",
      reason: completeRead.kind === "missing" ? "package_unfinished" : completeRead.reason,
      sources: [{ file: "complete.json" }],
    });
  } else {
    const cSha = sha256Hex(completeRead.bytes);
    try {
      complete = decodeCompleteBytes(completeRead.bytes);
      if (complete.collection_schema !== COLLECTION_SCHEMA) {
        checks.push({
          id: "complete_manifest",
          status: "invalid",
          reason: "unsupported_collection_schema",
          sources: [{ file: "complete.json", sha256: cSha }],
        });
      } else if (
        plan !== null &&
        (complete.request_id !== plan.request_id || complete.origin !== plan.origin || complete.mode !== plan.mode)
      ) {
        checks.push({
          id: "complete_manifest",
          status: "mismatch",
          reason: "manifest_plan_mismatch",
          sources: [{ file: "complete.json", sha256: cSha }],
        });
      } else if (complete.files.length === 0) {
        checks.push({
          id: "complete_manifest",
          status: "invalid",
          reason: "manifest_empty",
          sources: [{ file: "complete.json", sha256: cSha }],
        });
      } else if (!diskListOk) {
        checks.push({
          id: "complete_manifest",
          status: "invalid",
          reason: "manifest_disk_scan_failed",
          sources: [{ file: "complete.json", sha256: cSha }],
        });
      } else {
        const listedPaths = new Set<string>();
        let manifestProblem: { status: "invalid" | "mismatch"; reason: string } | null = null;

        for (const entry of complete.files) {
          if (!isSafeRelativeBundlePath(entry.path) || entry.path === "complete.json") {
            manifestProblem = { status: "invalid", reason: `manifest_unsafe_path:${entry.path}` };
            break;
          }
          if (listedPaths.has(entry.path)) {
            manifestProblem = { status: "invalid", reason: `manifest_duplicate_path:${entry.path}` };
            break;
          }
          listedPaths.add(entry.path);
          const fRead = readSafeRegularFile(join(dirPath, entry.path), Math.max(MAX_JSON_BYTES, MAX_ZIP_BYTES), entry.path);
          if (!fRead.ok) {
            manifestProblem = { status: "mismatch", reason: `manifest_file_missing:${entry.path}` };
            break;
          }
          if (fRead.bytes.byteLength !== entry.size || sha256Hex(fRead.bytes) !== entry.sha256) {
            manifestProblem = { status: "mismatch", reason: `manifest_file_hash_mismatch:${entry.path}` };
            break;
          }
        }

        if (manifestProblem === null) {
          for (const reqFile of REQUIRED_MANIFEST_FILES) {
            if (!listedPaths.has(reqFile)) {
              manifestProblem = { status: "mismatch", reason: `manifest_missing_required:${reqFile}` };
              break;
            }
          }
        }

        if (manifestProblem === null) {
          // Bidirectional: reject any unlisted file present on disk.
          for (const diskPath of actualPathSet) {
            if (!listedPaths.has(diskPath)) {
              manifestProblem = { status: "mismatch", reason: `manifest_unexpected_disk_file:${diskPath}` };
              break;
            }
          }
        }

        if (manifestProblem !== null) {
          checks.push({
            id: "complete_manifest",
            status: manifestProblem.status,
            reason: manifestProblem.reason,
            sources: [{ file: "complete.json", sha256: cSha }],
          });
        } else {
          recordComplete = true;
          checks.push({
            id: "complete_manifest",
            status: "consistent",
            reason: "ok",
            sources: [{ file: "complete.json", sha256: cSha }],
          });
        }
      }
    } catch {
      checks.push({
        id: "complete_manifest",
        status: "invalid",
        reason: "complete_manifest_invalid",
        sources: [{ file: "complete.json", sha256: cSha }],
      });
    }
  }

  // 6. evidence.json & projection completeness + digest verification (Finding 2)
  let evidence: CollectionEvidence | null = null;
  const evidenceRead = readSafeRegularFile(join(dirPath, "evidence.json"), MAX_JSON_BYTES, "evidence");
  if (!evidenceRead.ok) {
    checks.push({
      id: "evidence_projections",
      status: evidenceRead.kind === "missing" ? "incomplete" : "invalid",
      reason: evidenceRead.reason,
      sources: [{ file: "evidence.json" }],
    });
  } else {
    const eSha = sha256Hex(evidenceRead.bytes);
    try {
      evidence = decodeEvidenceBytes(evidenceRead.bytes);
      if (
        plan !== null &&
        (evidence.request_id !== plan.request_id ||
          evidence.origin !== plan.origin ||
          evidence.mode !== plan.mode ||
          (planSha !== null && evidence.plan_sha256 !== planSha))
      ) {
        checks.push({
          id: "evidence_projections",
          status: "mismatch",
          reason: "evidence_plan_mismatch",
          sources: [{ file: "evidence.json", sha256: eSha }],
        });
      } else if (evidence.projections.length === 0) {
        checks.push({
          id: "evidence_projections",
          status: "invalid",
          reason: "evidence_projections_empty",
          sources: [{ file: "evidence.json", sha256: eSha }],
        });
        recordComplete = false;
      } else {
        let projProblem: { status: "invalid" | "mismatch"; reason: string } | null = null;
        const projSources = new Set<string>();
        const projIds = new Set<string>();

        for (const proj of evidence.projections) {
          if (!isSafeRelativeBundlePath(proj.source)) {
            projProblem = { status: "invalid", reason: `projection_unsafe_path:${proj.id}` };
            break;
          }
          if (projIds.has(proj.id)) {
            projProblem = { status: "invalid", reason: `projection_duplicate_id:${proj.id}` };
            break;
          }
          projIds.add(proj.id);
          projSources.add(proj.source);

          const pRead = readSafeRegularFile(join(dirPath, proj.source), Math.max(MAX_JSON_BYTES, MAX_ZIP_BYTES), proj.source);
          if (!pRead.ok) {
            projProblem = { status: "mismatch", reason: `projection_missing:${proj.id}` };
            break;
          }
          if (sha256Hex(pRead.bytes) !== proj.sha256) {
            projProblem = { status: "mismatch", reason: `projection_hash_mismatch:${proj.id}` };
            break;
          }
        }

        if (projProblem === null) {
          for (const requiredProj of ["plan_file", "intent_file", "dispatch_response"]) {
            if (!projIds.has(requiredProj)) {
              projProblem = { status: "mismatch", reason: `projection_missing_required:${requiredProj}` };
              break;
            }
          }
        }

        if (projProblem === null) {
          // Ensure every file under attempts/1/ on disk is indexed in evidence.projections.
          for (const diskPath of actualPathSet) {
            if (diskPath.startsWith("attempts/1/") && !projSources.has(diskPath)) {
              projProblem = { status: "mismatch", reason: `projection_unindexed_file:${diskPath}` };
              break;
            }
          }
        }

        if (projProblem !== null) {
          checks.push({
            id: "evidence_projections",
            status: projProblem.status,
            reason: projProblem.reason,
            sources: [{ file: "evidence.json", sha256: eSha }],
          });
          recordComplete = false;
        } else {
          checks.push({
            id: "evidence_projections",
            status: "consistent",
            reason: "ok",
            sources: [{ file: "evidence.json", sha256: eSha }],
          });
        }
      }
    } catch {
      checks.push({
        id: "evidence_projections",
        status: "invalid",
        reason: "evidence_invalid",
        sources: [{ file: "evidence.json", sha256: eSha }],
      });
    }
  }

  // 7. Re-derive dispatch, poll, jobs, artifacts, archives, final-run strictly from attempts/1/
  const attemptDir = join(dirPath, "attempts", "1");
  const dispatchRead = readSafeRegularFile(join(attemptDir, "dispatch.json"), MAX_JSON_BYTES, "dispatch");
  let runIdBig: bigint | null = null;
  let runIdStr: string | null = null;

  if (!dispatchRead.ok) {
    checks.push({
      id: "dispatch_response",
      status: dispatchRead.kind === "missing" ? "incomplete" : "invalid",
      reason: dispatchRead.reason,
      sources: [{ file: "attempts/1/dispatch.json" }],
    });
    return makeOfflineReport(plan, planSha, null, checks, recordComplete);
  }

  const dispatchSha = sha256Hex(dispatchRead.bytes);
  try {
    const dObj = parseRootJsonObject(dispatchRead.bytes, "dispatch");
    const statusRaw = dObj.get("status");
    const timedOut = dObj.get("timed_out") === true;
    const runIdRaw = dObj.get("workflow_run_id");
    const reqIdRaw = dObj.get("request_id");
    const pShaRaw = dObj.get("plan_sha256");

    if (plan !== null && planSha !== null && (reqIdRaw !== plan.request_id || pShaRaw !== planSha)) {
      checks.push({
        id: "dispatch_response",
        status: "mismatch",
        reason: "dispatch_binding_mismatch",
        sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
      });
      return makeOfflineReport(plan, planSha, null, checks, recordComplete);
    }
    if (timedOut || statusRaw === null) {
      checks.push({
        id: "dispatch_response",
        status: "incomplete",
        reason: "dispatch_timeout",
        sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
      });
      return makeOfflineReport(plan, planSha, null, checks, recordComplete);
    }
    if (statusRaw !== 200n || typeof runIdRaw !== "bigint" || runIdRaw <= 0n) {
      checks.push({
        id: "dispatch_response",
        status: "incomplete",
        reason: statusRaw === 204n ? "dispatch_no_run_id_204" : "dispatch_no_direct_run_id",
        sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
      });
      return makeOfflineReport(plan, planSha, null, checks, recordComplete);
    }
    runIdBig = runIdRaw;
    runIdStr = runIdBig.toString(10);
    checks.push({
      id: "dispatch_response",
      status: "consistent",
      reason: "ok",
      sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
    });
  } catch {
    checks.push({
      id: "dispatch_response",
      status: "invalid",
      reason: "dispatch_invalid",
      sources: [{ file: "attempts/1/dispatch.json", sha256: dispatchSha }],
    });
    return makeOfflineReport(plan, planSha, null, checks, recordComplete);
  }

  if (plan === null || planSha === null) {
    return makeOfflineReport(plan, planSha, runIdStr, checks, recordComplete);
  }

  // List files in attempts/1/
  const attemptList = listSafeDirectory(attemptDir, "attempt_dir");
  if (!attemptList.ok) {
    checks.push({ id: "poll_run", status: "incomplete", reason: attemptList.reason, sources: [] });
    return makeOfflineReport(plan, planSha, runIdStr, checks, recordComplete);
  }

  const pollFiles = attemptList.entries
    .filter((e) => e.isFile && /^poll-\d+\.json$/.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => Number(a.match(/\d+/)![0]) - Number(b.match(/\d+/)![0]));

  let titleSeen = false;
  let completedRun: ReplayRun | null = null;
  if (pollFiles.length === 0) {
    checks.push({ id: "poll_run", status: "incomplete", reason: "poll_missing", sources: [] });
  } else {
    let pollCheck: ReplayCheck | null = null;
    for (const pf of pollFiles) {
      const pRead = readSafeRegularFile(join(attemptDir, pf), MAX_JSON_BYTES, pf);
      if (!pRead.ok) {
        pollCheck = { id: "poll_run", status: "invalid", reason: pRead.reason, sources: [{ file: `attempts/1/${pf}` }] };
        break;
      }
      const pSha = sha256Hex(pRead.bytes);
      try {
        const run = decodeReplayRunProjection(pRead.bytes);
        const isLast = pf === pollFiles[pollFiles.length - 1];
        const identity = checkPollIdentity(run, plan, runIdBig, planSha, titleSeen);
        if (identity.status === "pending") continue;
        titleSeen = true;
        const res = isLast && run.status === "completed"
          ? checkRunIdentity(run, plan, runIdBig, planSha, true)
          : identity;
        if (res.status !== "consistent") {
          pollCheck = { id: "poll_run", status: res.status, reason: res.reason, sources: [{ file: `attempts/1/${pf}`, sha256: pSha }] };
          break;
        }
        if (isLast && run.status === "completed") {
          completedRun = run;
          pollCheck = { id: "poll_run", status: "consistent", reason: "ok", sources: [{ file: `attempts/1/${pf}`, sha256: pSha }] };
        }
      } catch {
        pollCheck = { id: "poll_run", status: "invalid", reason: "poll_run_invalid", sources: [{ file: `attempts/1/${pf}`, sha256: pSha }] };
        break;
      }
    }
    checks.push(pollCheck ?? { id: "poll_run", status: "incomplete", reason: "run_not_completed", sources: [] });
  }

  // Jobs pages (NEVER skipped when missing — Findings 1 & 3!)
  const jobFiles = attemptList.entries
    .filter((e) => e.isFile && /^jobs-page-\d+\.json$/.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => Number(a.match(/\d+/)![0]) - Number(b.match(/\d+/)![0]));
  const jobsStreamMeta = evidence?.pagination?.find((s) => s.stream === "jobs");
  const jobsPgRes = verifyPaginationStream("jobs", jobsStreamMeta, jobFiles.length, evidence?.calls ?? [], evidence?.projections ?? []);
  if (jobFiles.length > 0) {
    const allJobs: ReplayJob[] = [];
    let jobsTotal: bigint | null = null;
    let jobsOk = true;
    let jobsTotalChanged = false;
    const jSources: CheckSource[] = [];
    for (let i = 0; i < jobFiles.length; i += 1) {
      const jf = jobFiles[i]!;
      const jRead = readSafeRegularFile(join(attemptDir, jf), MAX_JSON_BYTES, jf);
      if (!jRead.ok) {
        jobsOk = false;
        checks.push({ id: "capture_jobs", status: "invalid", reason: jRead.reason, sources: jSources });
        break;
      }
      jSources.push({ file: `attempts/1/${jf}`, sha256: sha256Hex(jRead.bytes) });
      try {
        const jPage = decodeJobsProjection(jRead.bytes);
        if (jobsTotal === null) {
          jobsTotal = jPage.total_count;
        } else if (jPage.total_count !== jobsTotal) {
          jobsTotalChanged = true;
        }
        allJobs.push(...jPage.jobs);
      } catch {
        jobsOk = false;
        checks.push({ id: "capture_jobs", status: "invalid", reason: "jobs_page_invalid", sources: jSources });
        break;
      }
    }
    if (jobsOk) {
      const jobCandidates: ReplayCheck[] = [];
      if (jobsTotalChanged) {
        jobCandidates.push({ id: "capture_jobs", status: "incomplete", reason: "pagination_total_count_changed", sources: jSources });
      }
      if (!jobsPgRes.ok) {
        jobCandidates.push({ id: "capture_jobs", status: "incomplete", reason: jobsPgRes.reason, sources: jSources });
      }
      jobCandidates.push(checkJobsRecords("capture_jobs", allJobs, jobsTotal ?? 0n, jobsPgRes.ok, runIdBig, jSources));
      checks.push(pickWorstCheck(jobCandidates));
    }
  } else {
    checks.push({ id: "capture_jobs", status: "incomplete", reason: "jobs_pages_missing", sources: [] });
  }

  // Artifacts pages (NEVER skipped when missing — Findings 1 & 3!)
  const artFiles = attemptList.entries
    .filter((e) => e.isFile && /^artifacts-page-\d+\.json$/.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => Number(a.match(/\d+/)![0]) - Number(b.match(/\d+/)![0]));
  const artsStreamMeta = evidence?.pagination?.find((s) => s.stream === "artifacts");
  const artsPgRes = verifyPaginationStream("artifacts", artsStreamMeta, artFiles.length, evidence?.calls ?? [], evidence?.projections ?? []);
  const restByRole: Partial<Record<ArtifactRole, RestArtifact>> = {};
  const aSources: CheckSource[] = [];
  if (artFiles.length > 0) {
    const allArts: RestArtifact[] = [];
    let artsTotal: bigint | null = null;
    let artsOk = true;
    let artsTotalChanged = false;
    for (let i = 0; i < artFiles.length; i += 1) {
      const af = artFiles[i]!;
      const aRead = readSafeRegularFile(join(attemptDir, af), MAX_JSON_BYTES, af);
      if (!aRead.ok) {
        artsOk = false;
        checks.push({ id: "capture_artifacts", status: "invalid", reason: aRead.reason, sources: aSources });
        break;
      }
      aSources.push({ file: `attempts/1/${af}`, sha256: sha256Hex(aRead.bytes) });
      try {
        const aPage = decodeArtifactsProjection(aRead.bytes);
        if (artsTotal === null) {
          artsTotal = aPage.total_count;
        } else if (aPage.total_count !== artsTotal) {
          artsTotalChanged = true;
        }
        allArts.push(...aPage.artifacts);
      } catch {
        artsOk = false;
        checks.push({ id: "capture_artifacts", status: "invalid", reason: "artifacts_page_invalid", sources: aSources });
        break;
      }
    }
    if (artsOk) {
      // Merge binding check, artifact record check, pagination continuity, and total_count drift
      // using invalid > mismatch > incomplete > consistent priority!
      const bindingRes = checkRestArtifactsBinding(allArts, plan.repository_id, plan.head_sha);
      const artRes = checkArtifactsRecords(
        "capture_artifacts",
        allArts.map(toReplayArtifact),
        artsTotal ?? 0n,
        artsPgRes.ok,
        runIdBig,
        aSources,
      );
      const artCandidates: ReplayCheck[] = [];
      if (artsTotalChanged) {
        artCandidates.push({ id: "capture_artifacts", status: "incomplete", reason: "pagination_total_count_changed", sources: aSources });
      }
      if (!artsPgRes.ok) {
        artCandidates.push({ id: "capture_artifacts", status: "incomplete", reason: artsPgRes.reason, sources: aSources });
      }
      artCandidates.push(artRes.check);
      if (!bindingRes.ok) {
        artCandidates.push({ id: "capture_artifacts", status: "mismatch", reason: bindingRes.reason, sources: aSources });
      }
      checks.push(pickWorstCheck(artCandidates));
      if (artRes.matched !== null) {
        for (const art of allArts) {
          if (art.id === artRes.matched.byRole.build?.id) restByRole.build = art;
          if (art.id === artRes.matched.byRole.raw?.id) restByRole.raw = art;
        }
      }
    }
  } else {
    checks.push({ id: "capture_artifacts", status: "incomplete", reason: "artifacts_pages_missing", sources: [] });
  }

  // Archives digests & contents
  const rolesOrdered: readonly ArtifactRole[] = ["build", "raw"];
  const zipBuffers = new Map<ArtifactRole, { bytes: Uint8Array; relPath: string; sha256: string }>();
  if (Object.keys(restByRole).length > 0) {
    let digestProblem: ReplayCheck | null = null;
    const recordDigest = (c: ReplayCheck): void => {
      if (digestProblem === null || statusPriority(c.status as ReplayStatus) > statusPriority(digestProblem.status as ReplayStatus)) {
        digestProblem = c;
      }
    };
    for (const role of rolesOrdered) {
      const art = restByRole[role];
      if (art === undefined) {
        recordDigest({ id: "archive_digests", status: "incomplete", reason: "artifact_record_missing", sources: aSources });
        continue;
      }
      if (art.expired) {
        recordDigest({ id: "archive_digests", status: "incomplete", reason: "artifact_expired", sources: aSources });
        continue;
      }
      if (art.digest === null) {
        recordDigest({ id: "archive_digests", status: "incomplete", reason: "artifact_digest_missing", sources: aSources });
        continue;
      }
      if (art.repository_id !== plan.repository_id || art.head_sha !== plan.head_sha || art.run_id !== runIdBig) {
        recordDigest({ id: "archive_digests", status: "mismatch", reason: "artifact_binding_mismatch_no_download", sources: aSources });
        continue;
      }
      const relZip = `attempts/1/archives/${art.id.toString(10)}.zip`;
      const zRead = readSafeRegularFile(join(dirPath, relZip), MAX_ZIP_BYTES, relZip);
      if (!zRead.ok) {
        // B13.88 #3: Verify optional sanitized redirect rejection projection when ZIP is absent.
        if (zRead.kind === "missing") {
          const relReject = `attempts/1/archives/${art.id.toString(10)}-rejected.json`;
          const rRead = readSafeRegularFile(join(dirPath, relReject), MAX_JSON_BYTES, relReject);
          if (rRead.ok) {
            try {
              const rej = decodeDownloadRejectionBytes(rRead.bytes);
              const rejSha = sha256Hex(rRead.bytes);
              const projId = `download_rejection_${role}`;
              const projMatch = evidence?.projections.find(
                (p) => p.id === projId && p.source === relReject && p.sha256 === rejSha,
              );
              const callMatch = evidence?.calls.find(
                (c) =>
                  c.phase === rej.phase &&
                  c.method === "GET" &&
                  c.status === rej.http_status &&
                  c.response_file === relReject &&
                  c.response_sha256 === rejSha,
              );
              const initCallOk =
                rej.phase !== `download_${role}_blob` ||
                evidence?.calls.some(
                  (c) =>
                    c.phase === `download_${role}_init` &&
                    c.method === "GET" &&
                    c.status === 302 &&
                    callMatch !== undefined &&
                    c.seq < callMatch.seq,
                ) === true;
              if (
                rej.role === role &&
                rej.artifact_id === art.id.toString(10) &&
                projMatch !== undefined &&
                callMatch !== undefined &&
                initCallOk
              ) {
                recordDigest({
                  id: "archive_digests",
                  status: "invalid",
                  reason: rej.reason,
                  sources: [...aSources, { file: relReject, sha256: rejSha }],
                });
                continue;
              }
            } catch {
              recordDigest({
                id: "archive_digests",
                status: "invalid",
                reason: "download_rejection_invalid",
                sources: [{ file: relReject }],
              });
              continue;
            }
          }
        }
        recordDigest({
          id: "archive_digests",
          status: zRead.kind === "missing" ? "incomplete" : "invalid",
          reason: zRead.reason,
          sources: [{ file: relZip }],
        });
        continue;
      }
      const actualSha = sha256Hex(zRead.bytes);
      zipBuffers.set(role, { bytes: zRead.bytes, relPath: relZip, sha256: actualSha });
      if (`sha256:${actualSha}` !== art.digest) {
        recordDigest({
          id: "archive_digests",
          status: "mismatch",
          reason: "archive_digest_mismatch",
          sources: [...aSources, { file: relZip, sha256: actualSha }],
        });
      }
    }
    if (digestProblem !== null) {
      checks.push(digestProblem);
      checks.push(skipped("archive_contents", "archive_digests_not_consistent"));
    } else {
      checks.push({
        id: "archive_digests",
        status: "consistent",
        reason: "ok",
        sources: [
          ...aSources,
          { file: zipBuffers.get("build")!.relPath, sha256: zipBuffers.get("build")!.sha256 },
          { file: zipBuffers.get("raw")!.relPath, sha256: zipBuffers.get("raw")!.sha256 },
        ],
      });
      const expectedByRole = new Map<ArtifactRole, ExpectedArtifact>();
      for (const exp of plan.expected) expectedByRole.set(exp.role, exp);
      const contentSources: CheckSource[] = [];
      let contentProblem: ReplayCheck | null = null;
      const limits = { maxEntries: 1, maxEntryBytes: MAX_ENTRY_BYTES, maxTotalBytes: MAX_ENTRY_BYTES };
      for (const role of rolesOrdered) {
        const zInfo = zipBuffers.get(role)!;
        const expected = expectedByRole.get(role)!;
        let extracted;
        try {
          extracted = extractZipBuffer(zInfo.bytes, limits);
        } catch (err) {
          contentProblem = {
            id: "archive_contents",
            status: "invalid",
            reason: err instanceof ZipExtractError ? err.code : "zip_extract_failed",
            sources: [{ file: zInfo.relPath, sha256: zInfo.sha256 }],
          };
          break;
        }
        if (extracted.entries.length !== 1) {
          contentProblem = { id: "archive_contents", status: "invalid", reason: "archive_entry_count_invalid", sources: [{ file: zInfo.relPath, sha256: zInfo.sha256 }] };
          break;
        }
        const entry = extracted.entries[0]!;
        const entrySha = sha256Hex(entry.bytes);
        if (entry.path !== expected.path || BigInt(entry.bytes.byteLength) !== expected.size || entrySha !== expected.sha256) {
          contentProblem = {
            id: "archive_contents",
            status: "mismatch",
            reason: "archive_entry_mismatch",
            sources: [{ file: zInfo.relPath, entry: entry.path, sha256: entrySha }],
          };
          break;
        }
        contentSources.push({ file: zInfo.relPath, entry: entry.path, sha256: entrySha });
      }
      checks.push(contentProblem ?? { id: "archive_contents", status: "consistent", reason: "ok", sources: contentSources });
    }
  } else {
    checks.push({ id: "archive_digests", status: "incomplete", reason: "artifacts_unavailable", sources: [] });
    checks.push(skipped("archive_contents", "artifacts_unavailable"));
  }

  // Final run comparison (NEVER skipped when missing — Finding 1!)
  const finalRead = readSafeRegularFile(join(attemptDir, "final-run.json"), MAX_JSON_BYTES, "final_run");
  if (!finalRead.ok) {
    checks.push({
      id: "final_run",
      status: finalRead.kind === "missing" ? "incomplete" : "invalid",
      reason: finalRead.reason,
      sources: [{ file: "attempts/1/final-run.json" }],
    });
  } else {
    const fSha = sha256Hex(finalRead.bytes);
    try {
      const finalRun = decodeReplayRunProjection(finalRead.bytes);
      if (completedRun !== null && runsEqual(completedRun, finalRun)) {
        checks.push({ id: "final_run", status: "consistent", reason: "ok", sources: [{ file: "attempts/1/final-run.json", sha256: fSha }] });
      } else {
        checks.push({ id: "final_run", status: "mismatch", reason: "final_run_changed", sources: [{ file: "attempts/1/final-run.json", sha256: fSha }] });
      }
    } catch {
      checks.push({ id: "final_run", status: "invalid", reason: "final_run_invalid", sources: [{ file: "attempts/1/final-run.json", sha256: fSha }] });
    }
  }

  return makeOfflineReport(plan, planSha, runIdStr, checks, recordComplete);
}

/**
 * Detect whether a directory contains a sqf-ci-collection/1 package
 * (rather than a legacy B13.66 fixture package).
 */
export function isCollectionPackageDir(dirPath: string): boolean {
  const rootCheck = checkSafeDirectory(dirPath, "package_root");
  if (!rootCheck.ok) return false;
  const planRead = readSafeRegularFile(join(dirPath, "plan.json"), MAX_JSON_BYTES, "plan");
  if (planRead.ok) {
    try {
      const obj = parseRootJsonObject(planRead.bytes, "plan");
      if (obj.get("schema") === "sqf-ci-plan/2") return true;
    } catch {
      // fall through
    }
  }
  const runRead = readSafeRegularFile(join(dirPath, "run.json"), MAX_JSON_BYTES, "run");
  if (runRead.ok) {
    try {
      const obj = parseRootJsonObject(runRead.bytes, "run");
      if (obj.get("collection_schema") === COLLECTION_SCHEMA) return true;
    } catch {
      // fall through
    }
  }
  const completeRead = readSafeRegularFile(join(dirPath, "complete.json"), MAX_JSON_BYTES, "complete");
  if (completeRead.ok) {
    try {
      const obj = parseRootJsonObject(completeRead.bytes, "complete");
      if (obj.get("collection_schema") === COLLECTION_SCHEMA) return true;
    } catch {
      // fall through
    }
  }
  return false;
}

export { CollectDecodeError };
