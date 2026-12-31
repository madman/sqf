/**
 * Integration with B-EXT-01 local run store (.sqf/runs/<runId>, complete.json, latest)
 * and offline replay without access to the original imported source directory.
 *
 * Refusal before publication leaves any previous `latest` pointer untouched.
 * Historical records never grant new authorizations (`historicalOnly: true`).
 */

import { realpathSync } from "node:fs";
import { join } from "node:path";
import { canonicalJsonBytes } from "../ext/canonical.js";
import {
  encodeBuildReport,
  encodeBuildUse,
} from "../build-success/codec.js";
import {
  type NormalizedBuildEvidenceItem,
  scoreBuildEvidenceItems,
} from "../build-success/evaluate.js";
import {
  canonicalBuildDigest,
  sha256PrefixedBytes,
  utf8Encode,
} from "../build-success/json.js";
import { toBuildSubjectV2 } from "../build-success/subject-adapter.js";
import type { IndependentBuildReview } from "../build-success/types.js";
import {
  readBoundedFileNoFollow,
} from "../collect-ci/storage.js";
import {
  publishLocalRun,
  readAndVerifyLatestRun,
  verifyPublishedRunDir,
} from "../local-subject/publish.js";
import { captureLocalSubject } from "../local-subject/snapshot.js";
import type { LocalSubject, PublishRunResult } from "../local-subject/types.js";
import { encodeBuildImportReplayBundle, evaluateBuildImport } from "./evaluate.js";
import {
  BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA,
  type BuildImportReplayBundle,
  type BuildImportResult,
  type BuildImportSuccess,
  type TrustedImportTask,
} from "./types.js";

const MAX_REPLAY_FILE_BYTES = 16 * 1024 * 1024;
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export interface PublishBuildImportRunInput {
  readonly worktreeRoot: string;
  readonly capturedGitRoot: string;
  readonly runId: string;
  readonly localSubject: LocalSubject;
  readonly result: BuildImportResult;
  readonly lockDigest: string;
  readonly planDigest: string;
  /** Verified independent import task bound to this publication. */
  readonly task: TrustedImportTask;
  /** Exact raw manifest bytes used to recompute and verify result before publish. */
  readonly manifestBytes: Uint8Array;
  /** Exact raw role-keyed bytes used to recompute and verify result before publish. */
  readonly roleBytes: Readonly<Record<string, Uint8Array>>;
  /** Independent artifact inspections used to recompute and verify result before publish. */
  readonly review: IndependentBuildReview;
  readonly beforeLatestUpdateHook?: (runDir: string) => void;
}

export type PublishBuildImportRunResult =
  | {
      readonly ok: true;
      readonly published: Extract<PublishRunResult, { ok: true }>;
      readonly historicalOnly: true;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

export function publishBuildImportRun(
  input: PublishBuildImportRunInput,
): PublishBuildImportRunResult {
  if (!input.result.ok) {
    return {
      ok: false,
      reason: "import_refused_before_publish",
      detail: `${input.result.error.code}: ${input.result.error.reason}`,
    };
  }

  let capturedRootReal: string;
  let worktreeRootReal: string;
  try {
    capturedRootReal = realpathSync(input.capturedGitRoot);
    worktreeRootReal = realpathSync(input.worktreeRoot);
  } catch {
    return { ok: false, reason: "worktree_root_unavailable" };
  }
  if (worktreeRootReal !== capturedRootReal) {
    return { ok: false, reason: "worktree_root_mismatch" };
  }

  // Re-capture and verify the live worktree root, stability, and full Subject snapshot.
  const recaptured = captureLocalSubject({
    startDir: input.worktreeRoot,
    productId: input.localSubject.product.id,
  });
  if (!recaptured.ok) {
    return {
      ok: false,
      reason: "worktree_recapture_failed",
      detail: recaptured.reason,
    };
  }
  let recapturedRootReal: string;
  try {
    recapturedRootReal = realpathSync(recaptured.gitRoot);
  } catch {
    return { ok: false, reason: "worktree_root_unavailable" };
  }
  if (recapturedRootReal !== capturedRootReal) {
    return { ok: false, reason: "worktree_root_mismatch" };
  }
  if (!recaptured.subject.stable) {
    return { ok: false, reason: "unstable_worktree" };
  }
  const recapturedV2Json = JSON.stringify(toBuildSubjectV2(recaptured.subject));
  const localV2Json = JSON.stringify(toBuildSubjectV2(input.localSubject));
  const expectedV2Json = JSON.stringify(input.task.expectedSubjectV2);
  if (recapturedV2Json !== localV2Json || recapturedV2Json !== expectedV2Json) {
    return {
      ok: false,
      reason: "stale_worktree_subject",
      detail: "Live worktree does not match captured LocalSubject and task.expectedSubjectV2",
    };
  }

  // Verify lockDigest and planDigest strictly against independent task/bootstrap inputs.
  if (input.lockDigest !== input.task.expectedLockDigest) {
    return {
      ok: false,
      reason: "lock_digest_mismatch",
      detail: "input.lockDigest does not match task.expectedLockDigest",
    };
  }
  if (input.task.bootstrap !== undefined && input.lockDigest !== input.task.bootstrap.lockDigest) {
    return {
      ok: false,
      reason: "lock_digest_mismatch",
      detail: "input.lockDigest does not match bootstrap.lockDigest",
    };
  }
  const expectedPlanDigest = canonicalBuildDigest(input.task.plan);
  if (input.planDigest !== expectedPlanDigest) {
    return {
      ok: false,
      reason: "plan_digest_mismatch",
      detail: "input.planDigest does not match canonical digest of task.plan",
    };
  }

  // Recompute evaluation independently from raw bytes and verify caller-supplied result matches.
  const recomputed = evaluateBuildImport({
    task: input.task,
    manifestBytes: input.manifestBytes,
    roleBytes: input.roleBytes,
    review: input.review,
  });
  if (!recomputed.ok) {
    return {
      ok: false,
      reason: "recomputed_import_refused",
      detail: `${recomputed.error.code}: ${recomputed.error.reason}`,
    };
  }

  const supplied = input.result;
  if (
    canonicalBuildDigest(supplied.report) !== canonicalBuildDigest(recomputed.report) ||
    canonicalBuildDigest(supplied.uses) !== canonicalBuildDigest(recomputed.uses) ||
    canonicalBuildDigest(supplied.scope) !== canonicalBuildDigest(recomputed.scope) ||
    canonicalBuildDigest(supplied.origin) !== canonicalBuildDigest(recomputed.origin) ||
    canonicalBuildDigest(supplied.conflicts) !== canonicalBuildDigest(recomputed.conflicts) ||
    canonicalBuildDigest(supplied.duplicates) !== canonicalBuildDigest(recomputed.duplicates) ||
    canonicalBuildDigest(supplied.capabilityGap) !== canonicalBuildDigest(recomputed.capabilityGap) ||
    canonicalBuildDigest(supplied.replayBundle) !== canonicalBuildDigest(recomputed.replayBundle)
  ) {
    return {
      ok: false,
      reason: "result_tampered_before_publish",
      detail: "Supplied result differs from independently recomputed import evaluation",
    };
  }

  const res: BuildImportSuccess = recomputed;
  const bundleBytes = encodeBuildImportReplayBundle(res.replayBundle);
  const bundleDigest = sha256PrefixedBytes(bundleBytes);

  const extraFiles: Record<string, Uint8Array> = {
    "import-plan-ref.json": canonicalJsonBytes({
      schema: "sqf-build-import-plan-ref/1",
      importId: res.importId,
      planDigest: input.planDigest,
      lockDigest: input.lockDigest,
      policyDigest: res.scope.policyDigest,
      manifestDigest: input.localSubject.manifestDigest,
      replayBundleDigest: bundleDigest,
      historicalOnly: true,
    }),
    "import-origin.json": canonicalJsonBytes({
      ...res.origin,
      historicalOnly: true,
    }),
    "import-lock.json": canonicalJsonBytes({
      schema: "sqf-build-import-lock-ref/1",
      lockDigest: input.lockDigest,
      historicalOnly: true,
    }),
    "import-uses.json": utf8Encode(
      `[${res.uses.map((u) => utf8Decoder.decode(encodeBuildUse(u))).join(",")}]`,
    ),
    "import-report.json": encodeBuildReport(res.report),
    "import-summary.json": canonicalJsonBytes(res.summary),
    "import-conflicts.json": canonicalJsonBytes(res.conflictRecords),
    "import-replay-bundle.json": bundleBytes,
  };

  const published = publishLocalRun({
    worktreeRoot: capturedRootReal,
    runId: input.runId,
    subject: input.localSubject,
    extraFiles,
    ...(input.beforeLatestUpdateHook !== undefined
      ? { beforeLatestUpdateHook: input.beforeLatestUpdateHook }
      : {}),
  });
  if (!published.ok) {
    return {
      ok: false,
      reason: published.reason,
      ...(published.detail !== undefined ? { detail: published.detail } : {}),
    };
  }

  const verified = readAndVerifyLatestRun(capturedRootReal);
  if (!verified.ok || verified.pointer.runId !== input.runId) {
    return {
      ok: false,
      reason: verified.ok ? "latest_pointer_mismatch" : verified.reason,
      ...(verified.ok ? {} : verified.detail !== undefined ? { detail: verified.detail } : {}),
    };
  }

  return {
    ok: true,
    published,
    historicalOnly: true,
  };
}

export type OfflineReplayResult =
  | {
      readonly ok: true;
      readonly importId: string;
      readonly historicalOnly: true;
      readonly evaluation: ReturnType<typeof scoreBuildEvidenceItems>;
      readonly reportDigestMatches: boolean;
      readonly replayBundleDigest: string;
      readonly replayLimits: readonly string[];
      readonly capabilityGap: BuildImportReplayBundle["capabilityGap"];
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

/**
 * Offline replay from a published B-EXT-01 run directory WITHOUT access to the
 * original external source directory. Explicitly returns `replayLimits`.
 */
export function replayBuildImportFromStore(runDir: string): OfflineReplayResult {
  const verified = verifyPublishedRunDir(runDir);
  if (!verified.ok) {
    return {
      ok: false,
      reason: verified.reason,
      ...(verified.detail !== undefined ? { detail: verified.detail } : {}),
    };
  }

  const bundleRead = readBoundedFileNoFollow(
    join(runDir, "import-replay-bundle.json"),
    MAX_REPLAY_FILE_BYTES,
    "import-replay-bundle.json",
  );
  if (!bundleRead.ok) {
    return { ok: false, reason: "replay_bundle_missing", detail: bundleRead.reason };
  }

  const reportRead = readBoundedFileNoFollow(
    join(runDir, "import-report.json"),
    MAX_REPLAY_FILE_BYTES,
    "import-report.json",
  );
  if (!reportRead.ok) {
    return { ok: false, reason: "stored_report_missing", detail: reportRead.reason };
  }

  let bundle: BuildImportReplayBundle;
  try {
    bundle = JSON.parse(utf8Decoder.decode(bundleRead.bytes)) as BuildImportReplayBundle;
  } catch {
    return { ok: false, reason: "replay_bundle_invalid" };
  }
  if (bundle.schema !== BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA || bundle.historicalOnly !== true) {
    return { ok: false, reason: "replay_bundle_schema_invalid" };
  }

  const planRefRead = readBoundedFileNoFollow(
    join(runDir, "import-plan-ref.json"),
    MAX_REPLAY_FILE_BYTES,
    "import-plan-ref.json",
  );
  if (!planRefRead.ok) {
    return { ok: false, reason: "plan_ref_missing" };
  }
  const actualBundleDigest = sha256PrefixedBytes(bundleRead.bytes);
  try {
    const planRef = JSON.parse(utf8Decoder.decode(planRefRead.bytes)) as { replayBundleDigest?: string };
    if (planRef.replayBundleDigest !== actualBundleDigest) {
      return { ok: false, reason: "replay_bundle_digest_mismatch" };
    }
  } catch {
    return { ok: false, reason: "plan_ref_invalid" };
  }

  const normalizedItems: NormalizedBuildEvidenceItem[] = bundle.uniqueClaims.map((entry) => {
    const c = entry.claim;
    const contextDigest = canonicalBuildDigest(c.actualContext);
    return {
      messageId: c.messageId,
      obligationId: c.obligationId,
      payloadDigest: entry.claimDigest,
      materialDigest: c.materialRef,
      materialComplete: c.materialComplete,
      origin: "imported",
      subjectMatch: entry.subjectMatch,
      inConflict: entry.inConflict,
      actualTarget: c.actualTarget,
      contextDigest,
      runScopeKey: JSON.stringify([
        c.originRef.run ?? `import:${bundle.importId}`,
        c.obligationId,
        c.actualTarget,
        contextDigest,
      ]),
      attemptNumber: c.originRef.attempt,
      host: c.host,
      started: c.started,
      terminalState: c.terminalState,
      exitCode: c.exitCode,
      signal: c.signal,
      timeout: c.timeout,
      wrapperExit: c.wrapperExit,
      diagnostic: c.diagnostic,
      output: c.output,
      expectedOutputPath: c.actualContext.output,
      expectedPlatform: c.actualContext.platform,
      expectedRequires: c.actualContext.requires,
      inspection: entry.inspection,
    };
  });

  const evaluation = scoreBuildEvidenceItems({
    applicability: bundle.applicability,
    activation: bundle.activation,
    resolution: bundle.resolution,
    expectedTargets: bundle.expectedTargets,
    expectedHost: bundle.expectedHost,
    subjectStable: bundle.subjectStable,
    subjectOmissionsCount: bundle.subjectOmissionsCount,
    stopReason: bundle.stopReason,
    items: normalizedItems,
    duplicates: bundle.duplicates,
    conflicts: bundle.conflicts,
    foreignSubjects: bundle.foreignSubjects,
    uniquePayloadDigests: bundle.uniqueClaims.map((c) => c.claimDigest),
  });

  const storedReportText = utf8Decoder.decode(reportRead.bytes);
  const replayedReportText = utf8Decoder.decode(encodeBuildReport(evaluation.report));
  const reportDigestMatches = storedReportText === replayedReportText;

  return {
    ok: true,
    importId: bundle.importId,
    historicalOnly: true,
    evaluation,
    reportDigestMatches,
    replayBundleDigest: actualBundleDigest,
    replayLimits: [
      ...bundle.replayLimits,
      "replayed-offline-without-original-source-access",
    ],
    capabilityGap: bundle.capabilityGap,
  };
}
