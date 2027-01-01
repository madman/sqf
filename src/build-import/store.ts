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
  type EvaluationProfileDispatchInput,
  type NormalizedBuildEvidenceItem,
  type ScoreBuildEvidenceInput,
  scoreBuildEvidenceItems,
} from "../build-success/evaluate.js";
import {
  BUILD_SUCCESS_PROFILE_IDENTITY,
  BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST,
  isBuildSuccessProfileTriple,
  verifyBuildSuccessImplementationBinding,
  verifyBuildSuccessProfileOutput,
} from "../build-success/evaluation-profile-adapter.js";
import {
  resolveEvaluationProfile,
  verifyRecordedEvaluationProfileSelection,
  type EvaluationProfileRegistry,
  type EvaluationProfileSelectionRecord,
} from "../evaluation-profile/index.js";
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
  BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA,
  type BuildImportReplayBundle,
  type BuildImportReplayBundleV2,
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
  /** Optional B-EXT-07.5.5.7 evaluation profile dispatch forwarded during recomputation. */
  readonly evaluationProfile?: EvaluationProfileDispatchInput;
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
    ...(input.evaluationProfile !== undefined
      ? { evaluationProfile: input.evaluationProfile }
      : {}),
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
    ...(res.evaluationProfileSelection !== undefined
      ? { "evaluation-profile-selection.json": canonicalJsonBytes(res.evaluationProfileSelection) }
      : {}),
    ...(res.evaluationProfileSnapshot !== undefined
      ? { "evaluation-profile-snapshot.json": canonicalJsonBytes(res.evaluationProfileSnapshot) }
      : {}),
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

export interface OfflineReplayOptions {
  /**
   * Optional current evaluation profile registry for offline replay of v2 bundles.
   * Used strictly to verify whether the EXACT recorded (triple, profile, implementationDigest)
   * is still available; NEVER re-evaluates history under a different profile.
   */
  readonly evaluationProfileRegistry?: EvaluationProfileRegistry;
}

export type OfflineReplayResult =
  | {
      readonly ok: true;
      readonly importId: string;
      readonly historicalOnly: true;
      readonly replayBundleVersion: 1 | 2;
      readonly evaluation: ReturnType<typeof scoreBuildEvidenceItems>;
      readonly reportDigestMatches: boolean;
      readonly replayBundleDigest: string;
      readonly replayLimits: readonly string[];
      readonly capabilityGap: BuildImportReplayBundle["capabilityGap"];
      readonly evaluationProfileSelection?: EvaluationProfileSelectionRecord;
      readonly registrySnapshotChanged?: boolean;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

/**
 * Offline replay from a published B-EXT-01 run directory WITHOUT access to the
 * original external source directory. Explicitly selects decoder by bundle schema
 * version (v1 legacy vs v2 evaluation-profile-bound) and NEVER falls back from a
 * missing or corrupted v2 selection to the v1 historical path.
 */
export function replayBuildImportFromStore(
  runDir: string,
  options?: OfflineReplayOptions,
): OfflineReplayResult {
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

  let parsedRaw: unknown;
  try {
    parsedRaw = JSON.parse(utf8Decoder.decode(bundleRead.bytes));
  } catch {
    return { ok: false, reason: "replay_bundle_invalid" };
  }
  if (parsedRaw === null || typeof parsedRaw !== "object" || Array.isArray(parsedRaw)) {
    return { ok: false, reason: "replay_bundle_schema_invalid" };
  }
  const bundleObj = parsedRaw as Record<string, unknown>;
  const schema = bundleObj.schema;
  if (bundleObj.historicalOnly !== true) {
    return { ok: false, reason: "replay_bundle_schema_invalid" };
  }

  const isV1 = schema === BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA;
  const isV2 = schema === BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA;
  if (!isV1 && !isV2) {
    return { ok: false, reason: "replay_bundle_schema_invalid", detail: `unsupported schema "${String(schema)}"` };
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
  let storedPlanDigest: string | undefined;
  try {
    const planRef = JSON.parse(utf8Decoder.decode(planRefRead.bytes)) as {
      replayBundleDigest?: string;
      planDigest?: string;
    };
    if (planRef.replayBundleDigest !== actualBundleDigest) {
      return { ok: false, reason: "replay_bundle_digest_mismatch" };
    }
    storedPlanDigest = planRef.planDigest;
  } catch {
    return { ok: false, reason: "plan_ref_invalid" };
  }

  const bundle = parsedRaw as BuildImportReplayBundle | BuildImportReplayBundleV2;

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

  const scoreInput: ScoreBuildEvidenceInput = {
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
  };

  if (isV1) {
    const evaluation = scoreBuildEvidenceItems(scoreInput);
    const storedReportText = utf8Decoder.decode(reportRead.bytes);
    const replayedReportText = utf8Decoder.decode(encodeBuildReport(evaluation.report));
    return {
      ok: true,
      importId: bundle.importId,
      historicalOnly: true,
      replayBundleVersion: 1,
      evaluation,
      reportDigestMatches: storedReportText === replayedReportText,
      replayBundleDigest: actualBundleDigest,
      replayLimits: [
        ...bundle.replayLimits,
        "replayed-offline-without-original-source-access",
      ],
      capabilityGap: bundle.capabilityGap,
    };
  }

  // Explicit v2 decoder: NEVER falls back to v1 on missing/corrupted profile selection or snapshot.
  const v2 = bundle as BuildImportReplayBundleV2;
  if (
    typeof v2.planDigest !== "string" ||
    v2.evaluationProfileSelection === undefined ||
    v2.evaluationProfileSnapshot === undefined
  ) {
    return {
      ok: false,
      reason: "evaluation_profile_v2_invalid",
      detail: "v2 replay bundle is missing planDigest, evaluationProfileSelection, or evaluationProfileSnapshot",
    };
  }
  if (storedPlanDigest !== undefined && storedPlanDigest !== v2.planDigest) {
    return {
      ok: false,
      reason: "selection_plan_mismatch",
      detail: "import-plan-ref.json planDigest does not match v2 replay bundle planDigest",
    };
  }

  const verifiedSelection = verifyRecordedEvaluationProfileSelection(
    v2.evaluationProfileSelection,
    v2.planDigest,
    v2.evaluationProfileSnapshot,
  );
  if (!verifiedSelection.ok) {
    return {
      ok: false,
      reason: verifiedSelection.reason,
      detail: verifiedSelection.detail,
    };
  }

  const recordedSel = verifiedSelection.selection;
  if (!isBuildSuccessProfileTriple(recordedSel.triple)) {
    return {
      ok: false,
      reason: "plan_triple_incompatible_with_build_success",
      detail: "recorded selection triple is not supported by the build.success adapter",
    };
  }
  let evaluation: ReturnType<typeof scoreBuildEvidenceItems>;
  let registrySnapshotChanged: boolean | undefined;

  if (options?.evaluationProfileRegistry !== undefined) {
    const reg = options.evaluationProfileRegistry;
    registrySnapshotChanged = reg.registrySnapshotDigest !== recordedSel.registrySnapshotDigest;
    const resolved = resolveEvaluationProfile<
      ScoreBuildEvidenceInput,
      ReturnType<typeof scoreBuildEvidenceItems>
    >(
      reg,
      {
        triple: recordedSel.triple,
        planDigest: recordedSel.planDigest,
        selectionReason: "offline-replay-exact-recorded-profile",
        expectedProfile: recordedSel.profile,
        expectedImplementationDigest: recordedSel.implementationDigest,
      },
    );
    if (!resolved.ok) {
      return {
        ok: false,
        reason: resolved.reason,
        detail: resolved.detail,
      };
    }
    const bindingCheck = verifyBuildSuccessImplementationBinding(resolved.implementation);
    if (!bindingCheck.ok) {
      return {
        ok: false,
        reason: bindingCheck.reason,
        detail: bindingCheck.detail,
      };
    }
    // Preserve Core evidence before any hook or evaluator can change nested data.
    const coreInput = structuredClone(scoreInput);
    const rawOutput = resolved.implementation.evaluate(structuredClone(coreInput));
    const verifiedOutput = verifyBuildSuccessProfileOutput(coreInput, rawOutput);
    if (!verifiedOutput.ok) {
      return {
        ok: false,
        reason: "core_normative_mismatch",
        detail: verifiedOutput.detail,
      };
    }
    evaluation = verifiedOutput.output;
  } else {
    // Offline replay without an external registry: only allow the built-in adapter if
    // both profile identity AND implementation digest match the recorded selection verbatim.
    if (
      recordedSel.profile.profileId !== BUILD_SUCCESS_PROFILE_IDENTITY.profileId ||
      recordedSel.profile.revision !== BUILD_SUCCESS_PROFILE_IDENTITY.revision
    ) {
      return {
        ok: false,
        reason: "missing_implementation",
        detail: `Offline replay requires registry supplying ${recordedSel.profile.profileId}@${recordedSel.profile.revision}`,
      };
    }
    if (recordedSel.implementationDigest !== BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST) {
      return {
        ok: false,
        reason: "implementation_digest_mismatch",
        detail: `Built-in implementation digest does not match recorded ${recordedSel.implementationDigest}`,
      };
    }
    evaluation = scoreBuildEvidenceItems(scoreInput);
  }

  const storedReportText = utf8Decoder.decode(reportRead.bytes);
  const replayedReportText = utf8Decoder.decode(encodeBuildReport(evaluation.report));
  const reportDigestMatches = storedReportText === replayedReportText;
  if (!reportDigestMatches) {
    return {
      ok: false,
      reason: "replay_report_digest_mismatch",
      detail: "replayed v2 report does not match the stored import-report.json",
    };
  }

  return {
    ok: true,
    importId: bundle.importId,
    historicalOnly: true,
    replayBundleVersion: 2,
    evaluation,
    reportDigestMatches: true,
    replayBundleDigest: actualBundleDigest,
    replayLimits: [
      ...bundle.replayLimits,
      "replayed-offline-without-original-source-access",
    ],
    capabilityGap: bundle.capabilityGap,
    evaluationProfileSelection: recordedSel,
    ...(registrySnapshotChanged !== undefined ? { registrySnapshotChanged } : {}),
  };
}
