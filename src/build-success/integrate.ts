/**
 * End-to-end integration binding verified bootstrap (B-EXT-02.1), captured
 * LocalSubject (B-EXT-01), build.success evaluation, and atomic run publishing
 * into the B-EXT-01 run store (.sqf/runs/<runId> + complete.json + latest).
 *
 * Historical records never grant new authorization.
 * Failures before publication leave any previous `latest` pointer untouched.
 * Never produces a Gate decision or a whole-product completeness claim.
 */

import type { BootstrapSuccess } from "../ext/bootstrap.js";
import { canonicalJsonBytes } from "../ext/canonical.js";
import { publishLocalRun, readAndVerifyLatestRun } from "../local-subject/publish.js";
import type { LocalSubject, PublishRunResult } from "../local-subject/types.js";
import { encodeBuildReport, encodeBuildSubjectV2, encodeBuildUse } from "./codec.js";
import { evaluateBuildSuccess } from "./evaluate.js";
import { BuildContractError, canonicalBuildDigest, utf8Encode } from "./json.js";
import { toBuildSubjectV2 } from "./subject-adapter.js";
import type {
  BuildDelivery,
  BuildEvaluationOutput,
  IndependentBuildReview,
  TrustedBuildPlan,
} from "./types.js";

export interface PublishBuildSuccessRunInput {
  readonly worktreeRoot: string;
  readonly runId: string;
  readonly bootstrap: BootstrapSuccess;
  readonly localSubject: LocalSubject;
  readonly plan: TrustedBuildPlan;
  readonly deliveries: readonly BuildDelivery[];
  readonly review: IndependentBuildReview;
  readonly beforeLatestUpdateHook?: (runDir: string) => void;
}

export type PublishBuildSuccessRunResult =
  | {
      readonly ok: true;
      readonly evaluation: BuildEvaluationOutput;
      readonly published: Extract<PublishRunResult, { ok: true }>;
      readonly planDigest: string;
      readonly lockDigest: string;
      readonly historicalOnly: true;
    }
  | {
      readonly ok: false;
      readonly reason: string;
      readonly detail?: string;
    };

export function evaluateAndPublishBuildSuccess(
  input: PublishBuildSuccessRunInput,
): PublishBuildSuccessRunResult {
  // Bind localSubject to verified bootstrap before evaluating anything.
  if (input.localSubject.product.id !== input.bootstrap.effective.product) {
    return {
      ok: false,
      reason: "product_binding_mismatch",
      detail: `${input.localSubject.product.id} !== ${input.bootstrap.effective.product}`,
    };
  }
  if (input.localSubject.manifestDigest !== input.bootstrap.effective.context) {
    return {
      ok: false,
      reason: "context_binding_mismatch",
      detail: `${input.localSubject.manifestDigest} !== ${input.bootstrap.effective.context}`,
    };
  }
  if (input.plan.subject.manifestDigest !== input.localSubject.manifestDigest) {
    return {
      ok: false,
      reason: "plan_subject_mismatch",
      detail: `${input.plan.subject.manifestDigest} !== ${input.localSubject.manifestDigest}`,
    };
  }

  let evaluation: BuildEvaluationOutput;
  try {
    evaluation = evaluateBuildSuccess({
      plan: input.plan,
      deliveries: input.deliveries,
      review: input.review,
      bootstrap: input.bootstrap,
    });
  } catch (err) {
    const code = err instanceof BuildContractError ? err.code : "evaluation_error";
    return {
      ok: false,
      reason: code,
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  const subjectV2 = toBuildSubjectV2(input.localSubject);
  const planDigest = canonicalBuildDigest(input.plan);
  const lockDigest = input.bootstrap.lockDigest;

  const extraFiles: Record<string, Uint8Array> = {
    "build-subject-v2.json": encodeBuildSubjectV2(subjectV2),
    "build-plan.json": utf8Encode(JSON.stringify(input.plan)),
    "build-plan-ref.json": canonicalJsonBytes({
      schema: "sqf-build-plan-ref/1",
      planDigest,
      lockDigest,
      policyDigest: input.bootstrap.policyBundleDigest,
      effectiveDigest: input.bootstrap.effectiveDigest,
      manifestDigest: input.localSubject.manifestDigest,
      historicalOnly: true,
    }),
    "build-effective.json": canonicalJsonBytes(input.bootstrap.effective),
    "build-lock.json": canonicalJsonBytes(input.bootstrap.lock),
    "build-uses.json": utf8Encode(`[${evaluation.uses.map((u) => new TextDecoder().decode(encodeBuildUse(u))).join(",")}]`),
    "build-report.json": encodeBuildReport(evaluation.report),
  };

  const published = publishLocalRun({
    worktreeRoot: input.worktreeRoot,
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

  const verified = readAndVerifyLatestRun(input.worktreeRoot);
  if (!verified.ok || verified.pointer.runId !== input.runId) {
    return {
      ok: false,
      reason: verified.ok ? "latest_pointer_mismatch" : verified.reason,
      ...(verified.ok ? {} : verified.detail !== undefined ? { detail: verified.detail } : {}),
    };
  }

  return {
    ok: true,
    evaluation,
    published,
    planDigest,
    lockDigest,
    historicalOnly: true,
  };
}
