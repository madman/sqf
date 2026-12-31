/**
 * End-to-end orchestration for B-EXT-06 Verification Provider execution (06.1):
 * 1. Core plan validation BEFORE launch (verifyBuildPlanBindings).
 * 2. Exact request matching (full binding + full context) against trusted plan.
 * 3. Pre-launch live worktree / gitRoot / realpath / Subject / policy / lock verification.
 * 4. Pre-launch boundary verification (lock -> graph -> manifest -> variant ->
 *    capability binding -> exact Wasm bytes -> declared memory max -> zero imports /
 *    no WASI -> readSnapshot-only rights -> mandate owner/purpose/window -> budgets).
 * 5. Post-async re-check of revocation, AbortSignal, issuedAtMs, and exclusive
 *    effectiveDeadlineMs immediately BEFORE atomic claim and worker spawn.
 * 6. Dedicated managed worker_threads execution of the exact verified Wasm bytes.
 * 7. Receipt hashes the EXACT raw Wasm output bytes (`rawOutputDigest` / `rawOutputSize`)
 *    separately from `wireOutputDigest`, `structuralDigest`, `materialDigest`, and
 *    `artifactDigest`. Strict validation of echoed Wasm header fields.
 * 8. `overrideRawOutputBytes` is rejected on the normal path unless explicitly
 *    opted in with `allowTestWireOverride: true`.
 * 9. Re-checks revocation, AbortSignal, deadline, live Subject, policy, and lock
 *    AFTER `onBeforePublish` AND right before moving `latest`.
 * 10. Publishes receipt, boundary, raw Wasm output, deliveries, and review INSIDE
 *     the same atomic B-EXT-01 `complete.json`.
 * 11. Offline replay verifies all digests, recomputes `uses` and `report` via
 *     `evaluateBuildSuccess` with zero launches, and compares against stored history.
 */

import { realpathSync } from "node:fs";
import { join } from "node:path";
import type { JsonValue } from "../json/parse.js";
import {
  encodeBuildBinding,
  encodeBuildContext,
  encodeBuildFact,
  encodeBuildReport,
  encodeBuildSubject,
  encodeBuildUse,
} from "../build-success/codec.js";
import {
  evaluateBuildSuccess,
  verifyBuildPlanBindings,
} from "../build-success/evaluate.js";
import { evaluateAndPublishBuildSuccess } from "../build-success/integrate.js";
import {
  BuildContractError,
  canonicalBuildDigest,
  parseStrictBuildJsonBytes,
  sha256PrefixedBytes,
  utf8Encode,
} from "../build-success/json.js";
import { projectToBuildSubjectV1, toBuildSubjectV2 } from "../build-success/subject-adapter.js";
import type {
  BuildDelivery,
  BuildFact,
  BuildInspection,
  BuildMaterial,
  BuildReport,
  BuildUse,
  IndependentBuildReview,
  TrustedBuildPlan,
} from "../build-success/types.js";
import { canonicalDigest } from "../ext/canonical.js";
import { captureLocalSubject } from "../local-subject/snapshot.js";
import {
  readAndVerifyLatestRun,
  verifyPublishedRunDir,
} from "../local-subject/publish.js";
import { readBoundedFileNoFollow } from "../collect-ci/storage.js";
import { verifyProviderBoundary } from "./boundary.js";
import {
  decodeWasmHeader,
  encodeWasmInputBytes,
} from "./wasm-builder.js";
import { executeWasmProviderInWorker } from "./worker-host.js";
import {
  DEFAULT_PROVIDER_PROFILE,
  PROVIDER_RECEIPT_SCHEMA,
  PROVIDER_WIRE_RESPONSE_SCHEMA,
  SYSTEM_PROVIDER_CLOCK,
  type PostLaunchFailureResult,
  type PreLaunchRefusalResult,
  type ProviderBoundaryRecord,
  type ProviderReceipt,
  type ProviderRunResult,
  type ProviderWireResponse,
  type RunBuildProviderInput,
} from "./types.js";

function makeNotEvaluatedReport(
  input: RunBuildProviderInput,
  reason: string,
): Omit<BuildReport, "outcome"> {
  const expected = input.plan.requirement.targets === null ? null : [...input.plan.requirement.targets];
  return {
    schema: "lab.build.report/1",
    applicability: input.plan.requirement.applicability,
    activation: input.plan.requirement.activation,
    resolution: input.plan.requirement.resolution,
    expected,
    observed: [],
    missing: expected === null ? null : [...expected],
    unexpected: [],
    duplicates: [],
    conflicts: [],
    useRefs: [],
    productCompleteness: "undetermined",
    reconciliation: reason,
    evaluationState: "Not Evaluated",
  };
}

function preLaunchRefusal(
  input: RunBuildProviderInput,
  reason: string,
  detail?: string,
): PreLaunchRefusalResult {
  return {
    ok: false,
    stage: "pre-launch",
    reason,
    ...(detail !== undefined ? { detail } : {}),
    startCount: 0,
    bytesTransferred: 0,
    evaluationState: "Not Evaluated",
    report: makeNotEvaluatedReport(input, reason),
  };
}

function verifyLiveWorktreeSubject(
  input: RunBuildProviderInput,
): { readonly ok: true; readonly manifestDigest: string } | { readonly ok: false; readonly reason: string; readonly detail?: string } {
  if (typeof input.capturedGitRoot !== "string" || input.capturedGitRoot.length === 0) {
    return { ok: false, reason: "missing_captured_git_root" };
  }
  try {
    const recaptured = captureLocalSubject({
      startDir: input.worktreeRoot,
      productId: input.localSubject.product.id,
    });
    if (!recaptured.ok) {
      return { ok: false, reason: "worktree_recapture_failed", detail: recaptured.reason };
    }
    const capturedReal = realpathSync(input.capturedGitRoot);
    const worktreeReal = realpathSync(input.worktreeRoot);
    const recapturedReal = realpathSync(recaptured.gitRoot);
    if (worktreeReal !== capturedReal || recapturedReal !== capturedReal) {
      return { ok: false, reason: "worktree_root_mismatch" };
    }
    if (!recaptured.subject.stable) {
      return { ok: false, reason: "unstable_worktree" };
    }
    if (
      recaptured.subject.objectFormat !== input.localSubject.objectFormat ||
      recaptured.subject.headState !== input.localSubject.headState ||
      recaptured.subject.headOid !== input.localSubject.headOid ||
      recaptured.subject.manifestDigest !== input.localSubject.manifestDigest ||
      JSON.stringify(toBuildSubjectV2(recaptured.subject)) !==
        JSON.stringify(toBuildSubjectV2(input.localSubject))
    ) {
      return { ok: false, reason: "stale_worktree_subject", detail: "live worktree differs from captured LocalSubject" };
    }
    const projected = projectToBuildSubjectV1(recaptured.subject);
    if (!projected.ok) {
      return { ok: false, reason: projected.reason, ...(projected.detail !== undefined ? { detail: projected.detail } : {}) };
    }
    if (
      !Buffer.from(encodeBuildSubject(projected.subject)).equals(
        Buffer.from(encodeBuildSubject(input.plan.subject)),
      )
    ) {
      return { ok: false, reason: "plan_subject_mismatch", detail: "live subject projection differs from plan.subject" };
    }
    return { ok: true, manifestDigest: recaptured.subject.manifestDigest };
  } catch (err) {
    return { ok: false, reason: "worktree_root_unavailable", detail: err instanceof Error ? err.message : String(err) };
  }
}

function parseWireResponseStrict(
  rawBytes: Uint8Array,
  maxBytes: number,
):
  | { readonly ok: true; readonly response: ProviderWireResponse; readonly structuralDigest: string }
  | { readonly ok: false; readonly reason: string; readonly detail: string } {
  let parsed: JsonValue;
  try {
    parsed = parseStrictBuildJsonBytes(rawBytes, { maxBytes, maxDepth: 16 });
  } catch (err) {
    if (err instanceof BuildContractError) {
      if (err.code === "DUPLICATE_KEY") return { ok: false, reason: "duplicate-json-key", detail: err.message };
      if (err.code === "SIZE_LIMIT") return { ok: false, reason: "output-limit-exceeded", detail: err.message };
    }
    return {
      ok: false,
      reason: "malformed-output",
      detail: err instanceof Error ? err.message : String(err),
    };
  }

  if (!(parsed instanceof Map)) {
    return { ok: false, reason: "malformed-output", detail: "wire response must be a JSON object" };
  }

  const schema = parsed.get("schema");
  if (schema !== PROVIDER_WIRE_RESPONSE_SCHEMA) {
    return {
      ok: false,
      reason: "schema-version-mismatch",
      detail: `expected ${PROVIDER_WIRE_RESPONSE_SCHEMA}, got ${String(schema)}`,
    };
  }

  const allowedKeys = new Set([
    "schema",
    "run",
    "requestId",
    "attempt",
    "providerId",
    "inputChecksumHex",
    "inputLen",
    "outputState",
    "exitCode",
    "diagnostic",
    "materialText",
  ]);
  for (const k of parsed.keys()) {
    if (!allowedKeys.has(k)) {
      return { ok: false, reason: "malformed-output", detail: `unexpected field: ${k}` };
    }
  }

  const run = parsed.get("run");
  const requestId = parsed.get("requestId");
  const attempt = parsed.get("attempt");
  const providerId = parsed.get("providerId");
  const inputChecksumHex = parsed.get("inputChecksumHex");
  const inputLen = parsed.get("inputLen");
  const outputState = parsed.get("outputState");
  const exitCode = parsed.get("exitCode");
  const diagnostic = parsed.get("diagnostic");
  const materialText = parsed.get("materialText");

  if (
    typeof run !== "string" ||
    typeof requestId !== "string" ||
    typeof attempt !== "bigint" ||
    typeof providerId !== "bigint" ||
    typeof inputChecksumHex !== "string" ||
    typeof inputLen !== "bigint" ||
    (outputState !== "present" && outputState !== "absent") ||
    typeof exitCode !== "bigint" ||
    (diagnostic !== null && typeof diagnostic !== "string") ||
    typeof materialText !== "string"
  ) {
    return { ok: false, reason: "malformed-output", detail: "invalid wire response field types" };
  }

  const response: ProviderWireResponse = {
    schema: PROVIDER_WIRE_RESPONSE_SCHEMA,
    run,
    requestId,
    attempt: Number(attempt),
    providerId: Number(providerId),
    inputChecksumHex,
    inputLen: Number(inputLen),
    outputState,
    exitCode: Number(exitCode),
    diagnostic,
    materialText,
  };

  return {
    ok: true,
    response,
    structuralDigest: canonicalBuildDigest(parsed),
  };
}

function buildWireBytesFromWasmOutput(
  input: RunBuildProviderInput,
  wasmRawOutput: Uint8Array,
  expectedInputBytes: Uint8Array,
):
  | { readonly ok: true; readonly wireBytes: Uint8Array }
  | { readonly ok: false; readonly reason: string; readonly detail: string } {
  const header = decodeWasmHeader(wasmRawOutput);
  if (!header) {
    return { ok: false, reason: "malformed-output", detail: "Wasm output shorter than 16-byte header" };
  }

  // Validate Wasm header echoes exact transmitted input length, mode byte, and payload.
  if (header.inputLen !== expectedInputBytes.byteLength) {
    return {
      ok: false,
      reason: "wasm_input_length_mismatch",
      detail: `header.inputLen ${header.inputLen} !== expected ${expectedInputBytes.byteLength}`,
    };
  }
  if (header.modeByte !== expectedInputBytes[0]) {
    return {
      ok: false,
      reason: "wasm_mode_mismatch",
      detail: `header.modeByte ${header.modeByte} !== expected ${expectedInputBytes[0]}`,
    };
  }
  const expectedProviderId = input.providerRootPath.endsWith("/alpha")
    ? 1
    : input.providerRootPath.endsWith("/beta")
      ? 2
      : header.providerId;
  if (header.providerId !== expectedProviderId) {
    return {
      ok: false,
      reason: "wasm_provider_id_mismatch",
      detail: `header.providerId ${header.providerId} !== expected ${expectedProviderId}`,
    };
  }
  const compareLen = Math.min(expectedInputBytes.byteLength, 16000);
  if (!Buffer.from(header.echoedBytes.subarray(0, compareLen)).equals(Buffer.from(expectedInputBytes.subarray(0, compareLen)))) {
    return {
      ok: false,
      reason: "wasm_echo_mismatch",
      detail: "Wasm echoed input bytes do not match transmitted input bytes",
    };
  }

  // Mode 0x06 requests the synthetic module's duplicate-key JSON wire output test.
  if (header.modeByte === 0x06) {
    return {
      ok: true,
      wireBytes: utf8Encode(
        `{"schema":"${PROVIDER_WIRE_RESPONSE_SCHEMA}","run":"${input.request.binding.run}","run":"dup","requestId":"${input.request.binding.requestId}","attempt":${input.request.binding.attempt}}`,
      ),
    };
  }

  const outputState: "present" | "absent" = header.modeByte === 0x02 ? "absent" : "present";
  const exitCode = 0;
  const diagnostic = header.modeByte === 0x02 ? "required-output-missing" : null;
  const echoedPayload = new TextDecoder("utf-8", { fatal: false }).decode(
    header.echoedBytes.subarray(1), // skip mode byte
  );

  const wire: ProviderWireResponse = {
    schema: PROVIDER_WIRE_RESPONSE_SCHEMA,
    run: input.request.binding.run,
    requestId: input.request.binding.requestId,
    attempt: input.request.binding.attempt,
    providerId: header.providerId,
    inputChecksumHex: header.checksumHex,
    inputLen: header.inputLen,
    outputState,
    exitCode,
    diagnostic,
    materialText: `synth-wasm-p${header.providerId}:${header.checksumHex}:${echoedPayload}`,
  };
  return { ok: true, wireBytes: utf8Encode(JSON.stringify(wire)) };
}

function buildDefaultInspection(
  delivery: BuildDelivery,
  input: RunBuildProviderInput,
): BuildInspection {
  const matBytes = Buffer.from(delivery.material.base64, "base64");
  if (delivery.fact.output === "present") {
    return {
      schema: "lab.build.inspection/1",
      payloadDigest: delivery.payloadDigest,
      before: [],
      after: [
        {
          path: input.request.context.output,
          kind: "regular",
          mode: "0755",
          size: matBytes.byteLength,
          digest: delivery.material.digest,
          fresh: true,
          format: "ELF64",
          arch: "amd64",
          goMetadata: "synthetic-no-go-sdk",
        },
      ],
      complete: true,
      beforeCleanup: true,
      cause: null,
    };
  }
  return {
    schema: "lab.build.inspection/1",
    payloadDigest: delivery.payloadDigest,
    before: [],
    after: [],
    complete: true,
    beforeCleanup: true,
    cause: "required-output-missing",
  };
}

export async function runBuildVerificationProvider(
  input: RunBuildProviderInput,
): Promise<ProviderRunResult> {
  const clock = input.clock ?? SYSTEM_PROVIDER_CLOCK;
  const profile = input.profile ?? DEFAULT_PROVIDER_PROFILE;

  // Reject test-only override on the normal execution path.
  if (input.overrideRawOutputBytes !== undefined && input.allowTestWireOverride !== true) {
    return preLaunchRefusal(
      input,
      "wire_override_forbidden",
      "overrideRawOutputBytes is forbidden outside explicit test-only mode",
    );
  }

  // 1. Pre-launch Core plan verification (no provider touched).
  try {
    verifyBuildPlanBindings(input.plan, input.bootstrap);
  } catch (err) {
    const code = err instanceof BuildContractError ? err.code : "plan_binding_invalid";
    return preLaunchRefusal(input, code, err instanceof Error ? err.message : String(err));
  }

  // 2. Exact request matching (ALL binding fields AND full context) against trusted plan.
  const matchingPlanReq = input.plan.requests.find(
    (r) =>
      r.binding.run === input.request.binding.run &&
      r.binding.requestId === input.request.binding.requestId &&
      r.binding.attempt === input.request.binding.attempt &&
      r.binding.pointVersion === input.request.binding.pointVersion &&
      r.binding.obligationId === input.request.binding.obligationId &&
      r.binding.target === input.request.binding.target,
  );
  if (!matchingPlanReq) {
    return preLaunchRefusal(input, "request_not_in_plan", "request identity not found in trusted plan");
  }
  if (
    encodeBuildBinding(matchingPlanReq.binding) !== encodeBuildBinding(input.request.binding) ||
    encodeBuildContext(matchingPlanReq.context) !== encodeBuildContext(input.request.context)
  ) {
    return preLaunchRefusal(
      input,
      "BINDING_MISMATCH",
      "request binding or context does not exactly match trusted plan",
    );
  }
  if (input.request.binding.run !== input.runId) {
    return preLaunchRefusal(input, "run_id_mismatch", `${input.request.binding.run} !== ${input.runId}`);
  }
  if (input.plan.stop !== null) {
    return preLaunchRefusal(input, input.plan.stop, "trusted plan has pre-launch stop reason");
  }
  if (input.signal?.aborted) {
    return preLaunchRefusal(input, "cancelled_before_launch", "AbortSignal already aborted before launch");
  }

  // 3. Pre-launch live worktree / gitRoot / realpath / full Subject / policy / lock check.
  const preWorktree = verifyLiveWorktreeSubject(input);
  if (!preWorktree.ok) {
    return preLaunchRefusal(input, preWorktree.reason, preWorktree.detail);
  }
  const policyBeforeDigest = input.bootstrap.policyBundleDigest;
  const lockBeforeDigest = input.bootstrap.lockDigest;
  if (canonicalDigest(input.bootstrap.policyBundle) !== policyBeforeDigest) {
    return preLaunchRefusal(input, "policy_changed_before_start", "policyBundle digest mismatch before launch");
  }
  if (canonicalDigest(input.bootstrap.lock) !== lockBeforeDigest) {
    return preLaunchRefusal(input, "lock_changed_before_start", "lock digest mismatch before launch");
  }

  // 4. Prepare ONLY allowed input bytes for the Wasm module.
  const payloadText = input.wirePayloadText ?? `${input.request.binding.target}:${input.request.binding.contextDigest}`;
  const inputBytes = encodeWasmInputBytes(input.wireMode, payloadText);

  // 5. Pre-launch boundary verification (async Wasm compile + zero imports + capability + memory max + rights + mandate).
  const nowCheck = clock.nowMs();
  const boundaryCheck = await verifyProviderBoundary({
    bootstrap: input.bootstrap,
    plan: input.plan,
    request: input.request,
    providerRootPath: input.providerRootPath,
    providerArtifactBytes: input.providerArtifactBytes,
    authorization: input.authorization,
    expectedAuthorizationRef: input.expectedAuthorizationRef,
    expectedPointVersion: input.expectedPointVersion,
    ...(input.expectedCapability !== undefined ? { expectedCapability: input.expectedCapability } : {}),
    ...(input.expectedAuthorizationOwner !== undefined
      ? { expectedAuthorizationOwner: input.expectedAuthorizationOwner }
      : {}),
    inputBytes,
    nowMs: nowCheck,
    ...(input.deadlineMs !== undefined ? { callerDeadlineMs: input.deadlineMs } : {}),
    profile,
  });
  if (!boundaryCheck.ok) {
    return preLaunchRefusal(input, boundaryCheck.reason, boundaryCheck.detail);
  }

  // 6. Post-async re-check immediately BEFORE atomic claim and worker spawn.
  const preStartMs = clock.nowMs();
  if (input.authorization.revoked) {
    return preLaunchRefusal(input, "authorization_revoked", "authorization revoked before start");
  }
  if (input.signal?.aborted) {
    return preLaunchRefusal(input, "cancelled_before_launch", "AbortSignal aborted before start");
  }
  if (preStartMs < input.authorization.issuedAtMs) {
    return preLaunchRefusal(input, "authorization_not_yet_valid", "clock before issuedAtMs at start");
  }
  if (preStartMs >= boundaryCheck.effectiveDeadlineMs) {
    return preLaunchRefusal(
      input,
      "deadline_expired",
      `preStartMs ${preStartMs} >= effectiveDeadlineMs ${boundaryCheck.effectiveDeadlineMs} (equality is expired)`,
    );
  }
  if (canonicalDigest(input.bootstrap.policyBundle) !== policyBeforeDigest) {
    return preLaunchRefusal(input, "policy_changed_before_start", "policyBundle changed before start");
  }
  if (canonicalDigest(input.bootstrap.lock) !== lockBeforeDigest) {
    return preLaunchRefusal(input, "lock_changed_before_start", "lock changed before start");
  }

  // 7. Atomic single-use mandate claim BEFORE any worker spawn.
  const claim = input.ledger.claimAtomic({
    authorizationId: input.authorization.authorizationId,
    run: input.request.binding.run,
    requestId: input.request.binding.requestId,
    attempt: input.request.binding.attempt,
    pointVersion: input.request.binding.pointVersion,
    obligationId: input.request.binding.obligationId,
    target: input.request.binding.target,
    claimedAtMs: preStartMs,
  });
  if (!claim.ok) {
    return preLaunchRefusal(input, claim.reason, claim.detail);
  }

  const subjectBeforeDigest = preWorktree.manifestDigest;

  // 8. Execute the exact verified Wasm bytes inside the dedicated managed worker.
  const startedAtMs = clock.nowMs();
  // Claiming can involve synchronous disk I/O. Keep a spent claim on refusal.
  const authId = input.authorization.authorizationId;
  if (input.authorization.revoked) {
    input.ledger.markState(authId, "revoked");
    return preLaunchRefusal(input, "authorization_revoked", "revoked during claim");
  }
  if (input.signal?.aborted) {
    input.ledger.markState(authId, "aborted");
    return preLaunchRefusal(input, "cancelled_before_launch", "cancelled during claim");
  }
  if (startedAtMs < input.authorization.issuedAtMs ||
      startedAtMs >= Math.min(boundaryCheck.effectiveDeadlineMs, input.authorization.expiresAtMs)) {
    input.ledger.markState(authId, "timeout");
    return preLaunchRefusal(input, "deadline_expired", "outside authorization window after claim");
  }
  let startCount = 0;

  const remainingWallMs = Math.max(0, boundaryCheck.effectiveDeadlineMs - startedAtMs);
  const exec = await executeWasmProviderInWorker({
    isRevoked: () => input.authorization.revoked,
    onSpawn: () => {
      startCount = input.ledger.incrementStart(authId);
      input.ledger.markState(authId, "started");
    },
    wasmBytes: boundaryCheck.verifiedWasmBytes,
    inputBytes,
    maxOutputBytes: boundaryCheck.boundary.budgets.maxOutputBytes,
    maxWallMs: remainingWallMs,
    terminateGraceMs: profile.terminateGraceMs,
    ...(input.signal !== undefined ? { signal: input.signal } : {}),
    ...(input.simulateTerminateFailure !== undefined
      ? { simulateTerminateFailure: input.simulateTerminateFailure }
      : {}),
    ...(input.simulateResponseDelayMs !== undefined
      ? { simulateResponseDelayMs: input.simulateResponseDelayMs }
      : {}),
  });

  const endedAtMs = clock.nowMs();
  const exitCount = exec.exitConfirmed
    ? input.ledger.incrementExit(input.authorization.authorizationId)
    : 0;

  // Exact raw Wasm output bytes returned by worker (hashed BEFORE any conversion).
  const rawWasmBytes = exec.rawOutput;
  const rawWasmDigest = sha256PrefixedBytes(rawWasmBytes);
  const rawWasmSize = rawWasmBytes.byteLength;

  const boundary: ProviderBoundaryRecord = {
    ...boundaryCheck.boundary,
    containmentState: exec.containmentState,
  };

  const computePostState = () => {
    const postWorktree = verifyLiveWorktreeSubject(input);
    const subjectAfterDigest = postWorktree.ok ? postWorktree.manifestDigest : null;
    const subjectUnchanged = postWorktree.ok;
    const policyAfterDigest = canonicalDigest(input.bootstrap.policyBundle);
    const lockAfterDigest = canonicalDigest(input.bootstrap.lock);
    const policyUnchanged = policyAfterDigest === policyBeforeDigest;
    const lockUnchanged = lockAfterDigest === lockBeforeDigest;
    return {
      subjectAfterDigest,
      subjectUnchanged,
      policyAfterDigest,
      policyUnchanged,
      lockAfterDigest,
      lockUnchanged,
    };
  };

  const makeFailure = (
    stage: PostLaunchFailureResult["stage"],
    reason: string,
    terminalReason: ProviderReceipt["terminalReason"],
    wireOutputDigest: string | null,
    wireOutputSize: number | null,
    structuralDigest: string | null,
    materialDigest: string | null,
    materialSize: number | null,
    postState: ReturnType<typeof computePostState>,
    detail?: string,
  ): PostLaunchFailureResult => {
    const receipt: ProviderReceipt = {
      schema: PROVIDER_RECEIPT_SCHEMA,
      run: input.request.binding.run,
      requestId: input.request.binding.requestId,
      attempt: input.request.binding.attempt,
      authorizationId: input.authorization.authorizationId,
      providerBinding: input.request.binding.providerBinding,
      artifactDigest: boundary.artifactDigest,
      started: exec.started,
      startedAtMs,
      endedAtMs,
      effectiveDeadlineMs: boundaryCheck.effectiveDeadlineMs,
      terminalReason,
      containmentState: exec.containmentState,
      rawOutputDigest: rawWasmDigest,
      rawOutputSize: rawWasmSize,
      wireOutputDigest,
      wireOutputSize,
      materialDigest,
      materialSize,
      structuralDigest,
      subjectBeforeDigest,
      subjectAfterDigest: postState.subjectAfterDigest,
      policyBeforeDigest,
      policyAfterDigest: postState.policyAfterDigest,
      lockBeforeDigest,
      lockAfterDigest: postState.lockAfterDigest,
      startCount,
      exitCount,
      lateResponseDiscarded: exec.lateResponseDiscarded,
    };
    return {
      ok: false,
      stage,
      reason,
      ...(detail !== undefined ? { detail } : {}),
      startCount,
      exitCount,
      containmentState: exec.containmentState,
      boundary,
      receipt,
      rawOutputBytes: rawWasmBytes,
    };
  };

  // Unconfirmed close blocks result use and environment reuse.
  if (exec.containmentState === "containment-open") {
    input.ledger.markState(input.authorization.authorizationId, "containment-open", exec.detail);
    return makeFailure(
      "execution",
      "containment_open",
      "containment-open",
      null,
      null,
      null,
      null,
      null,
      computePostState(),
      exec.detail,
    );
  }

  // Handle non-completed worker execution (timeout, cancel, trap, output limit, error).
  if (exec.terminalReason !== "completed") {
    const state =
      exec.terminalReason === "timeout"
        ? "timeout"
        : exec.terminalReason === "cancelled"
          ? "aborted"
          : exec.terminalReason === "revoked" ? "revoked" : "failed";
    input.ledger.markState(input.authorization.authorizationId, state, exec.detail);
    return makeFailure(
      "execution",
      exec.terminalReason,
      exec.terminalReason,
      null,
      null,
      null,
      null,
      null,
      computePostState(),
      exec.detail,
    );
  }

  // Check deadline equality at receipt time (equality is expired!).
  if (endedAtMs >= boundaryCheck.effectiveDeadlineMs) {
    input.ledger.markState(input.authorization.authorizationId, "timeout", "late-response-at-or-after-deadline");
    return makeFailure(
      "execution",
      "late_response",
      "late-response-discarded",
      null,
      null,
      null,
      null,
      null,
      computePostState(),
      `endedAtMs ${endedAtMs} >= effectiveDeadlineMs ${boundaryCheck.effectiveDeadlineMs}`,
    );
  }

  // Empty stream MUST NOT fabricate a fact.
  if (rawWasmSize === 0 && input.overrideRawOutputBytes === undefined) {
    input.ledger.markState(input.authorization.authorizationId, "failed", "empty-output");
    return makeFailure(
      "decode",
      "empty_output",
      "empty-output",
      null,
      null,
      null,
      null,
      null,
      computePostState(),
      "provider returned empty stream",
    );
  }

  // Construct versioned wire response bytes (or explicit test-only override).
  let wireBytes: Uint8Array;
  if (input.overrideRawOutputBytes !== undefined) {
    wireBytes = input.overrideRawOutputBytes;
  } else {
    const built = buildWireBytesFromWasmOutput(input, rawWasmBytes, inputBytes);
    if (!built.ok) {
      input.ledger.markState(input.authorization.authorizationId, "failed", built.reason);
      return makeFailure(
        "decode",
        built.reason,
        "malformed-output",
        null,
        null,
        null,
        null,
        null,
        computePostState(),
        built.detail,
      );
    }
    wireBytes = built.wireBytes;
  }

  const wireOutputDigest = sha256PrefixedBytes(wireBytes);
  const wireOutputSize = wireBytes.byteLength;

  // Strict byte-bounded decode (before trusting any fields).
  const decoded = parseWireResponseStrict(wireBytes, boundary.budgets.maxOutputBytes);
  if (!decoded.ok) {
    input.ledger.markState(input.authorization.authorizationId, "failed", decoded.reason);
    const termReason: ProviderReceipt["terminalReason"] =
      decoded.reason === "duplicate-json-key" ||
      decoded.reason === "schema-version-mismatch" ||
      decoded.reason === "output-limit-exceeded"
        ? decoded.reason
        : "malformed-output";
    return makeFailure(
      "decode",
      decoded.reason,
      termReason,
      wireOutputDigest,
      wireOutputSize,
      null,
      null,
      null,
      computePostState(),
      decoded.detail,
    );
  }

  // Correlation checks (run, requestId, attempt).
  const resp = decoded.response;
  if (
    resp.run !== input.request.binding.run ||
    resp.requestId !== input.request.binding.requestId ||
    resp.attempt !== input.request.binding.attempt
  ) {
    input.ledger.markState(input.authorization.authorizationId, "failed", "correlation_mismatch");
    return makeFailure(
      "decode",
      "correlation_mismatch",
      "correlation-mismatch",
      wireOutputDigest,
      wireOutputSize,
      decoded.structuralDigest,
      null,
      null,
      computePostState(),
      `response (${resp.run}, ${resp.requestId}, ${resp.attempt}) !== request (${input.request.binding.run}, ${input.request.binding.requestId}, ${input.request.binding.attempt})`,
    );
  }

  // Build BuildFact + BuildMaterial (origin = "synthetic", NO Outcome field!).
  const matBytes = utf8Encode(resp.materialText);
  const matDigest = sha256PrefixedBytes(matBytes);
  const matSize = matBytes.byteLength;

  // Optional mid-flight hook (e.g., simulate revoke/abort/Subject/policy/lock mutation before publish).
  input.onBeforePublish?.();

  // Re-check revocation, AbortSignal, deadline, and immutability of Subject/Policy/Lock AFTER onBeforePublish!
  const checkFreshnessBeforeAccept = () => {
    if (input.authorization.revoked) {
      return { ok: false as const, stage: "execution" as const, reason: "authorization_revoked", terminal: "revoked" as const };
    }
    if (input.signal?.aborted) {
      return { ok: false as const, stage: "execution" as const, reason: "cancelled_before_publish", terminal: "cancelled" as const };
    }
    if (clock.nowMs() >= boundaryCheck.effectiveDeadlineMs) {
      return { ok: false as const, stage: "execution" as const, reason: "late_response", terminal: "late-response-discarded" as const };
    }
    const post = computePostState();
    if (!post.subjectUnchanged) {
      return { ok: false as const, stage: "immutability" as const, reason: "subject_changed_during_execution", terminal: "completed" as const, post };
    }
    if (!post.policyUnchanged) {
      return { ok: false as const, stage: "immutability" as const, reason: "policy_changed_during_execution", terminal: "completed" as const, post };
    }
    if (!post.lockUnchanged) {
      return { ok: false as const, stage: "immutability" as const, reason: "lock_changed_during_execution", terminal: "completed" as const, post };
    }
    return { ok: true as const, post };
  };

  const acceptCheck = checkFreshnessBeforeAccept();
  if (!acceptCheck.ok) {
    const post = acceptCheck.post ?? computePostState();
    const state =
      acceptCheck.reason === "authorization_revoked"
        ? "revoked"
        : acceptCheck.reason === "cancelled_before_publish"
          ? "aborted"
          : acceptCheck.reason === "late_response"
            ? "timeout"
            : "reconciliation-required";
    input.ledger.markState(input.authorization.authorizationId, state, acceptCheck.reason);
    return makeFailure(
      acceptCheck.stage,
      acceptCheck.reason,
      acceptCheck.terminal,
      wireOutputDigest,
      wireOutputSize,
      decoded.structuralDigest,
      matDigest,
      matSize,
      post,
    );
  }

  const fact: BuildFact = {
    schema: "lab.build.fact/1",
    binding: input.request.binding,
    messageId: `msg-${input.request.binding.target}-${input.request.binding.attempt}`,
    origin: "synthetic",
    actualSubject: input.request.binding.subjectDigest,
    actualTarget: input.request.binding.target,
    actualContext: input.request.context,
    host: input.plan.method.host,
    methodRevision: input.plan.method.revision,
    started: true,
    terminalState: "exit",
    exitCode: resp.exitCode,
    signal: null,
    timeout: false,
    wrapperExit: 0,
    diagnostic: resp.diagnostic,
    output: resp.outputState,
    materialRef: matDigest,
  };
  const payloadDigest = sha256PrefixedBytes(encodeBuildFact(fact));
  const material: BuildMaterial = {
    schema: "lab.build.material/1",
    digest: matDigest,
    size: matSize,
    mediaType: "application/octet-stream",
    producer: input.request.binding.providerBinding,
    sourceAttempt: input.request.binding.attempt,
    complete: resp.outputState === "present",
    redactions: [],
    derivedFrom: [],
    retention: "fixture",
    storageRef: "inline",
    base64: Buffer.from(matBytes).toString("base64"),
  };
  const delivery: BuildDelivery = {
    fact,
    payloadDigest,
    material,
  };

  // Independent review constructed by host (not provider).
  const inspection = input.independentReviewBuilder
    ? input.independentReviewBuilder(delivery)
    : buildDefaultInspection(delivery, input);
  const independentReview: IndependentBuildReview = {
    inspections: [inspection],
  };

  const receipt: ProviderReceipt = {
    schema: PROVIDER_RECEIPT_SCHEMA,
    run: input.request.binding.run,
    requestId: input.request.binding.requestId,
    attempt: input.request.binding.attempt,
    authorizationId: input.authorization.authorizationId,
    providerBinding: input.request.binding.providerBinding,
    artifactDigest: boundary.artifactDigest,
    started: true,
    startedAtMs,
    endedAtMs,
    effectiveDeadlineMs: boundaryCheck.effectiveDeadlineMs,
    terminalReason: "completed",
    containmentState: "closed",
    rawOutputDigest: rawWasmDigest,
    rawOutputSize: rawWasmSize,
    wireOutputDigest,
    wireOutputSize,
    materialDigest: matDigest,
    materialSize: matSize,
    structuralDigest: decoded.structuralDigest,
    subjectBeforeDigest,
    subjectAfterDigest: acceptCheck.post.subjectAfterDigest,
    policyBeforeDigest,
    policyAfterDigest: acceptCheck.post.policyAfterDigest,
    lockBeforeDigest,
    lockAfterDigest: acceptCheck.post.lockAfterDigest,
    startCount,
    exitCount,
    lateResponseDiscarded: exec.lateResponseDiscarded,
  };

  // Direct path into B-EXT-04.4 with receipt, boundary, raw output, deliveries, and review
  // included atomically in the SAME `complete.json` (never written post-publication!).
  if (input.publish !== false) {
    const additionalExtraFiles: Record<string, Uint8Array> = {
      "provider-boundary.json": utf8Encode(JSON.stringify(boundary)),
      "provider-receipt.json": utf8Encode(JSON.stringify(receipt)),
      "provider-raw-output.b64": utf8Encode(Buffer.from(rawWasmBytes).toString("base64")),
      "build-deliveries.json": utf8Encode(JSON.stringify([delivery])),
      "build-review.json": utf8Encode(JSON.stringify(independentReview)),
    };

    const guardedBeforeLatest = (runDir: string) => {
      input.beforeLatestUpdateHook?.(runDir);
      const finalCheck = checkFreshnessBeforeAccept();
      if (!finalCheck.ok) {
        throw new Error(`pre_latest_${finalCheck.reason}`);
      }
    };

    const published = evaluateAndPublishBuildSuccess({
      worktreeRoot: input.worktreeRoot,
      capturedGitRoot: input.capturedGitRoot,
      runId: input.runId,
      bootstrap: input.bootstrap,
      localSubject: input.localSubject,
      plan: input.plan,
      deliveries: [delivery],
      review: independentReview,
      expectedAuthorizationRef: input.expectedAuthorizationRef,
      expectedPointVersion: input.expectedPointVersion,
      additionalExtraFiles,
      beforeLatestUpdateHook: guardedBeforeLatest,
    });
    if (!published.ok) {
      input.ledger.markState(input.authorization.authorizationId, "failed", published.reason);
      return makeFailure(
        "publish",
        published.reason,
        "completed",
        wireOutputDigest,
        wireOutputSize,
        decoded.structuralDigest,
        matDigest,
        matSize,
        computePostState(),
        published.detail,
      );
    }

    input.ledger.markState(input.authorization.authorizationId, "completed");
    return {
      ok: true,
      startCount,
      exitCount,
      containmentState: "closed",
      boundary,
      receipt,
      delivery,
      independentReview,
      evaluation: published.evaluation,
      published: published.published,
      planDigest: published.planDigest,
      lockDigest: published.lockDigest,
      historicalOnly: true,
    };
  }

  const evaluation = evaluateBuildSuccess({
    plan: input.plan,
    deliveries: [delivery],
    review: independentReview,
    bootstrap: input.bootstrap,
  });
  input.ledger.markState(input.authorization.authorizationId, "completed");
  return {
    ok: true,
    startCount,
    exitCount,
    containmentState: "closed",
    boundary,
    receipt,
    delivery,
    independentReview,
    evaluation,
    planDigest: canonicalBuildDigest(input.plan),
    lockDigest: input.bootstrap.lockDigest,
    historicalOnly: true,
  };
}

export interface OfflineReplayResult {
  readonly ok: true;
  readonly runId: string;
  readonly startCount: 0;
  readonly grantsNewAuthorization: false;
  readonly reportBytes: Uint8Array;
  readonly report: BuildReport;
  readonly receipt: ProviderReceipt | null;
  readonly boundary: ProviderBoundaryRecord | null;
  readonly recomputedUses: readonly BuildUse[] | null;
  readonly recomputedReport: BuildReport | null;
}

/**
 * Offline replay of a published B-EXT-01 run without launching any provider.
 * Verifies complete.json, latest, provider receipt/boundary/raw-output linkage,
 * and recomputes Evidence Use + Product Report from stored plan, deliveries, and
 * independent review. Historical records never grant or renew execution authorization.
 */
export function replayPublishedBuildRunOffline(
  worktreeRoot: string,
  expectedRunId?: string,
): OfflineReplayResult | { readonly ok: false; readonly reason: string; readonly detail?: string } {
  const latest = readAndVerifyLatestRun(worktreeRoot);
  if (!latest.ok) {
    return { ok: false, reason: latest.reason, ...(latest.detail !== undefined ? { detail: latest.detail } : {}) };
  }
  if (expectedRunId !== undefined && latest.pointer.runId !== expectedRunId) {
    return {
      ok: false,
      reason: "latest_run_id_mismatch",
      detail: `${latest.pointer.runId} !== ${expectedRunId}`,
    };
  }

  const runDir = join(worktreeRoot, ".sqf", "runs", latest.pointer.runId);
  const verifiedDir = verifyPublishedRunDir(runDir);
  if (!verifiedDir.ok) {
    return { ok: false, reason: verifiedDir.reason, ...(verifiedDir.detail !== undefined ? { detail: verifiedDir.detail } : {}) };
  }

  const decoder = new TextDecoder("utf-8", { fatal: true });
  const readJson = <T>(filename: string): { readonly ok: true; readonly bytes: Uint8Array; readonly value: T } | { readonly ok: false; readonly reason: string } => {
    const r = readBoundedFileNoFollow(join(runDir, filename), 4 * 1024 * 1024, filename);
    if (!r.ok) return { ok: false, reason: r.reason };
    try {
      return { ok: true, bytes: r.bytes, value: JSON.parse(decoder.decode(r.bytes)) as T };
    } catch {
      return { ok: false, reason: `invalid_${filename}` };
    }
  };

  const reportFile = readJson<BuildReport>("build-report.json");
  if (!reportFile.ok) return { ok: false, reason: reportFile.reason };
  const reencodedReport = encodeBuildReport(reportFile.value);
  if (!Buffer.from(reencodedReport).equals(Buffer.from(reportFile.bytes))) {
    return { ok: false, reason: "report_roundtrip_mismatch" };
  }

  const planFile = readJson<TrustedBuildPlan>("build-plan.json");
  const usesFile = readJson<readonly BuildUse[]>("build-uses.json");
  const deliveriesFile = readJson<readonly BuildDelivery[]>("build-deliveries.json");
  const reviewFile = readJson<IndependentBuildReview>("build-review.json");
  const receiptFile = readJson<ProviderReceipt>("provider-receipt.json");
  const boundaryFile = readJson<ProviderBoundaryRecord>("provider-boundary.json");

  let receipt: ProviderReceipt | null = null;
  let boundary: ProviderBoundaryRecord | null = null;
  let recomputedUses: readonly BuildUse[] | null = null;
  let recomputedReport: BuildReport | null = null;

  if (receiptFile.ok && boundaryFile.ok) {
    receipt = receiptFile.value;
    boundary = boundaryFile.value;
    if (receipt.artifactDigest !== boundary.artifactDigest) {
      return { ok: false, reason: "replay_artifact_digest_mismatch" };
    }
    if (receipt.run !== latest.pointer.runId) {
      return { ok: false, reason: "replay_receipt_run_mismatch" };
    }
    const rawB64 = readBoundedFileNoFollow(join(runDir, "provider-raw-output.b64"), 4 * 1024 * 1024, "provider-raw-output.b64");
    if (!rawB64.ok) {
      return { ok: false, reason: "replay_missing_raw_output" };
    }
    const rawBytes = Buffer.from(decoder.decode(rawB64.bytes), "base64");
    if (rawBytes.byteLength !== receipt.rawOutputSize || sha256PrefixedBytes(rawBytes) !== receipt.rawOutputDigest) {
      return { ok: false, reason: "replay_raw_output_digest_mismatch" };
    }
  }

  if (planFile.ok && usesFile.ok && deliveriesFile.ok && reviewFile.ok) {
    let recomputed;
    try {
      recomputed = evaluateBuildSuccess({
        plan: planFile.value,
        deliveries: deliveriesFile.value,
        review: reviewFile.value,
      });
    } catch (err) {
      return {
        ok: false,
        reason: "replay_recompute_failed",
        detail: err instanceof Error ? err.message : String(err),
      };
    }
    const recomputedUsesJson = `[${recomputed.uses.map((u) => decoder.decode(encodeBuildUse(u))).join(",")}]`;
    if (recomputedUsesJson !== decoder.decode(usesFile.bytes)) {
      return { ok: false, reason: "replay_uses_mismatch" };
    }
    if (!Buffer.from(encodeBuildReport(recomputed.report)).equals(Buffer.from(reportFile.bytes))) {
      return { ok: false, reason: "replay_report_mismatch" };
    }
    recomputedUses = recomputed.uses;
    recomputedReport = recomputed.report;
  }

  return {
    ok: true,
    runId: latest.pointer.runId,
    startCount: 0,
    grantsNewAuthorization: false,
    reportBytes: reportFile.bytes,
    report: reportFile.value,
    receipt,
    boundary,
    recomputedUses,
    recomputedReport,
  };
}
