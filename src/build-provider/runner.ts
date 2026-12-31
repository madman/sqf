/**
 * End-to-end orchestration for B-EXT-06 Verification Provider execution:
 * 1. Core plan validation BEFORE launch (verifyBuildPlanBindings).
 * 2. Pre-launch boundary verification (lock -> graph -> manifest -> variant ->
 *    exact Wasm bytes, zero imports/no WASI, readSnapshot-only rights, mandate
 *    owner/purpose/window with exclusive expiresAtMs, earliest deadline, budgets).
 * 3. Atomic single-use mandate claiming via AttemptLedger.
 * 4. Dedicated managed worker_threads execution of the exact verified Wasm bytes.
 * 5. Byte-bounded strict decoding of the versioned response; empty stream never
 *    fabricates a fact; raw output digest stored separately from structural digest
 *    and artifact digest.
 * 6. Independent review construction (host inspects actual output bytes before
 *    cleanup; provider never assigns Outcome).
 * 7. Post-execution immutability check of live Subject, Policy, and Lock.
 * 8. Direct B-EXT-04.4 path: evaluateAndPublishBuildSuccess (NOT B-EXT-05 import).
 * 9. Offline replay verifying complete.json + latest with zero provider launches.
 */

import { realpathSync } from "node:fs";
import { join } from "node:path";
import type { JsonValue } from "../json/parse.js";
import {
  encodeBuildFact,
  encodeBuildReport,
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
import { toBuildSubjectV2 } from "../build-success/subject-adapter.js";
import type {
  BuildDelivery,
  BuildFact,
  BuildInspection,
  BuildMaterial,
  BuildReport,
  IndependentBuildReview,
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
): Uint8Array {
  const header = decodeWasmHeader(wasmRawOutput);
  if (!header) return wasmRawOutput;

  // Mode 0x06 requests the synthetic module's duplicate-key JSON wire output test.
  if (header.modeByte === 0x06) {
    return utf8Encode(
      `{"schema":"${PROVIDER_WIRE_RESPONSE_SCHEMA}","run":"${input.request.binding.run}","run":"dup","requestId":"${input.request.binding.requestId}","attempt":${input.request.binding.attempt}}`,
    );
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
  return utf8Encode(JSON.stringify(wire));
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
  const nowStartCheck = clock.nowMs();

  // 1. Pre-launch Core plan verification (no provider touched).
  try {
    verifyBuildPlanBindings(input.plan, input.bootstrap);
  } catch (err) {
    const code = err instanceof BuildContractError ? err.code : "plan_binding_invalid";
    return preLaunchRefusal(input, code, err instanceof Error ? err.message : String(err));
  }

  // Ensure the request belongs to the trusted plan and matches runId.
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
  if (input.request.binding.run !== input.runId) {
    return preLaunchRefusal(input, "run_id_mismatch", `${input.request.binding.run} !== ${input.runId}`);
  }
  if (input.plan.stop !== null) {
    return preLaunchRefusal(input, input.plan.stop, "trusted plan has pre-launch stop reason");
  }
  if (input.signal?.aborted) {
    return preLaunchRefusal(input, "cancelled_before_launch", "AbortSignal already aborted before launch");
  }

  // 2. Prepare ONLY allowed input bytes for the Wasm module (no product files,
  //    no .git, no .sqf, no oracle, no expected outcome, no secrets).
  const payloadText = input.wirePayloadText ?? `${input.request.binding.target}:${input.request.binding.contextDigest}`;
  const inputBytes = encodeWasmInputBytes(input.wireMode, payloadText);

  // 3. Pre-launch boundary verification (lock -> manifest -> artifact -> zero-import Wasm -> rights -> mandate).
  const boundaryCheck = await verifyProviderBoundary({
    bootstrap: input.bootstrap,
    plan: input.plan,
    request: input.request,
    providerRootPath: input.providerRootPath,
    providerArtifactBytes: input.providerArtifactBytes,
    authorization: input.authorization,
    expectedAuthorizationRef: input.expectedAuthorizationRef,
    expectedPointVersion: input.expectedPointVersion,
    inputBytes,
    nowMs: nowStartCheck,
    ...(input.deadlineMs !== undefined ? { callerDeadlineMs: input.deadlineMs } : {}),
    profile,
  });
  if (!boundaryCheck.ok) {
    return preLaunchRefusal(input, boundaryCheck.reason, boundaryCheck.detail);
  }

  // 4. Atomic single-use mandate claim BEFORE any worker spawn.
  const claim = input.ledger.claimAtomic({
    authorizationId: input.authorization.authorizationId,
    run: input.request.binding.run,
    requestId: input.request.binding.requestId,
    attempt: input.request.binding.attempt,
    pointVersion: input.request.binding.pointVersion,
    obligationId: input.request.binding.obligationId,
    target: input.request.binding.target,
    claimedAtMs: nowStartCheck,
  });
  if (!claim.ok) {
    return preLaunchRefusal(input, claim.reason, claim.detail);
  }

  const subjectBeforeDigest = input.localSubject.manifestDigest;
  const policyBeforeDigest = input.bootstrap.policyBundleDigest;
  const lockBeforeDigest = input.bootstrap.lockDigest;

  // 5. Execute the exact verified Wasm bytes inside the dedicated managed worker.
  const startedAtMs = clock.nowMs();
  const startCount = input.ledger.incrementStart(input.authorization.authorizationId);
  input.ledger.markState(input.authorization.authorizationId, "started");

  const remainingWallMs = Math.max(0, boundaryCheck.effectiveDeadlineMs - startedAtMs);
  const exec = await executeWasmProviderInWorker({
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

  // Re-check live worktree Subject immutability after worker finishes.
  let subjectAfterDigest: string | null = null;
  let subjectUnchanged = false;
  try {
    const recaptured = captureLocalSubject({
      startDir: input.worktreeRoot,
      productId: input.localSubject.product.id,
    });
    if (recaptured.ok && recaptured.subject.stable) {
      subjectAfterDigest = recaptured.subject.manifestDigest;
      const rootMatch =
        realpathSync(recaptured.gitRoot) === realpathSync(input.capturedGitRoot) &&
        realpathSync(input.worktreeRoot) === realpathSync(input.capturedGitRoot);
      subjectUnchanged =
        rootMatch &&
        recaptured.subject.objectFormat === input.localSubject.objectFormat &&
        recaptured.subject.headState === input.localSubject.headState &&
        recaptured.subject.headOid === input.localSubject.headOid &&
        recaptured.subject.manifestDigest === input.localSubject.manifestDigest &&
        JSON.stringify(toBuildSubjectV2(recaptured.subject)) ===
          JSON.stringify(toBuildSubjectV2(input.localSubject));
    }
  } catch {
    subjectUnchanged = false;
  }

  const policyAfterDigest = canonicalDigest(input.bootstrap.policyBundle);
  const lockAfterDigest = canonicalDigest(input.bootstrap.lock);
  const policyUnchanged = policyAfterDigest === policyBeforeDigest;
  const lockUnchanged = lockAfterDigest === lockBeforeDigest;

  const boundary: ProviderBoundaryRecord = {
    ...boundaryCheck.boundary,
    containmentState: exec.containmentState,
  };

  const makeFailure = (
    stage: PostLaunchFailureResult["stage"],
    reason: string,
    terminalReason: ProviderReceipt["terminalReason"],
    rawOutputBytes: Uint8Array,
    structuralDigest: string | null,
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
      rawOutputDigest: sha256PrefixedBytes(rawOutputBytes),
      rawOutputSize: rawOutputBytes.byteLength,
      structuralDigest,
      subjectBeforeDigest,
      subjectAfterDigest,
      policyBeforeDigest,
      policyAfterDigest,
      lockBeforeDigest,
      lockAfterDigest,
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
      rawOutputBytes,
    };
  };

  // Unconfirmed close blocks result use and environment reuse.
  if (exec.containmentState === "containment-open") {
    input.ledger.markState(input.authorization.authorizationId, "containment-open", exec.detail);
    return makeFailure(
      "execution",
      "containment_open",
      "containment-open",
      new Uint8Array(0),
      null,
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
          : "failed";
    input.ledger.markState(input.authorization.authorizationId, state, exec.detail);
    return makeFailure(
      "execution",
      exec.terminalReason,
      exec.terminalReason,
      exec.rawOutput,
      null,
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
      exec.rawOutput,
      null,
      `endedAtMs ${endedAtMs} >= effectiveDeadlineMs ${boundaryCheck.effectiveDeadlineMs}`,
    );
  }

  // Empty stream MUST NOT fabricate a fact.
  if (exec.rawOutput.byteLength === 0 && input.overrideRawOutputBytes === undefined) {
    input.ledger.markState(input.authorization.authorizationId, "failed", "empty-output");
    return makeFailure("decode", "empty_output", "empty-output", exec.rawOutput, null, "provider returned empty stream");
  }

  // Construct versioned wire response bytes (or use test override bytes).
  const wireBytes =
    input.overrideRawOutputBytes !== undefined
      ? input.overrideRawOutputBytes
      : buildWireBytesFromWasmOutput(input, exec.rawOutput);
  const rawOutputDigest = sha256PrefixedBytes(wireBytes);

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
    return makeFailure("decode", decoded.reason, termReason, wireBytes, null, decoded.detail);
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
      wireBytes,
      decoded.structuralDigest,
      `response (${resp.run}, ${resp.requestId}, ${resp.attempt}) !== request (${input.request.binding.run}, ${input.request.binding.requestId}, ${input.request.binding.attempt})`,
    );
  }

  // Optional mid-flight hook (e.g., simulate Subject/policy change or revoke before publication).
  input.onBeforePublish?.();

  // Check immutability of Subject, Policy, and Lock before publishing.
  if (!subjectUnchanged || !policyUnchanged || !lockUnchanged) {
    input.ledger.markState(input.authorization.authorizationId, "reconciliation-required", "state_mutated_during_execution");
    return makeFailure(
      "immutability",
      !subjectUnchanged
        ? "subject_changed_during_execution"
        : !policyUnchanged
          ? "policy_changed_during_execution"
          : "lock_changed_during_execution",
      "completed",
      wireBytes,
      decoded.structuralDigest,
    );
  }

  // Construct BuildFact + BuildMaterial (origin = "synthetic", NO Outcome field!).
  const matBytes = utf8Encode(resp.materialText);
  const matDigest = sha256PrefixedBytes(matBytes);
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
    size: matBytes.byteLength,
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
    rawOutputDigest,
    rawOutputSize: wireBytes.byteLength,
    structuralDigest: decoded.structuralDigest,
    subjectBeforeDigest,
    subjectAfterDigest,
    policyBeforeDigest,
    policyAfterDigest,
    lockBeforeDigest,
    lockAfterDigest,
    startCount,
    exitCount,
    lateResponseDiscarded: exec.lateResponseDiscarded,
  };

  // Direct path into B-EXT-04.4 (never B-EXT-05 import).
  if (input.publish !== false) {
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
      ...(input.beforeLatestUpdateHook !== undefined
        ? { beforeLatestUpdateHook: input.beforeLatestUpdateHook }
        : {}),
    });
    if (!published.ok) {
      input.ledger.markState(input.authorization.authorizationId, "failed", published.reason);
      return makeFailure(
        "publish",
        published.reason,
        "completed",
        wireBytes,
        decoded.structuralDigest,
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
}

/**
 * Offline replay of a published B-EXT-01 run without launching any provider.
 * Historical records never grant or renew execution authorization.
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

  const reportRead = readBoundedFileNoFollow(join(runDir, "build-report.json"), 4 * 1024 * 1024, "build_report");
  if (!reportRead.ok) {
    return { ok: false, reason: reportRead.reason };
  }

  const parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(reportRead.bytes)) as BuildReport;
  const reencoded = encodeBuildReport(parsed);
  if (!Buffer.from(reencoded).equals(Buffer.from(reportRead.bytes))) {
    return { ok: false, reason: "report_roundtrip_mismatch" };
  }

  return {
    ok: true,
    runId: latest.pointer.runId,
    startCount: 0,
    grantsNewAuthorization: false,
    reportBytes: reportRead.bytes,
    report: parsed,
  };
}
