/**
 * Closed contract types for B-EXT-06: independent local Verification Provider
 * for build.success (sqf.provider.*\/1).
 *
 * Trust separation:
 * - Provider receives ONLY the versioned wire request bytes (no product tree,
 *   no .git, no .sqf, no oracle, no expected outcome, no secrets).
 * - Provider never assigns Outcome.
 * - Host records exact boundary, receipt, start/exit counters, and raw digests.
 * - Historical records never grant or renew execution authorization.
 */

import type { RequestedRight, ExtensionManifest } from "../ext/types.js";
import type { BootstrapSuccess } from "../ext/bootstrap.js";
import type { LocalSubject, PublishRunResult } from "../local-subject/types.js";
import type {
  BuildDelivery,
  BuildEvaluationOutput,
  BuildInspection,
  BuildReport,
  BuildRequest,
  IndependentBuildReview,
  TrustedBuildPlan,
} from "../build-success/types.js";

export const PROVIDER_PROFILE_SCHEMA = "sqf.provider.profile/1" as const;
export const PROVIDER_AUTH_SCHEMA = "sqf.provider.authorization/1" as const;
export const PROVIDER_BOUNDARY_SCHEMA = "sqf.provider.boundary/1" as const;
export const PROVIDER_RECEIPT_SCHEMA = "sqf.provider.receipt/1" as const;
export const PROVIDER_WIRE_REQUEST_SCHEMA = "sqf.provider.wire-request/1" as const;
export const PROVIDER_WIRE_RESPONSE_SCHEMA = "sqf.provider.wire-response/1" as const;

export const ALLOWED_PROVIDER_RIGHT = "readSnapshot" as const;

export interface ProviderProfile {
  readonly schema: typeof PROVIDER_PROFILE_SCHEMA;
  readonly profileId: "wasm-snapshot-local/1";
  readonly maxRights: readonly ["readSnapshot"];
  readonly maxInputBytes: number;
  readonly maxOutputBytes: number;
  readonly maxCpuMs: number;
  readonly maxWallMs: number;
  readonly maxMemoryBytes: number;
  readonly terminateGraceMs: number;
}

export const DEFAULT_PROVIDER_PROFILE: ProviderProfile = {
  schema: PROVIDER_PROFILE_SCHEMA,
  profileId: "wasm-snapshot-local/1",
  maxRights: ["readSnapshot"],
  maxInputBytes: 65536,
  maxOutputBytes: 4096,
  maxCpuMs: 1000,
  maxWallMs: 3000,
  maxMemoryBytes: 64 * 1024 * 1024,
  terminateGraceMs: 2000,
};

export interface ProviderAuthorization {
  readonly schema: typeof PROVIDER_AUTH_SCHEMA;
  readonly authorizationId: string;
  readonly owner: string;
  readonly purpose: "build.success";
  readonly issuedAtMs: number;
  /** Exclusive upper bound: nowMs >= expiresAtMs is expired. */
  readonly expiresAtMs: number;
  readonly revoked: boolean;
  readonly allowedRights: readonly RequestedRight[];
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly pointVersion: string;
  readonly obligationId: string;
  readonly target: string;
  readonly subjectDigest: string;
  readonly policyDigest: string;
  readonly lockDigest: string;
  readonly providerBinding: string;
  readonly providerArtifactDigest: string;
  readonly profileId: ProviderProfile["profileId"];
  readonly maxInputBytes: number;
  readonly maxOutputBytes: number;
  readonly maxWallMs: number;
  readonly maxMemoryBytes: number;
}

export type ProviderContainmentState = "prepared" | "closed" | "containment-open";

export interface ProviderBoundaryNegativeCheck {
  readonly check:
    | "wasm-zero-imports"
    | "wasm-no-wasi"
    | "rights-readSnapshot-only"
    | "host-worker-no-env"
    | "host-worker-no-fs-net-spawn"
    | "evidence-write-blocked";
  readonly enforced: boolean;
  readonly detail: string;
}

export interface ProviderBoundaryRecord {
  readonly schema: typeof PROVIDER_BOUNDARY_SCHEMA;
  readonly profileId: ProviderProfile["profileId"];
  readonly providerBinding: string;
  readonly artifactDigest: string;
  readonly inputBytesDigest: string;
  readonly inputByteLength: number;
  readonly requiredRights: readonly RequestedRight[];
  readonly requestedRights: readonly RequestedRight[];
  readonly allowedRights: readonly RequestedRight[];
  readonly effectiveRights: readonly RequestedRight[];
  readonly budgets: {
    readonly maxInputBytes: number;
    readonly maxOutputBytes: number;
    readonly maxCpuMs: number;
    readonly maxWallMs: number;
    readonly maxMemoryBytes: number;
  };
  readonly wasmImportsCount: 0;
  readonly wasi: false;
  readonly containmentState: ProviderContainmentState;
  readonly negativeChecks: readonly ProviderBoundaryNegativeCheck[];
}

export type ProviderAttemptState =
  | "claimed"
  | "started"
  | "completed"
  | "failed"
  | "aborted"
  | "timeout"
  | "revoked"
  | "reconciliation-required"
  | "containment-open";

export type ProviderTerminalReason =
  | "completed"
  | "empty-output"
  | "output-limit-exceeded"
  | "malformed-output"
  | "duplicate-json-key"
  | "schema-version-mismatch"
  | "correlation-mismatch"
  | "provider-trap"
  | "worker-error"
  | "timeout"
  | "cancelled"
  | "revoked"
  | "late-response-discarded"
  | "containment-open";

export interface ProviderReceipt {
  readonly schema: typeof PROVIDER_RECEIPT_SCHEMA;
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly authorizationId: string;
  readonly providerBinding: string;
  readonly artifactDigest: string;
  readonly started: boolean;
  readonly startedAtMs: number | null;
  readonly endedAtMs: number | null;
  readonly effectiveDeadlineMs: number;
  readonly terminalReason: ProviderTerminalReason;
  readonly containmentState: ProviderContainmentState;
  readonly rawOutputDigest: string;
  readonly rawOutputSize: number;
  /** Host-constructed wire envelope digest/size (distinct from exact raw Wasm output bytes). */
  readonly wireOutputDigest: string | null;
  readonly wireOutputSize: number | null;
  /** Extracted material payload digest/size (distinct from both raw Wasm bytes and wire envelope). */
  readonly materialDigest: string | null;
  readonly materialSize: number | null;
  readonly structuralDigest: string | null;
  readonly subjectBeforeDigest: string;
  readonly subjectAfterDigest: string | null;
  readonly policyBeforeDigest: string;
  readonly policyAfterDigest: string | null;
  readonly lockBeforeDigest: string;
  readonly lockAfterDigest: string | null;
  readonly startCount: number;
  readonly exitCount: number;
  readonly lateResponseDiscarded: boolean;
}

export interface ProviderManifestTrace {
  readonly rootPath: string;
  readonly revision: string;
  readonly platform: string;
  readonly manifestDigest: string;
  readonly manifest: ExtensionManifest;
  readonly artifactDigest: string;
  readonly artifactBytes: Uint8Array;
}

export interface ProviderClock {
  nowMs(): number;
}

export const SYSTEM_PROVIDER_CLOCK: ProviderClock = {
  nowMs: () => Date.now(),
};

export interface ProviderWireRequest {
  readonly schema: typeof PROVIDER_WIRE_REQUEST_SCHEMA;
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly pointVersion: string;
  readonly obligationId: string;
  readonly target: string;
  readonly subjectDigest: string;
  readonly contextDigest: string;
  readonly providerBinding: string;
  readonly methodRevision: string;
  readonly outputPath: string;
  readonly mode: "emit-valid" | "emit-missing-output" | "hang" | "oversized" | "empty" | "duplicate-key" | "trap";
  readonly payloadText: string;
}

export interface ProviderWireResponse {
  readonly schema: typeof PROVIDER_WIRE_RESPONSE_SCHEMA;
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly providerId: number;
  readonly inputChecksumHex: string;
  readonly inputLen: number;
  readonly outputState: "present" | "absent";
  readonly exitCode: number;
  readonly diagnostic: string | null;
  readonly materialText: string;
}

export interface PreLaunchRefusalResult {
  readonly ok: false;
  readonly stage: "pre-launch";
  readonly reason: string;
  readonly detail?: string;
  readonly startCount: 0;
  readonly bytesTransferred: 0;
  readonly evaluationState: "Not Evaluated";
  /** Report always omits `outcome` when evaluationState is "Not Evaluated". */
  readonly report: Omit<BuildReport, "outcome">;
}

export interface PostLaunchFailureResult {
  readonly ok: false;
  readonly stage: "execution" | "decode" | "immutability" | "publish";
  readonly reason: string;
  readonly detail?: string;
  readonly startCount: number;
  readonly exitCount: number;
  readonly containmentState: ProviderContainmentState;
  readonly boundary: ProviderBoundaryRecord;
  readonly receipt: ProviderReceipt;
  readonly rawOutputBytes: Uint8Array;
}

export interface ProviderExecutionSuccess {
  readonly ok: true;
  readonly startCount: number;
  readonly exitCount: number;
  readonly containmentState: "closed";
  readonly boundary: ProviderBoundaryRecord;
  readonly receipt: ProviderReceipt;
  readonly delivery: BuildDelivery;
  readonly independentReview: IndependentBuildReview;
  readonly evaluation: BuildEvaluationOutput;
  readonly published?: Extract<PublishRunResult, { ok: true }>;
  readonly planDigest: string;
  readonly lockDigest: string;
  readonly historicalOnly: true;
}

export type ProviderRunResult =
  | PreLaunchRefusalResult
  | PostLaunchFailureResult
  | ProviderExecutionSuccess;

export interface RunBuildProviderInput {
  readonly worktreeRoot: string;
  readonly capturedGitRoot: string;
  readonly runId: string;
  readonly bootstrap: BootstrapSuccess;
  readonly localSubject: LocalSubject;
  readonly plan: TrustedBuildPlan;
  readonly request: BuildRequest;
  readonly providerRootPath: string;
  readonly providerArtifactBytes: Uint8Array;
  readonly authorization: ProviderAuthorization;
  readonly profile?: ProviderProfile;
  /** Independent expected authorization grant identifier. */
  readonly expectedAuthorizationRef: string;
  /** Independent expected point version. */
  readonly expectedPointVersion: string;
  /** Optional independent expected capability binding (never derived from provider manifest). */
  readonly expectedCapability?: {
    readonly id: string;
    readonly point: "discovery" | "verification";
    readonly contract: "1.0.0";
    readonly method: string;
    readonly methodRevision: string;
  };
  /** Optional trusted authorization owner anchor. */
  readonly expectedAuthorizationOwner?: string;
  /** Test-only flag required to allow `overrideRawOutputBytes` (forbidden on normal path). */
  readonly allowTestWireOverride?: boolean;
  /** Optional caller deadline (earliest of deadline, auth.expiresAtMs, wall budget wins). */
  readonly deadlineMs?: number;
  readonly signal?: AbortSignal;
  readonly clock?: ProviderClock;
  /** Mode passed in the versioned wire request to exercise the synthetic Wasm provider. */
  readonly wireMode: ProviderWireRequest["mode"];
  /** Synthetic input payload bytes processed by the Wasm module (changes observable checksum). */
  readonly wirePayloadText?: string;
  /** Optional independent review override (if omitted, host constructs review from observed output). */
  readonly independentReviewBuilder?: (delivery: BuildDelivery) => BuildInspection;
  /** Publish into B-EXT-01 run store via direct B-EXT-04.4 path. Default true. */
  readonly publish?: boolean;
  /** Hook fired inside worker before posting response, to simulate revoke/mutation/cancellation mid-flight. */
  readonly onBeforePublish?: () => void;
  /** Optional hook passed into publishLocalRun. */
  readonly beforeLatestUpdateHook?: (runDir: string) => void;
  /** Optional hook to override simulated worker termination failure (for containment-open tests). */
  readonly simulateTerminateFailure?: boolean;
  /** Optional delay in ms before returning worker output (to test late responses). */
  readonly simulateResponseDelayMs?: number;
  /** Optional byte override to test duplicate-key / unknown-version / oversized / foreign-attempt decoding. */
  readonly overrideRawOutputBytes?: Uint8Array;
  /** Optional ledger for atomic single-use mandate claiming. */
  readonly ledger: ProviderAttemptLedgerLike;
}

export type ClaimAttemptResult =
  | {
      readonly ok: true;
      readonly claimKey: string;
    }
  | {
      readonly ok: false;
      readonly reason:
        | "authorization_already_claimed"
        | "duplicate_attempt"
        | "reconciliation_required"
        | "containment_open";
      readonly detail: string;
    };

export interface ProviderAttemptLedgerLike {
  claimAtomic(params: {
    readonly authorizationId: string;
    readonly run: string;
    readonly requestId: string;
    readonly attempt: number;
    readonly pointVersion: string;
    readonly obligationId: string;
    readonly target: string;
    readonly claimedAtMs: number;
  }): ClaimAttemptResult;
  markState(authorizationId: string, state: ProviderAttemptState, detail?: string): void;
  getState(authorizationId: string): ProviderAttemptState | undefined;
  incrementStart(authorizationId: string): number;
  incrementExit(authorizationId: string): number;
}
