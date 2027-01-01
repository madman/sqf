/**
 * Versioned internal TypeScript contract types for B-EXT-05 local import of
 * previously produced build.success materials.
 *
 * Separates trust zones:
 * - Trusted import task & plan: TrustedImportTask (plan, bootstrap, lock, policy, subject, inventory, anchor, freshness, purpose)
 * - External imported data: BuildImportManifest + raw role-keyed bytes
 * - Independent review: IndependentBuildReview (inspections keyed by claimDigest)
 * - Core outputs: BuildImportResult (Evidence Use, report, capabilityGap, replayLimits, summary)
 *
 * Local import events (`importId`, `importedAt`) are strictly separated from
 * historical primary identifiers (`originBindings` / `originRef`: run, requestId, attempt, provider),
 * which remain nullable and are never fabricated.
 */

import type {
  EvaluationProfileSelectionRecord,
  EvaluationProfileSnapshot,
} from "../evaluation-profile/types.js";
import type { EvaluationProfileDispatchInput } from "../build-success/evaluate.js";
import type { BootstrapSuccess } from "../ext/bootstrap.js";
import type { GitObjectFormat, HeadState } from "../local-subject/types.js";
import type {
  BuildContext,
  BuildInspection,
  BuildOutputState,
  BuildReport,
  BuildSubjectV2,
  BuildUse,
  IndependentBuildReview,
  TrustedBuildPlan,
} from "../build-success/types.js";

export const BUILD_IMPORT_MANIFEST_SCHEMA = "sqf.build.import-manifest/1" as const;
export const BUILD_IMPORT_RECORD_SCHEMA = "sqf.build.import/1" as const;
export const BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA = "sqf.build.import-replay-bundle/1" as const;
export const BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA = "sqf.build.import-replay-bundle/2" as const;

export type BuildImportRole =
  | "facts"
  | "stdout"
  | "stderr"
  | "artifact"
  | "provenance"
  | "inspection"
  | "other";

export interface BuildImportFileRef {
  readonly role: BuildImportRole;
  /** Safe relative filename (no directory traversal, no absolute/private paths). */
  readonly name: string;
  readonly mediaType: string;
  readonly size: number;
  readonly sha256: string;
}

export interface BuildImportOriginBindings {
  /** Original run ID if historically known, otherwise null (never fabricated). */
  readonly run: string | null;
  /** Original request ID if historically known, otherwise null (never fabricated). */
  readonly requestId: string | null;
  /** Original attempt number if historically known, otherwise null (never fabricated). */
  readonly attempt: number | null;
  /** Original provider ID if historically known, otherwise null (never fabricated). */
  readonly provider: string | null;
}

export interface BuildImportOrigin {
  readonly originId: string;
  readonly originDigest: string;
  readonly tool: string;
  readonly toolVersion: string;
  readonly host: string;
  readonly provenanceRefs: readonly string[];
  /** Timestamp when the original material was observed (UTC ISO-8601 Z). Distinct from importedAt. */
  readonly observedAt: string;
  readonly redactions: readonly string[];
  readonly losses: readonly string[];
  readonly originBindings: BuildImportOriginBindings;
}

export interface BuildImportScope {
  readonly productId: string;
  readonly objectFormat: GitObjectFormat;
  readonly headState: HeadState;
  readonly headOid: string | null;
  readonly manifestDigest: string;
  readonly baseOid: string | null;
  readonly target: string;
  readonly scope: string;
  readonly ruleId: string;
  readonly ruleRevision: string;
  readonly methodId: string;
  readonly methodRevision: string;
  readonly policyDigest: string;
  readonly lockDigest: string;
}

export interface BuildImportClaim {
  readonly claimId: string;
  readonly messageId: string;
  readonly obligationId: string;
  readonly target: string;
  readonly actualSubject: string;
  readonly actualTarget: string;
  readonly actualContext: BuildContext;
  readonly host: string;
  readonly methodRevision: string;
  readonly started: boolean;
  readonly terminalState: "exit" | "timeout";
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly timeout: boolean;
  readonly wrapperExit: number;
  readonly diagnostic: string | null;
  readonly output: BuildOutputState;
  readonly materialRef: string;
  readonly materialComplete: boolean;
  /** Historical primary identifiers if known, otherwise null. Never fabricated. */
  readonly originRef: BuildImportOriginBindings;
}

export interface BuildImportManifest {
  readonly schema: typeof BUILD_IMPORT_MANIFEST_SCHEMA;
  readonly importId: string;
  /** Timestamp when this import package was assembled/imported (UTC ISO-8601 Z). */
  readonly importedAt: string;
  readonly purpose: string;
  readonly origin: BuildImportOrigin;
  readonly scope: BuildImportScope;
  readonly files: readonly BuildImportFileRef[];
  readonly claims: readonly BuildImportClaim[];
}

export interface BuildImportBudgets {
  readonly maxManifestBytes: number;
  readonly maxFileBytes: number;
  readonly maxTotalBytes: number;
  readonly maxFileCount: number;
  readonly maxDepth: number;
}

export const DEFAULT_BUILD_IMPORT_BUDGETS: BuildImportBudgets = {
  maxManifestBytes: 4 * 1024 * 1024,
  maxFileBytes: 16 * 1024 * 1024,
  maxTotalBytes: 32 * 1024 * 1024,
  maxFileCount: 64,
  maxDepth: 32,
};

export interface BuildImportIndependentAnchor {
  /** Expected SHA-256 (`sha256:<64 hex>`) of exact raw manifest bytes before parsing, or null for unpinned input, which is refused even with file digests. */
  readonly manifestRawDigest: string | null;
  /** Optional map of filename -> expected exact raw SHA-256 (`sha256:<64 hex>`). */
  readonly expectedFileDigests?: Readonly<Record<string, string>>;
}

export interface TrustedObligationBinding {
  readonly obligationId: string;
  readonly target: string;
}

export interface TrustedImportTask {
  /** Local import event identity (distinct from original run/request/attempt/provider). */
  readonly importId: string;
  /** Explicit import timestamp (UTC ISO-8601 Z) for deterministic evaluation. */
  readonly importedAt: string;
  /** Explicit evaluation timestamp (UTC ISO-8601 Z) for freshness checks. */
  readonly evaluatedAt: string;
  readonly allowedPurposes: readonly string[];
  readonly freshRunRequired: boolean;
  /** Maximum allowed age (evaluatedAt - observedAt) in seconds, or null if unbounded. */
  readonly maxAgeSeconds: number | null;
  /** Whether a local execution provider is currently available (missing provider does NOT block valid import). */
  readonly providerAvailable: boolean;
  readonly independentAnchor: BuildImportIndependentAnchor;
  readonly plan: TrustedBuildPlan;
  readonly expectedTargets: readonly string[] | null;
  /** Independent trusted obligation -> target mapping (required when bootstrap is not supplied). */
  readonly expectedObligations?: readonly TrustedObligationBinding[];
  readonly expectedBaseOid: string | null;
  readonly expectedScope: string;
  readonly expectedPolicyDigest: string;
  readonly expectedLockDigest: string;
  /** Full expected subject snapshot including uncommitted entries, omissions, and exclusions. */
  readonly expectedSubjectV2: BuildSubjectV2;
  readonly expectedContext: BuildContext;
  readonly bootstrap?: BootstrapSuccess;
  readonly budgets?: Partial<BuildImportBudgets>;
  /** Whether unexpected files in roleBytes (not listed in manifest.files) should be rejected (default true). */
  readonly rejectUnexpectedFiles?: boolean;
}

export interface BuildImportInput {
  readonly task: TrustedImportTask;
  /** Exact untouched manifest bytes prior to parsing. */
  readonly manifestBytes: Uint8Array;
  /** Exact untouched file bytes keyed by safe relative filename (`file.name`). */
  readonly roleBytes: Readonly<Record<string, Uint8Array>>;
  /** Independent artifact inspection records keyed by deterministic claimDigest (`payloadDigest`). */
  readonly review: IndependentBuildReview;
  /**
   * Optional B-EXT-07.5.5.7 evaluation profile dispatch. When supplied, the
   * scoring function is selected strictly by exact triple from the authorized
   * registry and emits a v2 replay bundle with selection and snapshot records.
   */
  readonly evaluationProfile?: EvaluationProfileDispatchInput;
}

export interface BuildImportFileFingerprint {
  readonly role: BuildImportRole;
  readonly name: string;
  readonly mediaType: string;
  readonly size: number;
  /** Exact raw SHA-256 of untouched bytes (`sha256:<64 hex>`). */
  readonly rawDigest: string;
  /** Canonical structural SHA-256 if JSON was parsed, otherwise null. */
  readonly structuralDigest: string | null;
}

export interface BuildImportBindingChecks {
  readonly anchor: boolean;
  readonly product: boolean;
  readonly baseOid: boolean;
  readonly headStateAndOid: boolean;
  readonly dirtyTreeAndManifestDigest: boolean;
  readonly scope: boolean;
  readonly target: boolean;
  readonly rule: boolean;
  readonly method: boolean;
  readonly policy: boolean;
  readonly lock: boolean;
  readonly context: boolean;
  readonly provenance: boolean;
  readonly freshness: boolean;
  readonly purpose: boolean;
  readonly bootstrap: boolean | null;
}

export interface BuildImportCapabilityGap {
  readonly executionAvailable: boolean;
  readonly reason: string | null;
  /** Local import never confirms the ability to re-run the build. */
  readonly importConfirmsRerunnability: false;
}

export interface BuildImportConflictRecord {
  readonly messageId: string;
  /** Deterministically ordered by claimDigest regardless of arrival order. */
  readonly variants: readonly {
    readonly claimDigest: string;
    readonly claim: BuildImportClaim;
  }[];
}

export interface BuildImportSummary {
  readonly received: {
    readonly importId: string;
    readonly fileCount: number;
    readonly totalBytes: number;
    readonly roles: readonly BuildImportRole[];
    readonly claimCount: number;
    readonly uniqueClaimCount: number;
  };
  readonly from: {
    readonly originId: string;
    readonly originDigest: string;
    readonly tool: string;
    readonly toolVersion: string;
    readonly observedAt: string;
    readonly importedAt: string;
  };
  readonly usableFor: {
    readonly purpose: string;
    readonly productId: string;
    readonly scope: string;
    readonly target: string;
    readonly ruleId: string;
    readonly ruleRevision: string;
    readonly methodId: string;
    readonly methodRevision: string;
    readonly historicalOnly: true;
  };
  readonly missingTargets: readonly string[] | null;
  readonly losses: readonly string[];
  readonly redactions: readonly string[];
  readonly capabilityGap: BuildImportCapabilityGap;
  readonly replayLimits: readonly string[];
}

/**
 * Versioned v2 replay bundle binding the imported evaluation to an exact
 * authorized evaluation profile selection, snapshot, and plan digest.
 */
export interface BuildImportReplayBundleV2 extends Omit<BuildImportReplayBundle, "schema"> {
  readonly schema: typeof BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA;
  readonly planDigest: string;
  readonly evaluationProfileSelection: EvaluationProfileSelectionRecord;
  readonly evaluationProfileSnapshot: EvaluationProfileSnapshot;
}

export interface BuildImportSuccess {
  readonly ok: true;
  readonly schema: typeof BUILD_IMPORT_RECORD_SCHEMA;
  readonly importId: string;
  readonly importedAt: string;
  readonly evaluatedAt: string;
  readonly purpose: string;
  readonly historicalOnly: true;
  readonly origin: BuildImportOrigin & {
    readonly rawManifestDigest: string;
    readonly structuralManifestDigest: string;
    readonly fileFingerprints: readonly BuildImportFileFingerprint[];
  };
  readonly scope: BuildImportScope;
  readonly bindingChecks: BuildImportBindingChecks;
  readonly capabilityGap: BuildImportCapabilityGap;
  readonly uses: readonly BuildUse[];
  readonly report: BuildReport;
  readonly duplicates: readonly string[];
  readonly conflicts: readonly string[];
  readonly conflictRecords: readonly BuildImportConflictRecord[];
  readonly foreignSubjects: readonly string[];
  readonly uniquePayloadDigests: readonly string[];
  readonly replayLimits: readonly string[];
  readonly summary: BuildImportSummary;
  /** Verified internal replay bundle (v1 legacy or v2 with evaluation profile selection & snapshot). */
  readonly replayBundle: BuildImportReplayBundle | BuildImportReplayBundleV2;
  /** Present only when evaluated through the B-EXT-07.5.5.7 authorized evaluation profile registry. */
  readonly evaluationProfileSelection?: EvaluationProfileSelectionRecord;
  /** Present only when evaluated through the B-EXT-07.5.5.7 authorized evaluation profile registry. */
  readonly evaluationProfileSnapshot?: EvaluationProfileSnapshot;
}

export interface BuildImportRefusal {
  readonly ok: false;
  readonly error: {
    readonly code: string;
    readonly reason: string;
    readonly detail?: string;
  };
  readonly evaluationState: "Not Evaluated";
  /** Outcome is strictly absent on refusal. */
  readonly outcome?: never;
}

export type BuildImportResult = BuildImportSuccess | BuildImportRefusal;

export interface BuildImportReplayBundle {
  readonly schema: typeof BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA;
  readonly importId: string;
  readonly importedAt: string;
  readonly evaluatedAt: string;
  readonly purpose: string;
  readonly historicalOnly: true;
  readonly rawManifestDigest: string;
  readonly structuralManifestDigest: string;
  readonly fileFingerprints: readonly BuildImportFileFingerprint[];
  readonly origin: BuildImportOrigin;
  readonly scope: BuildImportScope;
  readonly expectedTargets: readonly string[] | null;
  readonly expectedHost: string;
  readonly subjectStable: boolean;
  readonly subjectOmissionsCount: number;
  readonly applicability: BuildReport["applicability"];
  readonly activation: BuildReport["activation"];
  readonly resolution: BuildReport["resolution"];
  readonly stopReason: string | null;
  readonly uniqueClaims: readonly {
    readonly claimDigest: string;
    readonly claim: BuildImportClaim;
    readonly subjectMatch: boolean;
    readonly inConflict: boolean;
    readonly inspection: BuildInspection;
  }[];
  readonly duplicates: readonly string[];
  readonly conflicts: readonly string[];
  readonly conflictRecords: readonly BuildImportConflictRecord[];
  readonly foreignSubjects: readonly string[];
  readonly capabilityGap: BuildImportCapabilityGap;
  readonly replayLimits: readonly string[];
}

/**
 * Versioned v2 replay bundle binding the imported evaluation to an exact
 * authorized evaluation profile selection, snapshot, and plan digest.
 */
export interface BuildImportReplayBundleV2 extends Omit<BuildImportReplayBundle, "schema"> {
  readonly schema: typeof BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA;
  readonly planDigest: string;
  readonly evaluationProfileSelection: EvaluationProfileSelectionRecord;
  readonly evaluationProfileSnapshot: EvaluationProfileSnapshot;
}
