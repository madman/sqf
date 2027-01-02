import type { BootstrapInput } from "../ext/bootstrap.js";
import type { MarkerRule } from "../ext/types.js";
import type { GitObjectFormat, HeadState, LocalSubject } from "../local-subject/types.js";

export const SUGGEST_CONTEXT_SCHEMA = "sqf-suggest-context/1" as const;
export const SUGGEST_REPORT_SCHEMA = "sqf-suggest-report/1" as const;
export const BUILTIN_CATALOG_ID = "sqf.builtin/suggest-markers@1.0.0" as const;

export type ObservationOrigin = "declarative" | "recorded";
export type ObservationValue = "present" | "absent" | "Unknown";
export type FactState = "present" | "absent" | "Unknown" | "conflict";
export type ExecutionState = "finished" | "limited";
export type CoverageState = "unverified" | "partial" | "matched-list";

export type CatalogOrigin =
  | "builtin-descriptive"
  | "trusted-factory"
  | "builtin+trusted-factory"
  | "external-declarative"
  | "builtin+external-declarative"
  | "bootstrap-verified";

export type RuleSourceOrigin =
  | "builtin-descriptive"
  | "trusted-factory"
  | "bootstrap-verified"
  | "external-declarative";

export interface ExternalPackageSourceRef {
  readonly packagePath: string;
  readonly packageRevision: string;
  readonly capabilityRef: string;
  readonly manifestDigest: string;
  readonly sourceId: string;
  readonly executionAvailable: false;
  readonly trusted: false;
  readonly activated: false;
  readonly grantedRights: readonly [];
  readonly outcome: null;
  readonly replacedBuiltin?: {
    readonly type: string;
    readonly revision: string;
  };
}

export interface CheckedSourceRecord {
  readonly sourceId: string;
  readonly kind: "bundled-stdlib" | "user-config";
  readonly enabled: boolean;
  readonly indexDigest?: string;
}

export interface SelectedPackageReplacement {
  readonly capabilityRef: string;
  readonly builtinType: string;
  readonly builtinRevision: string;
}

export interface SelectedPackageRecord {
  readonly path: string;
  readonly packageRevision: string;
  readonly manifestDigest: string;
  readonly selectedSourceId: string;
  readonly mirrorSourceIds: readonly string[];
  readonly matchedFilenames: readonly string[];
  readonly reason: "matched-filename";
  readonly replacements: readonly SelectedPackageReplacement[];
}

export interface SuggestSelectionRecord {
  readonly mode: "auto" | "explicit-catalog" | "bootstrap";
  readonly checkedSources: readonly CheckedSourceRecord[];
  readonly selectedPackages: readonly SelectedPackageRecord[];
}

export interface CatalogRulePin {
  readonly type: string;
  readonly revision: string;
  readonly digest: string;
  readonly source: RuleSourceOrigin;
  readonly externalPackage?: ExternalPackageSourceRef;
}

export interface SuggestObservation {
  readonly id: string;
  readonly origin: ObservationOrigin;
  readonly component: string;
  readonly type: string;
  readonly revision: string;
  readonly source: string;
  readonly locator: string;
  readonly value: ObservationValue;
  readonly provider: string;
}

export interface SuggestFact {
  readonly component: string;
  readonly type: string;
  readonly revision: string;
  readonly state: FactState;
  readonly basis: readonly string[];
}

export interface SuggestGap {
  readonly reason: string;
  readonly location: string;
}

export interface SuggestRecommendation {
  readonly component: string;
  readonly type: string;
  readonly revision: string;
  readonly filename: string;
  readonly label: string;
  readonly locator: string;
  readonly source: string;
  readonly origin: RuleSourceOrigin;
  readonly externalPackage?: ExternalPackageSourceRef;
  readonly summary: string;
  readonly considerChecks: readonly string[];
  readonly unknowns: readonly string[];
  readonly status: "descriptive-only";
}

export interface SuggestActivationInfo {
  readonly status: "unconfirmed" | "verified" | "rejected";
  readonly verified: boolean;
  readonly reason: string;
  readonly detail?: string;
  readonly product?: string;
  readonly scope?: string;
  readonly activationId?: string;
  readonly packDigest?: string;
  readonly adoptionDigest?: string;
  readonly lockDigest?: string;
  readonly policyDigest?: string;
  readonly effectiveDigest?: string;
  readonly language?: "uk" | "en";
  readonly languageSource?: "factory" | "project";
}

export interface SuggestSubjectRef {
  readonly productId: string;
  readonly productSource: LocalSubject["product"]["source"];
  readonly objectFormat: GitObjectFormat;
  readonly headState: HeadState;
  readonly headOid: string | null;
  readonly clean: boolean;
  readonly stable: boolean;
  readonly complete: boolean;
  readonly configPresent: boolean;
  /** Unmodified LocalSubject.manifestDigest from captureLocalSubject. */
  readonly manifestDigest: string;
}

export interface SuggestContext {
  readonly schema: typeof SUGGEST_CONTEXT_SCHEMA;
  readonly alignedWith: "product-context/1";
  readonly productContextDiffs: readonly string[];
  readonly scope: string;
  readonly head: string;
  readonly subject: string;
  readonly inputs: string;
  readonly catalog: string;
  readonly observedAt: string;
  readonly observations: readonly SuggestObservation[];
  readonly facts: readonly SuggestFact[];
  readonly gaps: readonly SuggestGap[];
  readonly execution: ExecutionState;
  readonly coverage: CoverageState;
  readonly expected: string | null;
  readonly criticality: "Unknown";
  readonly decision: null;
}

export interface SuggestReport {
  readonly schema: typeof SUGGEST_REPORT_SCHEMA;
  readonly runId: string;
  readonly mode: "suggest";
  readonly reportDir: string;
  readonly contextPath: string;
  readonly reportPath: string;
  readonly markdownPath: string;
  readonly subject: SuggestSubjectRef;
  readonly activation: SuggestActivationInfo;
  readonly catalog: {
    readonly origin: CatalogOrigin;
    readonly digest: string;
    readonly rules: readonly CatalogRulePin[];
  };
  readonly selection?: SuggestSelectionRecord;
  readonly inputsDigest: string;
  readonly observedAt: string;
  readonly observations: readonly SuggestObservation[];
  readonly facts: readonly SuggestFact[];
  readonly suggestions: readonly SuggestRecommendation[];
  readonly gaps: readonly SuggestGap[];
  readonly execution: ExecutionState;
  readonly coverage: CoverageState;
  readonly expected: string | null;
  readonly criticality: "Unknown";
  readonly decision: null;
  readonly executedActions: readonly [];
  readonly networkUsed: false;
  readonly productCodeExecuted: false;
  readonly lockModified: false;
}

/**
 * Trusted external declaration input for internal API callers.
 * Never loaded automatically from files inside the product repository.
 */
export interface TrustedMarkerBytesInput {
  readonly bytes: Uint8Array;
  readonly expectedDigest?: string;
}

/**
 * Optional recorded observation from a verified external provider replay.
 * Must bind to the exact same Subject manifestDigest and head.
 */
export interface RecordedObservationInput {
  readonly subjectManifestDigest: string;
  readonly head: string;
  readonly component: string;
  readonly type: string;
  readonly revision: string;
  readonly source: string;
  readonly locator: string;
  readonly value: ObservationValue;
  readonly provider: string;
  readonly trustedOrigin: boolean;
}

export interface SuggestOptions {
  readonly startDir: string;
  readonly productId?: string;
  readonly runId?: string;
  readonly observedAt?: string;
  readonly maxEntries?: number;
  readonly maxFileBytes?: number;
  /** Optional explicit expected file list for coverage = "matched-list" comparison. */
  readonly expectedFiles?: readonly string[];
  /** Include built-in descriptive markers (default true). */
  readonly includeBuiltinMarkers?: boolean;
  /** Optional trusted factory marker declarations (raw JSON bytes with optional digest check). */
  readonly trustedMarkerBytes?: readonly TrustedMarkerBytesInput[];
  /** Optional pre-parsed trusted factory MarkerRule declarations. */
  readonly trustedMarkers?: readonly MarkerRule[];
  /** Optional B-EXT-02 bootstrap binding for verified activation. */
  readonly bootstrap?: BootstrapInput;
  /** Disable automatic discovery-marker source selection (default false when builtin catalog is used without bootstrap/trusted overrides). */
  readonly disableAutoSources?: boolean;
  /** Override bundled standard library index path (for isolated tests only). */
  readonly bundledStdlibIndexPath?: string;
  /** Override whether the bundled standard library source is enabled (for isolated tests only). */
  readonly bundledStdlibEnabled?: boolean;
  /** Override distribution replacement-index approval for the bundled source (for isolated tests only). */
  readonly bundledStdlibApprovedReplacementIndexDigest?: string | null;
  /** Override user sources.json path (for isolated tests only; null disables user config). */
  readonly userSourcesConfigPath?: string | null;
  /** Optional recorded observations for conflict/unknown/foreign-context testing. */
  readonly recordedObservations?: readonly RecordedObservationInput[];
  /** Test hook forwarded to captureLocalSubject. */
  readonly beforeFileReadHook?: (relPath: string) => void;
  /** Test hook forwarded to publishLocalRun. */
  readonly beforeLatestUpdateHook?: (runDir: string) => void;
}

export interface SuggestSuccess {
  readonly ok: true;
  readonly runId: string;
  readonly gitRoot: string;
  readonly runDir: string;
  readonly contextPath: string;
  readonly reportPath: string;
  readonly markdownPath: string;
  readonly context: SuggestContext;
  readonly report: SuggestReport;
}

export interface SuggestFailure {
  readonly ok: false;
  readonly reason: string;
  readonly detail?: string;
  readonly activation?: SuggestActivationInfo;
}

export type SuggestResult = SuggestSuccess | SuggestFailure;
