/**
 * Internal TypeScript contract types for build.success (lab.build.*\/1 and sqf.build.subject/2).
 *
 * Separates trust zones:
 * - Trusted plan: rule, method, requirement, subject, stop, requests
 * - Provider input: fact, payloadDigest, material
 * - Independent review: inspection
 * - Core outputs: use, report
 *
 * Contains NO scenario IDs, NO oracle imports, and NO expected-value shortcuts.
 */

import type {
  EvaluationProfileSelectionRecord,
  EvaluationProfileSnapshot,
  EvaluationProfileTriple,
} from "../evaluation-profile/types.js";
import type {
  ExcludedEntry,
  FileChangeState,
  GitObjectFormat,
  GoModInfo,
  HeadState,
  ManifestEntryKind,
  OmittedEntry,
  ProductIdentity,
} from "../local-subject/types.js";

export type BuildApplicability = "Applicable" | "Not Applicable" | "Unknown";
export type BuildActivation = "Active" | "Inactive";
export type BuildResolution = "Resolved" | "Unresolved";
export type BuildEvaluationState = "Completed" | "Not Evaluated";
export type BuildOutcome = "Pass" | "Fail" | "Inconclusive";
export type BuildStopReason =
  | "tool-unavailable"
  | "no-obligation"
  | "unknown-target"
  | "inventory-unbound"
  | "inactive"
  | "authorization-denied";

export interface BuildRule {
  readonly schema: "lab.build.rule/1";
  readonly ruleId: string;
  readonly revision: string;
  readonly semantics: string;
  readonly criterion: string;
}

export interface BuildMethod {
  readonly schema: "lab.build.method/1";
  readonly methodId: string;
  readonly revision: string;
  readonly input: string;
  readonly output: string;
  readonly unit: string;
  readonly host: string;
  readonly platform: string;
  readonly capabilities: readonly string[];
  readonly limitations: readonly string[];
}

export interface BuildRequirement {
  readonly schema: "lab.build.requirement/1";
  readonly requirementId: string;
  readonly definitionDigest: string;
  readonly policyDigest: string;
  readonly scope: string;
  readonly applicability: BuildApplicability;
  readonly activation: BuildActivation;
  readonly resolution: BuildResolution;
  /** null distinguishes unknown target inventory from a known empty list []. */
  readonly targets: readonly string[] | null;
}

export interface BuildSubjectV1 {
  readonly schema: "lab.build.subject/1";
  readonly productId: string;
  readonly objectFormat: GitObjectFormat;
  readonly fullOid: string;
  readonly manifestDigest: string;
  readonly stable: boolean;
  readonly omissions: readonly string[];
  readonly exclusions: readonly string[];
  readonly actualChanges: readonly string[];
}

export interface BuildSubjectV2Entry {
  readonly path: string;
  readonly state: FileChangeState;
  readonly kind: ManifestEntryKind;
  readonly mode: string | null;
  readonly size: number | null;
  readonly sha256: string | null;
}

/**
 * Lossless versioned projection of B-EXT-01 LocalSubject for fields that
 * lab.build.subject/1 cannot represent (unborn HEAD with null OID, Unicode paths,
 * structured omissions/exclusions, clean/complete flags, configPresent, goMod).
 */
export interface BuildSubjectV2 {
  readonly schema: "sqf.build.subject/2";
  readonly product: ProductIdentity;
  readonly objectFormat: GitObjectFormat;
  readonly headState: HeadState;
  readonly headOid: string | null;
  readonly configPresent: boolean;
  readonly goMod: GoModInfo;
  readonly clean: boolean;
  readonly stable: boolean;
  readonly complete: boolean;
  readonly manifestDigest: string;
  readonly entries: readonly BuildSubjectV2Entry[];
  readonly omissions: readonly OmittedEntry[];
  readonly exclusions: readonly ExcludedEntry[];
}

export type BuildSubject = BuildSubjectV1;

export interface BuildContext {
  readonly platform: string;
  readonly cgo: number;
  readonly tags: readonly string[];
  readonly flags: readonly string[];
  readonly toolchain: string;
  readonly moduleDigest: string;
  readonly network: string;
  readonly cache: string;
  readonly boundary: string;
  readonly path: string;
  readonly output: string;
  readonly requires: string;
  readonly limitSeconds: number;
}

export interface BuildBinding {
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly pointVersion: string;
  readonly obligationId: string;
  readonly target: string;
  /** Digest of the encoded Subject record (distinct from effective.context = manifestDigest). */
  readonly subjectDigest: string;
  readonly expectedInventoryDigest: string;
  /** Digest of the encoded BuildContext (build config), distinct from effective.context. */
  readonly contextDigest: string;
  readonly methodRef: string;
  readonly requirementRef: string;
  readonly providerBinding: string;
  readonly lockDigest: string;
  readonly authorizationRef: string;
}

export interface BuildRequest {
  readonly schema: "lab.build.request/1";
  readonly binding: BuildBinding;
  readonly context: BuildContext;
}

export type BuildOutputState = "present" | "partial" | "absent" | "lost" | "not-inspected";

export interface BuildFact {
  readonly schema: "lab.build.fact/1";
  readonly binding: BuildBinding;
  readonly messageId: string;
  readonly origin: string;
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
}

export interface BuildMaterial {
  readonly schema: "lab.build.material/1";
  readonly digest: string;
  readonly size: number;
  readonly mediaType: string;
  readonly producer: string;
  readonly sourceAttempt: number;
  readonly complete: boolean;
  readonly redactions: readonly string[];
  readonly derivedFrom: readonly string[];
  readonly retention: string;
  readonly storageRef: string;
  readonly base64: string;
}

export interface BuildArtifactEntry {
  readonly path: string;
  readonly kind: string;
  readonly mode: string;
  readonly size: number;
  readonly digest: string;
  readonly fresh: boolean;
  readonly format: string;
  readonly arch: string;
  readonly goMetadata: string;
}

export interface BuildInspection {
  readonly schema: "lab.build.inspection/1";
  readonly payloadDigest: string;
  readonly before: readonly BuildArtifactEntry[];
  readonly after: readonly BuildArtifactEntry[] | null;
  readonly complete: boolean;
  readonly beforeCleanup: boolean;
  readonly cause: string | null;
}

export type BuildUseState = "usable" | "insufficient" | "rejected" | "conflict";

export interface BuildUse {
  readonly schema: "lab.build.use/1";
  readonly useId: string;
  readonly claimRef: string;
  readonly obligationId: string;
  readonly messageId: string;
  readonly payloadDigest: string;
  readonly materialRefs: readonly string[];
  readonly integrity: string;
  readonly assurance: string;
  readonly freshness: string;
  readonly bindingChecks: {
    readonly subject: boolean;
    readonly request: boolean;
  };
  readonly state: BuildUseState;
  readonly reason: string;
}

export interface BuildReport {
  readonly schema: "lab.build.report/1";
  readonly applicability: BuildApplicability;
  readonly activation: BuildActivation;
  readonly resolution: BuildResolution;
  readonly expected: readonly string[] | null;
  readonly observed: readonly string[];
  readonly missing: readonly string[] | null;
  readonly unexpected: readonly string[];
  readonly duplicates: readonly string[];
  readonly conflicts: readonly string[];
  readonly useRefs: readonly string[];
  readonly productCompleteness: "undetermined";
  readonly reconciliation: string;
  readonly evaluationState: BuildEvaluationState;
  /** Present if and only if evaluationState === "Completed". */
  readonly outcome?: BuildOutcome;
}

export interface BuildDelivery {
  readonly fact: BuildFact;
  readonly payloadDigest: string;
  readonly material: BuildMaterial;
}

export interface TrustedBuildPlan {
  readonly rule: BuildRule;
  readonly method: BuildMethod;
  readonly requirement: BuildRequirement;
  readonly subject: BuildSubjectV1;
  readonly stop: BuildStopReason | null;
  readonly requests: readonly BuildRequest[];
  /**
   * Optional versioned evaluation profile triple pinned directly in the trusted plan.
   * When present, evaluation MUST go through the authorized registry with this exact
   * triple and MUST NOT fall back to the legacy path.
   */
  readonly evaluationProfileTriple?: EvaluationProfileTriple;
}

export interface IndependentBuildReview {
  readonly inspections: readonly BuildInspection[];
}

export interface BuildBundle {
  readonly schema: "lab.build.bundle/1";
  readonly rule: BuildRule;
  readonly method: BuildMethod;
  readonly requirement: BuildRequirement;
  readonly subject: BuildSubjectV1;
  readonly stop: BuildStopReason | null;
  readonly requests: readonly BuildRequest[];
  readonly deliveries: readonly BuildDelivery[];
  readonly inspections: readonly BuildInspection[];
}

export interface BuildDecodedEnvelope<T> {
  readonly value: T;
  /** Exact untouched input bytes. */
  readonly rawBytes: Uint8Array;
  /** SHA-256 digest of the exact input bytes (distinct from canonical structural digests). */
  readonly rawDigest: string;
}

export interface BuildEvaluationOutput {
  readonly uses: readonly BuildUse[];
  readonly report: BuildReport;
  readonly duplicates: readonly string[];
  readonly conflicts: readonly string[];
  readonly foreignSubjects: readonly string[];
  readonly uniquePayloadDigests: readonly string[];
  /** Present only when evaluated through the B-EXT-07.5.5.7 authorized evaluation profile registry. */
  readonly evaluationProfileSelection?: EvaluationProfileSelectionRecord;
  /** Present only when evaluated through the B-EXT-07.5.5.7 authorized evaluation profile registry. */
  readonly evaluationProfileSnapshot?: EvaluationProfileSnapshot;
}
