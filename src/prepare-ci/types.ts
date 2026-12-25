export const PREPARE_CI_VERSION = "b10.2-v1" as const;
export const B9_VERSION = "b9.2-v1" as const;

export const ARTIFACT_ROLES = ["build", "observations", "report"] as const;
export type ArtifactRole = (typeof ARTIFACT_ROLES)[number];

export type PrepareCiStatus =
  | "ready"
  | "unresolved"
  | "missing"
  | "mismatch"
  | "ambiguous"
  | "invalid"
  | "incomplete";

export type InventorySource = "github" | "simulation";

export interface ParsedTimestamp {
  readonly raw: string;
  readonly nanos: bigint;
}

export interface Expectation {
  readonly version: typeof PREPARE_CI_VERSION;
  readonly expectation_id: string;
  readonly repository: string;
  readonly workflow: string;
  readonly ref: string;
  readonly event: string;
  readonly mode: string;
  readonly control_sha: string;
  readonly candidate_sha: string;
  readonly input_set_version: string;
  readonly primary_ids: readonly string[];
  readonly repeat_ids: readonly string[];
  readonly recorded_at: ParsedTimestamp;
  readonly start: ParsedTimestamp;
  readonly end: ParsedTimestamp;
}

export interface InventoryArtifact {
  readonly id: string;
  readonly name: string;
  readonly sha256: string;
  readonly run_id: string;
  readonly attempt: string;
}

export interface InventoryRun {
  readonly repository: string;
  readonly workflow: string;
  readonly ref: string;
  readonly event: string;
  readonly mode: string;
  readonly control_sha: string;
  readonly candidate_sha: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly created_at: ParsedTimestamp;
  readonly workflow_sha: string;
  readonly artifacts: ReadonlyMap<string, InventoryArtifact>;
}

export interface Inventory {
  readonly version: typeof PREPARE_CI_VERSION;
  readonly source: InventorySource;
  readonly captured_at: ParsedTimestamp;
  readonly complete: boolean;
  readonly runs: readonly InventoryRun[];
}

export interface FieldDifference {
  readonly run_id: string | null;
  readonly attempt: string | null;
  readonly field: string;
  readonly expected: string;
  readonly actual: string;
}

export interface ArchiveCheckResult {
  readonly role: ArtifactRole;
  readonly id: string;
  readonly name: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly expected_sha256: string;
  readonly actual_sha256: string | null;
  readonly verified: boolean;
}

export interface PrepareCiReceipt {
  readonly version: typeof PREPARE_CI_VERSION;
  readonly status: PrepareCiStatus;
  readonly reason: string | null;
  readonly output_pair: boolean;
  readonly import_required: boolean;
  readonly decision: null;
  readonly executed_actions: readonly never[];
  readonly source: InventorySource;
  readonly expectation_id: string;
  readonly expectation_sha256: string;
  readonly inventory_sha256: string;
  readonly run_id: string | null;
  readonly attempt: string | null;
  readonly differences: readonly FieldDifference[];
  readonly archives: readonly ArchiveCheckResult[];
}

export interface ExtractedFile {
  /** Relative POSIX path from delivery root, including role prefix (e.g. "build/build-manifest.json"). */
  readonly path: string;
  readonly sha256: string;
  readonly bytes: Uint8Array;
}

export interface PrepareCiControlOutput {
  readonly version: typeof B9_VERSION;
  readonly repository: string;
  readonly mode: string;
  readonly input_set_version: string;
  readonly primary_ids: readonly string[];
  readonly run_order: readonly [string];
  readonly run_id: string;
  readonly candidate_sha: string;
  readonly control_sha: string;
  readonly attempt: string;
  readonly archives: Readonly<Record<ArtifactRole, { readonly id: string; readonly sha256: string }>>;
  readonly files: ReadonlyMap<string, string>;
}

export interface PrepareCiCaseOutput {
  readonly version: typeof B9_VERSION;
  readonly task_id: string;
  readonly delivery_id: "D1";
  readonly run_id: string;
  readonly attempt: string;
  readonly directory: string;
}

export interface PrepareCiResult {
  readonly receipt: PrepareCiReceipt;
  readonly control: PrepareCiControlOutput | null;
  readonly caseOutput: PrepareCiCaseOutput | null;
  readonly extractedFiles: readonly ExtractedFile[];
}
