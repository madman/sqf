export const IMPORT_CI_VERSION = "b9.2-v1" as const;

export type RecordStatus = "current" | "duplicate" | "historical";
export type IntegrityStatus = "verified" | "incomplete" | "invalid";
export type BehaviorStatus = "matches_expected" | "not_observed" | "unconfirmed";

export interface ArchiveRef {
  readonly id: string;
  readonly sha256: string;
}

export interface RunControl {
  readonly candidate_sha: string;
  readonly attempt: string;
  readonly control_sha: string;
  readonly archives: ReadonlyMap<string, ArchiveRef>;
  readonly files: ReadonlyMap<string, string>;
}

export interface ImportCiControl {
  readonly version: typeof IMPORT_CI_VERSION;
  readonly repository: string;
  readonly mode: string;
  readonly input_set_version: string;
  readonly primary_ids: readonly string[];
  readonly runs: ReadonlyMap<string, RunControl>;
  readonly run_order: readonly string[];
}

export interface DeliverySpec {
  readonly delivery_id: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly directory: string;
}

export interface ImportCiCase {
  readonly version: typeof IMPORT_CI_VERSION;
  readonly task_id: string;
  readonly deliveries: readonly DeliverySpec[];
}

export interface DeliveryFileEntry {
  readonly path: string;
  readonly sha256: string;
  readonly bytes: Uint8Array;
}

export interface LoadedDelivery {
  readonly spec: DeliverySpec;
  readonly directoryExists: boolean;
  readonly files: ReadonlyMap<string, DeliveryFileEntry>;
}

export interface ImportCiCounts {
  readonly demo_records: number;
  readonly demo_executed: number;
  readonly reconcile_records: number;
  readonly acceptance_records: number;
  readonly repeat_records: number;
}

export interface ImportCiIssue {
  readonly reason: string;
  readonly role: string;
  readonly next_action: string;
  readonly target: string;
}

export interface ImportCiStep {
  readonly delivery_id: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly candidate_sha: string;
  readonly record: RecordStatus;
  readonly integrity: IntegrityStatus;
  readonly cause: string | null;
  readonly diagnostics: readonly string[];
  readonly counts: ImportCiCounts;
  readonly usable_for_cli: boolean;
  readonly active_run_id: string;
  readonly active_revision: string;
  readonly active_behavior: BehaviorStatus;
  readonly issues: readonly ImportCiIssue[];
  readonly decision: null;
  readonly executed_actions: readonly never[];
}

export interface ImportCiReport {
  readonly version: typeof IMPORT_CI_VERSION;
  readonly task_id: string;
  readonly steps: readonly ImportCiStep[];
}
