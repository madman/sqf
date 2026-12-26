export type Origin = "native" | "legacy" | "fixture";

export type CheckId = "S01" | "S02" | "S03" | "S04" | "S05" | "S06" | "S07" | "S08";

export type CheckStatus = "passed" | "failed" | "not_applicable" | "unverified";

export type ValidationStatus = "valid" | "valid_with_limitations" | "invalid";

export type FindingSeverity = "error" | "warning" | "info";

export type OperationMode = "assessment" | "reconciliation_only";

export interface CheckResult {
  readonly id: CheckId;
  readonly status: CheckStatus;
  readonly reason: string | null;
}

export interface Finding {
  readonly code: string;
  readonly stage: string;
  readonly field: string;
  readonly severity: FindingSeverity;
  readonly message: string;
}

export interface ValidationResult {
  readonly version: "b12.3-validation-v1";
  readonly status: ValidationStatus;
  readonly origin: Origin | null;
  readonly delivery_sha256: string | null;
  readonly report_sha256: string | null;
  readonly checks: readonly CheckResult[];
  readonly findings: readonly Finding[];
  readonly limitations: readonly string[];
  readonly decision: null;
  readonly executed_actions: readonly [];
  readonly product_completeness: "not_established";
}

export interface ControlSourceCi {
  readonly kind: "ci";
  readonly provider: string;
  readonly repository_id: string;
  readonly workflow: string;
  readonly event: string;
  readonly ref: string;
  readonly mode: string;
}

export interface ControlSourceLocal {
  readonly kind: "local";
  readonly collector: string;
}

export type ControlSource = ControlSourceCi | ControlSourceLocal;

export interface ControlEvidence {
  readonly trusted_receipt_sources?: readonly string[];
  readonly expected_package_sha256?: string | null;
  readonly expected_exec_pkg_sha256?: string | null;
  readonly expected_binary_sha256?: string | null;
  readonly expected_adapter_sha256?: string | null;
  readonly expected_measure_sha256?: string | null;
  readonly notes?: string;
}

export interface ControlInput {
  readonly version: "b12.3-control-v1";
  readonly origin: Origin;
  readonly expectation_sha256: string | null;
  readonly profile_sha256: string | null;
  readonly archive_sha256: string | null;
  readonly source: ControlSource;
  readonly run_id: string | null;
  readonly attempt_id: string | null;
  readonly operation: OperationMode;
  readonly reconciled_ids: readonly string[] | null;
  readonly evidence: ControlEvidence;
}

export interface PriorDeliveryRecord {
  readonly key: string;
  readonly delivery_sha256: string;
  readonly processing_id?: string;
  readonly report_sha256?: string;
}

export interface ValidateExternalOptions {
  readonly priorDeliveries?: readonly PriorDeliveryRecord[];
}
