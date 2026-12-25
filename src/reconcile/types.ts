export type ResultOutcome = "Pass" | "Fail" | "Inconclusive" | null;

export interface Obligation {
  readonly obligation_id: string;
  readonly subject: string;
  readonly revision: string;
  readonly target: string;
  readonly rule: string;
  readonly rule_revision: string;
  readonly rps: bigint;
  readonly limit_ms: bigint | null;
}

export interface RecordedResult extends Obligation {
  readonly outcome: ResultOutcome;
  readonly reason: string;
}

export interface ReconcileInput {
  readonly obligations: readonly Obligation[];
  readonly results: readonly RecordedResult[];
}

export type ParameterKey =
  | "subject"
  | "revision"
  | "target"
  | "rule"
  | "rule_revision"
  | "rps"
  | "limit_ms";

export interface UnmatchedResult {
  readonly kind: "parameter_mismatch" | "unknown_obligation";
  readonly result: RecordedResult;
  readonly parameter_mismatches: readonly ParameterKey[];
}

export type ObligationStatus = "missing" | "matched" | "conflict";

export interface ObligationReconciliation {
  readonly obligation: Obligation;
  readonly status: ObligationStatus;
  readonly has_duplicates: boolean;
  readonly matches: readonly RecordedResult[];
}

export interface ReconcileReport {
  readonly mode: "reconcile";
  readonly scope: "listed_obligations_only";
  readonly list_completeness: "Complete" | "Incomplete";
  readonly product_completeness: "not_established";
  readonly summary: {
    readonly total_obligations: number;
    readonly matched: number;
    readonly missing: number;
    readonly conflict: number;
    readonly duplicate_entries: number;
    readonly unmatched_results: number;
  };
  readonly obligations: readonly ObligationReconciliation[];
  readonly duplicates: readonly RecordedResult[];
  readonly unmatched_results: readonly UnmatchedResult[];
  readonly decision: null;
}
