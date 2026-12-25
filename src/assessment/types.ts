export const INT64_MAX = 9223372036854775807n;

export type MismatchKey = "revision" | "target" | "rps";

export interface DemoObservation {
  readonly id: string;
  readonly revision: string;
  readonly target: string;
  readonly p95_ms: bigint;
  readonly rps: bigint;
  readonly usable: boolean;
}

export interface DemoInput {
  readonly subject: string;
  readonly revision: string;
  readonly target: string;
  readonly rule: "demo.p95";
  readonly rule_revision: "1";
  readonly rps: bigint;
  readonly limit_ms: bigint | null;
  readonly evaluated: boolean;
  readonly observation: DemoObservation | null;
}

export interface DemoCriterion {
  readonly metric: "p95";
  readonly operator: "<=";
  readonly unit: "ms";
  readonly rps: bigint;
  readonly limit_ms: bigint;
}

export type AssessmentResult =
  | {
      readonly resolution: "issue";
      readonly evaluation: "not_started";
      readonly use: "not_checked";
      readonly mismatches: readonly [];
      readonly outcome: null;
      readonly reason: "unresolved_threshold";
      readonly criterion: null;
      readonly decision: null;
    }
  | {
      readonly resolution: "resolved";
      readonly evaluation: "not_evaluated";
      readonly use: "not_checked";
      readonly mismatches: readonly [];
      readonly outcome: null;
      readonly reason: "not_evaluated";
      readonly criterion: DemoCriterion;
      readonly decision: null;
    }
  | {
      readonly resolution: "resolved";
      readonly evaluation: "evaluated";
      readonly use: "missing";
      readonly mismatches: readonly [];
      readonly outcome: "Inconclusive";
      readonly reason: "missing_observation";
      readonly criterion: DemoCriterion;
      readonly decision: null;
    }
  | {
      readonly resolution: "resolved";
      readonly evaluation: "evaluated";
      readonly use: "rejected";
      readonly mismatches: readonly [];
      readonly outcome: "Inconclusive";
      readonly reason: "unusable_source";
      readonly criterion: DemoCriterion;
      readonly decision: null;
    }
  | {
      readonly resolution: "resolved";
      readonly evaluation: "evaluated";
      readonly use: "rejected";
      readonly mismatches: readonly [MismatchKey, ...MismatchKey[]];
      readonly outcome: "Inconclusive";
      readonly reason: "context_mismatch";
      readonly criterion: DemoCriterion;
      readonly decision: null;
    }
  | {
      readonly resolution: "resolved";
      readonly evaluation: "evaluated";
      readonly use: "used";
      readonly mismatches: readonly [];
      readonly outcome: "Pass";
      readonly reason: "within_limit";
      readonly criterion: DemoCriterion;
      readonly decision: null;
    }
  | {
      readonly resolution: "resolved";
      readonly evaluation: "evaluated";
      readonly use: "used";
      readonly mismatches: readonly [];
      readonly outcome: "Fail";
      readonly reason: "above_limit";
      readonly criterion: DemoCriterion;
      readonly decision: null;
    };
