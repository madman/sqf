import type { AssessmentResult, DemoCriterion } from "../../src/assessment/types.js";

const criterion: DemoCriterion = {
  metric: "p95",
  operator: "<=",
  unit: "ms",
  rps: 100n,
  limit_ms: 300n,
};

// N10: not_evaluated cannot produce outcome "Pass"
const invalidNotEvaluatedPass: AssessmentResult = {
  resolution: "resolved",
  evaluation: "not_evaluated",
  use: "not_checked",
  mismatches: [],
  // @ts-expect-error invalid combination of evaluation=not_evaluated and outcome=Pass
  outcome: "Pass",
  reason: "not_evaluated",
  criterion,
  decision: null,
};

// N10: unresolved_threshold cannot have a non-null criterion
// @ts-expect-error invalid combination of unresolved_threshold with non-null criterion
const invalidUnresolvedWithCriterion: AssessmentResult = {
  resolution: "issue",
  evaluation: "not_started",
  use: "not_checked",
  mismatches: [],
  outcome: null,
  reason: "unresolved_threshold",
  criterion,
  decision: null,
};

// N10: context_mismatch must have at least one mismatch key
// @ts-expect-error invalid combination of context_mismatch with empty mismatches
const invalidEmptyMismatch: AssessmentResult = {
  resolution: "resolved",
  evaluation: "evaluated",
  use: "rejected",
  mismatches: [],
  outcome: "Inconclusive",
  reason: "context_mismatch",
  criterion,
  decision: null,
};

void invalidNotEvaluatedPass;
void invalidUnresolvedWithCriterion;
void invalidEmptyMismatch;
