import type { AssessmentResult, DemoCriterion, DemoInput, MismatchKey } from "./types.js";

export function assess(input: DemoInput): AssessmentResult {
  if (input.limit_ms === null) {
    return {
      resolution: "issue",
      evaluation: "not_started",
      use: "not_checked",
      mismatches: [],
      outcome: null,
      reason: "unresolved_threshold",
      criterion: null,
      decision: null,
    };
  }

  const criterion: DemoCriterion = {
    metric: "p95",
    operator: "<=",
    unit: "ms",
    rps: input.rps,
    limit_ms: input.limit_ms,
  };

  if (!input.evaluated) {
    return {
      resolution: "resolved",
      evaluation: "not_evaluated",
      use: "not_checked",
      mismatches: [],
      outcome: null,
      reason: "not_evaluated",
      criterion,
      decision: null,
    };
  }

  const obs = input.observation;
  if (obs === null) {
    return {
      resolution: "resolved",
      evaluation: "evaluated",
      use: "missing",
      mismatches: [],
      outcome: "Inconclusive",
      reason: "missing_observation",
      criterion,
      decision: null,
    };
  }

  if (!obs.usable) {
    return {
      resolution: "resolved",
      evaluation: "evaluated",
      use: "rejected",
      mismatches: [],
      outcome: "Inconclusive",
      reason: "unusable_source",
      criterion,
      decision: null,
    };
  }

  const mismatches: MismatchKey[] = [];
  if (obs.revision !== input.revision) {
    mismatches.push("revision");
  }
  if (obs.target !== input.target) {
    mismatches.push("target");
  }
  if (obs.rps !== input.rps) {
    mismatches.push("rps");
  }

  if (mismatches.length > 0) {
    const first = mismatches[0] as MismatchKey;
    return {
      resolution: "resolved",
      evaluation: "evaluated",
      use: "rejected",
      mismatches: [first, ...mismatches.slice(1)],
      outcome: "Inconclusive",
      reason: "context_mismatch",
      criterion,
      decision: null,
    };
  }

  if (obs.p95_ms <= input.limit_ms) {
    return {
      resolution: "resolved",
      evaluation: "evaluated",
      use: "used",
      mismatches: [],
      outcome: "Pass",
      reason: "within_limit",
      criterion,
      decision: null,
    };
  }

  return {
    resolution: "resolved",
    evaluation: "evaluated",
    use: "used",
    mismatches: [],
    outcome: "Fail",
    reason: "above_limit",
    criterion,
    decision: null,
  };
}
