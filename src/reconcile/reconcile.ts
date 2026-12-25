import type {
  Obligation,
  ObligationReconciliation,
  ParameterKey,
  ReconcileInput,
  ReconcileReport,
  RecordedResult,
  UnmatchedResult,
} from "./types.js";

function compareStrings(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function compareNullableBigInt(a: bigint | null, b: bigint | null): number {
  if (a === b) return 0;
  if (a === null) return -1;
  if (b === null) return 1;
  return a < b ? -1 : 1;
}

function compareObligations(a: Obligation, b: Obligation): number {
  return (
    compareStrings(a.obligation_id, b.obligation_id) ||
    compareStrings(a.subject, b.subject) ||
    compareStrings(a.revision, b.revision) ||
    compareStrings(a.target, b.target) ||
    compareStrings(a.rule, b.rule) ||
    compareStrings(a.rule_revision, b.rule_revision) ||
    (a.rps < b.rps ? -1 : a.rps > b.rps ? 1 : 0) ||
    compareNullableBigInt(a.limit_ms, b.limit_ms)
  );
}

function compareResults(a: RecordedResult, b: RecordedResult): number {
  return (
    compareObligations(a, b) ||
    compareStrings(a.outcome ?? "", b.outcome ?? "") ||
    (a.outcome === null ? -1 : 0) - (b.outcome === null ? -1 : 0) ||
    compareStrings(a.reason, b.reason)
  );
}

function parameterMismatches(expected: Obligation, actual: RecordedResult): readonly ParameterKey[] {
  const diff: ParameterKey[] = [];
  if (actual.subject !== expected.subject) diff.push("subject");
  if (actual.revision !== expected.revision) diff.push("revision");
  if (actual.target !== expected.target) diff.push("target");
  if (actual.rule !== expected.rule) diff.push("rule");
  if (actual.rule_revision !== expected.rule_revision) diff.push("rule_revision");
  if (actual.rps !== expected.rps) diff.push("rps");
  if (actual.limit_ms !== expected.limit_ms) diff.push("limit_ms");
  return diff;
}

function outcomeKey(result: RecordedResult): string {
  return `${result.outcome === null ? "<null>" : result.outcome}\u0000${result.reason}`;
}

export function reconcile(input: ReconcileInput): ReconcileReport {
  const sortedObligations = [...input.obligations].sort(compareObligations);
  const obligationById = new Map<string, Obligation>();
  for (const ob of sortedObligations) {
    obligationById.set(ob.obligation_id, ob);
  }

  const matchedById = new Map<string, RecordedResult[]>();
  const unmatched: UnmatchedResult[] = [];

  for (const res of input.results) {
    const expected = obligationById.get(res.obligation_id);
    if (expected === undefined) {
      unmatched.push({
        kind: "unknown_obligation",
        result: res,
        parameter_mismatches: [],
      });
      continue;
    }
    const diff = parameterMismatches(expected, res);
    if (diff.length > 0) {
      unmatched.push({
        kind: "parameter_mismatch",
        result: res,
        parameter_mismatches: diff,
      });
      continue;
    }
    const list = matchedById.get(res.obligation_id);
    if (list === undefined) {
      matchedById.set(res.obligation_id, [res]);
    } else {
      list.push(res);
    }
  }

  const reconciled: ObligationReconciliation[] = [];
  const duplicates: RecordedResult[] = [];
  let matchedCount = 0;
  let missingCount = 0;
  let conflictCount = 0;

  for (const ob of sortedObligations) {
    const matches = (matchedById.get(ob.obligation_id) ?? []).sort(compareResults);
    if (matches.length === 0) {
      missingCount += 1;
      reconciled.push({
        obligation: ob,
        status: "missing",
        has_duplicates: false,
        matches: [],
      });
      continue;
    }

    const distinctOutcomes = new Set(matches.map(outcomeKey));
    const hasDuplicates = matches.length > 1;
    if (hasDuplicates) {
      for (let i = 1; i < matches.length; i += 1) {
        const dup = matches[i];
        if (dup !== undefined) {
          duplicates.push(dup);
        }
      }
    }

    if (distinctOutcomes.size > 1) {
      conflictCount += 1;
      reconciled.push({
        obligation: ob,
        status: "conflict",
        has_duplicates: hasDuplicates,
        matches,
      });
    } else {
      matchedCount += 1;
      reconciled.push({
        obligation: ob,
        status: "matched",
        has_duplicates: hasDuplicates,
        matches,
      });
    }
  }

  const sortedUnmatched = [...unmatched].sort((a, b) => {
    return compareStrings(a.kind, b.kind) || compareResults(a.result, b.result);
  });

  const sortedDuplicates = [...duplicates].sort(compareResults);

  const listCompleteness: "Complete" | "Incomplete" =
    missingCount === 0 && conflictCount === 0 ? "Complete" : "Incomplete";

  return {
    mode: "reconcile",
    scope: "listed_obligations_only",
    list_completeness: listCompleteness,
    product_completeness: "not_established",
    summary: {
      total_obligations: sortedObligations.length,
      matched: matchedCount,
      missing: missingCount,
      conflict: conflictCount,
      duplicate_entries: sortedDuplicates.length,
      unmatched_results: sortedUnmatched.length,
    },
    obligations: reconciled,
    duplicates: sortedDuplicates,
    unmatched_results: sortedUnmatched,
    decision: null,
  };
}
