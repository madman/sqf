import {
  serializeBoolean,
  serializeInt64,
  serializeNullableInt64,
  serializeString,
  serializeStringArray,
} from "../json/serialize.js";
import type {
  Obligation,
  ObligationReconciliation,
  ReconcileReport,
  RecordedResult,
  UnmatchedResult,
} from "./types.js";

function formatObligation(ob: Obligation): string {
  return (
    `{"obligation_id":${serializeString(ob.obligation_id)}` +
    `,"subject":${serializeString(ob.subject)}` +
    `,"revision":${serializeString(ob.revision)}` +
    `,"target":${serializeString(ob.target)}` +
    `,"rule":${serializeString(ob.rule)}` +
    `,"rule_revision":${serializeString(ob.rule_revision)}` +
    `,"rps":${serializeInt64(ob.rps)}` +
    `,"limit_ms":${serializeNullableInt64(ob.limit_ms)}}`
  );
}

function formatResult(res: RecordedResult): string {
  const outcome = res.outcome === null ? "null" : serializeString(res.outcome);
  return (
    `{"obligation_id":${serializeString(res.obligation_id)}` +
    `,"subject":${serializeString(res.subject)}` +
    `,"revision":${serializeString(res.revision)}` +
    `,"target":${serializeString(res.target)}` +
    `,"rule":${serializeString(res.rule)}` +
    `,"rule_revision":${serializeString(res.rule_revision)}` +
    `,"rps":${serializeInt64(res.rps)}` +
    `,"limit_ms":${serializeNullableInt64(res.limit_ms)}` +
    `,"outcome":${outcome}` +
    `,"reason":${serializeString(res.reason)}}`
  );
}

function formatObligationEntry(entry: ObligationReconciliation): string {
  return (
    `{"obligation":${formatObligation(entry.obligation)}` +
    `,"status":${serializeString(entry.status)}` +
    `,"has_duplicates":${serializeBoolean(entry.has_duplicates)}` +
    `,"matches":[${entry.matches.map(formatResult).join(",")}]}`
  );
}

function formatUnmatched(entry: UnmatchedResult): string {
  return (
    `{"kind":${serializeString(entry.kind)}` +
    `,"parameter_mismatches":${serializeStringArray(entry.parameter_mismatches)}` +
    `,"result":${formatResult(entry.result)}}`
  );
}

export function formatReconcileReportJson(report: ReconcileReport): string {
  const s = report.summary;
  return (
    `{"mode":${serializeString(report.mode)}` +
    `,"scope":${serializeString(report.scope)}` +
    `,"list_completeness":${serializeString(report.list_completeness)}` +
    `,"product_completeness":${serializeString(report.product_completeness)}` +
    `,"summary":{"total_obligations":${s.total_obligations}` +
    `,"matched":${s.matched}` +
    `,"missing":${s.missing}` +
    `,"conflict":${s.conflict}` +
    `,"duplicate_entries":${s.duplicate_entries}` +
    `,"unmatched_results":${s.unmatched_results}}` +
    `,"obligations":[${report.obligations.map(formatObligationEntry).join(",")}]` +
    `,"duplicates":[${report.duplicates.map(formatResult).join(",")}]` +
    `,"unmatched_results":[${report.unmatched_results.map(formatUnmatched).join(",")}]` +
    `,"decision":null}\n`
  );
}
