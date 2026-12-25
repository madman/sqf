import {
  serializeBoolean,
  serializeString,
  serializeStringArray,
} from "../json/serialize.js";
import type {
  ImportCiCounts,
  ImportCiIssue,
  ImportCiReport,
  ImportCiStep,
} from "./types.js";

function formatCounts(counts: ImportCiCounts): string {
  return (
    `{"demo_records":${counts.demo_records}` +
    `,"demo_executed":${counts.demo_executed}` +
    `,"reconcile_records":${counts.reconcile_records}` +
    `,"acceptance_records":${counts.acceptance_records}` +
    `,"repeat_records":${counts.repeat_records}}`
  );
}

function formatIssue(issue: ImportCiIssue): string {
  return (
    `{"reason":${serializeString(issue.reason)}` +
    `,"role":${serializeString(issue.role)}` +
    `,"next_action":${serializeString(issue.next_action)}` +
    `,"target":${serializeString(issue.target)}}`
  );
}

function formatStep(step: ImportCiStep): string {
  const causePart = step.cause === null ? "null" : serializeString(step.cause);
  return (
    `{"delivery_id":${serializeString(step.delivery_id)}` +
    `,"run_id":${serializeString(step.run_id)}` +
    `,"attempt":${serializeString(step.attempt)}` +
    `,"candidate_sha":${serializeString(step.candidate_sha)}` +
    `,"record":${serializeString(step.record)}` +
    `,"integrity":${serializeString(step.integrity)}` +
    `,"cause":${causePart}` +
    `,"diagnostics":${serializeStringArray(step.diagnostics)}` +
    `,"counts":${formatCounts(step.counts)}` +
    `,"usable_for_cli":${serializeBoolean(step.usable_for_cli)}` +
    `,"active_run_id":${serializeString(step.active_run_id)}` +
    `,"active_revision":${serializeString(step.active_revision)}` +
    `,"active_behavior":${serializeString(step.active_behavior)}` +
    `,"issues":[${step.issues.map(formatIssue).join(",")}]` +
    `,"decision":null` +
    `,"executed_actions":[]}`
  );
}

export function formatImportCiReportJson(report: ImportCiReport): string {
  return (
    `{"version":${serializeString(report.version)}` +
    `,"task_id":${serializeString(report.task_id)}` +
    `,"steps":[${report.steps.map(formatStep).join(",")}]}\n`
  );
}
