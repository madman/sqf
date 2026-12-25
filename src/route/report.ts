import {
  serializeBoolean,
  serializeInt64,
  serializeString,
  serializeStringArray,
} from "../json/serialize.js";
import type { RouteEvent, RouteIssue, RouteReport, RouteStep } from "./types.js";

function formatStringMap(map: ReadonlyMap<string, string>): string {
  const entries = [...map.entries()].map(
    ([k, v]) => `${serializeString(k)}:${serializeString(v)}`,
  );
  return `{${entries.join(",")}}`;
}

function formatStringArrayMap(map: ReadonlyMap<string, readonly string[]>): string {
  const entries = [...map.entries()].map(
    ([k, v]) => `${serializeString(k)}:${serializeStringArray(v)}`,
  );
  return `{${entries.join(",")}}`;
}

function formatBaseFields(event: RouteEvent): string {
  return (
    `"delivery_id":${serializeString(event.delivery_id)}` +
    `,"message_id":${serializeString(event.message_id)}` +
    `,"kind":${serializeString(event.kind)}` +
    `,"candidate_id":${serializeString(event.candidate_id)}` +
    `,"revision":${serializeString(event.revision)}`
  );
}

export function formatEventJson(event: RouteEvent): string {
  switch (event.kind) {
    case "impact":
      return (
        `{${formatBaseFields(event)}` +
        `,"planned":${serializeStringArray(event.planned)}` +
        `,"actual":${serializeStringArray(event.actual)}` +
        `,"requirements":${formatStringArrayMap(event.requirements)}}`
      );
    case "candidate":
      return `{${formatBaseFields(event)},"required":${serializeStringArray(event.required)}}`;
    case "observation": {
      const causePart = event.cause !== undefined ? `,"cause":${serializeString(event.cause)}` : "";
      const parentsPart =
        event.parents !== undefined ? `,"parents":${serializeStringArray(event.parents)}` : "";
      return (
        `{${formatBaseFields(event)}` +
        `,"check":${serializeString(event.check)}` +
        `,"request_id":${serializeString(event.request_id)}` +
        `,"attempt":${serializeString(event.attempt)}` +
        `,"result":${serializeString(event.result)}` +
        `${causePart}${parentsPart}}`
      );
    }
    case "request":
      return (
        `{${formatBaseFields(event)}` +
        `,"request_id":${serializeString(event.request_id)}` +
        `,"check":${serializeString(event.check)}}`
      );
    case "budget":
      return (
        `{${formatBaseFields(event)}` +
        `,"remaining":${serializeInt64(event.remaining)}` +
        `,"check":${serializeString(event.check)}}`
      );
    case "reference":
      return (
        `{${formatBaseFields(event)}` +
        `,"baseline_id":${serializeString(event.baseline_id)}` +
        `,"changed_by":${serializeString(event.changed_by)}` +
        `,"consumers":${serializeStringArray(event.consumers)}` +
        `,"claim":${serializeString(event.claim)}}`
      );
    case "transition": {
      const prodPart =
        event.production !== undefined ? `,"production":${serializeString(event.production)}` : "";
      const covPart =
        event.coverage !== undefined ? `,"coverage":${serializeString(event.coverage)}` : "";
      const gatePart = event.gate !== undefined ? `,"gate":${serializeString(event.gate)}` : "";
      return (
        `{${formatBaseFields(event)}` +
        `,"transition_id":${serializeString(event.transition_id)}` +
        `,"action":${serializeString(event.action)}` +
        `${prodPart}${covPart}${gatePart}` +
        `,"mandate":${serializeString(event.mandate)}` +
        `,"effect":${serializeString(event.effect)}}`
      );
    }
    case "ci_snapshot": {
      const buildPart =
        event.build === null
          ? "null"
          : `{"failure_reason":${serializeString(event.build.failure_reason)},"package":${
              event.build.package === null ? "null" : serializeString(event.build.package)
            }}`;
      return (
        `{${formatBaseFields(event)}` +
        `,"run_id":${serializeString(event.run_id)}` +
        `,"attempt":${serializeString(event.attempt)}` +
        `,"build":${buildPart}` +
        `,"execution_reason":${serializeString(event.execution_reason)}` +
        `,"behavior":${serializeString(event.behavior)}` +
        `,"evidence_usable":${serializeBoolean(event.evidence_usable)}` +
        `,"records":${formatStringMap(event.records)}}`
      );
    }
  }
}

function formatIssue(issue: RouteIssue): string {
  return (
    `{"revision":${serializeString(issue.revision)}` +
    `,"reason":${serializeString(issue.reason)}` +
    `,"target":${serializeString(issue.target)}` +
    `,"role":${serializeString(issue.role)}` +
    `,"next_action":${serializeString(issue.next_action)}` +
    `,"close_when":${serializeString(issue.close_when)}` +
    `,"status":${serializeString(issue.status)}` +
    `,"basis":${serializeStringArray(issue.basis)}}`
  );
}

function formatStep(step: RouteStep): string {
  return (
    `{"after":${serializeString(step.after)}` +
    `,"active_revision":${serializeString(step.active_revision)}` +
    `,"record":${serializeString(step.record)}` +
    `,"assessment":${serializeString(step.assessment)}` +
    `,"production":${serializeString(step.production)}` +
    `,"coverage":${serializeString(step.coverage)}` +
    `,"gate":${serializeString(step.gate)}` +
    `,"mandate":${serializeString(step.mandate)}` +
    `,"transition":${serializeString(step.transition)}` +
    `,"issues":[${step.issues.map(formatIssue).join(",")}]` +
    `,"retry_hold":${serializeStringArray(step.retry_hold)}` +
    `,"decision":null` +
    `,"executed_actions":[]}`
  );
}

export function formatRouteReportJson(report: RouteReport): string {
  return (
    `{"version":${serializeString(report.version)}` +
    `,"task_id":${serializeString(report.task_id)}` +
    `,"history":[${report.history.map(formatEventJson).join(",")}]` +
    `,"steps":[${report.steps.map(formatStep).join(",")}]}\n`
  );
}
