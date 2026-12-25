export const ROUTE_VERSION = "b8.2-v1" as const;

export type EventKind =
  | "impact"
  | "candidate"
  | "observation"
  | "request"
  | "budget"
  | "reference"
  | "transition"
  | "ci_snapshot";

export type ObservationResult = "Pass" | "Fail" | "Not Evaluated";

export type DeliveryRecordStatus = "accepted" | "duplicate" | "historical" | "conflict";

export type IssueReason =
  | "scope"
  | "defect"
  | "environment"
  | "pending"
  | "budget"
  | "unknown_effect"
  | "baseline"
  | "no_mandate"
  | "conflict"
  | "self_test_failed"
  | "unknown_cause";

export interface RouteEventBase {
  readonly delivery_id: string;
  readonly message_id: string;
  readonly kind: EventKind;
  readonly candidate_id: string;
  readonly revision: string;
}

export interface ImpactEvent extends RouteEventBase {
  readonly kind: "impact";
  readonly planned: readonly string[];
  readonly actual: readonly string[];
  readonly requirements: ReadonlyMap<string, readonly string[]>;
}

export interface CandidateEvent extends RouteEventBase {
  readonly kind: "candidate";
  readonly required: readonly string[];
}

export interface ObservationEvent extends RouteEventBase {
  readonly kind: "observation";
  readonly check: string;
  readonly request_id: string;
  readonly attempt: string;
  readonly result: ObservationResult;
  readonly cause?: string;
  readonly parents?: readonly string[];
}

export interface RequestEvent extends RouteEventBase {
  readonly kind: "request";
  readonly request_id: string;
  readonly check: string;
}

export interface BudgetEvent extends RouteEventBase {
  readonly kind: "budget";
  readonly remaining: bigint;
  readonly check: string;
}

export interface ReferenceEvent extends RouteEventBase {
  readonly kind: "reference";
  readonly baseline_id: string;
  readonly changed_by: string;
  readonly consumers: readonly string[];
  readonly claim: string;
}

export interface TransitionEvent extends RouteEventBase {
  readonly kind: "transition";
  readonly transition_id: string;
  readonly action: string;
  readonly mandate: string;
  readonly effect: string;
  readonly production?: string;
  readonly coverage?: string;
  readonly gate?: string;
}

export interface CiBuildInfo {
  readonly failure_reason: string;
  readonly package: string | null;
}

export interface CiSnapshotEvent extends RouteEventBase {
  readonly kind: "ci_snapshot";
  readonly run_id: string;
  readonly attempt: string;
  readonly build: CiBuildInfo | null;
  readonly execution_reason: string;
  readonly behavior: string;
  readonly evidence_usable: boolean;
  readonly records: ReadonlyMap<string, string>;
}

export type RouteEvent =
  | ImpactEvent
  | CandidateEvent
  | ObservationEvent
  | RequestEvent
  | BudgetEvent
  | ReferenceEvent
  | TransitionEvent
  | CiSnapshotEvent;

export interface RouteInput {
  readonly version: typeof ROUTE_VERSION;
  readonly task_id: string;
  readonly events: readonly RouteEvent[];
}

export interface RouteIssue {
  readonly revision: string;
  readonly reason: IssueReason;
  readonly target: string;
  readonly role: string;
  readonly next_action: string;
  readonly close_when: string;
  readonly status: "open";
  readonly basis: readonly string[];
}

export interface RouteStep {
  readonly after: string;
  readonly active_revision: string;
  readonly record: DeliveryRecordStatus;
  readonly assessment: string;
  readonly production: string;
  readonly coverage: string;
  readonly gate: string;
  readonly mandate: string;
  readonly transition: string;
  readonly issues: readonly RouteIssue[];
  readonly retry_hold: readonly string[];
  readonly decision: null;
  readonly executed_actions: readonly never[];
}

export interface RouteReport {
  readonly version: typeof ROUTE_VERSION;
  readonly task_id: string;
  readonly history: readonly RouteEvent[];
  readonly steps: readonly RouteStep[];
}
