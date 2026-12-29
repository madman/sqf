export const CONTRACT_VERSION = "sqf.probe.decision.v1-draft" as const;
export const PINNED_API_VERSION = "2026-03-10" as const;

export type ProbeDecisionKind =
  | "ALLOW_REGISTER"
  | "RECORDED"
  | "VERIFIED"
  | "WAIT"
  | "DENIED"
  | "LATCHED"
  | "STOP";

export type PlanHashKind = "synthetic_placeholder" | "plan_wire_sha256";

export type PermitState = "unused" | "consumed" | "missing" | "unknown";

export interface ProbeEffects {
  readonly register: boolean;
  readonly submit: boolean;
  readonly record_confirmed: boolean;
  readonly verify: boolean;
  readonly dispatch: false;
  readonly upload: false;
}

export interface ProbeBinding {
  readonly request_id: string;
  readonly plan_sha256: string;
  readonly repository_id: string;
  readonly run_id: string;
  readonly attempt: "1";
  readonly job_id: string;
  readonly check_run_id: string;
}

export interface ProbeDecisionResult {
  readonly version: typeof CONTRACT_VERSION;
  readonly decision: ProbeDecisionKind;
  readonly reasons: readonly string[];
  readonly effects: ProbeEffects;
  readonly binding: ProbeBinding | null;
}

export interface ProbeExpectations {
  readonly repository: string;
  readonly repository_id: string;
  readonly owner_id: string;
  readonly workflow_id: string;
  readonly actor_id: string;
  readonly request_id: string;
  readonly plan_sha256: string;
  readonly plan_sha256_kind: PlanHashKind;
  readonly packet_sha256: string;
  readonly key_pin: string;
  readonly job_name?: string;
  readonly receipt_latest_ms?: number;
  readonly start_end_ms?: number;
  readonly close_ms?: number;
  readonly ref?: string;
  readonly event_name?: string;
  readonly workflow_path?: string;
  readonly workflow_ref?: string;
  readonly sha?: string;
  readonly display_title?: string;
  readonly api_version?: string;
}

export interface ProbeProvenance {
  readonly provenance_verified: boolean;
  readonly key_pin: string;
  readonly plan_sha256: string;
  readonly packet_sha256: string;
}

export interface ProbePermit {
  readonly state: PermitState;
}

export interface ProbeLatches {
  readonly stop?: boolean;
  readonly quarantine?: boolean;
  readonly checking?: boolean;
}

export interface ProbeRunnerAssertions {
  readonly REQUEST_ID: string;
  readonly PLAN_SHA256: string;
  readonly GITHUB_RUN_ID: string;
  readonly GITHUB_RUN_ATTEMPT: string;
  readonly GITHUB_JOB: string;
  readonly GITHUB_REPOSITORY: string;
  readonly GITHUB_REPOSITORY_ID: string;
  readonly GITHUB_REPOSITORY_OWNER_ID: string;
  readonly CHECK_ID: string;
  readonly GITHUB_REF?: string;
  readonly GITHUB_EVENT_NAME?: string;
  readonly GITHUB_SHA?: string;
  readonly GITHUB_WORKFLOW_SHA?: string;
  readonly GITHUB_WORKFLOW_REF?: string;
}

export type JournalEventKind =
  | "INTENT"
  | "REGISTERED"
  | "SUBMIT_INTENT"
  | "CONFIRMED";

export interface JournalEvent {
  readonly seq: number;
  readonly kind: JournalEventKind;
  readonly binding_key: string;
  readonly reg_id: string;
  readonly receipt_id: string;
  readonly stamp: number;
  readonly body_sha256?: string;
  readonly uploads_sha256?: string;
}

export interface ProbeBridgeSnapshot {
  readonly history_valid: boolean;
  readonly updated_rows: number;
  readonly rows: readonly {
    readonly state: string;
    readonly binding: ProbeBinding & {
      readonly packet_sha256: string;
      readonly key_pin: string;
    };
  }[];
}

export interface ProbeJournalSnapshot {
  readonly present: boolean;
  readonly events: readonly {
    readonly seq: number;
    readonly kind: string;
    readonly reg_id?: string;
    readonly receipt_id?: string;
    readonly stamp: number;
  }[];
}

export interface ProbeReceiverSnapshot {
  readonly present: boolean;
  readonly provenance_verified: boolean;
  readonly key_pin: string;
  readonly plan_sha256: string;
  readonly packet_sha256: string;
  readonly registration_id: string;
  readonly receipt_id: string | null | undefined;
  readonly accepted_at_s?: number;
  readonly receipt_complete?: boolean;
}

export interface ProbeTimeSnapshot {
  readonly precision: "second";
  readonly clock_known: boolean;
  readonly now_s: number;
  readonly close_s: number;
}

export interface TrialIdentity {
  readonly repository_id: string;
  readonly request_id: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly plan_sha256: string;
  readonly packet_sha256: string;
  readonly job_id: string;
  readonly check_run_id: string;
}

export interface VerifiedTrialArtifact {
  readonly planBytes: Uint8Array;
  readonly manifestBytes: Uint8Array;
  readonly packetBytes: Uint8Array;
  readonly challenge: string;
  readonly start_s: number;
  readonly end_s: number;
  readonly binding: {
    readonly request_id: string;
    readonly plan_sha256: string;
    readonly repository_id: string;
    readonly run_id: string;
    readonly attempt: string;
    readonly job_id: string;
    readonly check_run_id: string;
  };
  readonly key_pin: string;
}

export type FaultPoint =
  | "before_intent"
  | "after_intent"
  | "after_register"
  | "after_registered"
  | "after_submit_intent"
  | "before_commit"
  | "after_commit"
  | "after_confirmed"
  | "during_checking";

export interface CoordinatorOutcome {
  readonly status:
    | "ALLOW_REGISTER"
    | "REGISTERED"
    | "SUBMITTED"
    | "RECORDED"
    | "VERIFIED"
    | "WAIT"
    | "DENIED"
    | "LATCHED"
    | "BUSY"
    | "STOP";
  readonly reasons: readonly string[];
  readonly binding: ProbeBinding | null;
  readonly registration_id: string | null;
  readonly receipt_id: string | null;
  readonly register_calls: number;
  readonly submit_calls: number;
}
