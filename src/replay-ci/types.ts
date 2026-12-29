export const MAX_JSON_BYTES = 1024 * 1024; // 1 MiB
export const MAX_ZIP_BYTES = 64 * 1024; // 64 KiB
export const MAX_ENTRY_BYTES = 1024; // 1 KiB
export const INT64_MAX = 9223372036854775807n;

export const REPLAY_SCHEMA = "sqf-ci-replay/1";
export const PLAN_SCHEMA = "sqf-ci-plan/1";
export const PLAN_PROFILE = "ci-synthetic";
export const CAPTURE_SCHEMA = "sqf-ci-capture/1";
export const CAPTURE_ORIGIN = "fixture";

export type ReplayStatus = "consistent" | "mismatch" | "incomplete" | "invalid";
export type CheckStatus = ReplayStatus | "skipped";

export type ArtifactRole = "build" | "raw";

export interface ExpectedArtifact {
  readonly role: ArtifactRole;
  readonly path: string;
  readonly size: bigint;
  readonly sha256: string;
}

export interface ReplayPlan {
  readonly schema: typeof PLAN_SCHEMA;
  readonly profile: typeof PLAN_PROFILE;
  readonly repository: string;
  readonly repository_id: bigint;
  readonly workflow_id: bigint;
  readonly path: string;
  readonly ref: string;
  readonly head_sha: string;
  readonly actor_id: bigint;
  readonly request_id: string;
  readonly expected: readonly [ExpectedArtifact, ExpectedArtifact];
}

export interface ReplayDispatch {
  readonly status: 200n | 204n | null;
  readonly workflow_run_id: bigint | null;
  readonly request_id: string;
  readonly plan_sha256: string;
}

export interface ReplayRun {
  readonly repository: string;
  readonly repository_id: bigint;
  readonly workflow_id: bigint;
  readonly path: string;
  readonly head_sha: string;
  readonly actor_id: bigint;
  readonly id: bigint;
  readonly head_branch: string;
  readonly event: string;
  readonly display_title: string;
  readonly run_attempt: bigint;
  readonly status: string;
  readonly conclusion: string | null;
}

export interface ReplayJob {
  readonly id: bigint;
  readonly run_id: bigint;
  readonly run_attempt: bigint;
  readonly name: string;
  readonly status: string;
  readonly conclusion: string | null;
}

export interface ReplayArtifact {
  readonly id: bigint;
  readonly run_id: bigint;
  readonly name: string;
  readonly expired: boolean;
  readonly digest: string | null;
}

export interface ReplayCapture {
  readonly schema: typeof CAPTURE_SCHEMA;
  readonly origin: typeof CAPTURE_ORIGIN;
  readonly run: ReplayRun;
  readonly jobs: readonly ReplayJob[];
  readonly artifacts: readonly ReplayArtifact[];
  readonly jobs_total: bigint;
  readonly artifacts_total: bigint;
  readonly complete: boolean;
}

export interface CheckSource {
  readonly file: string;
  readonly pointer?: string;
  readonly entry?: string;
  readonly sha256?: string;
}

export interface ReplayCheck {
  readonly id: string;
  readonly status: CheckStatus;
  readonly reason: string;
  readonly sources: readonly CheckSource[];
}

export interface ReplayCiReport {
  readonly schema: typeof REPLAY_SCHEMA;
  readonly result: ReplayStatus;
  readonly scope: "fixture";
  readonly origin: "fixture";
  readonly method: "offline_replay";
  readonly purpose: "synthetic_ci_consistency";
  readonly run_id: string | null;
  readonly history: "visible_only";
  readonly independent_witness: false;
  readonly trusted_time: false;
  readonly job_upload_binding: "unverified";
  readonly native_c1: null;
  readonly delivery: null;
  readonly decision: null;
  readonly executed_actions: readonly [];
  readonly checks: readonly ReplayCheck[];
}

export const EXIT_CODE_BY_STATUS: Readonly<Record<ReplayStatus, number>> = {
  consistent: 0,
  mismatch: 1,
  incomplete: 2,
  invalid: 3,
};
