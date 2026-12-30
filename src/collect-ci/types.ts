import type { ArtifactRole, ExpectedArtifact, ReplayCheck, ReplayJob, ReplayRun, ReplayStatus } from "../replay-ci/types.js";

export const PLAN_V2_SCHEMA = "sqf-ci-plan/2";
export const PLAN_LIVE_PROFILE = "ci-live";
export const COLLECTION_SCHEMA = "sqf-ci-collection/1";
export const COLLECTION_REPORT_SCHEMA = "sqf-ci-report/1";
export const COLLECTION_EVIDENCE_SCHEMA = "sqf-ci-evidence/1";
export const COLLECTION_COMPLETE_SCHEMA = "sqf-ci-complete/1";
export const COLLECTION_INTENT_SCHEMA = "sqf-ci-intent/1";
export const COLLECTION_RUN_SCHEMA = "sqf-ci-run/1";
export const COLLECTION_SUBJECT_SCHEMA = "sqf-ci-subject/1";
export const DOWNLOAD_REJECTION_SCHEMA = "sqf-ci-download-rejection/1";
export const RECOVERY_SUPPLEMENT_SCHEMA = "sqf-ci-recovery-supplement/1";
export const PILOT_SUPPLEMENT_SCHEMA = "sqf-b13.105-supplement/1";
export const RECOVERY_REPORT_SCHEMA = "sqf-ci-recovery-report/1";

export const RECOVERY_REQUIRED_DATA_FILES = [
  "run.json",
  "jobs.json",
  "artifacts.json",
  "build.zip",
  "raw.zip",
  "final.json",
  "observation.json",
] as const;

export const RECOVERY_SUPPLEMENT_FILES = [
  "run.json",
  "jobs.json",
  "artifacts.json",
  "build.zip",
  "raw.zip",
  "final.json",
  "observation.json",
  "complete.json",
] as const;

export const REDIRECT_REJECTION_REASONS = [
  "redirect_location_missing",
  "redirect_location_invalid",
  "redirect_protocol_not_https",
  "redirect_userinfo_forbidden",
  "redirect_port_forbidden",
  "redirect_fragment_forbidden",
  "redirect_host_not_allowed",
  "simulation_redirect_must_use_invalid_host",
  "storage_policy_unconfigured",
  "second_redirect_forbidden",
] as const;

export type RedirectRejectionReason = (typeof REDIRECT_REJECTION_REASONS)[number];

export interface DownloadRejectionProjection {
  readonly schema: typeof DOWNLOAD_REJECTION_SCHEMA;
  readonly role: ArtifactRole;
  readonly artifact_id: string;
  readonly phase: string;
  readonly http_status: number;
  readonly reason: RedirectRejectionReason;
}

export const GITHUB_API_HOST = "api.github.com";
export const GITHUB_API_VERSION = "2026-03-10";
export const GITHUB_JSON_ACCEPT = "application/vnd.github+json";
export const GITHUB_RAW_ACCEPT = "application/vnd.github.raw+json";
export const REDACTED_STORAGE_PATH = "/<redacted-storage-path>";

export const DEFAULT_PLAN_TTL_MS = 30 * 60 * 1000;
export const DEFAULT_POLL_INTERVAL_MS = 5 * 1000;
export const DEFAULT_DEADLINE_MS = 30 * 60 * 1000;
export const DEFAULT_MAX_PAGES = 10;
export const DEFAULT_HTTP_TIMEOUT_MS = 15 * 1000;

export const MAX_JSON_BYTES = 1024 * 1024; // 1 MiB
export const MAX_ZIP_BYTES = 64 * 1024; // 64 KiB
export const MAX_ENTRY_BYTES = 1024; // 1 KiB
export const INT64_MAX = 9223372036854775807n;

export type SourceOrigin = "fixture" | "github_rest";
export type CollectionMethod = "simulation" | "live_collection" | "offline_replay";
export type TransportKind = "fixture" | "live";

export interface CiTransportRequest {
  readonly method: "GET" | "POST";
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly body?: Uint8Array;
  readonly sendCredentials: boolean;
}

export interface CiTransportResponse {
  readonly status: number;
  readonly headers: Readonly<Record<string, string>>;
  readonly body: Uint8Array;
  readonly timeout?: boolean;
  readonly redirectError?: RedirectRejectionReason;
}

export interface CiTransport {
  readonly kind: TransportKind;
  readonly stopped?: boolean;
  request(req: CiTransportRequest): Promise<CiTransportResponse>;
}

export interface CiClock {
  nowMs(): number;
  monotonicMs(): number;
  sleep(ms: number): Promise<void>;
}

export type CiUuidGenerator = () => string;

export interface TargetBinding {
  readonly repository: string;
  readonly repository_id: bigint;
  readonly workflow_id: bigint;
  readonly path: string;
  readonly ref: string;
  readonly head_sha: string;
  readonly workflow_sha256: string;
  readonly api_version: string;
  readonly allowed_storage_hosts: readonly string[];
}

export interface PlanV2 {
  readonly schema: typeof PLAN_V2_SCHEMA;
  readonly profile: typeof PLAN_LIVE_PROFILE;
  readonly origin: SourceOrigin;
  readonly mode: "simulation" | "live";
  readonly api_version: string;
  readonly repository: string;
  readonly repository_id: bigint;
  readonly workflow_id: bigint;
  readonly path: string;
  readonly ref: string;
  readonly head_sha: string;
  readonly workflow_sha256: string;
  readonly actor_id: bigint;
  readonly request_id: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly expected: readonly [ExpectedArtifact, ExpectedArtifact];
}

export interface RestArtifact {
  readonly id: bigint;
  readonly run_id: bigint;
  readonly repository_id: bigint;
  readonly head_sha: string;
  readonly name: string;
  readonly expired: boolean;
  readonly digest: string | null;
  readonly size_in_bytes: bigint;
}

export interface RestJobsPage {
  readonly total_count: bigint;
  readonly jobs: readonly ReplayJob[];
}

export interface RestArtifactsPage {
  readonly total_count: bigint;
  readonly artifacts: readonly RestArtifact[];
}

export interface SanitizedCallRecord {
  readonly seq: number;
  readonly phase: string;
  readonly method: "GET" | "POST";
  readonly host: string;
  readonly path: string;
  readonly status: number | null;
  readonly timed_out: boolean;
  readonly started_at: string;
  readonly elapsed_ms: number;
  readonly response_file: string | null;
  readonly response_sha256: string | null;
}

export interface ProjectionEntry {
  readonly id: string;
  readonly source: string;
  readonly pointer: string;
  readonly sha256: string;
  readonly transform: "allowlist_projection" | "raw_zip_stream" | "plan_file" | "intent_file";
}

export interface PaginationPageRecord {
  readonly seq: number;
  readonly has_next: boolean;
  readonly status: number | null;
  readonly projection_id: string | null;
}

export interface PaginationStreamRecord {
  readonly stream: "jobs" | "artifacts";
  readonly pages: readonly PaginationPageRecord[];
  readonly complete: boolean;
}

export interface CollectionEvidence {
  readonly schema: typeof COLLECTION_EVIDENCE_SCHEMA;
  readonly origin: SourceOrigin;
  readonly mode: "simulation" | "live";
  readonly request_id: string;
  readonly plan_sha256: string;
  readonly run_id: string | null;
  readonly projections: readonly ProjectionEntry[];
  readonly calls: readonly SanitizedCallRecord[];
  readonly pagination?: readonly PaginationStreamRecord[];
}

export interface CompleteFileEntry {
  readonly path: string;
  readonly size: number;
  readonly sha256: string;
}

export interface CollectionComplete {
  readonly schema: typeof COLLECTION_COMPLETE_SCHEMA;
  readonly collection_schema: typeof COLLECTION_SCHEMA;
  readonly origin: SourceOrigin;
  readonly mode: "simulation" | "live";
  readonly request_id: string;
  readonly result: ReplayStatus;
  readonly files: readonly CompleteFileEntry[];
}

export interface CollectionRunState {
  readonly schema: typeof COLLECTION_RUN_SCHEMA;
  readonly collection_schema: typeof COLLECTION_SCHEMA;
  readonly request_id: string;
  readonly run_id: string | null;
  readonly state: "planned" | "dispatched" | "completed" | "stopped" | "incomplete";
  readonly origin: SourceOrigin;
  readonly mode: "simulation" | "live";
  readonly method: CollectionMethod;
  readonly updated_at: string;
}

export interface CollectionSubject {
  readonly schema: typeof COLLECTION_SUBJECT_SCHEMA;
  readonly repository: string;
  readonly repository_id: bigint;
  readonly workflow_id: bigint;
  readonly path: string;
  readonly ref: string;
  readonly head_sha: string;
  readonly workflow_sha256: string;
  readonly api_version: string;
}

export interface CollectionIntent {
  readonly schema: typeof COLLECTION_INTENT_SCHEMA;
  readonly request_id: string;
  readonly plan_sha256: string;
  readonly workflow_id: bigint;
  readonly repository_id: bigint;
  readonly ref: string;
  readonly head_sha: string;
  readonly origin: SourceOrigin;
  readonly mode: "simulation" | "live";
  readonly created_at: string;
}

export interface CollectionReport {
  readonly schema: typeof COLLECTION_SCHEMA;
  readonly report_schema: typeof COLLECTION_REPORT_SCHEMA;
  readonly result: ReplayStatus;
  readonly scope: "fixture" | "live";
  readonly origin: SourceOrigin;
  readonly mode: "simulation" | "live";
  readonly method: CollectionMethod;
  readonly purpose: "synthetic_ci_consistency" | "live_ci_collection";
  readonly request_id: string | null;
  readonly run_id: string | null;
  readonly plan_sha256: string | null;
  readonly record_complete: boolean;
  readonly data_complete: boolean;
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

export interface PlanCiOptions {
  readonly worktreeRoot: string;
  readonly target: TargetBinding;
  readonly expected: readonly [ExpectedArtifact, ExpectedArtifact];
  readonly transport: CiTransport;
  readonly clock: CiClock;
  readonly uuid: CiUuidGenerator;
  readonly ttlMs?: number;
}

export interface PlanCiResult {
  readonly ok: boolean;
  readonly status: "planned" | "stop";
  readonly reason: string;
  readonly requestId: string | null;
  readonly planSha256: string | null;
  readonly planDir: string | null;
  readonly planBytes: Uint8Array | null;
  readonly plan: PlanV2 | null;
  readonly postCount: number;
  readonly calls: readonly SanitizedCallRecord[];
}

export interface ExecuteCiOptions {
  readonly worktreeRoot: string;
  readonly target: TargetBinding;
  readonly expected?: readonly [ExpectedArtifact, ExpectedArtifact];
  readonly planDir: string;
  readonly approvedPlanSha256: string;
  readonly transport: CiTransport;
  readonly clock: CiClock;
  readonly executorMode?: "simulation" | "live";
  readonly pollIntervalMs?: number;
  readonly deadlineMs?: number;
  readonly maxPages?: number;
  readonly interruptBeforeComplete?: boolean;
}

export interface ExecuteCiResult {
  readonly ok: boolean;
  readonly outcome: "consistent" | "mismatch" | "incomplete" | "invalid" | "stop";
  readonly reason: string;
  readonly requestId: string | null;
  readonly runId: string | null;
  readonly postCount: number;
  readonly report: CollectionReport | null;
  readonly calls: readonly SanitizedCallRecord[];
  readonly recordComplete: boolean;
}

export interface ArtifactDownloadInfo {
  readonly role: ArtifactRole;
  readonly id: bigint;
  readonly path: string;
  readonly sha256: string;
  readonly size: number;
}

export type NormalizedRun = ReplayRun;

export type RecoverySupplementSchema =
  | typeof RECOVERY_SUPPLEMENT_SCHEMA
  | typeof PILOT_SUPPLEMENT_SCHEMA;

export interface RecoveryCallRecord {
  readonly seq: number;
  readonly phase: string;
  readonly method: "GET";
  readonly host: string;
  readonly path: string;
  readonly status: number;
  readonly timed_out: boolean;
  readonly response_file: string | null;
  readonly response_sha256: string | null;
}

export interface RecoveryObservation {
  readonly schema: RecoverySupplementSchema;
  readonly request_id: string;
  readonly run_id: string;
  readonly source_complete_sha256: string;
  readonly plan_sha256: string;
  readonly job_id: string;
  readonly build_artifact_id: string;
  readonly raw_artifact_id: string;
  readonly build_size_bytes: bigint;
  readonly raw_size_bytes: bigint;
  readonly build_sha256: string;
  readonly raw_sha256: string;
  readonly get_count: number;
  readonly post_count: number;
  readonly calls: readonly RecoveryCallRecord[];
}

export interface RecoverySupplementComplete {
  readonly schema: RecoverySupplementSchema;
  readonly request_id: string;
  readonly run_id: string;
  readonly source_complete_sha256: string;
  readonly plan_sha256: string;
  readonly result: ReplayStatus;
  readonly original_result: "incomplete";
  readonly history_gap: true;
  readonly job_upload_binding: "unverified";
  readonly independent_witness: false;
  readonly trusted_time: false;
  readonly decision: null;
  readonly files: readonly CompleteFileEntry[];
}

export interface PilotCallRecord {
  readonly phase: string;
  readonly started_at: string;
  readonly status: number;
}

export interface PilotObservation {
  readonly request_id: string;
  readonly run_id: string;
  readonly plan_sha256: string;
  readonly source_complete_sha256: string;
  readonly method: "later_get_only";
  readonly history_gap: true;
  readonly calls: readonly PilotCallRecord[];
  readonly finished_at: string;
}

export interface PilotManifestFileEntry {
  readonly name: string;
  readonly size: number;
  readonly sha256: string;
}

export interface PilotSupplementComplete {
  readonly schema: typeof PILOT_SUPPLEMENT_SCHEMA;
  readonly request_id: string;
  readonly run_id: string;
  readonly plan_sha256: string;
  readonly source_complete_sha256: string;
  readonly files: readonly PilotManifestFileEntry[];
}

export interface RecoveryReplayReport {
  readonly schema: typeof RECOVERY_REPORT_SCHEMA;
  readonly supplement_schema: RecoverySupplementSchema | null;
  readonly result: ReplayStatus;
  readonly method: "offline_replay";
  readonly request_id: string | null;
  readonly run_id: string | null;
  readonly source_complete_sha256: string | null;
  readonly plan_sha256: string | null;
  readonly supplement_sha256: string | null;
  readonly verified_zips: number;
  readonly original_result: "incomplete";
  readonly history_gap: true;
  readonly job_upload_binding: "unverified";
  readonly independent_witness: false;
  readonly trusted_time: false;
  readonly decision: null;
  readonly get_count: 0;
  readonly post_count: 0;
  readonly checks: readonly ReplayCheck[];
}
