export const B13_ROLE_NAMES = [
  "product",
  "sqf",
  "workflow",
  "control",
  "verifier",
  "baseline",
] as const;

export type B13RoleName = (typeof B13_ROLE_NAMES)[number];

export type B13Reason =
  | "ok"
  | "startup_failed"
  | "ambiguous_run"
  | "artifact_absent"
  | "artifact_bytes"
  | "artifact_digest"
  | "artifact_expired"
  | "artifact_extra"
  | "artifact_foreign"
  | "artifact_missing_file"
  | "artifact_size"
  | "artifact_two"
  | "attempt_mismatch"
  | "binding_conflict"
  | "deadline_exceeded"
  | "digest_mismatch"
  | "format_unverified"
  | "invalid_input"
  | "invalid_time"
  | "missing_run"
  | "outside_window"
  | "revision_mismatch"
  | "selection_unverified"
  | "source_mismatch";

export type B13Status = "selected" | "stopped" | "rejected";

export type B13CommitFormat = "git-sha1" | "git-sha256";
export type B13RoleFormat = B13CommitFormat | "unknown";

export interface B13PlanRole {
  readonly host: string;
  readonly name: string;
  readonly repository_id: string;
  readonly object_type: "commit";
  readonly format: B13CommitFormat;
  readonly oid: string;
}

export interface B13ObservedRole {
  readonly host: string;
  readonly name: string;
  readonly repository_id: string;
  readonly object_type: "commit";
  readonly format: B13RoleFormat;
  readonly oid: string;
}

export interface B13Obligation {
  readonly id: "goshort-redirect-p95";
  readonly limit_ms: 100n;
  readonly revision: "1";
  readonly rps: 10n;
  readonly rule: "demo.p95";
  readonly target: "GET /{code}";
}

export interface B13C0 {
  readonly version: "b13-c0/1";
  readonly origin: "fixture";
  readonly plan_sha256: string;
  readonly operation: "assessment";
  readonly trusted_clock: string;
  readonly policy: "reporting-only";
}

export interface B13Plan {
  readonly version: "b13-plan/1";
  readonly origin: "fixture";
  readonly provider: "github-actions-mock";
  readonly request_id: string;
  readonly workflow_id: string;
  readonly path: string;
  readonly workflow_sha256: string;
  readonly actor_id: string;
  readonly ref: string;
  readonly event: "workflow_dispatch";
  readonly mode: "reporting";
  readonly attempt: "1";
  readonly start: string;
  readonly end: string;
  readonly deadline: string;
  readonly roles: Readonly<Record<B13RoleName, B13PlanRole>>;
  readonly profile_sha256: string;
  readonly obligation: B13Obligation;
  readonly allow_unverified: true;
}

export interface B13Profile {
  readonly finished: readonly ["build", "raw"];
  readonly id: "goshort-redirect";
  readonly method: "GET /{code}";
  readonly percentile: 95n;
  readonly primary: readonly ["goshort-redirect-p95"];
  readonly producer: "fixture-worker";
  readonly recipe: "mock-build-1";
  readonly repeat: readonly [];
  readonly rounding: "ceil_ms";
  readonly seconds: 30n;
  readonly slots: 300n;
  readonly startup_failed: readonly ["build", "startup"];
  readonly verification: "job+digest";
  readonly version: "mock-1";
  readonly warmup: 50n;
}

export interface B13SnapshotFileEntry {
  readonly path: string;
  readonly sha256: string;
  readonly size: bigint;
}

export interface B13SnapshotQuery {
  readonly repository_id: string;
  readonly start: string;
  readonly end: string;
}

export interface B13Snapshot {
  readonly version: "b13-snapshot/1";
  readonly origin: "fixture";
  readonly captured_at: string;
  readonly stable: boolean;
  readonly query: B13SnapshotQuery;
  readonly files: readonly B13SnapshotFileEntry[];
}

export interface B13Dispatch {
  readonly request_id: string;
  readonly plan_sha256: string;
  readonly ref: string;
  readonly mode: string;
  readonly sent_at: string;
  readonly response_id: string | null;
}

export interface B13Receipt {
  readonly clock: string;
  readonly digest: string;
  readonly registered: string;
  readonly mock: true;
}

export type B13Roles = Readonly<Record<B13RoleName, B13ObservedRole>>;

export interface B13RunItem {
  readonly id: string;
  readonly repository_id: string;
  readonly workflow_id: string;
  readonly path: string;
  readonly event: string;
  readonly head_branch: string;
  readonly head_sha: string;
  readonly actor_id: string;
  readonly created_at: string;
  readonly run_attempt: string;
  readonly display_title: string | null;
}

export interface B13Attempt extends B13RunItem {
  readonly run_started_at: string;
  readonly status: "completed" | "in_progress";
}

export interface B13JobUpload {
  readonly artifact_id: string;
  readonly digest: string;
}

export interface B13JobItem {
  readonly id: string;
  readonly run_id: string;
  readonly run_attempt: string;
  readonly started_at: string;
  readonly completed_at: string | null;
  readonly phase: "finished" | "startup_failed";
  readonly uploads: readonly B13JobUpload[];
}

export interface B13ArtifactItem {
  readonly id: string;
  readonly name: string;
  readonly workflow_run_id: string;
  readonly expired: boolean;
  readonly size_in_bytes: bigint;
  readonly digest: string;
}

export interface B13Page<T> {
  readonly page: bigint;
  readonly next: bigint | null;
  readonly total_count: bigint;
  readonly items: readonly T[];
}

export interface B13C1 {
  readonly version: "b13-c1/1";
  readonly origin: "fixture";
  readonly c0_sha256: string;
  readonly snapshot_sha256: string;
  readonly key: readonly ["github-actions-mock", string, string, "1"];
  readonly job_id: string;
  readonly artifact_ids: readonly [string, string];
  readonly started: string;
  readonly ended: string;
  readonly phase: "finished" | "startup_failed";
  readonly evidence_level: "reported";
}

export interface B13Result {
  readonly version: "b13-result/1";
  readonly status: B13Status;
  readonly reason: B13Reason;
  readonly c1: B13C1 | null;
  readonly time_binding: "unverified";
  readonly decision: null;
  readonly executed_actions: readonly [];
  readonly scope: "listed_obligations_only";
  readonly product_completeness: "not_established";
  readonly delivery: null;
}

/**
 * Trusted inputs passed from the recipient's separate trusted channel.
 * Never combined with untrusted snapshot directory metadata (expected.json, index.json, etc.).
 */
export interface B13TrustedBytes {
  readonly c0: Uint8Array;
  readonly plan: Uint8Array;
  readonly profile: Uint8Array;
}

/**
 * Untrusted snapshot inputs: exact snapshot.json bytes and a map of indexed file
 * relative paths to their exact raw bytes.
 */
export interface B13SnapshotBytes {
  readonly snapshot: Uint8Array;
  readonly files: ReadonlyMap<string, Uint8Array>;
  readonly duplicateFilePaths?: readonly string[];
  readonly unsafeFilePaths?: readonly string[];
}

export interface B13RawInput {
  readonly trusted: B13TrustedBytes;
  readonly untrusted: B13SnapshotBytes;
}

export type B13ReplayOutcome = "duplicate" | "delivery_conflict" | "reprocessed";

export interface B13ReplayResult {
  readonly outcome: B13ReplayOutcome;
  readonly new_measurements: 0;
}
