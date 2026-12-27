export const B138_LIMITS = {
  MAX_CAPTURE_FILES: 256,
  MAX_INDEX_RECORDS: 256,
  MAX_FILE_BYTES: 16 * 1024 * 1024,
  MAX_TOTAL_BYTES: 64 * 1024 * 1024,
  MAX_CAP_TOTAL_COUNT: 1000n,
} as const;

export type B138Stage = "ready" | "stopped" | "rejected";
export type B138Binding = "none" | "reported" | "model_bound";

export type B138Reason =
  | "ok"
  | "startup_failed"
  | "digest_mismatch"
  | "version_mismatch"
  | "dispatch_mismatch"
  | "dispatch_unknown"
  | "dispatch_invalid"
  | "source_unavailable"
  | "capture_early"
  | "partition_required"
  | "pagination_incomplete"
  | "unstable_capture"
  | "source_mismatch"
  | "ambiguous_run"
  | "selection_unverified"
  | "attempt_mismatch"
  | "outside_window"
  | "artifact_foreign"
  | "artifact_expired"
  | "artifact_missing_file"
  | "artifact_bytes"
  | "channel_unverified"
  | "publisher_mismatch"
  | "job_mismatch"
  | "integration_mismatch"
  | "revision_mismatch"
  | "upload_set_mismatch"
  | "artifact_digest";

export type B138FactLevel = "observed" | "reported" | "model_bound" | "derived";

export interface B138FactSource {
  readonly file: string;
  readonly pointer: string;
  readonly sha256: string;
}

export interface B138Fact {
  readonly field: string;
  readonly value: string;
  readonly level: B138FactLevel;
  readonly sources: readonly B138FactSource[];
  readonly transform: "decimal" | "identity" | "sha256";
}

export type B138Subject =
  | {
      readonly kind: "revision";
      readonly head: null;
      readonly base: null;
      readonly product_oid: string;
    }
  | {
      readonly kind: "integration";
      readonly head: string;
      readonly base: string;
      readonly product_oid: string;
    };

export interface B138PhaseRoles {
  readonly finished: readonly ["build", "raw"];
  readonly startup_failed: readonly ["build", "startup"];
}

export interface B138Plan {
  readonly version: "b13.8-plan/1";
  readonly origin: "fixture";
  readonly host: "example.invalid";
  readonly api_version: "2026-03-10";
  readonly repository: "example/redirect";
  readonly repository_id: "101";
  readonly workflow_id: "71";
  readonly workflow_path: ".github/workflows/probe.yml";
  readonly workflow_oid: string;
  readonly actor_id: string;
  readonly ref: "refs/heads/main";
  readonly event: "workflow_dispatch";
  readonly mode: "reporting";
  readonly attempt: "1";
  readonly job_name: "Measure";
  readonly method: "redirect-probe@1";
  readonly obligation: "goshort-redirect-p95";
  readonly publisher: "issuer-A";
  readonly request_id: string;
  readonly start: string;
  readonly end: string;
  readonly deadline: string;
  readonly phase_roles: B138PhaseRoles;
  readonly subject: B138Subject;
}

export interface B138C0 {
  readonly version: "b13.8-c0/1";
  readonly origin: "fixture";
  readonly plan_sha256: string;
  readonly time_binding: "unverified";
}

export interface B138Request {
  readonly ref: string;
  readonly inputs: {
    readonly request_id: string;
    readonly mode: string;
    readonly plan_sha256: string;
  };
}

export interface B138BlobRef {
  readonly sha256: string;
  readonly size: bigint;
}

export interface B138Dispatch {
  readonly version: "b13.8-dispatch/1";
  readonly path: string;
  readonly method: "POST";
  readonly status: bigint | null;
  readonly api_version: string;
  readonly sent_at: string;
  readonly request: B138BlobRef;
  readonly response: B138BlobRef;
}

export interface B138Response {
  readonly workflow_run_id: string;
  readonly run_url: string;
  readonly html_url: string;
}

export interface B138Channel {
  readonly version: "b13.8-channel/1";
  readonly source: "external-test-harness";
  readonly statement_sha256: string | null;
}

export type B138RecordKind =
  | "runs"
  | "attempt"
  | "jobs"
  | "artifacts"
  | "zip801"
  | "zip802"
  | "log"
  | "self"
  | "statement";

export interface B138IndexRecord {
  readonly kind: B138RecordKind;
  readonly round: 0 | 1 | 2;
  readonly page: bigint;
  readonly method: "GET" | "LOCAL";
  readonly path: string | null;
  readonly status: bigint | null;
  readonly api_version: string | null;
  readonly at: string;
  readonly link: string | null;
  readonly file: string;
  readonly sha256: string;
  readonly size: bigint;
}

export interface B138Index {
  readonly version: "b13.8-capture/1";
  readonly origin: "fixture";
  readonly closed_at: string;
  readonly records: readonly B138IndexRecord[];
}

export interface B138RunItem {
  readonly id: string;
  readonly repository_id: string;
  readonly repository_full_name: string;
  readonly workflow_id: string;
  readonly path: string;
  readonly head_sha: string;
  readonly actor_id: string;
  readonly event: string;
  readonly head_branch: string;
  readonly display_title: string | null;
  readonly created_at: string;
  readonly run_attempt: string;
}

export interface B138RunsPage {
  readonly total_count: bigint;
  readonly workflow_runs: readonly B138RunItem[];
}

export interface B138Attempt extends B138RunItem {
  readonly run_started_at: string;
  readonly status: string;
  readonly conclusion: string | null;
}

export interface B138JobItem {
  readonly id: string;
  readonly run_id: string;
  readonly run_attempt: string;
  readonly name: string;
  readonly started_at: string;
  readonly completed_at: string | null;
  readonly status: string;
  readonly conclusion: string | null;
}

export interface B138JobsPage {
  readonly total_count: bigint;
  readonly jobs: readonly B138JobItem[];
}

export interface B138ArtifactItem {
  readonly id: string;
  readonly name: string;
  readonly digest: string;
  readonly size_in_bytes: bigint;
  readonly expired: boolean;
  readonly workflow_run: {
    readonly id: string;
    readonly repository_id: string;
    readonly head_sha: string;
  };
}

export interface B138ArtifactsPage {
  readonly total_count: bigint;
  readonly artifacts: readonly B138ArtifactItem[];
}

export interface B138Upload {
  readonly role: string;
  readonly artifact_id: string;
  readonly digest: string;
}

export interface B138Statement {
  readonly version: "b13.8-statement/1";
  readonly issuer: string;
  readonly plan_sha256: string;
  readonly request_id: string;
  readonly repository_id: string;
  readonly workflow_oid: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly job_id: string;
  readonly phase: "finished" | "startup_failed";
  readonly subject: B138Subject;
  readonly uploads: readonly B138Upload[];
}

export interface B138Selection {
  readonly repository_id: string;
  readonly run_id: string;
  readonly attempt: "1";
  readonly job_id: string;
  readonly phase: "finished" | "startup_failed";
  readonly subject: B138Subject;
  readonly artifact_ids: readonly [string, string];
}

export interface B138Result {
  readonly version: "b13.8-result/1";
  readonly origin: "fixture";
  readonly stage: B138Stage;
  readonly reason: B138Reason;
  readonly binding: B138Binding;
  readonly time_binding: "unverified";
  readonly gaps: readonly B138Reason[];
  readonly selection: B138Selection | null;
  readonly native_c1: null;
  readonly delivery: null;
  readonly decision: null;
  readonly executed_actions: readonly [];
  readonly scope: "listed_obligations_only";
  readonly product_completeness: "not_established";
  readonly new_measurements: 0;
}

export interface B138Diagnostic {
  readonly step: number;
  readonly code: string;
  readonly message: string;
}

/**
 * Separate raw input arguments for B13.8 model verification.
 * `channel` MUST come from the external test harness, never from `capture`.
 */
export interface B138ControlBytes {
  readonly c0: Uint8Array;
  readonly plan: Uint8Array;
}

export interface B138DispatchBytes {
  readonly request: Uint8Array;
  readonly dispatch: Uint8Array;
  readonly response: Uint8Array;
}

export interface B138CaptureBytes {
  readonly index: Uint8Array;
  readonly files: ReadonlyMap<string, Uint8Array>;
  readonly actualFileNames?: readonly string[];
  readonly duplicateFilePaths?: readonly string[];
  readonly unsafeFilePaths?: readonly string[];
}

export type B138Outcome =
  | {
      readonly ok: true;
      readonly result: B138Result;
      readonly facts: readonly B138Fact[];
      readonly diagnostics: readonly B138Diagnostic[];
    }
  | {
      readonly ok: false;
      readonly error: string;
      readonly diagnostics: readonly B138Diagnostic[];
    };

export interface B138HistoricalResult {
  readonly origin: "historical";
  readonly stage: "historical_only";
  readonly api: string;
  readonly http_status: number;
  readonly response_id: null;
  readonly known_run_id: string | null;
  readonly source_sha256: string;
  readonly time_binding: "unverified";
  readonly native_c1: null;
  readonly gaps: readonly string[];
}
