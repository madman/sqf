export const LOCAL_TEST_ISSUER = "https://issuer.sqf.invalid";
export const MAX_BODY_BYTES = 16384;
export const MAX_JWT_BYTES = 16384;
export const SUPPORTED_PROFILE = "sqf.github.synthetic.v1-draft";
export const SUPPORTED_PUBLISHER = "test-only";
export const SUPPORTED_PHASE = "finished";
export const SUPPORTED_SUBJECT_MODE = "synthetic";
export const SUPPORTED_EVENT_NAME = "workflow_dispatch";
export const SUPPORTED_RUNNER_ENV = "github-hosted";
export const SUPPORTED_JOB_KEY = "measure";
export const SUPPORTED_JOB_STATUS = "in_progress";
export const AUD_PREFIX = "urn:sqf:publisher:v1:";

export type RejectReason =
  | "signature"
  | "key_unknown"
  | "issuer"
  | "subject"
  | "audience"
  | "algorithm"
  | "token_format"
  | "token_time"
  | "window"
  | "claims"
  | "inactive"
  | "job"
  | "body_format"
  | "binding"
  | "uploads"
  | "replay"
  | "storage_error"
  | "registration_invalid"
  | "config";

export interface JwkPublicInput {
  readonly kty: string;
  readonly n: string;
  readonly e: string;
  readonly kid?: string;
  readonly alg?: string;
  readonly use?: string;
  readonly [key: string]: unknown;
}

/** Trusted local configuration. Never derive this from submitted bytes. */
export interface RepositoryBinding {
  readonly repository_id: string;
  readonly repository_owner_id: string;
  readonly format: "git-sha1" | "git-sha256";
}

export interface PolicyInput {
  readonly repository: RepositoryBinding;
  readonly mode?: string;
  readonly iss: string;
  readonly sub: string;
  readonly keys: readonly JwkPublicInput[];
  readonly version: string;
  readonly refreshKeys?: () => readonly JwkPublicInput[] | Promise<readonly JwkPublicInput[]>;
}

export interface JobSnapshot {
  readonly job_id: string;
  readonly check_run_id: string;
  readonly job_key: string;
  readonly status: string;
}

export interface RegistrationInput {
  readonly plan: Uint8Array;
  readonly challenge: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly jobs: readonly JobSnapshot[];
  readonly active: boolean;
  readonly start: number;
  readonly end: number;
  readonly manifestBytes: Uint8Array;
}

export interface ReceiptKey {
  readonly repository_id: string;
  readonly request_id: string;
  readonly run_id: string;
  readonly attempt: string;
}

export interface SafeUpload {
  readonly role: "build" | "raw";
  readonly step_id: "upload_build" | "upload_raw";
  readonly artifact_id: string;
  readonly sha256: string;
}

export interface SafeReceipt {
  readonly receipt_id: string;
  readonly accepted_at: number;
  readonly policy_version: string;
  readonly body_sha256: string;
  readonly challenge_sha256: string;
  readonly jti_sha256: string;
  readonly issuer: string;
  readonly subject: string;
  readonly publisher: string;
  readonly profile: string;
  readonly request_id: string;
  readonly repository_id: string;
  readonly repository_owner_id: string;
  readonly workflow_id: string;
  readonly workflow_ref: string;
  readonly workflow_oid: string;
  readonly ref: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly job_key: string;
  readonly job_id: string;
  readonly check_run_id: string;
  readonly phase: string;
  readonly subject_mode: string;
  readonly fixture_id: string;
  readonly plan_sha256: string;
  readonly manifest_sha256: string;
  readonly uploads: readonly SafeUpload[];
}

export type SubmitResult =
  | { readonly outcome: "accepted"; readonly receipt: SafeReceipt }
  | { readonly outcome: "rejected"; readonly reason: RejectReason };

export type RegisterResult =
  | { readonly ok: true; readonly registration_id: string }
  | { readonly ok: false; readonly reason: RejectReason };

export interface SubmitInput {
  readonly body: Uint8Array;
  readonly jwt: string;
}

export interface ReceiverTestHooks {
  readonly beforeCommit?: () => void;
  readonly afterCommit?: () => void;
  readonly afterJwtVerify?: () => void | Promise<void>;
}

export interface PublisherReceiverOptions {
  readonly policy: PolicyInput;
  readonly dbPath: string;
  readonly clock: () => number;
  readonly busyTimeoutMs?: number;
  readonly testHooks?: ReceiverTestHooks;
}

export interface PublisherReceiver {
  register(input: RegistrationInput): RegisterResult;
  setActive(key: ReceiptKey, active: boolean): RegisterResult;
  submit(input: SubmitInput): Promise<SubmitResult>;
  readReceipt(key: ReceiptKey): SafeReceipt | null;
  countReceipts(): number;
  close(): void;
}

export interface ValidatedPlan {
  readonly profile: string;
  readonly publisher: string;
  readonly request_id: string;
  readonly repository_id: string;
  readonly repository_owner_id: string;
  readonly workflow_id: string;
  readonly workflow_ref: string;
  readonly workflow_oid: string;
  readonly ref: string;
  readonly job_key: string;
  readonly subject_mode: string;
  readonly fixture_id: string;
  readonly phase: string;
  readonly manifest_sha256: string;
  readonly challenge_sha256: string;
  readonly plan_sha256: string;
}

export interface ValidatedStatement {
  readonly profile: string;
  readonly publisher: string;
  readonly request_id: string;
  readonly repository_id: string;
  readonly workflow_id: string;
  readonly workflow_ref: string;
  readonly workflow_oid: string;
  readonly job_key: string;
  readonly subject_mode: string;
  readonly fixture_id: string;
  readonly phase: string;
  readonly manifest_sha256: string;
  readonly plan_sha256: string;
  readonly challenge: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly job_id: string;
  readonly check_run_id: string;
  readonly uploads: readonly SafeUpload[];
}

export interface StoredRegistration {
  readonly registration_id: string;
  readonly challenge_sha256: string;
  readonly plan_sha256: string;
  readonly manifest_sha256: string;
  readonly profile: string;
  readonly publisher: string;
  readonly request_id: string;
  readonly repository_id: string;
  readonly repository_owner_id: string;
  readonly workflow_id: string;
  readonly workflow_ref: string;
  readonly workflow_oid: string;
  readonly ref: string;
  readonly job_key: string;
  readonly subject_mode: string;
  readonly fixture_id: string;
  readonly phase: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly jobs: readonly JobSnapshot[];
  readonly active: boolean;
  readonly start_ts: number;
  readonly end_ts: number;
}

export class ReceiverConfigError extends Error {
  readonly reason: RejectReason;

  constructor(reason: RejectReason, message: string) {
    super(message);
    this.name = "ReceiverConfigError";
    this.reason = reason;
  }
}
