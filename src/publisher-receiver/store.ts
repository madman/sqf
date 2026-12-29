import { lstatSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import {
  ReceiverConfigError,
  type JobSnapshot,
  type ReceiptKey,
  type RepositoryBinding,
  type RegisterResult,
  type RejectReason,
  type SafeReceipt,
  type SafeUpload,
  type StoredRegistration,
} from "./types.js";

function isUniqueConstraintError(err: unknown): boolean {
  if (err === null || typeof err !== "object") {
    return false;
  }
  const obj = err as { errcode?: number; code?: string; message?: string };
  if (obj.errcode === 2067 || obj.errcode === 1555) {
    return true;
  }
  if (typeof obj.message === "string" && obj.message.includes("UNIQUE constraint failed")) {
    return true;
  }
  return false;
}

function isBusyOrLockedError(err: unknown): boolean {
  if (err === null || typeof err !== "object") {
    return false;
  }
  const obj = err as { errcode?: number; message?: string };
  if (obj.errcode === 5 || obj.errcode === 6) {
    return true;
  }
  if (
    typeof obj.message === "string" &&
    (obj.message.includes("SQLITE_BUSY") ||
      obj.message.includes("database is locked") ||
      obj.message.includes("database table is locked"))
  ) {
    return true;
  }
  return false;
}

export type AtomicCommitResult =
  | { readonly ok: true; readonly receipt: SafeReceipt }
  | { readonly ok: false; readonly reason: RejectReason };

/** Internal consistent snapshot of registration and receipt for a single trial key. */
export interface TrialStateSnapshot {
  readonly registrationCount: number;
  readonly receiptCount: number;
  readonly registration: StoredRegistration | null;
  readonly receipt: SafeReceipt | null;
}

function readTrialStateFromDb(db: DatabaseSync, key: ReceiptKey): TrialStateSnapshot {
  db.exec("BEGIN;");
  try {
    const regCntRow = db.prepare(`SELECT COUNT(*) AS cnt FROM registrations`).get() as
      | { cnt: number }
      | undefined;
    const rcptCntRow = db.prepare(`SELECT COUNT(*) AS cnt FROM receipts`).get() as
      | { cnt: number }
      | undefined;
    const regRow = db
      .prepare(
        `SELECT * FROM registrations
         WHERE repository_id = ? AND request_id = ? AND run_id = ? AND attempt = ?`,
      )
      .get(key.repository_id, key.request_id, key.run_id, key.attempt) as unknown as
      | RegistrationRow
      | undefined;
    const rcptRow = db
      .prepare(
        `SELECT * FROM receipts
         WHERE repository_id = ? AND request_id = ? AND run_id = ? AND attempt = ?`,
      )
      .get(key.repository_id, key.request_id, key.run_id, key.attempt) as unknown as
      | ReceiptRow
      | undefined;
    db.exec("COMMIT;");
    return {
      registrationCount: regCntRow ? Number(regCntRow.cnt) : 0,
      receiptCount: rcptCntRow ? Number(rcptCntRow.cnt) : 0,
      registration: regRow ? rowToRegistration(regRow) : null,
      receipt: rcptRow ? rowToReceipt(rcptRow) : null,
    };
  } catch (err: unknown) {
    try {
      db.exec("ROLLBACK;");
    } catch {
      // ignore rollback error
    }
    throw err;
  }
}

/**
 * Opens an existing receiver SQLite database strictly read-only without ever
 * creating a missing file or modifying schema, and reads registration + receipt
 * in a single transaction. Returns null if the file is absent or not a regular file.
 */
export function readExistingReceiverTrialState(
  dbPath: string,
  key: ReceiptKey,
  busyTimeoutMs = 2000,
): TrialStateSnapshot | null {
  let st;
  try {
    st = lstatSync(dbPath);
  } catch {
    return null;
  }
  if (!st.isFile()) {
    return null;
  }
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const timeout = Math.max(1, Math.min(30000, Math.trunc(busyTimeoutMs)));
    db.exec(`PRAGMA busy_timeout = ${timeout};`);
    return readTrialStateFromDb(db, key);
  } finally {
    db.close();
  }
}

interface RegistrationRow {
  registration_id: string;
  challenge_sha256: string;
  plan_sha256: string;
  manifest_sha256: string;
  profile: string;
  publisher: string;
  request_id: string;
  repository_id: string;
  repository_owner_id: string;
  workflow_id: string;
  workflow_ref: string;
  workflow_oid: string;
  ref: string;
  job_key: string;
  subject_mode: string;
  fixture_id: string;
  phase: string;
  run_id: string;
  attempt: string;
  jobs_json: string;
  active: number;
  start_ts: number;
  end_ts: number;
}

interface ReceiptRow {
  receipt_id: string;
  accepted_at: number;
  policy_version: string;
  body_sha256: string;
  challenge_sha256: string;
  jti_sha256: string;
  issuer: string;
  subject: string;
  publisher: string;
  profile: string;
  request_id: string;
  repository_id: string;
  repository_owner_id: string;
  workflow_id: string;
  workflow_ref: string;
  workflow_oid: string;
  ref: string;
  run_id: string;
  attempt: string;
  job_key: string;
  job_id: string;
  check_run_id: string;
  phase: string;
  subject_mode: string;
  fixture_id: string;
  plan_sha256: string;
  manifest_sha256: string;
  uploads_json: string;
}

function rowToRegistration(row: RegistrationRow): StoredRegistration {
  const jobs = JSON.parse(row.jobs_json) as JobSnapshot[];
  return {
    registration_id: row.registration_id,
    challenge_sha256: row.challenge_sha256,
    plan_sha256: row.plan_sha256,
    manifest_sha256: row.manifest_sha256,
    profile: row.profile,
    publisher: row.publisher,
    request_id: row.request_id,
    repository_id: row.repository_id,
    repository_owner_id: row.repository_owner_id,
    workflow_id: row.workflow_id,
    workflow_ref: row.workflow_ref,
    workflow_oid: row.workflow_oid,
    ref: row.ref,
    job_key: row.job_key,
    subject_mode: row.subject_mode,
    fixture_id: row.fixture_id,
    phase: row.phase,
    run_id: row.run_id,
    attempt: row.attempt,
    jobs,
    active: row.active === 1,
    start_ts: row.start_ts,
    end_ts: row.end_ts,
  };
}

function rowToReceipt(row: ReceiptRow): SafeReceipt {
  const uploads = JSON.parse(row.uploads_json) as SafeUpload[];
  return {
    receipt_id: row.receipt_id,
    accepted_at: row.accepted_at,
    policy_version: row.policy_version,
    body_sha256: row.body_sha256,
    challenge_sha256: row.challenge_sha256,
    jti_sha256: row.jti_sha256,
    issuer: row.issuer,
    subject: row.subject,
    publisher: row.publisher,
    profile: row.profile,
    request_id: row.request_id,
    repository_id: row.repository_id,
    repository_owner_id: row.repository_owner_id,
    workflow_id: row.workflow_id,
    workflow_ref: row.workflow_ref,
    workflow_oid: row.workflow_oid,
    ref: row.ref,
    run_id: row.run_id,
    attempt: row.attempt,
    job_key: row.job_key,
    job_id: row.job_id,
    check_run_id: row.check_run_id,
    phase: row.phase,
    subject_mode: row.subject_mode,
    fixture_id: row.fixture_id,
    plan_sha256: row.plan_sha256,
    manifest_sha256: row.manifest_sha256,
    uploads,
  };
}

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS registrations (
  registration_id TEXT PRIMARY KEY NOT NULL,
  challenge_sha256 TEXT NOT NULL UNIQUE,
  plan_sha256 TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  profile TEXT NOT NULL,
  publisher TEXT NOT NULL,
  request_id TEXT NOT NULL,
  repository_id TEXT NOT NULL,
  repository_owner_id TEXT NOT NULL,
  workflow_id TEXT NOT NULL,
  workflow_ref TEXT NOT NULL,
  workflow_oid TEXT NOT NULL,
  ref TEXT NOT NULL,
  job_key TEXT NOT NULL,
  subject_mode TEXT NOT NULL,
  fixture_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  run_id TEXT NOT NULL,
  attempt TEXT NOT NULL,
  jobs_json TEXT NOT NULL,
  active INTEGER NOT NULL CHECK (active IN (0, 1)),
  start_ts INTEGER NOT NULL,
  end_ts INTEGER NOT NULL,
  UNIQUE (repository_id, request_id, run_id, attempt)
);

CREATE TABLE IF NOT EXISTS receipts (
  receipt_id TEXT PRIMARY KEY NOT NULL,
  accepted_at INTEGER NOT NULL,
  policy_version TEXT NOT NULL,
  body_sha256 TEXT NOT NULL,
  challenge_sha256 TEXT NOT NULL UNIQUE,
  jti_sha256 TEXT NOT NULL,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  publisher TEXT NOT NULL,
  profile TEXT NOT NULL,
  request_id TEXT NOT NULL,
  repository_id TEXT NOT NULL,
  repository_owner_id TEXT NOT NULL,
  workflow_id TEXT NOT NULL,
  workflow_ref TEXT NOT NULL,
  workflow_oid TEXT NOT NULL,
  ref TEXT NOT NULL,
  run_id TEXT NOT NULL,
  attempt TEXT NOT NULL,
  job_key TEXT NOT NULL,
  job_id TEXT NOT NULL,
  check_run_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  subject_mode TEXT NOT NULL,
  fixture_id TEXT NOT NULL,
  plan_sha256 TEXT NOT NULL,
  manifest_sha256 TEXT NOT NULL,
  uploads_json TEXT NOT NULL,
  UNIQUE (issuer, jti_sha256),
  UNIQUE (repository_id, request_id, run_id, attempt)
);
`;

export class ReceiverStore {
  private readonly db: DatabaseSync;
  private closed = false;

  constructor(dbPath: string, busyTimeoutMs: number) {
    this.db = new DatabaseSync(dbPath);
    const timeout = Math.max(1, Math.min(30000, Math.trunc(busyTimeoutMs)));
    this.db.exec(`PRAGMA busy_timeout = ${timeout};`);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = FULL;");
    this.db.exec("PRAGMA foreign_keys = ON;");
    this.db.exec(SCHEMA_SQL);
  }

  insertRegistration(reg: StoredRegistration): RegisterResult {
    if (this.closed) {
      return { ok: false, reason: "storage_error" };
    }
    try {
      const stmt = this.db.prepare(`
        INSERT INTO registrations (
          registration_id, challenge_sha256, plan_sha256, manifest_sha256,
          profile, publisher, request_id, repository_id, repository_owner_id,
          workflow_id, workflow_ref, workflow_oid, ref, job_key,
          subject_mode, fixture_id, phase, run_id, attempt,
          jobs_json, active, start_ts, end_ts
        ) VALUES (
          ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?
        )
      `);
      stmt.run(
        reg.registration_id,
        reg.challenge_sha256,
        reg.plan_sha256,
        reg.manifest_sha256,
        reg.profile,
        reg.publisher,
        reg.request_id,
        reg.repository_id,
        reg.repository_owner_id,
        reg.workflow_id,
        reg.workflow_ref,
        reg.workflow_oid,
        reg.ref,
        reg.job_key,
        reg.subject_mode,
        reg.fixture_id,
        reg.phase,
        reg.run_id,
        reg.attempt,
        JSON.stringify(reg.jobs),
        reg.active ? 1 : 0,
        reg.start_ts,
        reg.end_ts,
      );
      return { ok: true, registration_id: reg.registration_id };
    } catch (err: unknown) {
      if (isUniqueConstraintError(err)) {
        return { ok: false, reason: "replay" };
      }
      return { ok: false, reason: "storage_error" };
    }
  }

  setRegistrationActive(key: ReceiptKey, active: boolean, binding: RepositoryBinding): RegisterResult {
    if (this.closed) {
      return { ok: false, reason: "storage_error" };
    }
    try {
      const stmt = this.db.prepare(`
        UPDATE registrations
        SET active = ?
        WHERE repository_id = ? AND request_id = ? AND run_id = ? AND attempt = ?
          AND repository_id = ? AND repository_owner_id = ?
          AND length(workflow_oid) = ? AND workflow_oid NOT GLOB '*[^0-9a-f]*'
      `);
      const res = stmt.run(
        active ? 1 : 0,
        key.repository_id,
        key.request_id,
        key.run_id,
        key.attempt,
        binding.repository_id,
        binding.repository_owner_id,
        binding.format === "git-sha1" ? 40 : 64,
      );
      if (res.changes !== 1) {
        return { ok: false, reason: "registration_invalid" };
      }
      const row = this.db
        .prepare(
          `SELECT registration_id FROM registrations
           WHERE repository_id = ? AND request_id = ? AND run_id = ? AND attempt = ?`,
        )
        .get(key.repository_id, key.request_id, key.run_id, key.attempt) as
        | { registration_id: string }
        | undefined;
      if (!row) {
        return { ok: false, reason: "registration_invalid" };
      }
      return { ok: true, registration_id: row.registration_id };
    } catch {
      return { ok: false, reason: "storage_error" };
    }
  }

  isClosed(): boolean {
    return this.closed;
  }

  findRegistrationByChallengeSha256(
    challengeSha256: string,
  ):
    | { readonly ok: true; readonly registration: StoredRegistration | null }
    | { readonly ok: false; readonly reason: RejectReason } {
    if (this.closed) {
      return { ok: false, reason: "storage_error" };
    }
    try {
      const row = this.db
        .prepare(`SELECT * FROM registrations WHERE challenge_sha256 = ?`)
        .get(challengeSha256) as unknown as RegistrationRow | undefined;
      return { ok: true, registration: row ? rowToRegistration(row) : null };
    } catch {
      return { ok: false, reason: "storage_error" };
    }
  }

  atomicAccept(params: {
    challengeSha256: string;
    receiptId: string;
    expectedRegistration: StoredRegistration;
    policyVersion: string;
    bodySha256: string;
    jtiSha256: string;
    issuer: string;
    subject: string;
    jobId: string;
    checkRunId: string;
    uploads: readonly SafeUpload[];
    tokenIat: number;
    tokenNbf: number;
    tokenExp: number;
    clock: () => number;
    beforeCommit?: () => void;
  }): AtomicCommitResult {
    if (this.closed) {
      return { ok: false, reason: "storage_error" };
    }
    let inTx = false;
    try {
      this.db.exec("BEGIN IMMEDIATE;");
      inTx = true;

      const regRow = this.db
        .prepare(`SELECT * FROM registrations WHERE challenge_sha256 = ?`)
        .get(params.challengeSha256) as unknown as RegistrationRow | undefined;
      if (!regRow) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "audience" };
      }
      const reg = rowToRegistration(regRow);
      const expected = params.expectedRegistration;
      if (
        reg.registration_id !== expected.registration_id ||
        reg.repository_id !== expected.repository_id ||
        reg.repository_owner_id !== expected.repository_owner_id ||
        reg.workflow_oid !== expected.workflow_oid ||
        reg.plan_sha256 !== expected.plan_sha256
      ) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "binding" };
      }
      if (!reg.active) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "inactive" };
      }

      // Re-read clock strictly under the write lock immediately before commit
      const now = params.clock();
      if (typeof now !== "number" || !Number.isSafeInteger(now) || now < 0) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "token_time" };
      }
      if (!(params.tokenIat <= now && params.tokenNbf <= now && now < params.tokenExp)) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "token_time" };
      }
      if (!(reg.start_ts <= now && now < reg.end_ts)) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "window" };
      }

      const activeJob = reg.jobs.length === 1 ? reg.jobs[0] : undefined;
      if (
        !activeJob ||
        activeJob.status !== "in_progress" ||
        activeJob.job_key !== reg.job_key ||
        activeJob.job_id !== params.jobId ||
        activeJob.check_run_id !== params.checkRunId
      ) {
        this.db.exec("ROLLBACK;");
        inTx = false;
        return { ok: false, reason: "job" };
      }

      const insertStmt = this.db.prepare(`
        INSERT INTO receipts (
          receipt_id, accepted_at, policy_version, body_sha256,
          challenge_sha256, jti_sha256, issuer, subject,
          publisher, profile, request_id, repository_id, repository_owner_id,
          workflow_id, workflow_ref, workflow_oid, ref,
          run_id, attempt, job_key, job_id, check_run_id,
          phase, subject_mode, fixture_id,
          plan_sha256, manifest_sha256, uploads_json
        ) VALUES (
          ?, ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?
        )
      `);

      insertStmt.run(
        params.receiptId,
        now,
        params.policyVersion,
        params.bodySha256,
        params.challengeSha256,
        params.jtiSha256,
        params.issuer,
        params.subject,
        reg.publisher,
        reg.profile,
        reg.request_id,
        reg.repository_id,
        reg.repository_owner_id,
        reg.workflow_id,
        reg.workflow_ref,
        reg.workflow_oid,
        reg.ref,
        reg.run_id,
        reg.attempt,
        reg.job_key,
        params.jobId,
        params.checkRunId,
        reg.phase,
        reg.subject_mode,
        reg.fixture_id,
        reg.plan_sha256,
        reg.manifest_sha256,
        JSON.stringify(params.uploads),
      );

      if (params.beforeCommit) {
        params.beforeCommit();
      }

      this.db.exec("COMMIT;");
      inTx = false;

      const receipt: SafeReceipt = {
        receipt_id: params.receiptId,
        accepted_at: now,
        policy_version: params.policyVersion,
        body_sha256: params.bodySha256,
        challenge_sha256: params.challengeSha256,
        jti_sha256: params.jtiSha256,
        issuer: params.issuer,
        subject: params.subject,
        publisher: reg.publisher,
        profile: reg.profile,
        request_id: reg.request_id,
        repository_id: reg.repository_id,
        repository_owner_id: reg.repository_owner_id,
        workflow_id: reg.workflow_id,
        workflow_ref: reg.workflow_ref,
        workflow_oid: reg.workflow_oid,
        ref: reg.ref,
        run_id: reg.run_id,
        attempt: reg.attempt,
        job_key: reg.job_key,
        job_id: params.jobId,
        check_run_id: params.checkRunId,
        phase: reg.phase,
        subject_mode: reg.subject_mode,
        fixture_id: reg.fixture_id,
        plan_sha256: reg.plan_sha256,
        manifest_sha256: reg.manifest_sha256,
        uploads: params.uploads.map((u) => ({ ...u })),
      };
      return { ok: true, receipt };
    } catch (err: unknown) {
      if (inTx) {
        try {
          this.db.exec("ROLLBACK;");
        } catch {
          // ignore rollback error
        }
      }
      if (isUniqueConstraintError(err)) {
        return { ok: false, reason: "replay" };
      }
      if (isBusyOrLockedError(err)) {
        return { ok: false, reason: "storage_error" };
      }
      return { ok: false, reason: "storage_error" };
    }
  }

  readReceipt(key: ReceiptKey): SafeReceipt | null {
    if (this.closed) {
      throw new ReceiverConfigError("storage_error", "Receiver store is closed");
    }
    const row = this.db
      .prepare(
        `SELECT * FROM receipts
         WHERE repository_id = ? AND request_id = ? AND run_id = ? AND attempt = ?`,
      )
      .get(key.repository_id, key.request_id, key.run_id, key.attempt) as unknown as
      | ReceiptRow
      | undefined;
    return row ? rowToReceipt(row) : null;
  }

  countReceipts(): number {
    if (this.closed) {
      throw new ReceiverConfigError("storage_error", "Receiver store is closed");
    }
    const row = this.db.prepare(`SELECT COUNT(*) AS cnt FROM receipts`).get() as
      | { cnt: number }
      | undefined;
    return row ? Number(row.cnt) : 0;
  }

  readTrialState(key: ReceiptKey): TrialStateSnapshot {
    if (this.closed) {
      throw new ReceiverConfigError("storage_error", "Receiver store is closed");
    }
    return readTrialStateFromDb(this.db, key);
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      this.db.close();
    }
  }
}
