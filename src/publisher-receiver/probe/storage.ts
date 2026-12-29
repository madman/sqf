import {
  closeSync,
  fsyncSync,
  lstatSync,
  openSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { JournalEvent, JournalEventKind } from "./types.js";

export const LOCK_FILE = "trial.lock.sqlite";
export const BRIDGE_FILE = "bridge.sqlite";
export const JOURNAL_FILE = "journal.sqlite";
export const RECEIVER_FILE = "rx.sqlite";
export const STOP_FILE = "STOP";
export const QUARANTINE_FILE = "QUARANTINE";
export const CHECKING_FILE = "CHECKING";

export const JOURNAL_EVENT_ORDER: readonly JournalEventKind[] = Object.freeze([
  "INTENT",
  "REGISTERED",
  "SUBMIT_INTENT",
  "CONFIRMED",
]);

export interface IoFaultHooks {
  readonly beforeOpenMarker?: (name: string) => void;
  readonly beforeWriteMarker?: (name: string) => void;
  readonly beforeSyncFile?: (name: string) => void;
  readonly beforeSyncDir?: () => void;
}

export function isRegularFileNoSymlink(filePath: string): boolean {
  try {
    return lstatSync(filePath).isFile();
  } catch {
    return false;
  }
}

export function markerExists(dir: string, name: string): boolean {
  try {
    lstatSync(join(dir, name));
    return true;
  } catch {
    return false;
  }
}

export function hasAnyLatch(dir: string): boolean {
  return (
    markerExists(dir, STOP_FILE) ||
    markerExists(dir, QUARANTINE_FILE) ||
    markerExists(dir, CHECKING_FILE)
  );
}

export function syncDirectory(dir: string, ioHooks?: IoFaultHooks): void {
  ioHooks?.beforeSyncDir?.();
  const fd = openSync(dir, "r");
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

function writeExclusiveMarker(
  dir: string,
  name: string,
  content: string,
  ioHooks?: IoFaultHooks,
): "created" | "exists" {
  ioHooks?.beforeOpenMarker?.(name);
  let fd: number;
  try {
    fd = openSync(join(dir, name), "wx");
  } catch (err: unknown) {
    if (err !== null && typeof err === "object" && (err as { code?: string }).code === "EEXIST") {
      return "exists";
    }
    throw err;
  }
  try {
    ioHooks?.beforeWriteMarker?.(name);
    const buf = Buffer.from(content, "utf8");
    let offset = 0;
    while (offset < buf.length) {
      offset += writeSync(fd, buf, offset, buf.length - offset);
    }
    ioHooks?.beforeSyncFile?.(name);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  syncDirectory(dir, ioHooks);
  return "created";
}

/**
 * Independent local latch that works even when the journal is missing or unreadable.
 * If creating, writing, or syncing STOP fails, attempts QUARANTINE with STOP_IO
 * and returns "STOP_IO" without retrying the failed STOP write.
 */
export function freezeTrial(dir: string, reason: string, ioHooks?: IoFaultHooks): string {
  try {
    const res = writeExclusiveMarker(dir, STOP_FILE, reason, ioHooks);
    return res === "exists" ? "LATCHED" : reason;
  } catch {
    try {
      writeExclusiveMarker(dir, QUARANTINE_FILE, "STOP_IO", ioHooks);
    } catch {
      // Never retry the failed marker write as if the first call succeeded.
    }
    return "STOP_IO";
  }
}

export function createCheckingMarker(dir: string, ioHooks?: IoFaultHooks): "created" | "exists" {
  return writeExclusiveMarker(dir, CHECKING_FILE, "CHECKING", ioHooks);
}

export function removeCheckingMarker(dir: string, ioHooks?: IoFaultHooks): void {
  unlinkSync(join(dir, CHECKING_FILE));
  syncDirectory(dir, ioHooks);
}

/**
 * Initializes the SQLite-backed cross-process lock DB for a NEW trial only.
 * Never call during recovery.
 */
export function initLockDb(lockPath: string): void {
  const db = new DatabaseSync(lockPath);
  try {
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("PRAGMA synchronous = FULL;");
    db.exec("CREATE TABLE IF NOT EXISTS trial_lock (id INTEGER PRIMARY KEY CHECK (id = 1));");
  } finally {
    db.close();
  }
}

function isSqliteBusyError(err: unknown): boolean {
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

export type TrialLockResult<T> =
  | { readonly ok: true; readonly value: T }
  | { readonly ok: false; readonly reason: "MISSING_LOCK" | "LOCK_BUSY" | "LOCK_ERROR" };

/**
 * Runs `fn` while holding an exclusive OS-level SQLite BEGIN IMMEDIATE lock
 * on an EXISTING lock DB. Automatically released by the OS on SIGKILL.
 * Distinguishes LOCK_BUSY from MISSING_LOCK / LOCK_ERROR so callers never
 * corrupt an active sibling operation with a spurious STOP latch.
 */
export function withExistingTrialLock<T>(
  lockPath: string,
  busyTimeoutMs: number,
  fn: () => T,
): TrialLockResult<T> {
  if (!isRegularFileNoSymlink(lockPath)) {
    return { ok: false, reason: "MISSING_LOCK" };
  }
  const db = new DatabaseSync(lockPath);
  let locked = false;
  try {
    const timeout = Math.max(0, Math.min(30000, Math.trunc(busyTimeoutMs)));
    db.exec(`PRAGMA busy_timeout = ${timeout};`);
    db.exec("BEGIN IMMEDIATE;");
    locked = true;
    const value = fn();
    db.exec("COMMIT;");
    locked = false;
    return { ok: true, value };
  } catch (err: unknown) {
    if (locked) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // ignore rollback error
      }
    }
    if (isSqliteBusyError(err)) {
      return { ok: false, reason: "LOCK_BUSY" };
    }
    return { ok: false, reason: "LOCK_ERROR" };
  } finally {
    db.close();
  }
}

/**
 * Async variant of withExistingTrialLock that holds the exclusive SQLite
 * BEGIN IMMEDIATE lock across an async critical section (e.g. submit + confirm).
 */
export async function withExistingTrialLockAsync<T>(
  lockPath: string,
  busyTimeoutMs: number,
  fn: () => Promise<T>,
): Promise<TrialLockResult<T>> {
  if (!isRegularFileNoSymlink(lockPath)) {
    return { ok: false, reason: "MISSING_LOCK" };
  }
  const db = new DatabaseSync(lockPath);
  let locked = false;
  try {
    const timeout = Math.max(0, Math.min(30000, Math.trunc(busyTimeoutMs)));
    db.exec(`PRAGMA busy_timeout = ${timeout};`);
    db.exec("BEGIN IMMEDIATE;");
    locked = true;
    const value = await fn();
    db.exec("COMMIT;");
    locked = false;
    return { ok: true, value };
  } catch (err: unknown) {
    if (locked) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // ignore rollback error
      }
    }
    if (isSqliteBusyError(err)) {
      return { ok: false, reason: "LOCK_BUSY" };
    }
    return { ok: false, reason: "LOCK_ERROR" };
  } finally {
    db.close();
  }
}

const JOURNAL_HEX64_RE = /^[0-9a-f]{64}$/;

const JOURNAL_SCHEMA_SQL = `
CREATE TABLE events (
  seq INTEGER PRIMARY KEY CHECK (seq BETWEEN 1 AND 4),
  kind TEXT NOT NULL UNIQUE CHECK (kind IN ('INTENT', 'REGISTERED', 'SUBMIT_INTENT', 'CONFIRMED')),
  binding_key TEXT NOT NULL,
  reg_id TEXT NOT NULL,
  receipt_id TEXT NOT NULL,
  stamp INTEGER NOT NULL,
  body_sha256 TEXT NOT NULL DEFAULT '',
  uploads_sha256 TEXT NOT NULL DEFAULT ''
);
`;

export function initJournalDb(journalPath: string): void {
  const db = new DatabaseSync(journalPath);
  try {
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("PRAGMA synchronous = FULL;");
    db.exec(JOURNAL_SCHEMA_SQL);
  } finally {
    db.close();
  }
}

export function openExistingJournalDb(journalPath: string, busyTimeoutMs = 5000, readOnly = false): DatabaseSync | null {
  if (!isRegularFileNoSymlink(journalPath)) {
    return null;
  }
  const db = readOnly ? new DatabaseSync(journalPath, { readOnly: true }) : new DatabaseSync(journalPath);
  const timeout = Math.max(1, Math.min(30000, Math.trunc(busyTimeoutMs)));
  db.exec(`PRAGMA busy_timeout = ${timeout};`);
  if (!readOnly) {
    db.exec("PRAGMA synchronous = FULL;");
  }
  return db;
}

export function countJournalEvents(db: DatabaseSync): number {
  const row = db.prepare("SELECT COUNT(*) AS cnt FROM events").get() as { cnt: number } | undefined;
  return row ? Number(row.cnt) : 0;
}

export function appendJournalEvent(db: DatabaseSync, ev: JournalEvent): void {
  db.exec("BEGIN IMMEDIATE;");
  try {
    db.prepare(
      `INSERT INTO events (seq, kind, binding_key, reg_id, receipt_id, stamp, body_sha256, uploads_sha256)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    ).run(
      ev.seq,
      ev.kind,
      ev.binding_key,
      ev.reg_id,
      ev.receipt_id,
      ev.stamp,
      ev.body_sha256 ?? "",
      ev.uploads_sha256 ?? "",
    );
    db.exec("COMMIT;");
  } catch (err: unknown) {
    try {
      db.exec("ROLLBACK;");
    } catch {
      // ignore rollback error
    }
    throw err;
  }
}

interface RawJournalRow {
  seq: number;
  kind: string;
  binding_key: string;
  reg_id: string;
  receipt_id: string;
  stamp: number;
  body_sha256: string;
  uploads_sha256: string;
}

export type JournalInspectionResult =
  | { readonly ok: true; readonly events: readonly JournalEvent[] }
  | { readonly ok: false; readonly reason: "STOP_INVALID" | "STOP_TIME" };

export function readAndValidateJournal(
  db: DatabaseSync,
  expectedBindingKey: string,
  maxCloseS: number,
): JournalInspectionResult {
  let rows: RawJournalRow[];
  try {
    rows = db
      .prepare(
        "SELECT seq, kind, binding_key, reg_id, receipt_id, stamp, body_sha256, uploads_sha256 FROM events ORDER BY seq",
      )
      .all() as unknown as RawJournalRow[];
  } catch {
    return { ok: false, reason: "STOP_INVALID" };
  }
  if (rows.length < 1 || rows.length > 4) {
    return { ok: false, reason: "STOP_INVALID" };
  }

  const events: JournalEvent[] = [];
  let regFromJournal = "";
  let bodyShaFromIntent = "";
  let uploadsShaFromIntent = "";
  for (let i = 0; i < rows.length; i += 1) {
    const r = rows[i];
    if (!r) return { ok: false, reason: "STOP_INVALID" };
    const expectedKind = JOURNAL_EVENT_ORDER[i];
    if (r.seq !== i + 1 || r.kind !== expectedKind) {
      return { ok: false, reason: "STOP_INVALID" };
    }
    if (r.binding_key !== expectedBindingKey) {
      return { ok: false, reason: "STOP_INVALID" };
    }
    if (typeof r.stamp !== "number" || !Number.isSafeInteger(r.stamp) || r.stamp < 0 || r.stamp >= maxCloseS) {
      return { ok: false, reason: "STOP_TIME" };
    }
    if (i > 0 && r.stamp < (events[i - 1]?.stamp ?? 0)) {
      return { ok: false, reason: "STOP_TIME" };
    }
    if (i === 0) {
      if (r.reg_id !== "" || r.receipt_id !== "" || r.body_sha256 !== "" || r.uploads_sha256 !== "") {
        return { ok: false, reason: "STOP_INVALID" };
      }
    } else if (i === 1) {
      if (
        typeof r.reg_id !== "string" ||
        r.reg_id.length === 0 ||
        r.receipt_id !== "" ||
        r.body_sha256 !== "" ||
        r.uploads_sha256 !== ""
      ) {
        return { ok: false, reason: "STOP_INVALID" };
      }
      regFromJournal = r.reg_id;
    } else if (i === 2) {
      if (
        r.reg_id !== regFromJournal ||
        r.receipt_id !== "" ||
        typeof r.body_sha256 !== "string" ||
        !JOURNAL_HEX64_RE.test(r.body_sha256) ||
        typeof r.uploads_sha256 !== "string" ||
        !JOURNAL_HEX64_RE.test(r.uploads_sha256)
      ) {
        return { ok: false, reason: "STOP_INVALID" };
      }
      bodyShaFromIntent = r.body_sha256;
      uploadsShaFromIntent = r.uploads_sha256;
    } else {
      if (
        r.reg_id !== regFromJournal ||
        typeof r.receipt_id !== "string" ||
        r.receipt_id.length === 0 ||
        r.body_sha256 !== bodyShaFromIntent ||
        r.uploads_sha256 !== uploadsShaFromIntent
      ) {
        return { ok: false, reason: "STOP_INVALID" };
      }
    }
    events.push({
      seq: r.seq,
      kind: expectedKind,
      binding_key: r.binding_key,
      reg_id: r.reg_id,
      receipt_id: r.receipt_id,
      stamp: r.stamp,
      body_sha256: r.body_sha256,
      uploads_sha256: r.uploads_sha256,
    });
  }
  return { ok: true, events };
}

const BRIDGE_SCHEMA_SQL = `
CREATE TABLE trial (
  binding_json TEXT NOT NULL,
  state TEXT NOT NULL,
  tick INTEGER NOT NULL,
  history_valid INTEGER NOT NULL CHECK (history_valid IN (0, 1))
);
CREATE UNIQUE INDEX one_trial ON trial ((1));
`;

export function initBridgeDb(bridgePath: string, bindingJson: string, initialState = "BOUND", initialTick = 0): void {
  const db = new DatabaseSync(bridgePath);
  try {
    db.exec("PRAGMA journal_mode = WAL;");
    db.exec("PRAGMA synchronous = FULL;");
    db.exec(BRIDGE_SCHEMA_SQL);
    db.prepare(
      "INSERT INTO trial (binding_json, state, tick, history_valid) VALUES (?, ?, ?, 1)",
    ).run(bindingJson, initialState, initialTick);
  } finally {
    db.close();
  }
}

export interface BridgeTakeResult {
  readonly ok: boolean;
  readonly reason: string;
  readonly history_valid: boolean;
  readonly updated_rows: number;
  readonly rows: readonly {
    readonly state: string;
    readonly binding: unknown;
  }[];
}

export interface ExpectedBridgeBinding {
  readonly request_id: string;
  readonly plan_sha256: string;
  readonly repository_id: string;
  readonly run_id: string;
  readonly attempt: string;
  readonly job_id: string;
  readonly check_run_id: string;
  readonly packet_sha256: string;
  readonly key_pin: string;
}

function bindingMatchesExpected(parsed: unknown, expected: ExpectedBridgeBinding): boolean {
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return false;
  }
  const b = parsed as Record<string, unknown>;
  return (
    b.request_id === expected.request_id &&
    b.plan_sha256 === expected.plan_sha256 &&
    b.repository_id === expected.repository_id &&
    b.run_id === expected.run_id &&
    b.attempt === expected.attempt &&
    b.job_id === expected.job_id &&
    b.check_run_id === expected.check_run_id &&
    b.packet_sha256 === expected.packet_sha256 &&
    b.key_pin === expected.key_pin
  );
}

/**
 * Transitions the single bridge row from BOUND -> TAKEN under BEGIN IMMEDIATE.
 * Enforces cardinality === 1, history_valid === 1, monotonic tick, exact
 * expected binding match (when supplied), and rowcount === 1 on UPDATE.
 */
export function takeBridgeRow(
  bridgePath: string,
  nowMs: number,
  busyTimeoutMs = 5000,
  expectedBinding?: ExpectedBridgeBinding,
): BridgeTakeResult {
  if (!isRegularFileNoSymlink(bridgePath)) {
    return { ok: false, reason: "STOP_BINDING", history_valid: false, updated_rows: 0, rows: [] };
  }
  const db = new DatabaseSync(bridgePath);
  let inTx = false;
  try {
    const timeout = Math.max(1, Math.min(30000, Math.trunc(busyTimeoutMs)));
    db.exec(`PRAGMA busy_timeout = ${timeout};`);
    db.exec("PRAGMA synchronous = FULL;");
    db.exec("BEGIN IMMEDIATE;");
    inTx = true;

    const records = db
      .prepare("SELECT rowid, binding_json, state, tick, history_valid FROM trial LIMIT 2")
      .all() as unknown as {
      rowid: number;
      binding_json: string;
      state: string;
      tick: number;
      history_valid: number;
    }[];

    if (records.length !== 1) {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_BINDING", history_valid: false, updated_rows: 0, rows: [] };
    }
    const row = records[0]!;
    if (row.history_valid !== 1) {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_INVALID", history_valid: false, updated_rows: 0, rows: [] };
    }
    if (
      typeof row.tick !== "number" ||
      !Number.isSafeInteger(row.tick) ||
      row.tick < 0 ||
      !Number.isSafeInteger(nowMs) ||
      nowMs < row.tick
    ) {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_TIME", history_valid: true, updated_rows: 0, rows: [] };
    }
    if (row.state !== "BOUND") {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_BINDING", history_valid: true, updated_rows: 0, rows: [] };
    }

    let parsedBinding: unknown;
    try {
      parsedBinding = JSON.parse(row.binding_json);
    } catch {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_INVALID", history_valid: false, updated_rows: 0, rows: [] };
    }

    if (expectedBinding && !bindingMatchesExpected(parsedBinding, expectedBinding)) {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_BINDING", history_valid: true, updated_rows: 0, rows: [] };
    }

    const res = db
      .prepare(
        `UPDATE trial SET state = 'TAKEN', tick = ?
         WHERE rowid = ? AND state = ? AND tick = ? AND history_valid = 1`,
      )
      .run(nowMs, row.rowid, row.state, row.tick);

    const changes = Number(res.changes);
    if (changes !== 1) {
      db.exec("ROLLBACK;");
      inTx = false;
      return { ok: false, reason: "STOP_INVALID", history_valid: true, updated_rows: changes, rows: [] };
    }

    db.exec("COMMIT;");
    inTx = false;

    return {
      ok: true,
      reason: "TAKEN",
      history_valid: true,
      updated_rows: 1,
      rows: [{ state: "TAKEN", binding: parsedBinding }],
    };
  } catch {
    if (inTx) {
      try {
        db.exec("ROLLBACK;");
      } catch {
        // ignore
      }
    }
    return { ok: false, reason: "STOP_INVALID", history_valid: false, updated_rows: 0, rows: [] };
  } finally {
    db.close();
  }
}

/**
 * Strictly read-only inspection of an existing bridge DB during recovery.
 * Never creates a missing file. Verifies exactly one row, TAKEN state,
 * history_valid === 1, and exact expected binding match.
 */
export function verifyExistingBridgeTaken(
  bridgePath: string,
  expectedBinding: ExpectedBridgeBinding,
  busyTimeoutMs = 5000,
): { readonly ok: true } | { readonly ok: false; readonly reason: "STOP_BINDING" | "STOP_INVALID" } {
  if (!isRegularFileNoSymlink(bridgePath)) {
    return { ok: false, reason: "STOP_INVALID" };
  }
  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(bridgePath, { readOnly: true });
    const timeout = Math.max(0, Math.min(30000, Math.trunc(busyTimeoutMs)));
    db.exec(`PRAGMA busy_timeout = ${timeout};`);
    const records = db
      .prepare("SELECT binding_json, state, tick, history_valid FROM trial LIMIT 2")
      .all() as unknown as {
      binding_json: string;
      state: string;
      tick: number;
      history_valid: number;
    }[];
    if (records.length !== 1) {
      return { ok: false, reason: "STOP_BINDING" };
    }
    const row = records[0]!;
    if (row.history_valid !== 1 || row.state !== "TAKEN") {
      return { ok: false, reason: "STOP_BINDING" };
    }
    if (typeof row.tick !== "number" || !Number.isSafeInteger(row.tick) || row.tick < 0) {
      return { ok: false, reason: "STOP_INVALID" };
    }
    const parsedBinding: unknown = JSON.parse(row.binding_json);
    if (!bindingMatchesExpected(parsedBinding, expectedBinding)) {
      return { ok: false, reason: "STOP_BINDING" };
    }
    return { ok: true };
  } catch {
    return { ok: false, reason: "STOP_INVALID" };
  } finally {
    db?.close();
  }
}
