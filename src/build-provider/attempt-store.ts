/**
 * Atomic single-use mandate claiming & attempt lifecycle ledger.
 *
 * Guarantees:
 * - A single authorizationId can be claimed at most ONCE across concurrent callers.
 * - A given attempt identity (run, requestId, attempt, pointVersion, obligationId, target)
 *   can be claimed at most ONCE.
 * - Failed, crashed, or unconfirmed attempts are NEVER automatically restarted;
 *   a retry requires a fresh authorizationId and fresh attempt number.
 * - FileAttemptLedger uses OS-level O_CREAT | O_EXCL (`"wx"`) for cross-caller atomicity.
 */

import { closeSync, mkdirSync, openSync, readFileSync, writeSync } from "node:fs";
import { join } from "node:path";
import { sha256Hex } from "../replay-ci/checks.js";
import type {
  ClaimAttemptResult,
  ProviderAttemptLedgerLike,
  ProviderAttemptState,
} from "./types.js";

interface ClaimRecord {
  readonly authorizationId: string;
  readonly attemptKey: string;
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly pointVersion: string;
  readonly obligationId: string;
  readonly target: string;
  readonly claimedAtMs: number;
  state: ProviderAttemptState;
  startCount: number;
  exitCount: number;
  detail?: string;
}

function makeAttemptKey(params: {
  readonly run: string;
  readonly requestId: string;
  readonly attempt: number;
  readonly pointVersion: string;
  readonly obligationId: string;
  readonly target: string;
}): string {
  return JSON.stringify([
    params.run,
    params.requestId,
    params.attempt,
    params.pointVersion,
    params.obligationId,
    params.target,
  ]);
}

export class InMemoryAttemptLedger implements ProviderAttemptLedgerLike {
  private readonly byAuth = new Map<string, ClaimRecord>();
  private readonly byAttemptKey = new Map<string, string>();

  claimAtomic(params: {
    readonly authorizationId: string;
    readonly run: string;
    readonly requestId: string;
    readonly attempt: number;
    readonly pointVersion: string;
    readonly obligationId: string;
    readonly target: string;
    readonly claimedAtMs: number;
  }): ClaimAttemptResult {
    const existingAuth = this.byAuth.get(params.authorizationId);
    if (existingAuth) {
      if (existingAuth.state === "containment-open") {
        return {
          ok: false,
          reason: "containment_open",
          detail: `authorization ${params.authorizationId} has an unconfirmed open boundary`,
        };
      }
      if (existingAuth.state === "reconciliation-required") {
        return {
          ok: false,
          reason: "reconciliation_required",
          detail: `authorization ${params.authorizationId} requires reconciliation before any retry`,
        };
      }
      return {
        ok: false,
        reason: "authorization_already_claimed",
        detail: `authorization ${params.authorizationId} already claimed (state=${existingAuth.state})`,
      };
    }

    const attemptKey = makeAttemptKey(params);
    const existingAttemptAuth = this.byAttemptKey.get(attemptKey);
    if (existingAttemptAuth !== undefined) {
      return {
        ok: false,
        reason: "duplicate_attempt",
        detail: `attempt identity already claimed under ${existingAttemptAuth}`,
      };
    }

    const record: ClaimRecord = {
      authorizationId: params.authorizationId,
      attemptKey,
      run: params.run,
      requestId: params.requestId,
      attempt: params.attempt,
      pointVersion: params.pointVersion,
      obligationId: params.obligationId,
      target: params.target,
      claimedAtMs: params.claimedAtMs,
      state: "claimed",
      startCount: 0,
      exitCount: 0,
    };
    this.byAuth.set(params.authorizationId, record);
    this.byAttemptKey.set(attemptKey, params.authorizationId);
    return { ok: true, claimKey: params.authorizationId };
  }

  markState(authorizationId: string, state: ProviderAttemptState, detail?: string): void {
    const rec = this.byAuth.get(authorizationId);
    if (!rec) return;
    rec.state = state;
    if (detail !== undefined) rec.detail = detail;
  }

  getState(authorizationId: string): ProviderAttemptState | undefined {
    return this.byAuth.get(authorizationId)?.state;
  }

  incrementStart(authorizationId: string): number {
    const rec = this.byAuth.get(authorizationId);
    if (!rec) return 0;
    rec.startCount += 1;
    return rec.startCount;
  }

  incrementExit(authorizationId: string): number {
    const rec = this.byAuth.get(authorizationId);
    if (!rec) return 0;
    rec.exitCount += 1;
    return rec.exitCount;
  }

  getRecord(authorizationId: string): Readonly<ClaimRecord> | undefined {
    return this.byAuth.get(authorizationId);
  }
}

/**
 * Durable single-use claim ledger backed by exclusive file creation (`wx`).
 * Safe across restarts and concurrent callers sharing the same directory.
 */
export class FileAttemptLedger implements ProviderAttemptLedgerLike {
  private readonly dir: string;
  private readonly memory = new InMemoryAttemptLedger();

  constructor(ledgerDir: string) {
    this.dir = ledgerDir;
    mkdirSync(this.dir, { recursive: true });
  }

  private authFile(authorizationId: string): string {
    return join(this.dir, `auth-${sha256Hex(Buffer.from(authorizationId, "utf8"))}.claim`);
  }

  private attemptFile(attemptKey: string): string {
    return join(this.dir, `attempt-${sha256Hex(Buffer.from(attemptKey, "utf8"))}.claim`);
  }

  private tryExclusiveWrite(filePath: string, content: string): boolean {
    try {
      const fd = openSync(filePath, "wx", 0o600);
      try {
        writeSync(fd, content);
      } finally {
        closeSync(fd);
      }
      return true;
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "EEXIST") return false;
      throw err;
    }
  }

  claimAtomic(params: {
    readonly authorizationId: string;
    readonly run: string;
    readonly requestId: string;
    readonly attempt: number;
    readonly pointVersion: string;
    readonly obligationId: string;
    readonly target: string;
    readonly claimedAtMs: number;
  }): ClaimAttemptResult {
    const attemptKey = makeAttemptKey(params);
    const authPath = this.authFile(params.authorizationId);
    const attemptPath = this.attemptFile(attemptKey);
    const payload = JSON.stringify({
      authorizationId: params.authorizationId,
      attemptKey,
      claimedAtMs: params.claimedAtMs,
    });

    if (!this.tryExclusiveWrite(authPath, payload)) {
      const state = this.getState(params.authorizationId);
      if (state === "containment-open") {
        return {
          ok: false,
          reason: "containment_open",
          detail: `authorization ${params.authorizationId} has an unconfirmed open boundary`,
        };
      }
      if (state === "reconciliation-required") {
        return {
          ok: false,
          reason: "reconciliation_required",
          detail: `authorization ${params.authorizationId} requires reconciliation`,
        };
      }
      return {
        ok: false,
        reason: "authorization_already_claimed",
        detail: `authorization ${params.authorizationId} already claimed on disk`,
      };
    }

    if (!this.tryExclusiveWrite(attemptPath, payload)) {
      // Authorization claim exists on disk; mark it failed/duplicate so it cannot be reused.
      this.memory.claimAtomic(params);
      this.memory.markState(params.authorizationId, "failed", "duplicate_attempt");
      return {
        ok: false,
        reason: "duplicate_attempt",
        detail: "attempt identity already claimed on disk",
      };
    }

    return this.memory.claimAtomic(params);
  }

  markState(authorizationId: string, state: ProviderAttemptState, detail?: string): void {
    this.memory.markState(authorizationId, state, detail);
    // Append-only state marker (never overwrites original .claim file)
    const statePath = `${this.authFile(authorizationId)}.state-${Date.now()}-${Math.random().toString(16).slice(2)}`;
    try {
      const fd = openSync(statePath, "wx", 0o600);
      try {
        writeSync(fd, JSON.stringify({ authorizationId, state, detail: detail ?? null }));
      } finally {
        closeSync(fd);
      }
    } catch {
      // Best-effort state log; primary .claim remains authoritative.
    }
  }

  getState(authorizationId: string): ProviderAttemptState | undefined {
    const mem = this.memory.getState(authorizationId);
    if (mem !== undefined) return mem;
    try {
      const raw = readFileSync(this.authFile(authorizationId), "utf8");
      if (raw.length > 0) return "reconciliation-required";
    } catch {
      return undefined;
    }
    return undefined;
  }

  incrementStart(authorizationId: string): number {
    return this.memory.incrementStart(authorizationId);
  }

  incrementExit(authorizationId: string): number {
    return this.memory.incrementExit(authorizationId);
  }
}
