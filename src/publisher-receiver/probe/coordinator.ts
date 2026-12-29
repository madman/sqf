import { createHash } from "node:crypto";
import { readSync, realpathSync } from "node:fs";
import { join } from "node:path";
import { readExistingReceiverTrialState } from "../store.js";
import type { PublisherReceiver, RegistrationInput, SubmitInput } from "../types.js";
import { evaluateGitHubReaderSnapshot, evaluateProbeDecision } from "./decision.js";
import {
  BRIDGE_FILE,
  CHECKING_FILE,
  JOURNAL_FILE,
  LOCK_FILE,
  RECEIVER_FILE,
  appendJournalEvent,
  countJournalEvents,
  createCheckingMarker,
  freezeTrial,
  hasAnyLatch,
  openExistingJournalDb,
  readAndValidateJournal,
  removeCheckingMarker,
  takeBridgeRow,
  withExistingTrialLock,
  type IoFaultHooks,
} from "./storage.js";
import {
  CONTRACT_VERSION,
  type CoordinatorOutcome,
  type FaultPoint,
  type ProbeBinding,
  type ProbeExpectations,
  type ProbeProvenance,
  type ProbeRunnerAssertions,
  type TrialIdentity,
  type VerifiedTrialArtifact,
} from "./types.js";

function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function isSafeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v);
}

/**
 * Deterministic canonical binding key covering repository, request, run,
 * attempt, plan wire hash, and packet hash. Uses exact strings so IDs above
 * 2^53 never lose precision.
 */
export function computeTrialBindingKey(identity: TrialIdentity): string {
  return JSON.stringify([
    identity.repository_id,
    identity.request_id,
    identity.run_id,
    identity.attempt,
    identity.plan_sha256,
    identity.packet_sha256,
    identity.job_id,
    identity.check_run_id,
  ]);
}

/**
 * Computes the expected one-shot permit token bound to the canonical trial
 * directory path and binding key. Never persisted to the filesystem.
 */
export function computePermitDigest(trialDir: string, bindingKey: string): string {
  const realDir = realpathSync(trialDir);
  return sha256Hex(`${realDir}\0${bindingKey}`);
}

/**
 * Reads and consumes a one-shot permit token from an inherited anonymous pipe
 * file descriptor (passed by the trusted supervisor). Returns true iff the
 * exact 64-hex digest matches. A restarted process without the pipe gets false.
 */
export function consumePermitFromPipeFd(
  fd: number | undefined,
  trialDir: string,
  bindingKey: string,
): boolean {
  if (fd === undefined || !Number.isInteger(fd) || fd < 0) {
    return false;
  }
  try {
    const expected = computePermitDigest(trialDir, bindingKey);
    const buf = Buffer.alloc(64);
    let total = 0;
    while (total < 64) {
      const n = readSync(fd, buf, total, 64 - total, null);
      if (n === 0) break;
      total += n;
    }
    if (total !== 64) {
      return false;
    }
    return buf.toString("utf8") === expected;
  } catch {
    return false;
  }
}

export interface InProcessStartPermit {
  consume(trialDir: string, bindingKey: string): boolean;
}

/**
 * In-process one-shot permit equivalent to the anonymous pipe pattern for
 * single-process tests. Consumed atomically on first call; cannot be reused
 * or reconstructed from disk.
 */
export function issueInProcessPermit(trialDir: string, bindingKey: string): InProcessStartPermit {
  const expected = computePermitDigest(trialDir, bindingKey);
  let used = false;
  return {
    consume(dir: string, key: string): boolean {
      if (used) return false;
      used = true;
      try {
        return computePermitDigest(dir, key) === expected;
      } catch {
        return false;
      }
    },
  };
}

/**
 * Execution-boundary verification: requires plan_wire_sha256 (rejects
 * synthetic_placeholder for actual receiver writes) and independently hashes
 * plan, manifest, and packet bytes against trusted controller expectations.
 */
export function verifyExecutionBoundary(
  artifact: VerifiedTrialArtifact,
  expectations: ProbeExpectations,
  expectedManifestSha256: string,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  if (expectations.plan_sha256_kind !== "plan_wire_sha256") {
    return { ok: false, reason: "STOP_PLAN_HASH_KIND" };
  }
  const actualPlanSha = sha256Hex(artifact.planBytes);
  if (actualPlanSha !== expectations.plan_sha256) {
    return { ok: false, reason: "STOP_PLAN_HASH" };
  }
  const actualManifestSha = sha256Hex(artifact.manifestBytes);
  if (actualManifestSha !== expectedManifestSha256) {
    return { ok: false, reason: "STOP_MANIFEST_HASH" };
  }
  const actualPacketSha = sha256Hex(artifact.packetBytes);
  if (actualPacketSha !== expectations.packet_sha256) {
    return { ok: false, reason: "STOP_PACKET_HASH" };
  }
  if (artifact.key_pin !== expectations.key_pin) {
    return { ok: false, reason: "STOP_KEY" };
  }
  return { ok: true };
}

function receiptMatchesIdentity(
  reg: {
    readonly registration_id: string;
    readonly repository_id: string;
    readonly request_id: string;
    readonly run_id: string;
    readonly attempt: string;
    readonly plan_sha256: string;
    readonly manifest_sha256: string;
    readonly jobs: readonly { readonly job_id: string; readonly check_run_id: string; readonly job_key: string; readonly status: string }[];
  },
  rcpt: {
    readonly receipt_id: string;
    readonly accepted_at: number;
    readonly repository_id: string;
    readonly request_id: string;
    readonly run_id: string;
    readonly attempt: string;
    readonly plan_sha256: string;
    readonly manifest_sha256: string;
    readonly job_id: string;
    readonly check_run_id: string;
    readonly uploads: readonly { readonly role: string; readonly step_id: string; readonly artifact_id: string; readonly sha256: string }[];
  },
  identity: TrialIdentity,
  expectedManifestSha256: string,
): boolean {
  const job = reg.jobs.length === 1 ? reg.jobs[0] : undefined;
  return (
    typeof rcpt.receipt_id === "string" &&
    rcpt.receipt_id.length > 0 &&
    isSafeInt(rcpt.accepted_at) &&
    rcpt.repository_id === identity.repository_id &&
    rcpt.request_id === identity.request_id &&
    rcpt.run_id === identity.run_id &&
    rcpt.attempt === identity.attempt &&
    rcpt.plan_sha256 === identity.plan_sha256 &&
    rcpt.manifest_sha256 === expectedManifestSha256 &&
    reg.manifest_sha256 === expectedManifestSha256 &&
    rcpt.job_id === identity.job_id &&
    rcpt.check_run_id === identity.check_run_id &&
    job !== undefined &&
    job.job_id === identity.job_id &&
    job.check_run_id === identity.check_run_id &&
    rcpt.uploads.length === 2
  );
}

function makeOutcome(
  status: CoordinatorOutcome["status"],
  reasons: readonly string[],
  opts: {
    binding?: ProbeBinding | null;
    registration_id?: string | null;
    receipt_id?: string | null;
    register_calls?: number;
    submit_calls?: number;
  } = {},
): CoordinatorOutcome {
  return {
    status,
    reasons: [...reasons],
    binding: opts.binding ?? null,
    registration_id: opts.registration_id ?? null,
    receipt_id: opts.receipt_id ?? null,
    register_calls: opts.register_calls ?? 0,
    submit_calls: opts.submit_calls ?? 0,
  };
}

export interface StartTrialOptions {
  readonly trialDir: string;
  readonly expectations: ProbeExpectations;
  readonly provenance: ProbeProvenance;
  readonly expectedManifestSha256: string;
  readonly artifact: VerifiedTrialArtifact;
  readonly reader?: unknown;
  readonly runner?: ProbeRunnerAssertions;
  readonly clockMs: () => number;
  readonly clockS: () => number;
  readonly permit: InProcessStartPermit | { readonly pipeFd: number | undefined };
  readonly openReceiver: (dbPath: string) => PublisherReceiver;
  readonly busyTimeoutMs?: number;
  readonly onFault?: (point: FaultPoint) => void;
  readonly ioHooks?: IoFaultHooks;
}

/**
 * Coordinates a single trial start: consumes one-shot permit, acquires lock,
 * verifies latches/journal/receiver/execution-boundary/bridge/decision, writes
 * INTENT, calls receiver.register AT MOST ONCE, verifies durable registration,
 * and writes REGISTERED. Never calls submit().
 */
export function startTrial(opts: StartTrialOptions): CoordinatorOutcome {
  const dir = opts.trialDir;
  const identity: TrialIdentity = {
    repository_id: opts.expectations.repository_id,
    request_id: opts.expectations.request_id,
    run_id: opts.artifact.binding.run_id,
    attempt: "1",
    plan_sha256: opts.expectations.plan_sha256,
    packet_sha256: opts.expectations.packet_sha256,
    job_id: opts.artifact.binding.job_id,
    check_run_id: opts.artifact.binding.check_run_id,
  };
  const bindingKey = computeTrialBindingKey(identity);

  // Consume one-shot permit BEFORE locking (mirrors reference42 hardening).
  const allowed =
    "consume" in opts.permit
      ? opts.permit.consume(dir, bindingKey)
      : consumePermitFromPipeFd(opts.permit.pipeFd, dir, bindingKey);

  const lockRes = withExistingTrialLock(
    join(dir, LOCK_FILE),
    opts.busyTimeoutMs ?? 5000,
    () => {
      if (hasAnyLatch(dir)) {
        return makeOutcome("LATCHED", ["LATCHED"]);
      }
      if (!allowed) {
        return makeOutcome("DENIED", ["PERMIT_MISSING"]);
      }

      const journalDb = openExistingJournalDb(join(dir, JOURNAL_FILE), opts.busyTimeoutMs ?? 5000, false);
      if (!journalDb) {
        const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }

      let registerCalls = 0;
      try {
        if (countJournalEvents(journalDb) !== 0) {
          return makeOutcome("DENIED", ["JOURNAL_NONEMPTY"]);
        }

        const nowMs = opts.clockMs();
        const nowS = opts.clockS();
        if (
          !isSafeInt(nowMs) ||
          !isSafeInt(nowS) ||
          !isSafeInt(opts.expectations.close_ms) ||
          nowS * 1000 >= opts.expectations.close_ms ||
          nowMs >= opts.expectations.close_ms
        ) {
          const latched = freezeTrial(dir, "STOP_TIME", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        // Verify receiver DB exists and is empty before doing anything.
        const rxPath = join(dir, RECEIVER_FILE);
        const rxKey = {
          repository_id: identity.repository_id,
          request_id: identity.request_id,
          run_id: identity.run_id,
          attempt: identity.attempt,
        };
        const preState = readExistingReceiverTrialState(rxPath, rxKey, opts.busyTimeoutMs ?? 2000);
        if (!preState) {
          const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }
        if (preState.registrationCount !== 0 || preState.receiptCount !== 0) {
          const latched = freezeTrial(dir, "STOP_NONEMPTY", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        // Execution boundary: require plan_wire_sha256 and exact bytes.
        const boundary = verifyExecutionBoundary(
          opts.artifact,
          opts.expectations,
          opts.expectedManifestSha256,
        );
        if (!boundary.ok) {
          const latched = freezeTrial(dir, boundary.reason, opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        // If a reader snapshot is supplied, verify it BEFORE mutating the bridge row
        // so WAIT never consumes the bridge transition.
        if (opts.reader !== undefined) {
          const preReader = evaluateGitHubReaderSnapshot(
            opts.reader,
            opts.expectations as unknown as Record<string, unknown>,
            opts.runner,
          );
          if (preReader.status === "WAIT") {
            return makeOutcome("WAIT", [preReader.reason]);
          }
          if (preReader.status !== "BOUND") {
            const latched = freezeTrial(dir, preReader.reason, opts.ioHooks);
            return makeOutcome("STOP", [latched]);
          }
        }

        // Single-row conditional bridge transition BOUND -> TAKEN.
        const bridgeRes = takeBridgeRow(join(dir, BRIDGE_FILE), nowMs, opts.busyTimeoutMs ?? 5000);
        if (!bridgeRes.ok) {
          const latched = freezeTrial(dir, bridgeRes.reason, opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        // Evaluate pure decision model against verified snapshot.
        const snapshot: Record<string, unknown> = {
          version: CONTRACT_VERSION,
          mode: "start",
          latches: { stop: false, quarantine: false, checking: false },
          permit: { state: "unused" },
          provenance: opts.provenance,
          expectations: opts.expectations,
          bridge: {
            history_valid: bridgeRes.history_valid,
            updated_rows: bridgeRes.updated_rows,
            rows: bridgeRes.rows,
          },
        };
        if (opts.reader !== undefined) {
          snapshot.reader = opts.reader;
          snapshot.runner = opts.runner;
        }
        const decision = evaluateProbeDecision(snapshot);
        if (decision.decision === "WAIT") {
          return makeOutcome("WAIT", decision.reasons);
        }
        if (decision.decision === "LATCHED") {
          return makeOutcome("LATCHED", decision.reasons);
        }
        if (decision.decision === "DENIED") {
          return makeOutcome("DENIED", decision.reasons);
        }
        if (decision.decision !== "ALLOW_REGISTER" || !decision.binding) {
          const latched = freezeTrial(dir, decision.reasons[0] ?? "STOP_INVALID", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        opts.onFault?.("before_intent");

        // Append INTENT durably BEFORE calling register().
        appendJournalEvent(journalDb, {
          seq: 1,
          kind: "INTENT",
          binding_key: bindingKey,
          reg_id: "",
          receipt_id: "",
          stamp: nowS,
        });

        opts.onFault?.("after_intent");

        // Call receiver.register AT MOST ONCE.
        const rx = opts.openReceiver(rxPath);
        let regResult;
        try {
          registerCalls = 1;
          const regInput: RegistrationInput = {
            plan: opts.artifact.planBytes,
            challenge: opts.artifact.challenge,
            run_id: identity.run_id,
            attempt: identity.attempt,
            jobs: [
              {
                job_id: identity.job_id,
                check_run_id: identity.check_run_id,
                job_key: opts.expectations.job_name ?? "measure",
                status: "in_progress",
              },
            ],
            active: true,
            start: opts.artifact.start_s,
            end: opts.artifact.end_s,
            manifestBytes: opts.artifact.manifestBytes,
          };
          regResult = rx.register(regInput);
        } finally {
          rx.close();
        }

        opts.onFault?.("after_register");

        if (!regResult.ok) {
          const latched = freezeTrial(dir, "STOP_REG", opts.ioHooks);
          return makeOutcome("STOP", [latched], { register_calls: registerCalls });
        }

        // Re-read receiver DB to verify persisted registration in a single transaction.
        const postState = readExistingReceiverTrialState(rxPath, rxKey, opts.busyTimeoutMs ?? 2000);
        const postJob = postState?.registration?.jobs.length === 1 ? postState.registration.jobs[0] : undefined;
        if (
          !postState ||
          postState.registrationCount !== 1 ||
          postState.receiptCount !== 0 ||
          !postState.registration ||
          postState.registration.registration_id !== regResult.registration_id ||
          postState.registration.repository_id !== identity.repository_id ||
          postState.registration.request_id !== identity.request_id ||
          postState.registration.run_id !== identity.run_id ||
          postState.registration.attempt !== identity.attempt ||
          postState.registration.plan_sha256 !== identity.plan_sha256 ||
          postState.registration.manifest_sha256 !== opts.expectedManifestSha256 ||
          !postJob ||
          postJob.job_id !== identity.job_id ||
          postJob.check_run_id !== identity.check_run_id
        ) {
          const latched = freezeTrial(dir, "STOP_REG", opts.ioHooks);
          return makeOutcome("STOP", [latched], { register_calls: registerCalls });
        }

        const regNowS = opts.clockS();
        if (
          !isSafeInt(regNowS) ||
          regNowS < nowS ||
          regNowS * 1000 >= opts.expectations.close_ms
        ) {
          const latched = freezeTrial(dir, "STOP_TIME", opts.ioHooks);
          return makeOutcome("STOP", [latched], { register_calls: registerCalls });
        }

        appendJournalEvent(journalDb, {
          seq: 2,
          kind: "REGISTERED",
          binding_key: bindingKey,
          reg_id: regResult.registration_id,
          receipt_id: "",
          stamp: regNowS,
        });

        opts.onFault?.("after_registered");

        return makeOutcome("REGISTERED", ["REGISTERED"], {
          binding: decision.binding,
          registration_id: regResult.registration_id,
          register_calls: registerCalls,
          submit_calls: 0,
        });
      } catch {
        const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
        return makeOutcome("STOP", [latched], { register_calls: registerCalls });
      } finally {
        journalDb.close();
      }
    },
  );

  if (!lockRes.ok) {
    const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
    return makeOutcome("STOP", [latched]);
  }
  return lockRes.value;
}

export interface HarnessSubmitOptions {
  readonly trialDir: string;
  readonly identity: TrialIdentity;
  readonly expectedManifestSha256: string;
  readonly closeMs: number;
  readonly submitInput: SubmitInput;
  readonly clockS: () => number;
  readonly openReceiver: (dbPath: string) => PublisherReceiver;
  readonly busyTimeoutMs?: number;
  readonly onFault?: (point: FaultPoint) => void;
  readonly ioHooks?: IoFaultHooks;
}

/**
 * Explicit test-harness-only boundary that submits a signed synthetic statement
 * AFTER startTrial() has durably recorded REGISTERED. Never called by startTrial
 * or recoverTrial.
 */
export async function harnessSubmitTrial(opts: HarnessSubmitOptions): Promise<CoordinatorOutcome> {
  const dir = opts.trialDir;
  const bindingKey = computeTrialBindingKey(opts.identity);
  const closeS = Math.floor(opts.closeMs / 1000);

  let submitCalls = 0;
  let regId = "";
  let submitIntentS = 0;

  // Phase 1 (under lock): validate 2-event journal, check receiver has 1 reg / 0 receipts, append SUBMIT_INTENT.
  const prep = withExistingTrialLock(join(dir, LOCK_FILE), opts.busyTimeoutMs ?? 5000, () => {
    if (hasAnyLatch(dir)) {
      return makeOutcome("LATCHED", ["LATCHED"]);
    }
    const journalDb = openExistingJournalDb(join(dir, JOURNAL_FILE), opts.busyTimeoutMs ?? 5000, false);
    if (!journalDb) {
      const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
      return makeOutcome("STOP", [latched]);
    }
    try {
      const insp = readAndValidateJournal(journalDb, bindingKey, closeS);
      if (!insp.ok) {
        const latched = freezeTrial(dir, insp.reason, opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }
      if (insp.events.length !== 2) {
        const latched = freezeTrial(dir, "STOP_ORDER", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }
      const nowS = opts.clockS();
      if (!isSafeInt(nowS) || nowS < insp.events[1]!.stamp || nowS * 1000 >= opts.closeMs) {
        const latched = freezeTrial(dir, "STOP_TIME", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }
      const rxKey = {
        repository_id: opts.identity.repository_id,
        request_id: opts.identity.request_id,
        run_id: opts.identity.run_id,
        attempt: opts.identity.attempt,
      };
      const rxState = readExistingReceiverTrialState(join(dir, RECEIVER_FILE), rxKey, opts.busyTimeoutMs ?? 2000);
      if (
        !rxState ||
        rxState.registrationCount !== 1 ||
        rxState.receiptCount !== 0 ||
        !rxState.registration ||
        rxState.registration.registration_id !== insp.events[1]!.reg_id
      ) {
        const latched = freezeTrial(dir, "STOP_REG", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }
      regId = insp.events[1]!.reg_id;
      submitIntentS = nowS;
      appendJournalEvent(journalDb, {
        seq: 3,
        kind: "SUBMIT_INTENT",
        binding_key: bindingKey,
        reg_id: regId,
        receipt_id: "",
        stamp: nowS,
      });
      return null;
    } catch {
      const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
      return makeOutcome("STOP", [latched]);
    } finally {
      journalDb.close();
    }
  });

  if (!prep.ok) {
    const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
    return makeOutcome("STOP", [latched]);
  }
  if (prep.value !== null) {
    return prep.value;
  }

  opts.onFault?.("after_submit_intent");

  // Phase 2: invoke receiver.submit() once (may crash via testHooks.beforeCommit/afterCommit).
  const rxPath = join(dir, RECEIVER_FILE);
  const rx = opts.openReceiver(rxPath);
  let submitResult;
  try {
    submitCalls = 1;
    submitResult = await rx.submit(opts.submitInput);
  } finally {
    rx.close();
  }

  if (submitResult.outcome !== "accepted") {
    const latched = freezeTrial(dir, "STOP_UNCERTAIN", opts.ioHooks);
    return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
  }

  // Phase 3 (under lock): verify complete receipt and append CONFIRMED.
  const fin = withExistingTrialLock(join(dir, LOCK_FILE), opts.busyTimeoutMs ?? 5000, () => {
    if (hasAnyLatch(dir)) {
      return makeOutcome("LATCHED", ["LATCHED"], { submit_calls: submitCalls });
    }
    const journalDb = openExistingJournalDb(join(dir, JOURNAL_FILE), opts.busyTimeoutMs ?? 5000, false);
    if (!journalDb) {
      const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
      return makeOutcome("STOP", [latched], { submit_calls: submitCalls });
    }
    try {
      const nowS = opts.clockS();
      const rxKey = {
        repository_id: opts.identity.repository_id,
        request_id: opts.identity.request_id,
        run_id: opts.identity.run_id,
        attempt: opts.identity.attempt,
      };
      const postState = readExistingReceiverTrialState(rxPath, rxKey, opts.busyTimeoutMs ?? 2000);
      if (
        !postState ||
        postState.registrationCount !== 1 ||
        postState.receiptCount !== 1 ||
        !postState.registration ||
        !postState.receipt ||
        postState.registration.registration_id !== regId ||
        !receiptMatchesIdentity(postState.registration, postState.receipt, opts.identity, opts.expectedManifestSha256)
      ) {
        const latched = freezeTrial(dir, "STOP_INCOMPLETE_RECEIPT", opts.ioHooks);
        return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
      }
      if (
        !isSafeInt(nowS) ||
        postState.receipt.accepted_at < submitIntentS ||
        postState.receipt.accepted_at > nowS ||
        nowS * 1000 >= opts.closeMs
      ) {
        const latched = freezeTrial(dir, "STOP_TIME", opts.ioHooks);
        return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
      }
      appendJournalEvent(journalDb, {
        seq: 4,
        kind: "CONFIRMED",
        binding_key: bindingKey,
        reg_id: regId,
        receipt_id: postState.receipt.receipt_id,
        stamp: nowS,
      });
      opts.onFault?.("after_confirmed");
      return makeOutcome("SUBMITTED", ["CONFIRMED"], {
        registration_id: regId,
        receipt_id: postState.receipt.receipt_id,
        submit_calls: submitCalls,
      });
    } catch {
      const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
      return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
    } finally {
      journalDb.close();
    }
  });

  if (!fin.ok) {
    const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
    return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
  }
  return fin.value;
}

export interface RecoverTrialOptions {
  readonly trialDir: string;
  readonly expectations: ProbeExpectations;
  readonly identity: TrialIdentity;
  readonly expectedManifestSha256: string;
  readonly clockKnown: boolean;
  readonly clockS: () => number;
  readonly busyTimeoutMs?: number;
  readonly onFault?: (point: FaultPoint) => void;
  readonly ioHooks?: IoFaultHooks;
}

/**
 * Recovers an existing trial by inspecting ONLY existing stores (never creates
 * missing DBs, never calls register/submit, never alters receipts or deadlines).
 */
export function recoverTrial(opts: RecoverTrialOptions): CoordinatorOutcome {
  const dir = opts.trialDir;
  const bindingKey = computeTrialBindingKey(opts.identity);

  const lockRes = withExistingTrialLock(
    join(dir, LOCK_FILE),
    opts.busyTimeoutMs ?? 5000,
    () => {
      if (hasAnyLatch(dir)) {
        return makeOutcome("LATCHED", ["LATCHED"]);
      }

      const journalDb = openExistingJournalDb(join(dir, JOURNAL_FILE), opts.busyTimeoutMs ?? 5000, false);
      if (!journalDb) {
        const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }

      try {
        const mk = createCheckingMarker(dir, opts.ioHooks);
        if (mk === "exists") {
          return makeOutcome("LATCHED", ["LATCHED"]);
        }

        opts.onFault?.("during_checking");

        const closeMs = opts.expectations.close_ms;
        if (!isSafeInt(closeMs)) {
          const latched = freezeTrial(dir, "STOP_TIME", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }
        const closeS = Math.floor(closeMs / 1000);
        const insp = readAndValidateJournal(journalDb, bindingKey, closeS);
        if (!insp.ok) {
          const latched = freezeTrial(dir, insp.reason, opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }
        const events = insp.events;
        const n = events.length;

        const nowS = opts.clockS();
        if (
          opts.clockKnown !== true ||
          !isSafeInt(nowS) ||
          nowS < events[n - 1]!.stamp ||
          nowS >= closeS ||
          nowS * 1000 >= closeMs
        ) {
          const latched = freezeTrial(dir, "STOP_TIME", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        const rxKey = {
          repository_id: opts.identity.repository_id,
          request_id: opts.identity.request_id,
          run_id: opts.identity.run_id,
          attempt: opts.identity.attempt,
        };
        const rxState = readExistingReceiverTrialState(join(dir, RECEIVER_FILE), rxKey, opts.busyTimeoutMs ?? 2000);
        if (!rxState) {
          const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        // INTENT (1 event) without registration -> STOP_GAP; later event without registration -> STOP_INVALID.
        if (rxState.registrationCount === 0 || !rxState.registration) {
          const latched = freezeTrial(dir, n === 1 ? "STOP_GAP" : "STOP_INVALID", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }
        if (rxState.registrationCount !== 1 || rxState.receiptCount > 1) {
          const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }

        const reg = rxState.registration;
        const rcpt = rxState.receipt;
        const receiptComplete =
          rcpt !== null &&
          receiptMatchesIdentity(reg, rcpt, opts.identity, opts.expectedManifestSha256);

        const decision = evaluateProbeDecision({
          version: CONTRACT_VERSION,
          mode: "recover",
          latches: { stop: false, quarantine: false, checking: false },
          expectations: opts.expectations,
          journal: {
            present: true,
            events: events.map((ev) => ({
              seq: ev.seq,
              kind: ev.kind,
              reg_id: ev.reg_id,
              receipt_id: ev.receipt_id,
              stamp: ev.stamp,
            })),
          },
          time: {
            precision: "second",
            clock_known: opts.clockKnown,
            now_s: nowS,
            close_s: closeS,
          },
          receiver: {
            present: true,
            provenance_verified: true,
            key_pin: opts.expectations.key_pin,
            plan_sha256: opts.expectations.plan_sha256,
            packet_sha256: opts.expectations.packet_sha256,
            registration_id: reg.registration_id,
            receipt_id: rcpt ? rcpt.receipt_id : null,
            accepted_at_s: rcpt ? rcpt.accepted_at : undefined,
            receipt_complete: receiptComplete,
          },
        });

        if (decision.decision === "RECORDED" && rcpt) {
          appendJournalEvent(journalDb, {
            seq: 4,
            kind: "CONFIRMED",
            binding_key: bindingKey,
            reg_id: reg.registration_id,
            receipt_id: rcpt.receipt_id,
            stamp: nowS,
          });
          removeCheckingMarker(dir, opts.ioHooks);
          return makeOutcome("RECORDED", decision.reasons, {
            registration_id: reg.registration_id,
            receipt_id: rcpt.receipt_id,
          });
        }

        if (decision.decision === "VERIFIED" && rcpt) {
          removeCheckingMarker(dir, opts.ioHooks);
          return makeOutcome("VERIFIED", decision.reasons, {
            registration_id: reg.registration_id,
            receipt_id: rcpt.receipt_id,
          });
        }

        const reason = decision.reasons[0] ?? "STOP_INVALID";
        const latched = freezeTrial(dir, reason, opts.ioHooks);
        return makeOutcome("STOP", [latched], {
          registration_id: reg.registration_id,
          receipt_id: rcpt ? rcpt.receipt_id : null,
        });
      } catch {
        const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      } finally {
        journalDb.close();
      }
    },
  );

  if (!lockRes.ok) {
    // Missing or unreadable lock DB: freeze without creating a replacement DB.
    const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
    return makeOutcome("STOP", [latched]);
  }
  return lockRes.value;
}

export { CHECKING_FILE };
