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
  verifyExistingBridgeTaken,
  withExistingTrialLock,
  withExistingTrialLockAsync,
  type ExpectedBridgeBinding,
  type IoFaultHooks,
} from "./storage.js";
import { parseStrictDecimalJson } from "./strict-json.js";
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

const HEX64_RE = /^[0-9a-f]{64}$/;
const DECIMAL_ID_RE = /^[1-9][0-9]*$/;
const BIND_DEADLINE_MS = 90000;

function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

function isSafeInt(v: unknown): v is number {
  return typeof v === "number" && Number.isSafeInteger(v);
}

function isHex64(v: unknown): v is string {
  return typeof v === "string" && HEX64_RE.test(v);
}

function isPlainObject(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function parseExactSafeInt(v: unknown): number | null {
  if (typeof v === "number") {
    return Number.isSafeInteger(v) ? v : null;
  }
  if (typeof v === "string" && /^-?(?:0|[1-9][0-9]*)$/.test(v)) {
    const n = Number(v);
    if (Number.isSafeInteger(n) && String(n) === v) {
      return n;
    }
  }
  return null;
}

/**
 * Deterministic canonical binding key covering repository, request, run,
 * attempt, plan wire hash, packet hash, job_id, and check_run_id.
 * Uses exact strings so IDs above 2^53 never lose precision.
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

export interface VerifiedBoundaryProjection {
  readonly planBytes: Uint8Array;
  readonly manifestBytes: Uint8Array;
  readonly challenge: string;
  readonly start_s: number;
  readonly end_s: number;
  readonly binding: ExpectedBridgeBinding;
}

export type BoundaryVerificationResult =
  | { readonly ok: true; readonly verified: VerifiedBoundaryProjection }
  | { readonly ok: false; readonly reason: string };

/**
 * Execution-boundary verification: requires plan_wire_sha256 (rejects
 * synthetic_placeholder for actual receiver writes), independently hashes
 * plan/manifest/packet bytes, and decodes plan & packet JSON to verify every
 * single field matches artifact, expectations, and canonical attempt === "1".
 */
export function verifyExecutionBoundary(
  artifact: VerifiedTrialArtifact,
  expectations: ProbeExpectations,
  expectedManifestSha256: string,
): BoundaryVerificationResult {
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
  if (artifact.binding.attempt !== "1") {
    return { ok: false, reason: "STOP_ATTEMPT" };
  }
  if (
    artifact.binding.request_id !== expectations.request_id ||
    artifact.binding.plan_sha256 !== expectations.plan_sha256 ||
    artifact.binding.repository_id !== expectations.repository_id
  ) {
    return { ok: false, reason: "STOP_BINDING" };
  }

  // Strictly decode plan and packet bytes and cross-check all fields.
  let planObj: unknown;
  let packetObj: unknown;
  try {
    planObj = parseStrictDecimalJson(Buffer.from(artifact.planBytes).toString("utf8"));
    packetObj = parseStrictDecimalJson(Buffer.from(artifact.packetBytes).toString("utf8"));
  } catch {
    return { ok: false, reason: "STOP_INVALID" };
  }
  if (!isPlainObject(planObj) || !isPlainObject(packetObj)) {
    return { ok: false, reason: "STOP_INVALID" };
  }
  if (
    planObj.request_id !== expectations.request_id ||
    planObj.repository_id !== expectations.repository_id ||
    planObj.repository_owner_id !== expectations.owner_id ||
    planObj.workflow_id !== expectations.workflow_id ||
    planObj.manifest_sha256 !== expectedManifestSha256 ||
    planObj.challenge_sha256 !== sha256Hex(artifact.challenge)
  ) {
    return { ok: false, reason: "STOP_BINDING" };
  }
  // Cross-check optional controller expectations against plan fields in ALL modes.
  if (expectations.ref !== undefined && planObj.ref !== expectations.ref) {
    return { ok: false, reason: "STOP_BINDING" };
  }
  if (expectations.workflow_ref !== undefined && planObj.workflow_ref !== expectations.workflow_ref) {
    return { ok: false, reason: "STOP_BINDING" };
  }
  if (expectations.sha !== undefined && planObj.workflow_oid !== expectations.sha) {
    return { ok: false, reason: "STOP_BINDING" };
  }
  if (expectations.workflow_path !== undefined) {
    const wfRef = planObj.workflow_ref;
    const prefix = `${expectations.repository}/`;
    if (typeof wfRef !== "string" || !wfRef.startsWith(prefix)) {
      return { ok: false, reason: "STOP_BINDING" };
    }
    const atIdx = wfRef.indexOf("@", prefix.length);
    const planPath = atIdx === -1 ? "" : wfRef.slice(prefix.length, atIdx);
    if (planPath !== expectations.workflow_path) {
      return { ok: false, reason: "STOP_BINDING" };
    }
  }
  if (expectations.job_name !== undefined && planObj.job_key !== expectations.job_name) {
    return { ok: false, reason: "STOP_BINDING" };
  }

  const packetStart = parseExactSafeInt(packetObj.start);
  const packetEnd = parseExactSafeInt(packetObj.end);
  if (
    packetStart === null ||
    packetEnd === null ||
    packetStart !== artifact.start_s ||
    packetEnd !== artifact.end_s ||
    packetStart >= packetEnd
  ) {
    return { ok: false, reason: "STOP_TIME" };
  }
  if (isSafeInt(expectations.close_ms)) {
    const pinnedCloseS = Math.floor(expectations.close_ms / 1000);
    if (packetEnd !== pinnedCloseS) {
      return { ok: false, reason: "STOP_TIME" };
    }
  }
  if (
    packetObj.plan_sha256 !== expectations.plan_sha256 ||
    packetObj.run_id !== artifact.binding.run_id ||
    String(packetObj.attempt) !== artifact.binding.attempt ||
    packetObj.job_id !== artifact.binding.job_id ||
    packetObj.check_run_id !== artifact.binding.check_run_id
  ) {
    return { ok: false, reason: "STOP_BINDING" };
  }

  const binding: ExpectedBridgeBinding = Object.freeze({
    request_id: expectations.request_id,
    plan_sha256: expectations.plan_sha256,
    repository_id: expectations.repository_id,
    run_id: String(packetObj.run_id),
    attempt: "1",
    job_id: String(packetObj.job_id),
    check_run_id: String(packetObj.check_run_id),
    packet_sha256: expectations.packet_sha256,
    key_pin: expectations.key_pin,
  });

  return {
    ok: true,
    verified: Object.freeze({
      planBytes: new Uint8Array(artifact.planBytes),
      manifestBytes: new Uint8Array(artifact.manifestBytes),
      challenge: artifact.challenge,
      start_s: packetStart,
      end_s: packetEnd,
      binding,
    }),
  };
}

/**
 * Validates both uploads strictly (exact roles build/raw, matching step_id,
 * distinct canonical decimal artifact_id, 64-hex sha256) and returns the
 * SHA-256 digest of their canonical role-sorted projection. Returns null if invalid.
 */
export function computeCanonicalUploadsDigest(uploads: unknown): string | null {
  if (!Array.isArray(uploads) || uploads.length !== 2) {
    return null;
  }
  const seenRoles = new Set<string>();
  const seenArtifacts = new Set<string>();
  const canonical: { role: string; step_id: string; artifact_id: string; sha256: string }[] = [];
  for (const item of uploads) {
    if (!isPlainObject(item)) return null;
    const role = item.role;
    const stepId = item.step_id;
    const artifactId = item.artifact_id;
    const sha = item.sha256;
    if (role === "build") {
      if (stepId !== "upload_build") return null;
    } else if (role === "raw") {
      if (stepId !== "upload_raw") return null;
    } else {
      return null;
    }
    if (seenRoles.has(role)) return null;
    seenRoles.add(role);
    if (typeof artifactId !== "string" || !DECIMAL_ID_RE.test(artifactId)) return null;
    if (seenArtifacts.has(artifactId)) return null;
    seenArtifacts.add(artifactId);
    if (!isHex64(sha)) return null;
    canonical.push({ role, step_id: stepId, artifact_id: artifactId, sha256: sha });
  }
  if (seenRoles.size !== 2) return null;
  canonical.sort((a, b) => (a.role < b.role ? -1 : a.role > b.role ? 1 : 0));
  return sha256Hex(JSON.stringify(canonical));
}

function receiptMatchesIdentity(
  reg: {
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
    readonly jobs: readonly { readonly job_id: string; readonly check_run_id: string; readonly job_key: string; readonly status: string }[];
    readonly active: boolean;
    readonly start_ts: number;
    readonly end_ts: number;
  },
  rcpt: {
    readonly receipt_id: string;
    readonly accepted_at: number;
    readonly body_sha256: string;
    readonly challenge_sha256: string;
    readonly jti_sha256: string;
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
    readonly uploads: readonly unknown[];
  },
  identity: TrialIdentity,
  expectedManifestSha256: string,
  closeS: number,
  expectedBodySha256: string,
  expectedUploadsSha256: string,
): boolean {
  const job = reg.jobs.length === 1 ? reg.jobs[0] : undefined;
  if (
    typeof rcpt.receipt_id !== "string" ||
    rcpt.receipt_id.length === 0 ||
    !isSafeInt(rcpt.accepted_at) ||
    !isSafeInt(reg.start_ts) ||
    !isSafeInt(reg.end_ts) ||
    reg.active !== true ||
    reg.end_ts > closeS ||
    !(reg.start_ts <= rcpt.accepted_at && rcpt.accepted_at < reg.end_ts)
  ) {
    return false;
  }
  if (
    !isHex64(expectedBodySha256) ||
    !isHex64(expectedUploadsSha256) ||
    !isHex64(rcpt.body_sha256) ||
    !isHex64(rcpt.challenge_sha256) ||
    !isHex64(rcpt.jti_sha256) ||
    !isHex64(rcpt.plan_sha256) ||
    !isHex64(rcpt.manifest_sha256) ||
    !isHex64(reg.plan_sha256) ||
    !isHex64(reg.manifest_sha256) ||
    !isHex64(reg.challenge_sha256)
  ) {
    return false;
  }
  if (rcpt.body_sha256 !== expectedBodySha256) {
    return false;
  }
  if (
    reg.plan_sha256 !== identity.plan_sha256 ||
    rcpt.plan_sha256 !== identity.plan_sha256 ||
    reg.manifest_sha256 !== expectedManifestSha256 ||
    rcpt.manifest_sha256 !== expectedManifestSha256 ||
    rcpt.challenge_sha256 !== reg.challenge_sha256 ||
    reg.repository_id !== identity.repository_id ||
    rcpt.repository_id !== identity.repository_id ||
    reg.request_id !== identity.request_id ||
    rcpt.request_id !== identity.request_id ||
    reg.run_id !== identity.run_id ||
    rcpt.run_id !== identity.run_id ||
    reg.attempt !== identity.attempt ||
    rcpt.attempt !== identity.attempt ||
    rcpt.repository_owner_id !== reg.repository_owner_id ||
    rcpt.workflow_id !== reg.workflow_id ||
    rcpt.workflow_ref !== reg.workflow_ref ||
    rcpt.workflow_oid !== reg.workflow_oid ||
    rcpt.ref !== reg.ref ||
    rcpt.job_key !== reg.job_key ||
    rcpt.publisher !== reg.publisher ||
    rcpt.profile !== reg.profile ||
    rcpt.phase !== reg.phase ||
    rcpt.subject_mode !== reg.subject_mode ||
    rcpt.fixture_id !== reg.fixture_id ||
    rcpt.job_id !== identity.job_id ||
    rcpt.check_run_id !== identity.check_run_id ||
    !job ||
    job.job_id !== identity.job_id ||
    job.check_run_id !== identity.check_run_id ||
    job.job_key !== reg.job_key ||
    job.status !== "in_progress"
  ) {
    return false;
  }
  const actualUploadsDigest = computeCanonicalUploadsDigest(rcpt.uploads);
  return actualUploadsDigest !== null && actualUploadsDigest === expectedUploadsSha256;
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
 * verifies latches/journal/receiver/execution-boundary/bridge/deadline/decision,
 * writes INTENT, calls receiver.register AT MOST ONCE using the immutable
 * verified projection, verifies durable registration, and writes REGISTERED.
 * Never calls submit().
 */
export function startTrial(opts: StartTrialOptions): CoordinatorOutcome {
  const dir = opts.trialDir;
  const identity: TrialIdentity = {
    repository_id: opts.expectations.repository_id,
    request_id: opts.expectations.request_id,
    run_id: opts.artifact.binding.run_id,
    attempt: opts.artifact.binding.attempt,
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

        // Execution boundary: require plan_wire_sha256, exact bytes, AND decoded field match.
        const boundary = verifyExecutionBoundary(
          opts.artifact,
          opts.expectations,
          opts.expectedManifestSha256,
        );
        if (!boundary.ok) {
          const latched = freezeTrial(dir, boundary.reason, opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }
        const verified = boundary.verified;

        // If a reader snapshot is supplied, verify it AND enforce the 90000 ms
        // bind deadline at issuance time BEFORE mutating the bridge row.
        if (opts.reader !== undefined) {
          if (isPlainObject(opts.reader) && isSafeInt(opts.reader.bind_start_ms)) {
            if (nowMs < opts.reader.bind_start_ms || nowMs - opts.reader.bind_start_ms >= BIND_DEADLINE_MS) {
              const latched = freezeTrial(dir, "STOP_DEADLINE", opts.ioHooks);
              return makeOutcome("STOP", [latched]);
            }
          }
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

        // Single-row conditional bridge transition BOUND -> TAKEN with exact binding match.
        const bridgeRes = takeBridgeRow(
          join(dir, BRIDGE_FILE),
          nowMs,
          opts.busyTimeoutMs ?? 5000,
          verified.binding,
        );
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

        // Cross-check decision.binding against verified projection (immutable).
        const dbind = decision.binding;
        if (
          dbind.request_id !== verified.binding.request_id ||
          dbind.plan_sha256 !== verified.binding.plan_sha256 ||
          dbind.repository_id !== verified.binding.repository_id ||
          dbind.run_id !== verified.binding.run_id ||
          dbind.attempt !== verified.binding.attempt ||
          dbind.job_id !== verified.binding.job_id ||
          dbind.check_run_id !== verified.binding.check_run_id
        ) {
          const latched = freezeTrial(dir, "STOP_BINDING", opts.ioHooks);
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

        // Call receiver.register AT MOST ONCE using ONLY the immutable verified projection.
        const rx = opts.openReceiver(rxPath);
        let regResult;
        try {
          registerCalls = 1;
          const regInput: RegistrationInput = {
            plan: verified.planBytes,
            challenge: verified.challenge,
            run_id: dbind.run_id,
            attempt: dbind.attempt,
            jobs: [
              {
                job_id: dbind.job_id,
                check_run_id: dbind.check_run_id,
                job_key: opts.expectations.job_name ?? "measure",
                status: "in_progress",
              },
            ],
            active: true,
            start: verified.start_s,
            end: verified.end_s,
            manifestBytes: verified.manifestBytes,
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
          postState.registration.repository_id !== dbind.repository_id ||
          postState.registration.request_id !== dbind.request_id ||
          postState.registration.run_id !== dbind.run_id ||
          postState.registration.attempt !== dbind.attempt ||
          postState.registration.plan_sha256 !== dbind.plan_sha256 ||
          postState.registration.manifest_sha256 !== opts.expectedManifestSha256 ||
          postState.registration.start_ts !== verified.start_s ||
          postState.registration.end_ts !== verified.end_s ||
          !postJob ||
          postJob.job_id !== dbind.job_id ||
          postJob.check_run_id !== dbind.check_run_id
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
          binding: dbind,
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
    if (lockRes.reason === "LOCK_BUSY") {
      return makeOutcome("BUSY", ["LOCK_BUSY"]);
    }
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
 * AFTER startTrial() has durably recorded REGISTERED. Holds the trial lock
 * continuously across SUBMIT_INTENT, receiver.submit(), receipt verification,
 * and CONFIRMED so a concurrent recover cannot interleave and write STOP.
 */
export async function harnessSubmitTrial(opts: HarnessSubmitOptions): Promise<CoordinatorOutcome> {
  const dir = opts.trialDir;
  const bindingKey = computeTrialBindingKey(opts.identity);
  const closeS = Math.floor(opts.closeMs / 1000);
  const bodyCopy = new Uint8Array(opts.submitInput.body);
  const expectedBodySha256 = sha256Hex(bodyCopy);
  let parsedStmtUploads: unknown = null;
  try {
    const parsedStmt = parseStrictDecimalJson(Buffer.from(bodyCopy).toString("utf8"));
    if (isPlainObject(parsedStmt)) {
      parsedStmtUploads = parsedStmt.uploads;
    }
  } catch {
    parsedStmtUploads = null;
  }
  const expectedUploadsSha256 = computeCanonicalUploadsDigest(parsedStmtUploads);
  if (expectedUploadsSha256 === null) {
    return makeOutcome("STOP", ["STOP_INVALID"]);
  }

  const lockRes = await withExistingTrialLockAsync(
    join(dir, LOCK_FILE),
    opts.busyTimeoutMs ?? 5000,
    async () => {
      if (hasAnyLatch(dir)) {
        return makeOutcome("LATCHED", ["LATCHED"]);
      }

      const journalDb = openExistingJournalDb(join(dir, JOURNAL_FILE), opts.busyTimeoutMs ?? 5000, false);
      if (!journalDb) {
        const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
        return makeOutcome("STOP", [latched]);
      }

      let submitCalls = 0;
      let regId = "";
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
        const rxPath = join(dir, RECEIVER_FILE);
        const rxKey = {
          repository_id: opts.identity.repository_id,
          request_id: opts.identity.request_id,
          run_id: opts.identity.run_id,
          attempt: opts.identity.attempt,
        };
        const rxState = readExistingReceiverTrialState(rxPath, rxKey, opts.busyTimeoutMs ?? 2000);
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
        const submitIntentS = nowS;
        appendJournalEvent(journalDb, {
          seq: 3,
          kind: "SUBMIT_INTENT",
          binding_key: bindingKey,
          reg_id: regId,
          receipt_id: "",
          stamp: submitIntentS,
          body_sha256: expectedBodySha256,
          uploads_sha256: expectedUploadsSha256,
        });

        opts.onFault?.("after_submit_intent");

        // Re-check latch immediately before invoking submit() in case of external fault.
        if (hasAnyLatch(dir)) {
          return makeOutcome("LATCHED", ["LATCHED"], { registration_id: regId, submit_calls: 0 });
        }

        const rx = opts.openReceiver(rxPath);
        let submitResult;
        try {
          submitCalls = 1;
          submitResult = await rx.submit({ body: bodyCopy, jwt: opts.submitInput.jwt });
        } finally {
          rx.close();
        }

        if (submitResult.outcome !== "accepted") {
          const latched = freezeTrial(dir, "STOP_UNCERTAIN", opts.ioHooks);
          return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
        }

        const postNowS = opts.clockS();
        const postState = readExistingReceiverTrialState(rxPath, rxKey, opts.busyTimeoutMs ?? 2000);
        if (
          !postState ||
          postState.registrationCount !== 1 ||
          postState.receiptCount !== 1 ||
          !postState.registration ||
          !postState.receipt ||
          postState.registration.registration_id !== regId ||
          !receiptMatchesIdentity(
            postState.registration,
            postState.receipt,
            opts.identity,
            opts.expectedManifestSha256,
            closeS,
            expectedBodySha256,
            expectedUploadsSha256,
          )
        ) {
          const latched = freezeTrial(dir, "STOP_INCOMPLETE_RECEIPT", opts.ioHooks);
          return makeOutcome("STOP", [latched], { registration_id: regId, submit_calls: submitCalls });
        }
        if (
          !isSafeInt(postNowS) ||
          postState.receipt.accepted_at < submitIntentS ||
          postState.receipt.accepted_at > postNowS ||
          postNowS * 1000 >= opts.closeMs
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
          stamp: postNowS,
          body_sha256: expectedBodySha256,
          uploads_sha256: expectedUploadsSha256,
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
    },
  );

  if (!lockRes.ok) {
    if (lockRes.reason === "LOCK_BUSY") {
      return makeOutcome("BUSY", ["LOCK_BUSY"]);
    }
    const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
    return makeOutcome("STOP", [latched]);
  }
  return lockRes.value;
}

export interface RecoverTrialOptions {
  readonly trialDir: string;
  readonly expectations: ProbeExpectations;
  readonly identity: TrialIdentity;
  readonly expectedManifestSha256: string;
  readonly expectedBodySha256?: string;
  readonly clockKnown: boolean;
  readonly clockS: () => number;
  readonly busyTimeoutMs?: number;
  readonly onFault?: (point: FaultPoint) => void;
  readonly ioHooks?: IoFaultHooks;
}

/**
 * Recovers an existing trial by inspecting ONLY existing stores (never creates
 * missing DBs, never calls register/submit, never alters receipts or deadlines).
 * Verifies bridge TAKEN state, registration, and complete receipt before either
 * RECORDED or VERIFIED.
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

        // Verify existing bridge DB strictly read-only (never auto-create).
        const expectedBridge: ExpectedBridgeBinding = {
          request_id: opts.identity.request_id,
          plan_sha256: opts.identity.plan_sha256,
          repository_id: opts.identity.repository_id,
          run_id: opts.identity.run_id,
          attempt: opts.identity.attempt,
          job_id: opts.identity.job_id,
          check_run_id: opts.identity.check_run_id,
          packet_sha256: opts.identity.packet_sha256,
          key_pin: opts.expectations.key_pin,
        };
        const bridgeCheck = verifyExistingBridgeTaken(
          join(dir, BRIDGE_FILE),
          expectedBridge,
          opts.busyTimeoutMs ?? 2000,
        );
        if (!bridgeCheck.ok) {
          const latched = freezeTrial(dir, bridgeCheck.reason, opts.ioHooks);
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
        const intentEvent = n >= 3 ? events[2] : undefined;
        const intentBodySha = intentEvent?.body_sha256 ?? "";
        const intentUploadsSha = intentEvent?.uploads_sha256 ?? "";
        if (
          intentEvent !== undefined &&
          opts.expectedBodySha256 !== undefined &&
          opts.expectedBodySha256 !== intentBodySha
        ) {
          const latched = freezeTrial(dir, "STOP_BINDING", opts.ioHooks);
          return makeOutcome("STOP", [latched]);
        }
        const receiptComplete =
          rcpt !== null &&
          intentEvent !== undefined &&
          receiptMatchesIdentity(
            reg,
            rcpt,
            opts.identity,
            opts.expectedManifestSha256,
            closeS,
            intentBodySha,
            intentUploadsSha,
          );

        // Pass the ACTUAL OBSERVED plan_sha256 from storage (never substitute expected values).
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
            plan_sha256: reg.plan_sha256,
            packet_sha256: opts.identity.packet_sha256,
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
            body_sha256: intentBodySha,
            uploads_sha256: intentUploadsSha,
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
    if (lockRes.reason === "LOCK_BUSY") {
      return makeOutcome("BUSY", ["LOCK_BUSY"]);
    }
    const latched = freezeTrial(dir, "STOP_INVALID", opts.ioHooks);
    return makeOutcome("STOP", [latched]);
  }
  return lockRes.value;
}

export { CHECKING_FILE };
