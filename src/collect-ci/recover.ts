import { lstatSync, mkdirSync, readdirSync } from "node:fs";
import { basename, dirname, join, relative, resolve } from "node:path";
import { extractZipBuffer, ZipExtractError } from "../prepare-ci/zip.js";
import {
  aggregateStatus,
  checkArtifactsRecords,
  checkJobsRecords,
  checkRestArtifactsBinding,
  checkRunIdentity,
  runsEqual,
  sha256Hex,
} from "../replay-ci/checks.js";
import { checkSafeDirectory, listSafeDirectory } from "../replay-ci/fs.js";
import {
  EXIT_CODE_BY_STATUS,
  type ArtifactRole,
  type ExpectedArtifact,
  type ReplayArtifact,
  type ReplayCheck,
  type ReplayRun,
  type ReplayStatus,
} from "../replay-ci/types.js";
import { createGitHubRestRecoveryTransport, GitHubRestTransportError, readGitHubTokenFromEnv } from "./github-rest.js";
import { checkPollIdentity } from "./poll-identity.js";
import { replayCollectionPackage } from "./replay.js";
import {
  areAllowedStorageHostsValid,
  decodeArtifactsProjection,
  decodeCompleteBytes,
  decodeIntentBytes,
  decodeJobsProjection,
  decodePlanV2Bytes,
  decodeReplayRunProjection,
  encodeExactJsonBytes,
  getHeaderInsensitive,
  isLowerUuidV4,
  isSha256Hex,
  makeGitHubApiHeaders,
  normalizeArtifactsPageResponse,
  normalizeJobsPageResponse,
  normalizeRunResponse,
  parseNextLinkUrl,
  parsePlannerUtcTimestamp,
  parseRootJsonObject,
  stringifyExactJson,
  validateRedirectUrl,
} from "./sanitize.js";
import {
  checkNoSymlinkPath,
  checkNotGitTracked,
  checkRecoveryOutputs,
  ensureRunsGitIgnored,
  readBoundedFileNoFollow,
  writeFileExclusiveAtomic,
} from "./storage.js";
import { B13_74_EXPECTED, RECOVERY_RUN_TARGET } from "./target.js";
import {
  COLLECTION_SCHEMA,
  COLLECTION_REPORT_SCHEMA,
  DEFAULT_DEADLINE_MS,
  DEFAULT_HTTP_TIMEOUT_MS,
  GITHUB_API_HOST,
  MAX_ENTRY_BYTES,
  MAX_JSON_BYTES,
  MAX_ZIP_BYTES,
  PILOT_SUPPLEMENT_SCHEMA,
  REDACTED_STORAGE_PATH,
  RECOVERY_REPORT_SCHEMA,
  RECOVERY_REQUIRED_DATA_FILES,
  RECOVERY_SUPPLEMENT_FILES,
  RECOVERY_SUPPLEMENT_SCHEMA,
  type CiClock,
  type CompleteFileEntry,
  type PilotCallRecord,
  type PilotManifestFileEntry,
  type PilotObservation,
  type PilotSupplementComplete,
  type PlanV2,
  type RecoveryCallRecord,
  type RecoveryObservation,
  type RecoveryReplayReport,
  type RecoverySupplementComplete,
  type RecoverySupplementSchema,
  type RestArtifact,
  type TargetBinding,
} from "./types.js";

const POSITIVE_DECIMAL_RE = /^[1-9][0-9]*$/;
const EXPECTED_RECOVER_PHASES = [
  "recover_run",
  "recover_jobs",
  "recover_artifacts",
  "download_build_init",
  "download_build_blob",
  "download_raw_init",
  "download_raw_blob",
  "recover_final_run",
] as const;

const EXPECTED_PILOT_CALLS: ReadonlyArray<{ readonly phase: string; readonly status: number }> = [
  { phase: "run", status: 200 },
  { phase: "jobs", status: 200 },
  { phase: "artifacts", status: 200 },
  { phase: "build_redirect", status: 302 },
  { phase: "build_blob", status: 200 },
  { phase: "raw_redirect", status: 302 },
  { phase: "raw_blob", status: 200 },
  { phase: "final_run", status: 200 },
];

const REQUIRED_SOURCE_CONSISTENT_CHECKS = [
  "plan_file",
  "subject_file",
  "run_state_file",
  "intent_file",
  "complete_manifest",
  "evidence_projections",
  "dispatch_response",
] as const;

const REQUIRED_SOURCE_INCOMPLETE_CHECKS = [
  "capture_jobs",
  "capture_artifacts",
  "archive_digests",
  "final_run",
] as const;

export type ZipExtractor = typeof extractZipBuffer;

export interface ParsedCollectCiRecoverArgs {
  readonly requestId: string;
  readonly sourceCompleteSha256: string;
}

export interface RunCollectCiRecoverOptions {
  readonly worktreeRoot: string;
  readonly requestId: string;
  readonly sourceCompleteSha256: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly target?: TargetBinding;
  readonly expected?: readonly [ExpectedArtifact, ExpectedArtifact];
  readonly fetchImpl?: typeof fetch;
  readonly clock?: CiClock;
  readonly timeoutMs?: number;
  readonly deadlineMs?: number;
  readonly maxJsonBytes?: number;
  readonly maxZipBytes?: number;
  readonly extractZipImpl?: ZipExtractor;
}

export interface RecoverCliOutput {
  readonly ok: boolean;
  readonly status: ReplayStatus | "stop";
  readonly reason: string;
  readonly request_id: string | null;
  readonly run_id: string | null;
  readonly plan_sha256: string | null;
  readonly source_complete_sha256: string | null;
  readonly supplement_sha256: string | null;
  readonly supplement_schema: RecoverySupplementSchema | null;
  readonly verified_zips: number;
  readonly original_result: "incomplete";
  readonly history_gap: true;
  readonly job_upload_binding: "unverified";
  readonly independent_witness: false;
  readonly trusted_time: false;
  readonly decision: null;
  readonly get_count: number;
  readonly post_count: number;
  readonly supplement_path: string | null;
  readonly exit_code: number;
}

interface ValidatedRecoverySource {
  readonly sourceDir: string;
  readonly sourceCompleteSha256: string;
  readonly plan: PlanV2;
  readonly planSha256: string;
  readonly runId: bigint;
  readonly requestId: string;
}

function systemClock(): CiClock {
  return {
    nowMs: () => Date.now(),
    monotonicMs: () => Number(process.hrtime.bigint() / 1_000_000n),
    sleep: (ms: number) => new Promise((r) => setTimeout(r, ms)),
  };
}

/**
 * Strictly parse `sqf collect-ci recover REQUEST_ID --source-sha256 SOURCE_COMPLETE_SHA256`.
 */
export function parseCollectCiRecoverArgs(args: readonly string[]): ParsedCollectCiRecoverArgs | null {
  if (args.length !== 5) return null;
  if (args[0] !== "collect-ci" || args[1] !== "recover" || args[3] !== "--source-sha256") {
    return null;
  }
  const requestId = args[2];
  const sourceCompleteSha256 = args[4];
  if (requestId === undefined || sourceCompleteSha256 === undefined) return null;
  if (!isLowerUuidV4(requestId) || !isSha256Hex(sourceCompleteSha256)) return null;
  return { requestId, sourceCompleteSha256 };
}

export function formatRecoverCliResultJson(result: RecoverCliOutput): string {
  const { exit_code: _exitCode, ...printable } = result;
  return `${stringifyExactJson(printable)}\n`;
}

export function formatRecoveryReplayReportJson(report: RecoveryReplayReport): string {
  return `${stringifyExactJson(report)}\n`;
}

function isTargetMatch(plan: PlanV2, target: TargetBinding, expected: readonly [ExpectedArtifact, ExpectedArtifact]): boolean {
  if (
    plan.origin !== "github_rest" ||
    plan.mode !== "live" ||
    plan.repository !== target.repository ||
    plan.repository_id !== target.repository_id ||
    plan.workflow_id !== target.workflow_id ||
    plan.path !== target.path ||
    plan.ref !== target.ref ||
    plan.head_sha !== target.head_sha ||
    plan.workflow_sha256 !== target.workflow_sha256 ||
    plan.api_version !== target.api_version
  ) {
    return false;
  }
  const planByRole = new Map<ArtifactRole, ExpectedArtifact>();
  for (const e of plan.expected) planByRole.set(e.role, e);
  for (const exp of expected) {
    const actual = planByRole.get(exp.role);
    if (
      actual === undefined ||
      actual.path !== exp.path ||
      actual.size !== exp.size ||
      actual.sha256 !== exp.sha256
    ) {
      return false;
    }
  }
  return true;
}

function toReplayArtifact(a: RestArtifact): ReplayArtifact {
  return {
    id: a.id,
    run_id: a.run_id,
    name: a.name,
    expired: a.expired,
    digest: a.digest,
  };
}

/**
 * Phase A of archive verification: check raw archive size and SHA-256 against
 * REST metadata strictly BEFORE any ZIP extraction.
 */
function checkZipMetadata(
  zipBytes: Uint8Array,
  expectedArtifact: RestArtifact,
): { readonly ok: true; readonly sha256: string } | { readonly ok: false; readonly reason: string } {
  if (BigInt(zipBytes.byteLength) !== expectedArtifact.size_in_bytes) {
    return { ok: false, reason: "zip_size_mismatch" };
  }
  if (expectedArtifact.digest === null) {
    return { ok: false, reason: "artifact_digest_missing" };
  }
  const zipSha = sha256Hex(zipBytes);
  if (`sha256:${zipSha}` !== expectedArtifact.digest) {
    return { ok: false, reason: "zip_digest_mismatch" };
  }
  return { ok: true, sha256: zipSha };
}

/**
 * Phase B of archive verification: extract a single entry from a ZIP whose size
 * and digest were already verified, and check path, size, and SHA-256 against the plan.
 */
function extractAndCheckZipEntry(
  zipBytes: Uint8Array,
  planExpected: ExpectedArtifact,
  extractZipImpl: ZipExtractor = extractZipBuffer,
): { readonly ok: true } | { readonly ok: false; readonly reason: string } {
  let extracted;
  try {
    extracted = extractZipImpl(zipBytes, {
      maxEntries: 1,
      maxEntryBytes: MAX_ENTRY_BYTES,
      maxTotalBytes: MAX_ENTRY_BYTES,
    });
  } catch (err) {
    return { ok: false, reason: err instanceof ZipExtractError ? err.code : "zip_extract_failed" };
  }
  if (extracted.entries.length !== 1) {
    return { ok: false, reason: "archive_entry_count_invalid" };
  }
  const entry = extracted.entries[0]!;
  if (
    entry.path !== planExpected.path ||
    BigInt(entry.bytes.byteLength) !== planExpected.size ||
    sha256Hex(entry.bytes) !== planExpected.sha256
  ) {
    return { ok: false, reason: "archive_entry_mismatch" };
  }
  return { ok: true };
}

function pathExistsNoFollow(p: string): boolean {
  try {
    lstatSync(p);
    return true;
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") return false;
    throw err;
  }
}

/**
 * Validate the source collection package strictly before network access or replay.
 * Allows ONLY the known queued/run_not_completed state with confirmed run_id on the
 * pinned target. Historical display_title_mismatch is permitted solely when checkPollIdentity
 * marks it pending for the pinned probe static workflow name.
 */
export function validateRecoverySource(
  sourceDir: string,
  expectedRequestId: string,
  expectedSourceCompleteSha256: string,
  target: TargetBinding = RECOVERY_RUN_TARGET,
  expected: readonly [ExpectedArtifact, ExpectedArtifact] = B13_74_EXPECTED,
): { readonly ok: true; readonly source: ValidatedRecoverySource } | { readonly ok: false; readonly reason: string } {
  if (!isLowerUuidV4(expectedRequestId)) {
    return { ok: false, reason: "invalid_request_id" };
  }
  if (!isSha256Hex(expectedSourceCompleteSha256)) {
    return { ok: false, reason: "invalid_source_sha256" };
  }

  const symCheck = checkNoSymlinkPath(sourceDir);
  if (!symCheck.ok) return { ok: false, reason: symCheck.reason };

  const rootCheck = checkSafeDirectory(sourceDir, "source_root");
  if (!rootCheck.ok) return { ok: false, reason: rootCheck.reason };

  // Verify external SHA-256 of source complete.json.
  const completeRead = readBoundedFileNoFollow(join(sourceDir, "complete.json"), MAX_JSON_BYTES, "source_complete");
  if (!completeRead.ok) return { ok: false, reason: completeRead.reason };
  const actualCompleteSha = sha256Hex(completeRead.bytes);
  if (actualCompleteSha !== expectedSourceCompleteSha256) {
    return { ok: false, reason: "source_complete_sha256_mismatch" };
  }

  let complete;
  try {
    complete = decodeCompleteBytes(completeRead.bytes);
  } catch {
    return { ok: false, reason: "source_complete_invalid" };
  }
  if (
    complete.origin !== "github_rest" ||
    complete.mode !== "live" ||
    complete.request_id !== expectedRequestId ||
    (complete.result !== "incomplete" && complete.result !== "mismatch")
  ) {
    return { ok: false, reason: "source_complete_state_not_recoverable" };
  }

  // Validate plan.json against pinned target & expected artifacts.
  const planRead = readBoundedFileNoFollow(join(sourceDir, "plan.json"), MAX_JSON_BYTES, "source_plan");
  if (!planRead.ok) return { ok: false, reason: planRead.reason };
  const planSha256 = sha256Hex(planRead.bytes);
  let plan: PlanV2;
  try {
    plan = decodePlanV2Bytes(planRead.bytes);
  } catch {
    return { ok: false, reason: "source_plan_invalid" };
  }
  if (plan.request_id !== expectedRequestId) {
    return { ok: false, reason: "source_request_id_mismatch" };
  }
  if (!isTargetMatch(plan, target, expected)) {
    return { ok: false, reason: "source_target_mismatch" };
  }

  // Validate intent.json.
  const intentRead = readBoundedFileNoFollow(join(sourceDir, "intent.json"), MAX_JSON_BYTES, "source_intent");
  if (!intentRead.ok) return { ok: false, reason: intentRead.reason };
  try {
    const intent = decodeIntentBytes(intentRead.bytes);
    if (
      intent.request_id !== plan.request_id ||
      intent.plan_sha256 !== planSha256 ||
      intent.workflow_id !== plan.workflow_id ||
      intent.repository_id !== plan.repository_id ||
      intent.ref !== plan.ref ||
      intent.head_sha !== plan.head_sha ||
      intent.origin !== plan.origin ||
      intent.mode !== plan.mode
    ) {
      return { ok: false, reason: "source_intent_mismatch" };
    }
  } catch {
    return { ok: false, reason: "source_intent_invalid" };
  }

  // Validate attempt 1 dispatch.json.
  const attemptDir = join(sourceDir, "attempts", "1");
  const dispatchRead = readBoundedFileNoFollow(join(attemptDir, "dispatch.json"), MAX_JSON_BYTES, "source_dispatch");
  if (!dispatchRead.ok) return { ok: false, reason: dispatchRead.reason };
  let runId: bigint;
  try {
    const dObj = parseRootJsonObject(dispatchRead.bytes, "dispatch");
    const statusRaw = dObj.get("status");
    const timedOut = dObj.get("timed_out") === true;
    const runIdRaw = dObj.get("workflow_run_id");
    const reqIdRaw = dObj.get("request_id");
    const pShaRaw = dObj.get("plan_sha256");
    if (reqIdRaw !== plan.request_id || pShaRaw !== planSha256) {
      return { ok: false, reason: "source_dispatch_binding_mismatch" };
    }
    if (timedOut || statusRaw !== 200n || typeof runIdRaw !== "bigint" || runIdRaw <= 0n) {
      return { ok: false, reason: "source_dispatch_no_run_id" };
    }
    runId = runIdRaw;
  } catch {
    return { ok: false, reason: "source_dispatch_invalid" };
  }

  // Replay the source package using the existing offline verifier.
  const sourceReport = replayCollectionPackage(sourceDir);
  if (
    !sourceReport.record_complete ||
    sourceReport.data_complete ||
    sourceReport.result !== "incomplete" ||
    sourceReport.request_id !== expectedRequestId ||
    sourceReport.run_id !== runId.toString(10) ||
    sourceReport.plan_sha256 !== planSha256
  ) {
    return { ok: false, reason: "source_replay_not_recoverable" };
  }

  const byId = new Map<string, ReplayCheck>();
  for (const c of sourceReport.checks) byId.set(c.id, c);

  for (const reqConsistent of REQUIRED_SOURCE_CONSISTENT_CHECKS) {
    const c = byId.get(reqConsistent);
    if (c === undefined || c.status !== "consistent") {
      return { ok: false, reason: `source_check_not_consistent:${reqConsistent}` };
    }
  }
  const pollCheck = byId.get("poll_run");
  if (pollCheck === undefined || pollCheck.status !== "incomplete" || pollCheck.reason !== "run_not_completed") {
    return { ok: false, reason: "source_poll_not_queued_incomplete" };
  }
  for (const reqInc of REQUIRED_SOURCE_INCOMPLETE_CHECKS) {
    const c = byId.get(reqInc);
    if (c === undefined || c.status !== "incomplete") {
      return { ok: false, reason: `source_check_unexpected:${reqInc}` };
    }
  }

  // Explicitly verify every poll file in attempts/1/ is queued with attempt 1 and allowed identity.
  const attemptList = listSafeDirectory(attemptDir, "source_attempt_dir");
  if (!attemptList.ok) return { ok: false, reason: attemptList.reason };
  const pollFiles = attemptList.entries
    .filter((e) => e.isFile && /^poll-\d+\.json$/.test(e.name))
    .map((e) => e.name)
    .sort((a, b) => Number(a.match(/\d+/)![0]) - Number(b.match(/\d+/)![0]));
  if (pollFiles.length === 0) {
    return { ok: false, reason: "source_poll_missing" };
  }
  // Pre-PR22 collectors stopped at the first static queued title. Only accept
  // that historical mismatch after the modern source replay passed above.
  const legacy = complete.result === "mismatch";
  if (legacy) {
    const report = readBoundedFileNoFollow(join(sourceDir, "report.json"), MAX_JSON_BYTES, "source_report");
    const bound = complete.files.find(f => f.path === "report.json");
    const reject = { ok: false, reason: "source_complete_state_not_recoverable" } as const;
    if (!report.ok || !bound || sha256Hex(report.bytes) !== bound.sha256 ||
        pollFiles.length !== 1 || pollFiles[0] !== "poll-1.json") return reject;
    try {
      const r = parseRootJsonObject(report.bytes, "source_report");
      if (r.get("schema") !== COLLECTION_SCHEMA || r.get("report_schema") !== COLLECTION_REPORT_SCHEMA ||
          r.get("origin") !== "github_rest" || r.get("mode") !== "live" || r.get("method") !== "live_collection" ||
          r.get("result") !== "mismatch" || r.get("request_id") !== expectedRequestId ||
          r.get("run_id") !== runId.toString(10) || r.get("plan_sha256") !== planSha256 ||
          r.get("record_complete") !== true || r.get("data_complete") !== false) return reject;
      const history = r.get("checks");
      const expectedHistory = [
        ["plan_file", "plan.json"], ["intent_file", "intent.json"],
        ["dispatch_response", "attempts/1/dispatch.json"], ["poll_run", "attempts/1/poll-1.json"],
      ] as const;
      if (!Array.isArray(history) || history.length !== expectedHistory.length) return reject;
      for (const [i, [id, path]] of expectedHistory.entries()) {
        const item = history[i];
        const poll = id === "poll_run";
        if (!(item instanceof Map) || item.get("id") !== id ||
            item.get("status") !== (poll ? "mismatch" : "consistent") ||
            item.get("reason") !== (poll ? "display_title_mismatch" : "ok")) return reject;
        const refs = item.get("sources");
        const entry = complete.files.find(f => f.path === path);
        if (!entry || !Array.isArray(refs) || refs.length !== 1 || !(refs[0] instanceof Map) ||
            refs[0].get("file") !== path || refs[0].get("sha256") !== entry.sha256) return reject;
      }
    } catch {
      return reject;
    }
  }
  let titleSeen = false;
  for (const pf of pollFiles) {
    const pRead = readBoundedFileNoFollow(join(attemptDir, pf), MAX_JSON_BYTES, pf);
    if (!pRead.ok) return { ok: false, reason: pRead.reason };
    let pollRun: ReplayRun;
    try {
      pollRun = decodeReplayRunProjection(pRead.bytes);
    } catch {
      return { ok: false, reason: "source_poll_invalid" };
    }
    if (pollRun.status !== "queued" || pollRun.conclusion !== null || pollRun.run_attempt !== 1n) {
      return { ok: false, reason: "source_poll_not_queued_attempt_1" };
    }
    const idCheck = checkPollIdentity(pollRun, plan, runId, planSha256, titleSeen);
    if (legacy && idCheck.status !== "pending") return { ok: false, reason: "source_complete_state_not_recoverable" };
    if (idCheck.status === "pending") {
      continue;
    }
    titleSeen = true;
    if (idCheck.status !== "consistent") {
      return { ok: false, reason: `source_poll_identity:${idCheck.reason}` };
    }
  }

  return {
    ok: true,
    source: {
      sourceDir,
      sourceCompleteSha256: actualCompleteSha,
      plan,
      planSha256,
      runId,
      requestId: expectedRequestId,
    },
  };
}

function isAllowedSupplementSchema(s: unknown): s is RecoverySupplementSchema {
  return s === RECOVERY_SUPPLEMENT_SCHEMA || s === PILOT_SUPPLEMENT_SCHEMA;
}

function assertExactMapKeys(obj: ReadonlyMap<string, unknown>, expectedKeys: readonly string[]): void {
  for (const k of obj.keys()) {
    if (!expectedKeys.includes(k)) throw new Error(`unknown key ${k}`);
  }
  for (const k of expectedKeys) {
    if (!obj.has(k)) throw new Error(`missing key ${k}`);
  }
}

function decodeRecoveryCompleteBytes(bytes: Uint8Array): RecoverySupplementComplete {
  const obj = parseRootJsonObject(bytes, "recovery_complete");
  assertExactMapKeys(obj, [
    "schema",
    "request_id",
    "run_id",
    "source_complete_sha256",
    "plan_sha256",
    "result",
    "original_result",
    "history_gap",
    "job_upload_binding",
    "independent_witness",
    "trusted_time",
    "decision",
    "files",
  ]);
  const schema = obj.get("schema");
  if (schema !== RECOVERY_SUPPLEMENT_SCHEMA) throw new Error("invalid schema");
  const request_id = obj.get("request_id");
  if (typeof request_id !== "string" || !isLowerUuidV4(request_id)) throw new Error("invalid request_id");
  const run_id = obj.get("run_id");
  if (typeof run_id !== "string" || !POSITIVE_DECIMAL_RE.test(run_id)) throw new Error("invalid run_id");
  const source_complete_sha256 = obj.get("source_complete_sha256");
  if (typeof source_complete_sha256 !== "string" || !isSha256Hex(source_complete_sha256)) {
    throw new Error("invalid source_complete_sha256");
  }
  const plan_sha256 = obj.get("plan_sha256");
  if (typeof plan_sha256 !== "string" || !isSha256Hex(plan_sha256)) throw new Error("invalid plan_sha256");
  const result = obj.get("result");
  if (result !== "consistent" && result !== "mismatch" && result !== "incomplete" && result !== "invalid") {
    throw new Error("invalid result");
  }
  if (
    obj.get("original_result") !== "incomplete" ||
    obj.get("history_gap") !== true ||
    obj.get("job_upload_binding") !== "unverified" ||
    obj.get("independent_witness") !== false ||
    obj.get("trusted_time") !== false ||
    obj.get("decision") !== null
  ) {
    throw new Error("invalid epistemic limit fields");
  }
  const filesRaw = obj.get("files");
  if (!Array.isArray(filesRaw)) throw new Error("invalid files");
  const files: CompleteFileEntry[] = [];
  for (const item of filesRaw) {
    if (!(item instanceof Map)) throw new Error("invalid file entry");
    assertExactMapKeys(item, ["path", "size", "sha256"]);
    const path = item.get("path");
    const size = item.get("size");
    const sha256 = item.get("sha256");
    if (typeof path !== "string" || path.length === 0) throw new Error("invalid file path");
    if (typeof size !== "bigint" || size < 0n || size > BigInt(Math.max(MAX_JSON_BYTES, MAX_ZIP_BYTES))) {
      throw new Error("invalid file size");
    }
    if (typeof sha256 !== "string" || !isSha256Hex(sha256)) throw new Error("invalid file sha256");
    files.push({ path, size: Number(size), sha256 });
  }
  return {
    schema: RECOVERY_SUPPLEMENT_SCHEMA,
    request_id,
    run_id,
    source_complete_sha256,
    plan_sha256,
    result,
    original_result: "incomplete",
    history_gap: true,
    job_upload_binding: "unverified",
    independent_witness: false,
    trusted_time: false,
    decision: null,
    files,
  };
}

/**
 * Strict decoder for the historical B13.106 pilot complete.json (`sqf-b13.105-supplement/1`).
 * Files use key `name` (not `path`) and there is no `result` field.
 */
function decodePilotCompleteBytes(bytes: Uint8Array): PilotSupplementComplete {
  const obj = parseRootJsonObject(bytes, "pilot_complete");
  assertExactMapKeys(obj, [
    "schema",
    "request_id",
    "run_id",
    "plan_sha256",
    "source_complete_sha256",
    "files",
  ]);
  if (obj.get("schema") !== PILOT_SUPPLEMENT_SCHEMA) throw new Error("invalid schema");
  const request_id = obj.get("request_id");
  if (typeof request_id !== "string" || !isLowerUuidV4(request_id)) throw new Error("invalid request_id");
  const run_id = obj.get("run_id");
  if (typeof run_id !== "string" || !POSITIVE_DECIMAL_RE.test(run_id)) throw new Error("invalid run_id");
  const plan_sha256 = obj.get("plan_sha256");
  if (typeof plan_sha256 !== "string" || !isSha256Hex(plan_sha256)) throw new Error("invalid plan_sha256");
  const source_complete_sha256 = obj.get("source_complete_sha256");
  if (typeof source_complete_sha256 !== "string" || !isSha256Hex(source_complete_sha256)) {
    throw new Error("invalid source_complete_sha256");
  }
  const filesRaw = obj.get("files");
  if (!Array.isArray(filesRaw)) throw new Error("invalid files");
  const files: PilotManifestFileEntry[] = [];
  for (const item of filesRaw) {
    if (!(item instanceof Map)) throw new Error("invalid file entry");
    assertExactMapKeys(item, ["name", "size", "sha256"]);
    const name = item.get("name");
    const size = item.get("size");
    const sha256 = item.get("sha256");
    if (typeof name !== "string" || name.length === 0) throw new Error("invalid file name");
    if (typeof size !== "bigint" || size < 0n || size > BigInt(Math.max(MAX_JSON_BYTES, MAX_ZIP_BYTES))) {
      throw new Error("invalid file size");
    }
    if (typeof sha256 !== "string" || !isSha256Hex(sha256)) throw new Error("invalid file sha256");
    files.push({ name, size: Number(size), sha256 });
  }
  return {
    schema: PILOT_SUPPLEMENT_SCHEMA,
    request_id,
    run_id,
    plan_sha256,
    source_complete_sha256,
    files,
  };
}

/**
 * Strict decoder for the historical B13.106 pilot observation.json.
 * Has no `schema` field; records `method: "later_get_only"`, `history_gap: true`,
 * `finished_at`, and 8 calls with `phase`, `started_at`, `status` (no host fields invented).
 */
function decodePilotObservationBytes(bytes: Uint8Array): PilotObservation {
  const obj = parseRootJsonObject(bytes, "pilot_observation");
  assertExactMapKeys(obj, [
    "request_id",
    "run_id",
    "plan_sha256",
    "source_complete_sha256",
    "method",
    "history_gap",
    "calls",
    "finished_at",
  ]);
  const request_id = obj.get("request_id");
  const run_id = obj.get("run_id");
  const plan_sha256 = obj.get("plan_sha256");
  const source_complete_sha256 = obj.get("source_complete_sha256");
  const method = obj.get("method");
  const history_gap = obj.get("history_gap");
  const callsRaw = obj.get("calls");
  const finished_at = obj.get("finished_at");

  if (typeof request_id !== "string" || !isLowerUuidV4(request_id)) throw new Error("invalid request_id");
  if (typeof run_id !== "string" || !POSITIVE_DECIMAL_RE.test(run_id)) throw new Error("invalid run_id");
  if (typeof plan_sha256 !== "string" || !isSha256Hex(plan_sha256)) throw new Error("invalid plan_sha256");
  if (typeof source_complete_sha256 !== "string" || !isSha256Hex(source_complete_sha256)) {
    throw new Error("invalid source_complete_sha256");
  }
  if (method !== "later_get_only") throw new Error("invalid method");
  if (history_gap !== true) throw new Error("invalid history_gap");
  if (typeof finished_at !== "string" || parsePlannerUtcTimestamp(finished_at) === null) {
    throw new Error("invalid finished_at");
  }
  if (!Array.isArray(callsRaw)) throw new Error("invalid calls");

  const calls: PilotCallRecord[] = [];
  for (const item of callsRaw) {
    if (!(item instanceof Map)) throw new Error("invalid call entry");
    assertExactMapKeys(item, ["phase", "started_at", "status"]);
    const phase = item.get("phase");
    const started_at = item.get("started_at");
    const status = item.get("status");
    if (typeof phase !== "string" || phase.length === 0) throw new Error("invalid phase");
    if (typeof started_at !== "string" || parsePlannerUtcTimestamp(started_at) === null) {
      throw new Error("invalid started_at");
    }
    if (typeof status !== "bigint" || status < 100n || status > 599n) throw new Error("invalid status");
    calls.push({ phase, started_at, status: Number(status) });
  }

  return {
    request_id,
    run_id,
    plan_sha256,
    source_complete_sha256,
    method: "later_get_only",
    history_gap: true,
    calls,
    finished_at,
  };
}

function decodeRecoveryObservationBytes(bytes: Uint8Array): RecoveryObservation {
  const obj = parseRootJsonObject(bytes, "recovery_observation");
  assertExactMapKeys(obj, [
    "schema",
    "request_id",
    "run_id",
    "source_complete_sha256",
    "plan_sha256",
    "job_id",
    "build_artifact_id",
    "raw_artifact_id",
    "build_size_bytes",
    "raw_size_bytes",
    "build_sha256",
    "raw_sha256",
    "get_count",
    "post_count",
    "calls",
  ]);
  const schema = obj.get("schema");
  if (schema !== RECOVERY_SUPPLEMENT_SCHEMA) throw new Error("invalid schema");
  const request_id = obj.get("request_id");
  const run_id = obj.get("run_id");
  const source_complete_sha256 = obj.get("source_complete_sha256");
  const plan_sha256 = obj.get("plan_sha256");
  const job_id = obj.get("job_id");
  const build_artifact_id = obj.get("build_artifact_id");
  const raw_artifact_id = obj.get("raw_artifact_id");
  const build_size_bytes = obj.get("build_size_bytes");
  const raw_size_bytes = obj.get("raw_size_bytes");
  const build_sha256 = obj.get("build_sha256");
  const raw_sha256 = obj.get("raw_sha256");
  const get_count = obj.get("get_count");
  const post_count = obj.get("post_count");
  const callsRaw = obj.get("calls");

  if (typeof request_id !== "string" || !isLowerUuidV4(request_id)) throw new Error("invalid request_id");
  if (typeof run_id !== "string" || !POSITIVE_DECIMAL_RE.test(run_id)) throw new Error("invalid run_id");
  if (typeof source_complete_sha256 !== "string" || !isSha256Hex(source_complete_sha256)) {
    throw new Error("invalid source_complete_sha256");
  }
  if (typeof plan_sha256 !== "string" || !isSha256Hex(plan_sha256)) throw new Error("invalid plan_sha256");
  if (typeof job_id !== "string" || !POSITIVE_DECIMAL_RE.test(job_id)) throw new Error("invalid job_id");
  if (typeof build_artifact_id !== "string" || !POSITIVE_DECIMAL_RE.test(build_artifact_id)) {
    throw new Error("invalid build_artifact_id");
  }
  if (typeof raw_artifact_id !== "string" || !POSITIVE_DECIMAL_RE.test(raw_artifact_id)) {
    throw new Error("invalid raw_artifact_id");
  }
  if (typeof build_size_bytes !== "bigint" || build_size_bytes < 0n || build_size_bytes > BigInt(MAX_ZIP_BYTES)) {
    throw new Error("invalid build_size_bytes");
  }
  if (typeof raw_size_bytes !== "bigint" || raw_size_bytes < 0n || raw_size_bytes > BigInt(MAX_ZIP_BYTES)) {
    throw new Error("invalid raw_size_bytes");
  }
  if (typeof build_sha256 !== "string" || !isSha256Hex(build_sha256)) throw new Error("invalid build_sha256");
  if (typeof raw_sha256 !== "string" || !isSha256Hex(raw_sha256)) throw new Error("invalid raw_sha256");
  if (typeof get_count !== "bigint" || get_count < 0n || get_count > 100n) throw new Error("invalid get_count");
  if (typeof post_count !== "bigint" || post_count < 0n || post_count > 100n) throw new Error("invalid post_count");
  if (!Array.isArray(callsRaw)) throw new Error("invalid calls");

  const calls: RecoveryCallRecord[] = [];
  for (const item of callsRaw) {
    if (!(item instanceof Map)) throw new Error("invalid call entry");
    assertExactMapKeys(item, [
      "seq",
      "phase",
      "method",
      "host",
      "path",
      "status",
      "timed_out",
      "response_file",
      "response_sha256",
    ]);
    const seq = item.get("seq");
    const phase = item.get("phase");
    const method = item.get("method");
    const host = item.get("host");
    const path = item.get("path");
    const status = item.get("status");
    const timed_out = item.get("timed_out");
    const response_file = item.get("response_file");
    const response_sha256 = item.get("response_sha256");
    if (typeof seq !== "bigint" || seq <= 0n || seq > 100n) throw new Error("invalid seq");
    if (typeof phase !== "string" || phase.length === 0) throw new Error("invalid phase");
    if (method !== "GET") throw new Error("invalid method");
    if (typeof host !== "string" || host.length === 0) throw new Error("invalid host");
    if (typeof path !== "string" || path.length === 0 || path.includes("?") || path.includes("#")) {
      throw new Error("invalid path");
    }
    if (typeof status !== "bigint" || status < 100n || status > 599n) throw new Error("invalid status");
    if (typeof timed_out !== "boolean") throw new Error("invalid timed_out");
    if (response_file !== null && (typeof response_file !== "string" || response_file.length === 0)) {
      throw new Error("invalid response_file");
    }
    if (response_sha256 !== null && (typeof response_sha256 !== "string" || !isSha256Hex(response_sha256))) {
      throw new Error("invalid response_sha256");
    }
    calls.push({
      seq: Number(seq),
      phase,
      method: "GET",
      host,
      path,
      status: Number(status),
      timed_out,
      response_file,
      response_sha256,
    });
  }

  return {
    schema: RECOVERY_SUPPLEMENT_SCHEMA,
    request_id,
    run_id,
    source_complete_sha256,
    plan_sha256,
    job_id,
    build_artifact_id,
    raw_artifact_id,
    build_size_bytes,
    raw_size_bytes,
    build_sha256,
    raw_sha256,
    get_count: Number(get_count),
    post_count: Number(post_count),
    calls,
  };
}

/**
 * Detect whether a directory is a recovery supplement package
 * (`sqf-ci-recovery-supplement/1` or pilot `sqf-b13.105-supplement/1`).
 */
export function isRecoverySupplementDir(dirPath: string): boolean {
  const rootCheck = checkSafeDirectory(dirPath, "supplement_root");
  if (!rootCheck.ok) return false;
  for (const fname of ["complete.json", "observation.json"] as const) {
    const read = readBoundedFileNoFollow(join(dirPath, fname), MAX_JSON_BYTES, fname);
    if (!read.ok) continue;
    try {
      const obj = parseRootJsonObject(read.bytes, fname);
      if (isAllowedSupplementSchema(obj.get("schema"))) {
        return true;
      }
    } catch {
      // fall through
    }
  }
  return false;
}

function makeReplayReport(
  checks: readonly ReplayCheck[],
  meta: {
    readonly supplement_schema: RecoverySupplementSchema | null;
    readonly request_id: string | null;
    readonly run_id: string | null;
    readonly source_complete_sha256: string | null;
    readonly plan_sha256: string | null;
    readonly supplement_sha256: string | null;
    readonly verified_zips: number;
  },
): RecoveryReplayReport {
  return {
    schema: RECOVERY_REPORT_SCHEMA,
    supplement_schema: meta.supplement_schema,
    result: aggregateStatus(checks),
    method: "offline_replay",
    request_id: meta.request_id,
    run_id: meta.run_id,
    source_complete_sha256: meta.source_complete_sha256,
    plan_sha256: meta.plan_sha256,
    supplement_sha256: meta.supplement_sha256,
    verified_zips: meta.verified_zips,
    original_result: "incomplete",
    history_gap: true,
    job_upload_binding: "unverified",
    independent_witness: false,
    trusted_time: false,
    decision: null,
    get_count: 0,
    post_count: 0,
    checks,
  };
}

/**
 * Offline verification of a recovery supplement directory (both
 * `sqf-ci-recovery-supplement/1` and pilot `sqf-b13.105-supplement/1`).
 * Performs zero network calls, resolves the source package from the sibling directory
 * named by the validated `request_id`, checks the exact 8-file set, manifest hashes,
 * observation sequence & ID bindings, source replay, and BOTH ZIP sizes & digests
 * strictly BEFORE extracting either archive.
 */
export function replayRecoverySupplement(
  dirPath: string,
  target: TargetBinding = RECOVERY_RUN_TARGET,
  expected: readonly [ExpectedArtifact, ExpectedArtifact] = B13_74_EXPECTED,
  extractZipImpl: ZipExtractor = extractZipBuffer,
): RecoveryReplayReport {
  const checks: ReplayCheck[] = [];
  let supplementSchema: RecoverySupplementSchema | null = null;
  let requestId: string | null = null;
  let runIdStr: string | null = null;
  let sourceCompleteSha: string | null = null;
  let planSha: string | null = null;
  let supplementSha: string | null = null;
  let verifiedZips = 0;

  const meta = () => ({
    supplement_schema: supplementSchema,
    request_id: requestId,
    run_id: runIdStr,
    source_complete_sha256: sourceCompleteSha,
    plan_sha256: planSha,
    supplement_sha256: supplementSha,
    verified_zips: verifiedZips,
  });

  const absDir = resolve(dirPath);
  const symCheck = checkNoSymlinkPath(absDir);
  if (!symCheck.ok) {
    checks.push({ id: "supplement_root", status: "invalid", reason: symCheck.reason, sources: [] });
    return makeReplayReport(checks, meta());
  }
  const rootCheck = checkSafeDirectory(absDir, "supplement_root");
  if (!rootCheck.ok) {
    checks.push({
      id: "supplement_root",
      status: rootCheck.kind === "missing" ? "incomplete" : "invalid",
      reason: rootCheck.reason,
      sources: [],
    });
    return makeReplayReport(checks, meta());
  }

  // Exact file set on disk: no symlinks, no subdirectories, no extra files, no missing files.
  let names: string[];
  try {
    names = readdirSync(absDir).sort();
  } catch {
    checks.push({ id: "supplement_files", status: "invalid", reason: "supplement_unreadable", sources: [] });
    return makeReplayReport(checks, meta());
  }
  const expectedAllSet = new Set<string>(RECOVERY_SUPPLEMENT_FILES);
  const actualSet = new Set<string>(names);
  for (const name of names) {
    let st;
    try {
      st = lstatSync(join(absDir, name));
    } catch {
      checks.push({ id: "supplement_files", status: "invalid", reason: "supplement_entry_unreadable", sources: [{ file: name }] });
      return makeReplayReport(checks, meta());
    }
    if (st.isSymbolicLink()) {
      checks.push({ id: "supplement_files", status: "invalid", reason: "storage_symlink_forbidden", sources: [{ file: name }] });
      return makeReplayReport(checks, meta());
    }
    if (!st.isFile()) {
      checks.push({ id: "supplement_files", status: "invalid", reason: "supplement_non_regular_entry", sources: [{ file: name }] });
      return makeReplayReport(checks, meta());
    }
    if (!expectedAllSet.has(name)) {
      checks.push({ id: "supplement_files", status: "mismatch", reason: `unexpected_supplement_file:${name}`, sources: [{ file: name }] });
      return makeReplayReport(checks, meta());
    }
  }
  for (const req of RECOVERY_SUPPLEMENT_FILES) {
    if (!actualSet.has(req)) {
      checks.push({
        id: "supplement_files",
        status: "incomplete",
        reason: `missing_supplement_file:${req}`,
        sources: [{ file: req }],
      });
      return makeReplayReport(checks, meta());
    }
  }
  checks.push({ id: "supplement_files", status: "consistent", reason: "ok", sources: [] });

  // Read complete.json and compute supplement_sha256 directly from original disk bytes.
  const completeRead = readBoundedFileNoFollow(join(absDir, "complete.json"), MAX_JSON_BYTES, "complete");
  if (!completeRead.ok) {
    checks.push({ id: "complete_manifest", status: "invalid", reason: completeRead.reason, sources: [{ file: "complete.json" }] });
    return makeReplayReport(checks, meta());
  }
  supplementSha = sha256Hex(completeRead.bytes);

  let rawSchema: unknown;
  try {
    rawSchema = parseRootJsonObject(completeRead.bytes, "complete").get("schema");
  } catch {
    checks.push({
      id: "complete_manifest",
      status: "invalid",
      reason: "complete_manifest_invalid",
      sources: [{ file: "complete.json", sha256: supplementSha }],
    });
    return makeReplayReport(checks, meta());
  }

  let isPilot = false;
  let manifestNew: RecoverySupplementComplete | null = null;
  let manifestBase: {
    readonly schema: RecoverySupplementSchema;
    readonly request_id: string;
    readonly run_id: string;
    readonly source_complete_sha256: string;
    readonly plan_sha256: string;
    readonly files: ReadonlyArray<{ readonly rel: string; readonly size: number; readonly sha256: string }>;
  };

  if (rawSchema === PILOT_SUPPLEMENT_SCHEMA) {
    isPilot = true;
    try {
      const pilot = decodePilotCompleteBytes(completeRead.bytes);
      manifestBase = {
        schema: pilot.schema,
        request_id: pilot.request_id,
        run_id: pilot.run_id,
        source_complete_sha256: pilot.source_complete_sha256,
        plan_sha256: pilot.plan_sha256,
        files: pilot.files.map((f) => ({ rel: f.name, size: f.size, sha256: f.sha256 })),
      };
    } catch {
      checks.push({
        id: "complete_manifest",
        status: "invalid",
        reason: "complete_manifest_invalid",
        sources: [{ file: "complete.json", sha256: supplementSha }],
      });
      return makeReplayReport(checks, meta());
    }
  } else if (rawSchema === RECOVERY_SUPPLEMENT_SCHEMA) {
    try {
      manifestNew = decodeRecoveryCompleteBytes(completeRead.bytes);
      manifestBase = {
        schema: manifestNew.schema,
        request_id: manifestNew.request_id,
        run_id: manifestNew.run_id,
        source_complete_sha256: manifestNew.source_complete_sha256,
        plan_sha256: manifestNew.plan_sha256,
        files: manifestNew.files.map((f) => ({ rel: f.path, size: f.size, sha256: f.sha256 })),
      };
    } catch {
      checks.push({
        id: "complete_manifest",
        status: "invalid",
        reason: "complete_manifest_invalid",
        sources: [{ file: "complete.json", sha256: supplementSha }],
      });
      return makeReplayReport(checks, meta());
    }
  } else {
    checks.push({
      id: "complete_manifest",
      status: "invalid",
      reason: "complete_manifest_invalid",
      sources: [{ file: "complete.json", sha256: supplementSha }],
    });
    return makeReplayReport(checks, meta());
  }

  supplementSchema = manifestBase.schema;
  requestId = manifestBase.request_id;
  runIdStr = manifestBase.run_id;
  sourceCompleteSha = manifestBase.source_complete_sha256;
  planSha = manifestBase.plan_sha256;

  // For the new format, reject any contradictory recorded `result` (invalid/incomplete/mismatch).
  if (manifestNew !== null && manifestNew.result !== "consistent") {
    checks.push({
      id: "complete_manifest",
      status: "mismatch",
      reason: "manifest_result_mismatch",
      sources: [{ file: "complete.json", sha256: supplementSha }],
    });
    return makeReplayReport(checks, meta());
  }

  if (basename(absDir) !== `recovery-${manifestBase.run_id}`) {
    checks.push({
      id: "complete_manifest",
      status: "mismatch",
      reason: "supplement_dir_name_mismatch",
      sources: [{ file: "complete.json", sha256: supplementSha }],
    });
    return makeReplayReport(checks, meta());
  }

  // Verify exact 7 data files in manifest and their sizes + SHA-256 on disk.
  const requiredDataSet = new Set<string>(RECOVERY_REQUIRED_DATA_FILES);
  const listedPaths = new Set<string>();
  const diskBytes = new Map<string, Uint8Array>();
  const diskSha = new Map<string, string>();
  if (manifestBase.files.length !== RECOVERY_REQUIRED_DATA_FILES.length) {
    checks.push({
      id: "complete_manifest",
      status: "mismatch",
      reason: "manifest_file_count_mismatch",
      sources: [{ file: "complete.json", sha256: supplementSha }],
    });
    return makeReplayReport(checks, meta());
  }
  for (const entry of manifestBase.files) {
    if (!requiredDataSet.has(entry.rel) || listedPaths.has(entry.rel)) {
      checks.push({
        id: "complete_manifest",
        status: "invalid",
        reason: `manifest_invalid_entry:${entry.rel}`,
        sources: [{ file: "complete.json", sha256: supplementSha }],
      });
      return makeReplayReport(checks, meta());
    }
    listedPaths.add(entry.rel);
    const fRead = readBoundedFileNoFollow(join(absDir, entry.rel), Math.max(MAX_JSON_BYTES, MAX_ZIP_BYTES), entry.rel);
    if (!fRead.ok) {
      checks.push({
        id: "complete_manifest",
        status: "invalid",
        reason: fRead.reason,
        sources: [{ file: entry.rel }],
      });
      return makeReplayReport(checks, meta());
    }
    const sha = sha256Hex(fRead.bytes);
    if (fRead.bytes.byteLength !== entry.size || sha !== entry.sha256) {
      checks.push({
        id: "complete_manifest",
        status: "mismatch",
        reason: `manifest_file_hash_mismatch:${entry.rel}`,
        sources: [{ file: entry.rel, sha256: sha }],
      });
      return makeReplayReport(checks, meta());
    }
    diskBytes.set(entry.rel, fRead.bytes);
    diskSha.set(entry.rel, sha);
  }
  checks.push({
    id: "complete_manifest",
    status: "consistent",
    reason: "ok",
    sources: [{ file: "complete.json", sha256: supplementSha }],
  });

  // Resolve sibling source directory from validated request_id.
  const sourceDir = join(dirname(absDir), manifestBase.request_id);
  const sourceCheck = validateRecoverySource(
    sourceDir,
    manifestBase.request_id,
    manifestBase.source_complete_sha256,
    target,
    expected,
  );
  if (!sourceCheck.ok) {
    checks.push({
      id: "source_package",
      status: "mismatch",
      reason: sourceCheck.reason,
      sources: [{ file: `../${manifestBase.request_id}/complete.json` }],
    });
    return makeReplayReport(checks, meta());
  }
  const source = sourceCheck.source;
  if (source.planSha256 !== manifestBase.plan_sha256 || source.runId.toString(10) !== manifestBase.run_id) {
    checks.push({
      id: "source_package",
      status: "mismatch",
      reason: "source_manifest_binding_mismatch",
      sources: [{ file: `../${manifestBase.request_id}/plan.json`, sha256: source.planSha256 }],
    });
    return makeReplayReport(checks, meta());
  }
  checks.push({
    id: "source_package",
    status: "consistent",
    reason: "ok",
    sources: [{ file: `../${manifestBase.request_id}/complete.json`, sha256: source.sourceCompleteSha256 }],
  });

  // Decode run.json, jobs.json, artifacts.json, final.json as normalized projections.
  let runRec: ReplayRun;
  let finalRec: ReplayRun;
  try {
    runRec = decodeReplayRunProjection(diskBytes.get("run.json")!);
    finalRec = decodeReplayRunProjection(diskBytes.get("final.json")!);
  } catch {
    checks.push({ id: "run_records", status: "invalid", reason: "run_record_invalid", sources: [{ file: "run.json" }, { file: "final.json" }] });
    return makeReplayReport(checks, meta());
  }
  const runIdCheck = checkRunIdentity(runRec, source.plan, source.runId, source.planSha256, true);
  if (runIdCheck.status !== "consistent") {
    checks.push({ id: "run_records", status: "mismatch", reason: runIdCheck.reason, sources: [{ file: "run.json", sha256: diskSha.get("run.json")! }] });
    return makeReplayReport(checks, meta());
  }
  if (!runsEqual(runRec, finalRec)) {
    checks.push({ id: "run_records", status: "mismatch", reason: "final_run_changed", sources: [{ file: "final.json", sha256: diskSha.get("final.json")! }] });
    return makeReplayReport(checks, meta());
  }
  checks.push({
    id: "run_records",
    status: "consistent",
    reason: "ok",
    sources: [
      { file: "run.json", sha256: diskSha.get("run.json")! },
      { file: "final.json", sha256: diskSha.get("final.json")! },
    ],
  });

  // Jobs validation.
  let jobsPage;
  try {
    jobsPage = decodeJobsProjection(diskBytes.get("jobs.json")!);
  } catch {
    checks.push({ id: "jobs_record", status: "invalid", reason: "jobs_invalid", sources: [{ file: "jobs.json" }] });
    return makeReplayReport(checks, meta());
  }
  const jobsCheck = checkJobsRecords(
    "jobs_record",
    jobsPage.jobs,
    jobsPage.total_count,
    true,
    source.runId,
    [{ file: "jobs.json", sha256: diskSha.get("jobs.json")! }],
  );
  checks.push(jobsCheck);
  if (jobsCheck.status !== "consistent") {
    return makeReplayReport(checks, meta());
  }
  const measureJob = jobsPage.jobs[0]!;

  // Artifacts validation.
  let artsPage;
  try {
    artsPage = decodeArtifactsProjection(diskBytes.get("artifacts.json")!);
  } catch {
    checks.push({ id: "artifacts_record", status: "invalid", reason: "artifacts_invalid", sources: [{ file: "artifacts.json" }] });
    return makeReplayReport(checks, meta());
  }
  const bindingCheck = checkRestArtifactsBinding(artsPage.artifacts, source.plan.repository_id, source.plan.head_sha);
  if (!bindingCheck.ok) {
    checks.push({
      id: "artifacts_record",
      status: "mismatch",
      reason: bindingCheck.reason,
      sources: [{ file: "artifacts.json", sha256: diskSha.get("artifacts.json")! }],
    });
    return makeReplayReport(checks, meta());
  }
  const artCheckRes = checkArtifactsRecords(
    "artifacts_record",
    artsPage.artifacts.map(toReplayArtifact),
    artsPage.total_count,
    true,
    source.runId,
    [{ file: "artifacts.json", sha256: diskSha.get("artifacts.json")! }],
  );
  checks.push(artCheckRes.check);
  if (artCheckRes.check.status !== "consistent" || artCheckRes.matched === null) {
    return makeReplayReport(checks, meta());
  }
  const buildArt = artsPage.artifacts.find((a) => a.id === artCheckRes.matched!.byRole.build?.id)!;
  const rawArt = artsPage.artifacts.find((a) => a.id === artCheckRes.matched!.byRole.raw?.id)!;

  // Format-specific observation validation.
  if (isPilot) {
    let obs: PilotObservation;
    try {
      obs = decodePilotObservationBytes(diskBytes.get("observation.json")!);
    } catch {
      checks.push({
        id: "observation",
        status: "invalid",
        reason: "observation_invalid",
        sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
      });
      return makeReplayReport(checks, meta());
    }
    if (
      obs.request_id !== manifestBase.request_id ||
      obs.run_id !== manifestBase.run_id ||
      obs.source_complete_sha256 !== manifestBase.source_complete_sha256 ||
      obs.plan_sha256 !== manifestBase.plan_sha256 ||
      obs.calls.length !== EXPECTED_PILOT_CALLS.length
    ) {
      checks.push({
        id: "observation",
        status: "mismatch",
        reason: "observation_binding_mismatch",
        sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
      });
      return makeReplayReport(checks, meta());
    }
    for (let i = 0; i < EXPECTED_PILOT_CALLS.length; i += 1) {
      const exp = EXPECTED_PILOT_CALLS[i]!;
      const call = obs.calls[i]!;
      if (call.phase !== exp.phase || call.status !== exp.status) {
        checks.push({
          id: "observation",
          status: "mismatch",
          reason: `observation_call_sequence_mismatch:${exp.phase}`,
          sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
        });
        return makeReplayReport(checks, meta());
      }
    }
    checks.push({
      id: "observation",
      status: "consistent",
      reason: "ok",
      sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
    });
  } else {
    let obs: RecoveryObservation;
    try {
      obs = decodeRecoveryObservationBytes(diskBytes.get("observation.json")!);
    } catch {
      checks.push({
        id: "observation",
        status: "invalid",
        reason: "observation_invalid",
        sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
      });
      return makeReplayReport(checks, meta());
    }
    if (
      obs.schema !== manifestBase.schema ||
      obs.request_id !== manifestBase.request_id ||
      obs.run_id !== manifestBase.run_id ||
      obs.source_complete_sha256 !== manifestBase.source_complete_sha256 ||
      obs.plan_sha256 !== manifestBase.plan_sha256 ||
      obs.get_count !== 8 ||
      obs.post_count !== 0 ||
      obs.calls.length !== 8
    ) {
      checks.push({
        id: "observation",
        status: "mismatch",
        reason: "observation_binding_mismatch",
        sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
      });
      return makeReplayReport(checks, meta());
    }
    if (obs.job_id !== measureJob.id.toString(10)) {
      checks.push({ id: "observation_ids", status: "mismatch", reason: "observation_job_id_mismatch", sources: [{ file: "observation.json" }] });
      return makeReplayReport(checks, meta());
    }
    if (
      obs.build_artifact_id !== buildArt.id.toString(10) ||
      obs.raw_artifact_id !== rawArt.id.toString(10) ||
      obs.build_size_bytes !== buildArt.size_in_bytes ||
      obs.raw_size_bytes !== rawArt.size_in_bytes ||
      `sha256:${obs.build_sha256}` !== buildArt.digest ||
      `sha256:${obs.raw_sha256}` !== rawArt.digest
    ) {
      checks.push({ id: "observation_ids", status: "mismatch", reason: "observation_artifact_binding_mismatch", sources: [{ file: "observation.json" }] });
      return makeReplayReport(checks, meta());
    }

    const allowedHosts = new Set(target.allowed_storage_hosts.map((h) => h.toLowerCase()));
    const baseRunPath = `/repos/${source.plan.repository}/actions/runs/${source.runId.toString(10)}`;
    const expectedCalls: ReadonlyArray<{
      readonly phase: string;
      readonly isBlob: boolean;
      readonly path: string;
      readonly status: number;
      readonly response_file: string | null;
    }> = [
      { phase: EXPECTED_RECOVER_PHASES[0], isBlob: false, path: baseRunPath, status: 200, response_file: "run.json" },
      { phase: EXPECTED_RECOVER_PHASES[1], isBlob: false, path: `${baseRunPath}/attempts/1/jobs`, status: 200, response_file: "jobs.json" },
      { phase: EXPECTED_RECOVER_PHASES[2], isBlob: false, path: `${baseRunPath}/artifacts`, status: 200, response_file: "artifacts.json" },
      { phase: EXPECTED_RECOVER_PHASES[3], isBlob: false, path: `/repos/${source.plan.repository}/actions/artifacts/${buildArt.id.toString(10)}/zip`, status: 302, response_file: null },
      { phase: EXPECTED_RECOVER_PHASES[4], isBlob: true, path: REDACTED_STORAGE_PATH, status: 200, response_file: "build.zip" },
      { phase: EXPECTED_RECOVER_PHASES[5], isBlob: false, path: `/repos/${source.plan.repository}/actions/artifacts/${rawArt.id.toString(10)}/zip`, status: 302, response_file: null },
      { phase: EXPECTED_RECOVER_PHASES[6], isBlob: true, path: REDACTED_STORAGE_PATH, status: 200, response_file: "raw.zip" },
      { phase: EXPECTED_RECOVER_PHASES[7], isBlob: false, path: baseRunPath, status: 200, response_file: "final.json" },
    ];

    for (let i = 0; i < expectedCalls.length; i += 1) {
      const exp = expectedCalls[i]!;
      const call = obs.calls[i]!;
      const hostOk = exp.isBlob ? allowedHosts.has(call.host.toLowerCase()) : call.host === GITHUB_API_HOST;
      const expectedSha = exp.response_file !== null ? diskSha.get(exp.response_file) ?? null : null;
      if (
        call.seq !== i + 1 ||
        call.phase !== exp.phase ||
        call.method !== "GET" ||
        !hostOk ||
        call.path !== exp.path ||
        call.status !== exp.status ||
        call.timed_out !== false ||
        call.response_file !== exp.response_file ||
        call.response_sha256 !== expectedSha
      ) {
        checks.push({
          id: "observation",
          status: "mismatch",
          reason: `observation_call_sequence_mismatch:${exp.phase}`,
          sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
        });
        return makeReplayReport(checks, meta());
      }
    }
    checks.push({
      id: "observation",
      status: "consistent",
      reason: "ok",
      sources: [{ file: "observation.json", sha256: diskSha.get("observation.json")! }],
    });
  }

  // Phase A: Check BOTH archive sizes & SHA-256 digests against metadata BEFORE any extraction.
  const buildBytes = diskBytes.get("build.zip")!;
  const rawBytes = diskBytes.get("raw.zip")!;
  const buildMeta = checkZipMetadata(buildBytes, buildArt);
  if (!buildMeta.ok) {
    checks.push({ id: "archive_build", status: "mismatch", reason: buildMeta.reason, sources: [{ file: "build.zip", sha256: diskSha.get("build.zip")! }] });
    return makeReplayReport(checks, meta());
  }
  const rawMeta = checkZipMetadata(rawBytes, rawArt);
  if (!rawMeta.ok) {
    checks.push({ id: "archive_raw", status: "mismatch", reason: rawMeta.reason, sources: [{ file: "raw.zip", sha256: diskSha.get("raw.zip")! }] });
    return makeReplayReport(checks, meta());
  }

  // Phase B: Both archives verified by metadata — now extract and verify entries against plan.
  const planByRole = new Map<ArtifactRole, ExpectedArtifact>();
  for (const e of source.plan.expected) planByRole.set(e.role, e);

  const buildEntry = extractAndCheckZipEntry(buildBytes, planByRole.get("build")!, extractZipImpl);
  if (!buildEntry.ok) {
    checks.push({ id: "archive_build", status: "mismatch", reason: buildEntry.reason, sources: [{ file: "build.zip", sha256: diskSha.get("build.zip")! }] });
    return makeReplayReport(checks, meta());
  }
  verifiedZips += 1;
  checks.push({ id: "archive_build", status: "consistent", reason: "ok", sources: [{ file: "build.zip", sha256: diskSha.get("build.zip")! }] });

  const rawEntry = extractAndCheckZipEntry(rawBytes, planByRole.get("raw")!, extractZipImpl);
  if (!rawEntry.ok) {
    checks.push({ id: "archive_raw", status: "mismatch", reason: rawEntry.reason, sources: [{ file: "raw.zip", sha256: diskSha.get("raw.zip")! }] });
    return makeReplayReport(checks, meta());
  }
  verifiedZips += 1;
  checks.push({ id: "archive_raw", status: "consistent", reason: "ok", sources: [{ file: "raw.zip", sha256: diskSha.get("raw.zip")! }] });

  return makeReplayReport(checks, meta());
}

/**
 * Execute GET-only recovery for a known queued/incomplete source collection package.
 * Writes allowlisted projections only into a separate supplement directory
 * `.sqf/runs/recovery-<run_id>/` with `complete.json` written last, verifies BOTH
 * archive sizes & digests before extracting either ZIP, then runs `replayRecoverySupplement`.
 */
export async function runCollectCiRecover(opts: RunCollectCiRecoverOptions): Promise<RecoverCliOutput> {
  const env = opts.env ?? process.env;
  const target = opts.target ?? RECOVERY_RUN_TARGET;
  const expected = opts.expected ?? B13_74_EXPECTED;
  const clock = opts.clock ?? systemClock();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const maxJsonBytes = opts.maxJsonBytes ?? MAX_JSON_BYTES;
  const maxZipBytes = opts.maxZipBytes ?? MAX_ZIP_BYTES;
  const extractZipImpl = opts.extractZipImpl ?? extractZipBuffer;

  let getCount = 0;
  let runIdStr: string | null = null;
  let planSha: string | null = null;

  const stop = (reason: string): RecoverCliOutput => ({
    ok: false,
    status: "stop",
    reason,
    request_id: isLowerUuidV4(opts.requestId) ? opts.requestId : null,
    run_id: runIdStr,
    plan_sha256: planSha,
    source_complete_sha256: isSha256Hex(opts.sourceCompleteSha256) ? opts.sourceCompleteSha256 : null,
    supplement_sha256: null,
    supplement_schema: null,
    verified_zips: 0,
    original_result: "incomplete",
    history_gap: true,
    job_upload_binding: "unverified",
    independent_witness: false,
    trusted_time: false,
    decision: null,
    get_count: getCount,
    post_count: 0,
    supplement_path: null,
    exit_code: 1,
  });

  if (!isLowerUuidV4(opts.requestId)) return stop("invalid_request_id");
  if (!isSha256Hex(opts.sourceCompleteSha256)) return stop("invalid_source_sha256");

  const token = readGitHubTokenFromEnv(env);
  if (token === null) return stop("missing_github_token");

  if (!areAllowedStorageHostsValid(target.allowed_storage_hosts)) {
    return stop("storage_policy_unconfigured");
  }

  const worktreeAbs = resolve(opts.worktreeRoot);
  const runsDir = join(worktreeAbs, ".sqf", "runs");
  const sourceDir = join(runsDir, opts.requestId);

  for (const p of [worktreeAbs, join(worktreeAbs, ".sqf"), runsDir, sourceDir]) {
    const sym = checkNoSymlinkPath(p);
    if (!sym.ok) return stop(sym.reason);
  }

  const trackCheck = checkNotGitTracked(worktreeAbs, relative(worktreeAbs, sourceDir));
  if (!trackCheck.ok) return stop(trackCheck.reason);

  const ignoreCheck = ensureRunsGitIgnored(worktreeAbs);
  if (!ignoreCheck.ok) return stop(ignoreCheck.reason);

  // Validate source BEFORE any network call.
  const srcCheck = validateRecoverySource(
    sourceDir,
    opts.requestId,
    opts.sourceCompleteSha256,
    target,
    expected,
  );
  if (!srcCheck.ok) return stop(srcCheck.reason);
  const source = srcCheck.source;
  runIdStr = source.runId.toString(10);
  planSha = source.planSha256;

  // Reject existing or partial supplement directory BEFORE any network call.
  const supplementDir = join(runsDir, `recovery-${runIdStr}`);
  const preflightOutputs = checkRecoveryOutputs(worktreeAbs, relative(worktreeAbs, supplementDir), RECOVERY_SUPPLEMENT_FILES);
  if (!preflightOutputs.ok) return stop(preflightOutputs.reason);
  const suppSym = checkNoSymlinkPath(supplementDir);
  if (!suppSym.ok) return stop(suppSym.reason);
  try {
    if (pathExistsNoFollow(supplementDir)) {
      return stop("supplement_already_exists");
    }
  } catch {
    return stop("storage_unreadable");
  }

  let transport;
  try {
    transport = createGitHubRestRecoveryTransport({
      token,
      target,
      runId: source.runId,
      ...(opts.fetchImpl !== undefined ? { fetchImpl: opts.fetchImpl } : {}),
      clock,
      timeoutMs,
      deadlineMs,
      maxJsonBytes,
      maxZipBytes,
    });
  } catch (err) {
    return stop(err instanceof GitHubRestTransportError ? err.code : "transport_init_failed");
  }

  const apiHeaders = makeGitHubApiHeaders(target.api_version);
  const baseRunPath = `/repos/${source.plan.repository}/actions/runs/${runIdStr}`;
  const baseRunUrl = `https://${GITHUB_API_HOST}${baseRunPath}`;
  const calls: RecoveryCallRecord[] = [];
  let seq = 0;

  const doGet = async (
    phase: string,
    url: string,
    headers: Readonly<Record<string, string>>,
    sendCredentials: boolean,
  ) => {
    seq += 1;
    const res = await transport.request({ method: "GET", url, headers, sendCredentials });
    getCount = transport.getCount;
    return res;
  };

  try {
    // 1. GET run (save allowlisted projection only).
    const runRes = await doGet("recover_run", baseRunUrl, apiHeaders, true);
    if (runRes.timeout) return stop("request_timeout");
    if (runRes.status !== 200) return stop(`run_http_${runRes.status}`);
    let runRec: ReplayRun;
    try {
      runRec = normalizeRunResponse(runRes.body);
    } catch {
      return stop("run_invalid");
    }
    const runIdCheck = checkRunIdentity(runRec, source.plan, source.runId, source.planSha256, true);
    if (runIdCheck.status !== "consistent") return stop(runIdCheck.reason);
    const runProjectionBytes = encodeExactJsonBytes(runRec);
    const runSha = sha256Hex(runProjectionBytes);
    calls.push({ seq: 1, phase: EXPECTED_RECOVER_PHASES[0], method: "GET", host: GITHUB_API_HOST, path: baseRunPath, status: 200, timed_out: false, response_file: "run.json", response_sha256: runSha });

    // 2. GET jobs (attempt 1, single page only; save allowlisted projection only).
    const jobsPath = `${baseRunPath}/attempts/1/jobs`;
    const jobsRes = await doGet("recover_jobs", `https://${GITHUB_API_HOST}${jobsPath}`, apiHeaders, true);
    if (jobsRes.timeout) return stop("request_timeout");
    if (jobsRes.status !== 200) return stop(`jobs_http_${jobsRes.status}`);
    const jobsLink = parseNextLinkUrl(getHeaderInsensitive(jobsRes.headers, "link"), jobsPath, new Set(), 2);
    if (!jobsLink.ok) return stop(jobsLink.reason);
    if (jobsLink.nextUrl !== null) return stop("jobs_pagination_unsupported");
    let jobsPage;
    try {
      jobsPage = normalizeJobsPageResponse(jobsRes.body);
    } catch {
      return stop("jobs_invalid");
    }
    const jobsCheck = checkJobsRecords("jobs_record", jobsPage.jobs, jobsPage.total_count, true, source.runId, []);
    if (jobsCheck.status !== "consistent") return stop(jobsCheck.reason);
    const measureJob = jobsPage.jobs[0]!;
    const jobsProjectionBytes = encodeExactJsonBytes(jobsPage);
    const jobsSha = sha256Hex(jobsProjectionBytes);
    calls.push({ seq: 2, phase: EXPECTED_RECOVER_PHASES[1], method: "GET", host: GITHUB_API_HOST, path: jobsPath, status: 200, timed_out: false, response_file: "jobs.json", response_sha256: jobsSha });

    // 3. GET artifacts (single page only; save allowlisted projection only).
    const artsPath = `${baseRunPath}/artifacts`;
    const artsRes = await doGet("recover_artifacts", `https://${GITHUB_API_HOST}${artsPath}`, apiHeaders, true);
    if (artsRes.timeout) return stop("request_timeout");
    if (artsRes.status !== 200) return stop(`artifacts_http_${artsRes.status}`);
    const artsLink = parseNextLinkUrl(getHeaderInsensitive(artsRes.headers, "link"), artsPath, new Set(), 2);
    if (!artsLink.ok) return stop(artsLink.reason);
    if (artsLink.nextUrl !== null) return stop("artifacts_pagination_unsupported");
    let artsPage;
    try {
      artsPage = normalizeArtifactsPageResponse(artsRes.body);
    } catch {
      return stop("artifacts_invalid");
    }
    const bindingCheck = checkRestArtifactsBinding(artsPage.artifacts, source.plan.repository_id, source.plan.head_sha);
    if (!bindingCheck.ok) return stop(bindingCheck.reason);
    const artCheckRes = checkArtifactsRecords("artifacts_record", artsPage.artifacts.map(toReplayArtifact), artsPage.total_count, true, source.runId, []);
    if (artCheckRes.check.status !== "consistent" || artCheckRes.matched === null) return stop(artCheckRes.check.reason);
    const buildArt = artsPage.artifacts.find((a) => a.id === artCheckRes.matched!.byRole.build?.id)!;
    const rawArt = artsPage.artifacts.find((a) => a.id === artCheckRes.matched!.byRole.raw?.id)!;
    if (buildArt.digest === null || rawArt.digest === null) return stop("artifact_digest_missing");
    const artsProjectionBytes = encodeExactJsonBytes(artsPage);
    const artsSha = sha256Hex(artsProjectionBytes);
    calls.push({ seq: 3, phase: EXPECTED_RECOVER_PHASES[2], method: "GET", host: GITHUB_API_HOST, path: artsPath, status: 200, timed_out: false, response_file: "artifacts.json", response_sha256: artsSha });

    // 4-7. Download build.zip and raw.zip (one validated 302 each, no credentials to storage).
    const zipBytesByRole = new Map<ArtifactRole, Uint8Array>();
    const zipShaByRole = new Map<ArtifactRole, string>();

    for (const [role, art, initPhase, blobPhase, fileName] of [
      ["build", buildArt, EXPECTED_RECOVER_PHASES[3], EXPECTED_RECOVER_PHASES[4], "build.zip"],
      ["raw", rawArt, EXPECTED_RECOVER_PHASES[5], EXPECTED_RECOVER_PHASES[6], "raw.zip"],
    ] as const) {
      const initPath = `/repos/${source.plan.repository}/actions/artifacts/${art.id.toString(10)}/zip`;
      const initRes = await doGet(initPhase, `https://${GITHUB_API_HOST}${initPath}`, apiHeaders, true);
      if (initRes.timeout) return stop("request_timeout");
      if (initRes.redirectError !== undefined) return stop(initRes.redirectError);
      if (initRes.status !== 302) return stop(`download_${role}_init_http_${initRes.status}`);
      const loc = getHeaderInsensitive(initRes.headers, "location");
      const validated = validateRedirectUrl(loc, target.allowed_storage_hosts, "live");
      if (!validated.ok) return stop(validated.reason);
      const blobHost = validated.url.hostname.toLowerCase();
      calls.push({ seq: calls.length + 1, phase: initPhase, method: "GET", host: GITHUB_API_HOST, path: initPath, status: 302, timed_out: false, response_file: null, response_sha256: null });

      const blobRes = await doGet(blobPhase, validated.url.toString(), {}, false);
      if (blobRes.timeout) return stop("request_timeout");
      if (blobRes.redirectError !== undefined) return stop(blobRes.redirectError);
      if (blobRes.status !== 200) return stop(`download_${role}_blob_http_${blobRes.status}`);

      // Store raw ZIP bytes for Phase A metadata verification after both downloads finish.
      const zSha = sha256Hex(blobRes.body);
      zipBytesByRole.set(role, blobRes.body);
      zipShaByRole.set(role, zSha);
      calls.push({ seq: calls.length + 1, phase: blobPhase, method: "GET", host: blobHost, path: REDACTED_STORAGE_PATH, status: 200, timed_out: false, response_file: fileName, response_sha256: zSha });
    }

    // 8. Final GET run — must match initial run identically (save allowlisted projection only).
    const finalRes = await doGet("recover_final_run", baseRunUrl, apiHeaders, true);
    if (finalRes.timeout) return stop("request_timeout");
    if (finalRes.status !== 200) return stop(`final_run_http_${finalRes.status}`);
    let finalRec: ReplayRun;
    try {
      finalRec = normalizeRunResponse(finalRes.body);
    } catch {
      return stop("final_run_invalid");
    }
    if (finalRec.run_attempt !== 1n || !runsEqual(runRec, finalRec)) {
      return stop("final_run_changed");
    }
    const finalProjectionBytes = encodeExactJsonBytes(finalRec);
    const finalSha = sha256Hex(finalProjectionBytes);
    calls.push({ seq: 8, phase: EXPECTED_RECOVER_PHASES[7], method: "GET", host: GITHUB_API_HOST, path: baseRunPath, status: 200, timed_out: false, response_file: "final.json", response_sha256: finalSha });

    // Phase A: Verify BOTH archive sizes & SHA-256 digests against metadata BEFORE extracting either ZIP.
    const buildMeta = checkZipMetadata(zipBytesByRole.get("build")!, buildArt);
    if (!buildMeta.ok) return stop(buildMeta.reason);
    const rawMeta = checkZipMetadata(zipBytesByRole.get("raw")!, rawArt);
    if (!rawMeta.ok) return stop(rawMeta.reason);

    // Phase B: Both archives verified by metadata — now extract and verify entries against plan.
    const planByRole = new Map<ArtifactRole, ExpectedArtifact>();
    for (const e of source.plan.expected) planByRole.set(e.role, e);
    const buildEntry = extractAndCheckZipEntry(zipBytesByRole.get("build")!, planByRole.get("build")!, extractZipImpl);
    if (!buildEntry.ok) return stop(buildEntry.reason);
    const rawEntry = extractAndCheckZipEntry(zipBytesByRole.get("raw")!, planByRole.get("raw")!, extractZipImpl);
    if (!rawEntry.ok) return stop(rawEntry.reason);

    // Re-verify source package BEFORE writing supplement.
    const recheck = validateRecoverySource(sourceDir, opts.requestId, opts.sourceCompleteSha256, target, expected);
    if (!recheck.ok) return stop(recheck.reason);

    // Re-verify storage safety & create supplement dir exclusively.
    const reIgnore = ensureRunsGitIgnored(worktreeAbs);
    if (!reIgnore.ok) return stop(reIgnore.reason);
    const finalOutputs = checkRecoveryOutputs(worktreeAbs, relative(worktreeAbs, supplementDir), RECOVERY_SUPPLEMENT_FILES);
    if (!finalOutputs.ok) return stop(finalOutputs.reason);
    const reSym = checkNoSymlinkPath(supplementDir);
    if (!reSym.ok) return stop(reSym.reason);
    try {
      mkdirSync(supplementDir, { mode: 0o700 });
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "EEXIST") return stop("supplement_already_exists");
      return stop("storage_create_failed");
    }

    const observation: RecoveryObservation = {
      schema: RECOVERY_SUPPLEMENT_SCHEMA,
      request_id: source.requestId,
      run_id: runIdStr,
      source_complete_sha256: source.sourceCompleteSha256,
      plan_sha256: source.planSha256,
      job_id: measureJob.id.toString(10),
      build_artifact_id: buildArt.id.toString(10),
      raw_artifact_id: rawArt.id.toString(10),
      build_size_bytes: buildArt.size_in_bytes,
      raw_size_bytes: rawArt.size_in_bytes,
      build_sha256: zipShaByRole.get("build")!,
      raw_sha256: zipShaByRole.get("raw")!,
      get_count: calls.length,
      post_count: 0,
      calls,
    };
    const obsBytes = encodeExactJsonBytes(observation);

    const payloadByFile: Readonly<Record<(typeof RECOVERY_REQUIRED_DATA_FILES)[number], Uint8Array>> = {
      "run.json": runProjectionBytes,
      "jobs.json": jobsProjectionBytes,
      "artifacts.json": artsProjectionBytes,
      "build.zip": zipBytesByRole.get("build")!,
      "raw.zip": zipBytesByRole.get("raw")!,
      "final.json": finalProjectionBytes,
      "observation.json": obsBytes,
    };

    const manifestFiles: CompleteFileEntry[] = [];
    for (const fileName of RECOVERY_REQUIRED_DATA_FILES) {
      const bytes = payloadByFile[fileName];
      writeFileExclusiveAtomic(join(supplementDir, fileName), bytes, true);
      manifestFiles.push({
        path: fileName,
        size: bytes.byteLength,
        sha256: sha256Hex(bytes),
      });
    }

    const completeManifest: RecoverySupplementComplete = {
      schema: RECOVERY_SUPPLEMENT_SCHEMA,
      request_id: source.requestId,
      run_id: runIdStr,
      source_complete_sha256: source.sourceCompleteSha256,
      plan_sha256: source.planSha256,
      result: "consistent",
      original_result: "incomplete",
      history_gap: true,
      job_upload_binding: "unverified",
      independent_witness: false,
      trusted_time: false,
      decision: null,
      files: manifestFiles,
    };
    // Write complete.json LAST.
    writeFileExclusiveAtomic(join(supplementDir, "complete.json"), encodeExactJsonBytes(completeManifest), true);

    // Run the exact same offline replay verifier on the newly written supplement.
    const replayReport = replayRecoverySupplement(supplementDir, target, expected, extractZipImpl);
    const ok = replayReport.result === "consistent" && replayReport.verified_zips === 2;
    return {
      ok,
      status: replayReport.result,
      reason: ok ? "ok" : (replayReport.checks.find((c) => c.status !== "consistent")?.reason ?? "replay_failed"),
      request_id: replayReport.request_id,
      run_id: replayReport.run_id,
      plan_sha256: replayReport.plan_sha256,
      source_complete_sha256: replayReport.source_complete_sha256,
      supplement_sha256: replayReport.supplement_sha256,
      supplement_schema: replayReport.supplement_schema,
      verified_zips: replayReport.verified_zips,
      original_result: "incomplete",
      history_gap: true,
      job_upload_binding: "unverified",
      independent_witness: false,
      trusted_time: false,
      decision: null,
      get_count: transport.getCount,
      post_count: transport.postCount,
      supplement_path: supplementDir,
      exit_code: EXIT_CODE_BY_STATUS[replayReport.result],
    };
  } catch (err) {
    return stop(err instanceof GitHubRestTransportError ? err.code : "recover_failed");
  }
}
