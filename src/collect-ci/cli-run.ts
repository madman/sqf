import { join, resolve } from "node:path";
import type { ExpectedArtifact, ReplayStatus } from "../replay-ci/types.js";
import { EXIT_CODE_BY_STATUS } from "../replay-ci/types.js";
import { executeCiCollection } from "./execute.js";
import {
  createGitHubRestExecutionTransport,
  GitHubRestTransportError,
  readGitHubTokenFromEnv,
} from "./github-rest.js";
import {
  areAllowedStorageHostsValid,
  isLowerUuidV4,
  isSha256Hex,
  stringifyExactJson,
} from "./sanitize.js";
import { B13_74_EXPECTED, PILOT_RUN_TARGET } from "./target.js";
import {
  DEFAULT_DEADLINE_MS,
  DEFAULT_HTTP_TIMEOUT_MS,
  DEFAULT_MAX_PAGES,
  DEFAULT_POLL_INTERVAL_MS,
  MAX_JSON_BYTES,
  MAX_ZIP_BYTES,
  type CiClock,
  type TargetBinding,
} from "./types.js";

export interface ParsedCollectCiRunArgs {
  readonly requestId: string;
  readonly approvedPlanSha256: string;
}

export interface RunCollectCiRunOptions {
  readonly worktreeRoot: string;
  readonly requestId: string;
  readonly approvedPlanSha256: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly target?: TargetBinding;
  readonly expected?: readonly [ExpectedArtifact, ExpectedArtifact];
  readonly fetchImpl?: typeof fetch;
  readonly clock?: CiClock;
  readonly timeoutMs?: number;
  readonly deadlineMs?: number;
  readonly pollIntervalMs?: number;
  readonly maxPages?: number;
  readonly maxJsonBytes?: number;
  readonly maxZipBytes?: number;
  readonly interruptBeforeComplete?: boolean;
}

export type DispatchState = "not_attempted" | "unconfirmed" | "run_id_received";

export interface RunCliOutput {
  readonly ok: boolean;
  readonly status: ReplayStatus | "stop";
  readonly reason: string;
  readonly request_id: string | null;
  readonly run_id: string | null;
  readonly dispatch_state: DispatchState;
  readonly get_count: number;
  readonly post_count: number;
  readonly record_complete: boolean;
  readonly data_complete?: boolean;
  readonly package_path: string | null;
  readonly exit_code: number;
}

function systemClock(): CiClock {
  return {
    nowMs: () => Date.now(),
    monotonicMs: () => Number(process.hrtime.bigint() / 1_000_000n),
    sleep: (ms: number) => new Promise((r) => setTimeout(r, ms)),
  };
}

/**
 * Strictly parse `sqf collect-ci run REQUEST_ID --approve PLAN_SHA256`.
 * Rejects extra args, repeated flags, arbitrary paths, URLs, tokens, or bypass flags.
 */
export function parseCollectCiRunArgs(args: readonly string[]): ParsedCollectCiRunArgs | null {
  if (args.length !== 5) {
    return null;
  }
  if (args[0] !== "collect-ci" || args[1] !== "run" || args[3] !== "--approve") {
    return null;
  }
  const requestId = args[2];
  const approvedPlanSha256 = args[4];
  if (requestId === undefined || approvedPlanSha256 === undefined) {
    return null;
  }
  if (!isLowerUuidV4(requestId) || !isSha256Hex(approvedPlanSha256)) {
    return null;
  }
  return { requestId, approvedPlanSha256 };
}

export function formatRunCliResultJson(result: RunCliOutput): string {
  const { exit_code: _exitCode, ...printable } = result;
  return `${stringifyExactJson(printable)}\n`;
}

export async function runCollectCiRun(opts: RunCollectCiRunOptions): Promise<RunCliOutput> {
  const env = opts.env ?? process.env;
  const target = opts.target ?? PILOT_RUN_TARGET;
  const expected = opts.expected ?? B13_74_EXPECTED;
  const clock = opts.clock ?? systemClock();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const pollIntervalMs = opts.pollIntervalMs ?? DEFAULT_POLL_INTERVAL_MS;
  const maxPages = opts.maxPages ?? DEFAULT_MAX_PAGES;
  const maxJsonBytes = opts.maxJsonBytes ?? MAX_JSON_BYTES;
  const maxZipBytes = opts.maxZipBytes ?? MAX_ZIP_BYTES;

  const stop = (reason: string, getCount = 0, postCount = 0, requestId: string | null = opts.requestId): RunCliOutput => ({
    ok: false,
    status: "stop",
    reason,
    request_id: requestId,
    run_id: null,
    dispatch_state: postCount > 0 ? "unconfirmed" : "not_attempted",
    get_count: getCount,
    post_count: postCount,
    record_complete: false,
    package_path: null,
    exit_code: 1,
  });

  if (!isLowerUuidV4(opts.requestId)) {
    return stop("invalid_request_id", 0, 0, null);
  }
  if (!isSha256Hex(opts.approvedPlanSha256)) {
    return stop("invalid_approved_plan_sha256", 0, 0, opts.requestId);
  }

  // Read token from process environment only.
  const token = readGitHubTokenFromEnv(env);
  if (token === null) {
    return stop("missing_github_token");
  }

  // Fail closed on empty or invalid storage host allowlist BEFORE intent and HTTP.
  if (!areAllowedStorageHostsValid(target.allowed_storage_hosts)) {
    return stop("storage_policy_unconfigured");
  }

  const worktreeAbs = resolve(opts.worktreeRoot);
  const planDir = join(worktreeAbs, ".sqf", "runs", opts.requestId);

  let transport;
  try {
    transport = createGitHubRestExecutionTransport({
      token,
      target,
      ...(opts.fetchImpl !== undefined ? { fetchImpl: opts.fetchImpl } : {}),
      clock,
      timeoutMs,
      deadlineMs,
      maxJsonBytes,
      maxZipBytes,
      expectedRequestId: opts.requestId,
      expectedPlanSha256: opts.approvedPlanSha256,
    });
  } catch (err) {
    const reason = err instanceof GitHubRestTransportError ? err.code : "transport_init_failed";
    return stop(reason);
  }

  let res;
  try {
    res = await executeCiCollection({
      worktreeRoot: worktreeAbs,
      target,
      expected,
      planDir,
      approvedPlanSha256: opts.approvedPlanSha256,
      transport,
      clock,
      executorMode: "live",
      pollIntervalMs,
      deadlineMs,
      maxPages,
      ...(opts.interruptBeforeComplete !== undefined ? { interruptBeforeComplete: opts.interruptBeforeComplete } : {}),
    });
  } catch (err) {
    const reason = err instanceof GitHubRestTransportError ? err.code : "run_failed";
    return stop(reason, transport.getCount, transport.postCount);
  }

  const getCount = transport.getCount;
  const postCount = Math.max(res.postCount, transport.postCount);
  const dispatchState: DispatchState =
    res.runId !== null
      ? "run_id_received"
      : postCount > 0
        ? "unconfirmed"
        : "not_attempted";

  if (res.report === null) {
    return {
      ok: false,
      status: "stop",
      reason: res.reason,
      request_id: res.requestId ?? opts.requestId,
      run_id: res.runId,
      dispatch_state: dispatchState,
      get_count: getCount,
      post_count: postCount,
      record_complete: false,
      package_path: null,
      exit_code: 1,
    };
  }

  // B13.88 #5: Never report ok=true or exit 0 when record_complete is false.
  const effectiveStatus: ReplayStatus =
    !res.recordComplete && res.report.result === "consistent"
      ? "incomplete"
      : res.report.result;

  return {
    ok: res.recordComplete && res.report.result === "consistent",
    status: effectiveStatus,
    reason: !res.recordComplete && res.reason === "ok" ? "record_incomplete" : res.reason,
    request_id: res.requestId ?? opts.requestId,
    run_id: res.runId,
    dispatch_state: dispatchState,
    get_count: getCount,
    post_count: postCount,
    record_complete: res.recordComplete,
    data_complete: res.report.data_complete,
    package_path: planDir,
    exit_code: EXIT_CODE_BY_STATUS[effectiveStatus],
  };
}
