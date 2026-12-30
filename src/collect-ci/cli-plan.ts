import { randomUUID } from "node:crypto";
import { join } from "node:path";
import {
  createGitHubRestPlanTransport,
  DEFAULT_PLAN_REQUEST_TIMEOUT_MS,
  DEFAULT_PLAN_RESPONSE_MAX_BYTES,
  GitHubRestTransportError,
  MAX_PLAN_REQUEST_COUNT,
  readGitHubTokenFromEnv,
} from "./github-rest.js";
import { planCiCollection } from "./plan.js";
import { stringifyExactJson } from "./sanitize.js";
import { B13_74_EXPECTED, B13_74_TARGET } from "./target.js";
import { DEFAULT_PLAN_TTL_MS, type CiClock, type CiUuidGenerator, type TargetBinding } from "./types.js";
import type { ExpectedArtifact } from "../replay-ci/types.js";

export interface RunCollectCiPlanOptions {
  readonly worktreeRoot: string;
  readonly env?: NodeJS.ProcessEnv;
  readonly target?: TargetBinding;
  readonly expected?: readonly [ExpectedArtifact, ExpectedArtifact];
  readonly fetchImpl?: typeof fetch;
  readonly clock?: CiClock;
  readonly uuid?: CiUuidGenerator;
  readonly ttlMs?: number;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
}

export interface PlanCliSuccess {
  readonly ok: true;
  readonly schema: "sqf-ci-plan/2";
  readonly status: "planned";
  readonly evidence_collected: false;
  readonly dispatched: false;
  readonly origin: "github_rest";
  readonly mode: "live";
  readonly api_version: string;
  readonly repository: string;
  readonly repository_id: string;
  readonly ref: string;
  readonly head_sha: string;
  readonly workflow_id: string;
  readonly workflow_path: string;
  readonly workflow_sha256: string;
  readonly actor_id: string;
  readonly request_id: string;
  readonly plan_path: string;
  readonly plan_sha256: string;
  readonly created_at: string;
  readonly expires_at: string;
  readonly get_count: number;
  readonly post_count: 0;
  readonly limits: {
    readonly timeout_ms: number;
    readonly max_response_bytes: number;
    readonly max_requests: number;
    readonly retries: 0;
    readonly redirects: 0;
  };
  readonly note: string;
}

export interface PlanCliStop {
  readonly ok: false;
  readonly status: "stop";
  readonly evidence_collected: false;
  readonly dispatched: false;
  readonly reason: string;
  readonly get_count: number;
  readonly post_count: 0;
}

export type PlanCliResult = PlanCliSuccess | PlanCliStop;

function systemClock(): CiClock {
  return {
    nowMs: () => Date.now(),
    monotonicMs: () => Number(process.hrtime.bigint() / 1_000_000n),
    sleep: (ms: number) => new Promise((resolve) => setTimeout(resolve, ms)),
  };
}

export function formatPlanCliResultJson(result: PlanCliResult): string {
  return `${stringifyExactJson(result)}\n`;
}

export async function runCollectCiPlan(opts: RunCollectCiPlanOptions): Promise<PlanCliResult> {
  const env = opts.env ?? process.env;
  const target = opts.target ?? B13_74_TARGET;
  const expected = opts.expected ?? B13_74_EXPECTED;
  const clock = opts.clock ?? systemClock();
  const uuid = opts.uuid ?? (() => randomUUID());
  const timeoutMs = opts.timeoutMs ?? DEFAULT_PLAN_REQUEST_TIMEOUT_MS;
  const maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_PLAN_RESPONSE_MAX_BYTES;
  const ttlMs = opts.ttlMs ?? DEFAULT_PLAN_TTL_MS;

  // Read token from process environment only. Stop before any network or storage access.
  const token = readGitHubTokenFromEnv(env);
  if (token === null) {
    return {
      ok: false,
      status: "stop",
      evidence_collected: false,
      dispatched: false,
      reason: "missing_github_token",
      get_count: 0,
      post_count: 0,
    };
  }

  let transport;
  try {
    transport = createGitHubRestPlanTransport({
      token,
      target,
      ...(opts.fetchImpl !== undefined ? { fetchImpl: opts.fetchImpl } : {}),
      timeoutMs,
      maxResponseBytes,
    });
  } catch (err) {
    const reason = err instanceof GitHubRestTransportError ? err.code : "transport_init_failed";
    return {
      ok: false,
      status: "stop",
      evidence_collected: false,
      dispatched: false,
      reason,
      get_count: 0,
      post_count: 0,
    };
  }

  let res;
  try {
    res = await planCiCollection({
      worktreeRoot: opts.worktreeRoot,
      target,
      expected,
      transport,
      clock,
      uuid,
      ttlMs,
    });
  } catch (err) {
    const reason = err instanceof GitHubRestTransportError ? err.code : "plan_failed";
    return {
      ok: false,
      status: "stop",
      evidence_collected: false,
      dispatched: false,
      reason,
      get_count: transport.getCount,
      post_count: 0,
    };
  }

  if (!res.ok || res.plan === null || res.planDir === null || res.requestId === null || res.planSha256 === null) {
    return {
      ok: false,
      status: "stop",
      evidence_collected: false,
      dispatched: false,
      reason: res.reason,
      get_count: res.calls.length,
      post_count: 0,
    };
  }

  return {
    ok: true,
    schema: res.plan.schema,
    status: "planned",
    evidence_collected: false,
    dispatched: false,
    origin: "github_rest",
    mode: "live",
    api_version: res.plan.api_version,
    repository: res.plan.repository,
    repository_id: res.plan.repository_id.toString(10),
    ref: res.plan.ref,
    head_sha: res.plan.head_sha,
    workflow_id: res.plan.workflow_id.toString(10),
    workflow_path: res.plan.path,
    workflow_sha256: res.plan.workflow_sha256,
    actor_id: res.plan.actor_id.toString(10),
    request_id: res.requestId,
    plan_path: join(res.planDir, "plan.json"),
    plan_sha256: res.planSha256,
    created_at: res.plan.created_at,
    expires_at: res.plan.expires_at,
    get_count: res.calls.length,
    post_count: 0,
    limits: {
      timeout_ms: timeoutMs,
      max_response_bytes: maxResponseBytes,
      max_requests: MAX_PLAN_REQUEST_COUNT,
      retries: 0,
      redirects: 0,
    },
    note: "Plan created for review only. No workflow was dispatched and no evidence was collected.",
  };
}
