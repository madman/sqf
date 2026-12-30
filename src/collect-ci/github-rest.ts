import {
  areAllowedStorageHostsValid,
  getHeaderInsensitive,
  isLowerUuidV4,
  isSha256Hex,
  normalizeArtifactsPageResponse,
  normalizeDispatchResponse,
  parseRootJsonObject,
  validateRedirectUrl,
} from "./sanitize.js";
import {
  DEFAULT_DEADLINE_MS,
  DEFAULT_HTTP_TIMEOUT_MS,
  GITHUB_API_HOST,
  GITHUB_JSON_ACCEPT,
  GITHUB_RAW_ACCEPT,
  MAX_JSON_BYTES,
  MAX_ZIP_BYTES,
  type CiClock,
  type CiTransport,
  type CiTransportRequest,
  type CiTransportResponse,
  type RedirectRejectionReason,
  type TargetBinding,
} from "./types.js";

export const GITHUB_TOKEN_ENV_NAME = "SQF_GITHUB_TOKEN";
export const GITHUB_PLAN_USER_AGENT = "sqf-collect-ci/0.1.0";
export const DEFAULT_PLAN_REQUEST_TIMEOUT_MS = DEFAULT_HTTP_TIMEOUT_MS; // 15s per request
export const DEFAULT_PLAN_RESPONSE_MAX_BYTES = MAX_JSON_BYTES; // 1 MiB per response
export const MAX_PLAN_REQUEST_COUNT = 5;

const TOKEN_FORBIDDEN_CHAR_RE = /[\s\u0000-\u001f\u007f]/;
const HEADER_CONTROL_CHAR_RE = /[\r\n\u0000]/;
const DECIMAL_INT_RE = /^[0-9]+$/;

export type GitHubRestTransportErrorCode =
  | "missing_token"
  | "invalid_token"
  | "invalid_config"
  | "storage_policy_unconfigured"
  | "transport_stopped"
  | "unexpected_method"
  | "unexpected_order"
  | "invalid_url"
  | "forbidden_host"
  | "unexpected_path"
  | "unexpected_header"
  | "unexpected_request_shape"
  | "response_too_large"
  | "deadline_exceeded"
  | "transport_error";

/**
 * Sanitized transport error carrying only a fixed error code.
 * Never embeds tokens, headers, response bodies, or raw network error messages.
 */
export class GitHubRestTransportError extends Error {
  readonly code: GitHubRestTransportErrorCode;

  constructor(code: GitHubRestTransportErrorCode) {
    super(code);
    this.name = "GitHubRestTransportError";
    this.code = code;
  }
}

export interface ExpectedPlanStep {
  readonly index: number;
  readonly method: "GET";
  readonly pathname: string;
  readonly search: string;
  readonly url: string;
  readonly accept: string;
}

export interface GitHubRestPlanTransportOptions {
  readonly token: string;
  readonly target: TargetBinding;
  readonly fetchImpl?: typeof fetch;
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
}

export function readGitHubTokenFromEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = env[GITHUB_TOKEN_ENV_NAME];
  if (typeof raw !== "string" || raw.length === 0) {
    return null;
  }
  if (TOKEN_FORBIDDEN_CHAR_RE.test(raw)) {
    return null;
  }
  return raw;
}

export function buildExpectedPlanSteps(target: TargetBinding): readonly ExpectedPlanStep[] {
  const defs: ReadonlyArray<{ readonly pathname: string; readonly search: string; readonly accept: string }> = [
    {
      pathname: "/user",
      search: "",
      accept: GITHUB_JSON_ACCEPT,
    },
    {
      pathname: `/repos/${target.repository}`,
      search: "",
      accept: GITHUB_JSON_ACCEPT,
    },
    {
      pathname: `/repos/${target.repository}/git/ref/heads/${target.ref}`,
      search: "",
      accept: GITHUB_JSON_ACCEPT,
    },
    {
      pathname: `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}`,
      search: "",
      accept: GITHUB_JSON_ACCEPT,
    },
    {
      pathname: `/repos/${target.repository}/contents/${target.path}`,
      search: `?ref=${target.head_sha}`,
      accept: GITHUB_RAW_ACCEPT,
    },
  ];

  return defs.map((d, index) => ({
    index,
    method: "GET",
    pathname: d.pathname,
    search: d.search,
    url: `https://${GITHUB_API_HOST}${d.pathname}${d.search}`,
    accept: d.accept,
  }));
}

function validateAndNormalizeHeaders(
  headers: Readonly<Record<string, string>>,
  expectedAccept: string,
  expectedApiVersion: string,
): boolean {
  const seen = new Map<string, string>();
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (key !== "accept" && key !== "x-github-api-version") {
      return false;
    }
    if (seen.has(key)) {
      return false;
    }
    if (typeof rawVal !== "string" || HEADER_CONTROL_CHAR_RE.test(rawVal)) {
      return false;
    }
    seen.set(key, rawVal);
  }
  return seen.get("accept") === expectedAccept && seen.get("x-github-api-version") === expectedApiVersion;
}

function parseContentLength(headers: Headers): number | null {
  const raw = headers.get("content-length");
  if (raw === null) return null;
  const trimmed = raw.trim();
  if (!DECIMAL_INT_RE.test(trimmed)) return null;
  const parsed = Number(trimmed);
  if (!Number.isSafeInteger(parsed) || parsed < 0) return null;
  return parsed;
}

async function readStreamWithLimit(
  response: Response,
  maxBytes: number,
  abortPromise: Promise<never>,
): Promise<Uint8Array> {
  const contentLength = parseContentLength(response.headers);
  if (contentLength !== null && contentLength > maxBytes) {
    if (response.body !== null) {
      void response.body.cancel().catch(() => {});
    }
    throw new GitHubRestTransportError("response_too_large");
  }

  if (response.body === null) {
    return new Uint8Array(0);
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const readResult = await Promise.race([reader.read(), abortPromise]);
      if (readResult.done) {
        break;
      }
      const chunk = readResult.value;
      if (!(chunk instanceof Uint8Array)) {
        throw new GitHubRestTransportError("transport_error");
      }
      totalBytes += chunk.byteLength;
      if (totalBytes > maxBytes) {
        throw new GitHubRestTransportError("response_too_large");
      }
      chunks.push(chunk);
    }
  } catch (err) {
    void reader.cancel().catch(() => {});
    throw err;
  } finally {
    reader.releaseLock();
  }

  const out = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

export function createGitHubRestPlanTransport(opts: GitHubRestPlanTransportOptions): CiTransport & { readonly getCount: number } {
  const { target } = opts;
  const token = opts.token;
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_PLAN_REQUEST_TIMEOUT_MS;
  const maxResponseBytes = opts.maxResponseBytes ?? DEFAULT_PLAN_RESPONSE_MAX_BYTES;

  if (typeof token !== "string" || token.length === 0) {
    throw new GitHubRestTransportError("missing_token");
  }
  if (TOKEN_FORBIDDEN_CHAR_RE.test(token)) {
    throw new GitHubRestTransportError("invalid_token");
  }
  if (typeof fetchImpl !== "function") {
    throw new GitHubRestTransportError("invalid_config");
  }
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new GitHubRestTransportError("invalid_config");
  }
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes <= 0) {
    throw new GitHubRestTransportError("invalid_config");
  }

  const steps = buildExpectedPlanSteps(target);
  let nextStepIndex = 0;
  let stopped = false;

  const fail = (code: GitHubRestTransportErrorCode): never => {
    stopped = true;
    throw new GitHubRestTransportError(code);
  };

  return {
    kind: "live",
    get getCount() { return nextStepIndex; },
    async request(req: CiTransportRequest): Promise<CiTransportResponse> {
      if (stopped) {
        throw new GitHubRestTransportError("transport_stopped");
      }

      // 1. Validate method BEFORE attaching credentials or invoking HTTP client.
      if (req.method !== "GET") {
        fail("unexpected_method");
      }

      // 2. Validate exact sequence position (only 5 ordered GET calls allowed).
      if (nextStepIndex >= steps.length) {
        fail("unexpected_order");
      }
      const step = steps[nextStepIndex]!;

      // 3. Validate URL scheme, host, port, credentials, fragment, and exact path/query.
      let parsed: URL;
      try {
        parsed = new URL(req.url);
      } catch {
        stopped = true;
        throw new GitHubRestTransportError("invalid_url");
      }
      if (
        parsed.protocol !== "https:" ||
        parsed.hostname.toLowerCase() !== GITHUB_API_HOST ||
        parsed.host.toLowerCase() !== GITHUB_API_HOST ||
        parsed.username !== "" ||
        parsed.password !== "" ||
        parsed.hash !== ""
      ) {
        fail("forbidden_host");
      }
      if (
        parsed.pathname !== step.pathname ||
        parsed.search !== step.search ||
        req.url !== step.url
      ) {
        fail("unexpected_path");
      }

      // 4. Validate allowlisted request headers and request shape.
      if (!validateAndNormalizeHeaders(req.headers, step.accept, target.api_version)) {
        fail("unexpected_header");
      }
      if (req.sendCredentials !== true || req.body !== undefined) {
        fail("unexpected_request_shape");
      }

      // All checks passed: advance sequence and attach credentials strictly for this request.
      nextStepIndex += 1;

      const controller = new AbortController();
      let timedOut = false;
      let timer: ReturnType<typeof setTimeout> | null = null;
      const abortPromise = new Promise<never>((_, reject) => {
        timer = setTimeout(() => {
          timedOut = true;
          controller.abort();
          reject(new GitHubRestTransportError("transport_error"));
        }, timeoutMs);
      });
      // Prevent unhandled rejection if request finishes before timer fires.
      abortPromise.catch(() => {});

      try {
        const fetchPromise = fetchImpl(step.url, {
          method: "GET",
          headers: {
            accept: step.accept,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          redirect: "manual",
          signal: controller.signal,
        });

        const response = await Promise.race([fetchPromise, abortPromise]);

        if (response.status !== 200) {
          stopped = true;
          if (response.body !== null) {
            void response.body.cancel().catch(() => {});
          }
          const status = response.type === "opaqueredirect" && response.status === 0 ? 302 : response.status;
          return {
            status,
            headers: {},
            body: new Uint8Array(0),
          };
        }

        const body = await readStreamWithLimit(response, maxResponseBytes, abortPromise);
        return {
          status: 200,
          headers: {},
          body,
        };
      } catch (err) {
        stopped = true;
        if (timedOut) {
          return {
            status: 0,
            headers: {},
            body: new Uint8Array(0),
            timeout: true,
          };
        }
        if (err instanceof GitHubRestTransportError) {
          throw err;
        }
        // Never propagate raw HTTP/network error messages (could contain sensitive data).
        throw new GitHubRestTransportError("transport_error");
      } finally {
        if (timer !== null) {
          clearTimeout(timer);
        }
      }
    },
  };
}

export interface GitHubRestExecutionTransportOptions {
  readonly token: string;
  readonly target: TargetBinding;
  readonly fetchImpl?: typeof fetch;
  readonly clock?: CiClock;
  readonly timeoutMs?: number;
  readonly deadlineMs?: number;
  readonly maxJsonBytes?: number;
  readonly maxZipBytes?: number;
  readonly expectedRequestId?: string;
  readonly expectedPlanSha256?: string;
}

export type GitHubRestExecutionTransport = CiTransport & {
  readonly getCount: number;
  readonly postCount: number;
  readonly stopped: boolean;
};

function defaultMonoClock(): CiClock {
  return {
    nowMs: () => Date.now(),
    monotonicMs: () => Number(process.hrtime.bigint() / 1_000_000n),
    sleep: (ms: number) => new Promise((r) => setTimeout(r, ms)),
  };
}

function validatePostHeaders(
  headers: Readonly<Record<string, string>>,
  expectedApiVersion: string,
): boolean {
  const seen = new Map<string, string>();
  for (const [rawKey, rawVal] of Object.entries(headers)) {
    const key = rawKey.toLowerCase();
    if (key !== "accept" && key !== "x-github-api-version" && key !== "content-type") {
      return false;
    }
    if (seen.has(key)) return false;
    if (typeof rawVal !== "string" || HEADER_CONTROL_CHAR_RE.test(rawVal)) return false;
    seen.set(key, rawVal);
  }
  return (
    seen.get("accept") === GITHUB_JSON_ACCEPT &&
    seen.get("x-github-api-version") === expectedApiVersion &&
    seen.get("content-type") === "application/json"
  );
}

function validateEmptyHeaders(headers: Readonly<Record<string, string>>): boolean {
  return Object.keys(headers).length === 0;
}

function validateDispatchBody(
  body: Uint8Array | undefined,
  target: TargetBinding,
  expectedRequestId?: string,
  expectedPlanSha256?: string,
): boolean {
  if (body === undefined || body.byteLength === 0 || body.byteLength > 4096) {
    return false;
  }
  try {
    const obj = parseRootJsonObject(body, "dispatch_body");
    if (obj.size !== 2 || !obj.has("ref") || !obj.has("inputs")) return false;
    const refVal = obj.get("ref");
    if (typeof refVal !== "string" || refVal !== target.ref) return false;
    const inputs = obj.get("inputs");
    if (!(inputs instanceof Map) || inputs.size !== 2) return false;
    const reqId = inputs.get("request_id");
    const planSha = inputs.get("plan_sha256");
    if (typeof reqId !== "string" || !isLowerUuidV4(reqId)) return false;
    if (typeof planSha !== "string" || !isSha256Hex(planSha)) return false;
    if (expectedRequestId !== undefined && reqId !== expectedRequestId) return false;
    if (expectedPlanSha256 !== undefined && planSha !== expectedPlanSha256) return false;
    return true;
  } catch {
    return false;
  }
}

function isValidPaginationQuery(searchParams: URLSearchParams): boolean {
  if (searchParams.getAll("page").length > 1 || searchParams.getAll("per_page").length > 1) {
    return false;
  }
  for (const [k, v] of searchParams.entries()) {
    if (k !== "page" && k !== "per_page") return false;
    if (!/^[1-9][0-9]{0,5}$/.test(v)) return false;
  }
  return true;
}

function isAllowedApiHostUrl(parsed: URL): boolean {
  return (
    parsed.protocol === "https:" &&
    parsed.hostname.toLowerCase() === GITHUB_API_HOST &&
    parsed.host.toLowerCase() === GITHUB_API_HOST &&
    parsed.username === "" &&
    parsed.password === "" &&
    parsed.hash === ""
  );
}

/**
 * Dedicated GitHub REST 2026-03-10 execution transport for `sqf collect-ci run`.
 * Separate from the 5-GET planning transport. Disables redirects and retries, enforces
 * storage allowlisting, phase ordering, stream limits, monotonic deadline, and strict
 * credential isolation (never sends Authorization/Cookie/Referer/GitHub headers to storage hosts).
 */
export function createGitHubRestExecutionTransport(
  opts: GitHubRestExecutionTransportOptions,
): GitHubRestExecutionTransport {
  const { target } = opts;
  const token = opts.token;
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const clock = opts.clock ?? defaultMonoClock();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const maxJsonBytes = opts.maxJsonBytes ?? MAX_JSON_BYTES;
  const maxZipBytes = opts.maxZipBytes ?? MAX_ZIP_BYTES;

  if (typeof token !== "string" || token.length === 0) {
    throw new GitHubRestTransportError("missing_token");
  }
  if (TOKEN_FORBIDDEN_CHAR_RE.test(token)) {
    throw new GitHubRestTransportError("invalid_token");
  }
  if (!areAllowedStorageHostsValid(target.allowed_storage_hosts)) {
    throw new GitHubRestTransportError("storage_policy_unconfigured");
  }
  if (typeof fetchImpl !== "function") {
    throw new GitHubRestTransportError("invalid_config");
  }
  if (
    !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 ||
    !Number.isSafeInteger(deadlineMs) || deadlineMs <= 0 ||
    !Number.isSafeInteger(maxJsonBytes) || maxJsonBytes <= 0 ||
    !Number.isSafeInteger(maxZipBytes) || maxZipBytes <= 0
  ) {
    throw new GitHubRestTransportError("invalid_config");
  }

  const preflightSteps = buildExpectedPlanSteps(target);
  const dispatchPath = `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}/dispatches`;
  const dispatchUrl = `https://${GITHUB_API_HOST}${dispatchPath}`;

  let preflightIndex = 0;
  let getCount = 0;
  let postCount = 0;
  let stopped = false;
  let deadlineMonoStart: number | null = null;
  let runId: bigint | null = null;
  let pendingBlobUrl: string | null = null;
  const allowedArtifactIds = new Set<string>();
  const usedArtifactIds = new Set<string>();

  const fail = (code: GitHubRestTransportErrorCode): never => {
    stopped = true;
    throw new GitHubRestTransportError(code);
  };

  const remainingBudgetMs = (): number => {
    if (deadlineMonoStart === null) return timeoutMs;
    const elapsed = Math.max(0, clock.monotonicMs() - deadlineMonoStart);
    return deadlineMs - elapsed;
  };

  const executeFetch = async (
    url: string,
    method: "GET" | "POST",
    headers: Record<string, string>,
    body: Uint8Array | undefined,
    maxBytes: number,
    effectiveTimeoutMs: number,
    onResponseHeaders?: (res: Response) => Readonly<Record<string, string>>,
    stopOnNon200 = true,
    allow302 = false,
  ): Promise<CiTransportResponse> => {
    const controller = new AbortController();
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const abortPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
        reject(new GitHubRestTransportError("transport_error"));
      }, effectiveTimeoutMs);
    });
    abortPromise.catch(() => {});

    try {
      const init: RequestInit = {
        method,
        headers,
        redirect: "manual",
        signal: controller.signal,
        ...(body !== undefined ? { body: new Uint8Array(body) } : {}),
      };
      const fetchPromise = fetchImpl(url, init);
      const response = await Promise.race([fetchPromise, abortPromise]);

      const rawStatus = response.type === "opaqueredirect" && response.status === 0 ? 302 : response.status;
      if (rawStatus === 403 || rawStatus === 429) {
        stopped = true;
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        return { status: rawStatus, headers: {}, body: new Uint8Array(0) };
      }

      if (allow302 && rawStatus === 302) {
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        const safeHeaders = onResponseHeaders ? onResponseHeaders(response) : {};
        return { status: 302, headers: safeHeaders, body: new Uint8Array(0) };
      }

      if (rawStatus !== 200) {
        if (stopOnNon200) {
          stopped = true;
        }
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        return { status: rawStatus, headers: {}, body: new Uint8Array(0) };
      }

      const respBody = await readStreamWithLimit(response, maxBytes, abortPromise);
      const safeHeaders = onResponseHeaders ? onResponseHeaders(response) : {};
      return { status: 200, headers: safeHeaders, body: respBody };
    } catch (err) {
      stopped = true;
      if (timedOut) {
        return { status: 0, headers: {}, body: new Uint8Array(0), timeout: true };
      }
      if (err instanceof GitHubRestTransportError) {
        throw err;
      }
      throw new GitHubRestTransportError("transport_error");
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  };

  return {
    kind: "live",
    get getCount() { return getCount; },
    get postCount() { return postCount; },
    get stopped() { return stopped; },
    async request(req: CiTransportRequest): Promise<CiTransportResponse> {
      if (stopped) {
        throw new GitHubRestTransportError("transport_stopped");
      }

      const remMs = remainingBudgetMs();
      if (deadlineMonoStart !== null && remMs <= 0) {
        fail("deadline_exceeded");
      }
      const effectiveTimeoutMs = Math.max(1, Math.min(timeoutMs, deadlineMonoStart !== null ? remMs : timeoutMs));

      // Phase 1: Re-verify preflight (exact 5 ordered GETs).
      if (preflightIndex < preflightSteps.length) {
        if (req.method !== "GET") fail("unexpected_method");
        const step = preflightSteps[preflightIndex]!;
        let parsed: URL;
        try {
          parsed = new URL(req.url);
        } catch {
          stopped = true;
          throw new GitHubRestTransportError("invalid_url");
        }
        if (!isAllowedApiHostUrl(parsed)) fail("forbidden_host");
        if (parsed.pathname !== step.pathname || parsed.search !== step.search || req.url !== step.url) {
          fail("unexpected_path");
        }
        if (!validateAndNormalizeHeaders(req.headers, step.accept, target.api_version)) {
          fail("unexpected_header");
        }
        if (req.sendCredentials !== true || req.body !== undefined) {
          fail("unexpected_request_shape");
        }
        preflightIndex += 1;
        getCount += 1;
        return executeFetch(
          step.url,
          "GET",
          {
            accept: step.accept,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          undefined,
          maxJsonBytes,
          effectiveTimeoutMs,
          undefined,
          true,
          false,
        );
      }

      // Phase 2: Exactly one POST dispatch.
      if (postCount === 0) {
        if (req.method !== "POST") fail("unexpected_method");
        let parsed: URL;
        try {
          parsed = new URL(req.url);
        } catch {
          stopped = true;
          throw new GitHubRestTransportError("invalid_url");
        }
        if (!isAllowedApiHostUrl(parsed)) fail("forbidden_host");
        if (parsed.pathname !== dispatchPath || parsed.search !== "" || req.url !== dispatchUrl) {
          fail("unexpected_path");
        }
        if (!validatePostHeaders(req.headers, target.api_version)) fail("unexpected_header");
        if (req.sendCredentials !== true || !validateDispatchBody(req.body, target, opts.expectedRequestId, opts.expectedPlanSha256)) {
          fail("unexpected_request_shape");
        }

        deadlineMonoStart = clock.monotonicMs();
        postCount += 1;
        const postRes = await executeFetch(
          dispatchUrl,
          "POST",
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            "content-type": "application/json",
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          req.body,
          maxJsonBytes,
          effectiveTimeoutMs,
          undefined,
          true,
          false,
        );

        if (postRes.timeout || postRes.status !== 200) {
          stopped = true;
          return postRes;
        }
        try {
          const normalized = normalizeDispatchResponse(postRes.status, postRes.body);
          if (normalized.workflow_run_id === null) {
            stopped = true;
            return postRes;
          }
          runId = normalized.workflow_run_id;
        } catch {
          stopped = true;
          return postRes;
        }
        return postRes;
      }

      // Phase 3: Optional single storage blob GET (immediately following validated 302).
      if (pendingBlobUrl !== null) {
        if (req.method !== "GET") fail("unexpected_method");
        const expectedBlobUrl = pendingBlobUrl;
        pendingBlobUrl = null;
        if (req.url !== expectedBlobUrl) {
          fail("forbidden_host");
        }
        if (req.sendCredentials !== false || req.body !== undefined || !validateEmptyHeaders(req.headers)) {
          fail("unexpected_request_shape");
        }
        // Extra safety re-validation of the blob URL before invoking fetchImpl.
        const blobCheck = validateRedirectUrl(expectedBlobUrl, target.allowed_storage_hosts, "live");
        if (!blobCheck.ok) {
          fail("forbidden_host");
        }
        getCount += 1;
        // Fresh minimal headers: NO Authorization, Cookie, Referer, or GitHub headers!
        return executeFetch(
          expectedBlobUrl,
          "GET",
          {},
          undefined,
          maxZipBytes,
          effectiveTimeoutMs,
          undefined,
          false,
          false,
        );
      }

      // Phase 4: Authenticated GETs against api.github.com for verified runId / artifactIds only.
      if (runId === null) {
        fail("unexpected_order");
      }
      if (req.method !== "GET") fail("unexpected_method");
      let parsed: URL;
      try {
        parsed = new URL(req.url);
      } catch {
        stopped = true;
        throw new GitHubRestTransportError("invalid_url");
      }
      if (!isAllowedApiHostUrl(parsed)) fail("forbidden_host");
      if (!validateAndNormalizeHeaders(req.headers, GITHUB_JSON_ACCEPT, target.api_version)) {
        fail("unexpected_header");
      }
      if (req.sendCredentials !== true || req.body !== undefined) {
        fail("unexpected_request_shape");
      }

      const runIdStr = runId!.toString(10);
      const runPath = `/repos/${target.repository}/actions/runs/${runIdStr}`;
      const jobsPath = `${runPath}/attempts/1/jobs`;
      const artsPath = `${runPath}/artifacts`;
      const dlPrefix = `/repos/${target.repository}/actions/artifacts/`;
      const dlSuffix = "/zip";

      // 4a. GET /runs/{id} (poll or final_run)
      if (parsed.pathname === runPath && parsed.search === "") {
        getCount += 1;
        return executeFetch(
          req.url,
          "GET",
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          undefined,
          maxJsonBytes,
          effectiveTimeoutMs,
          undefined,
          false,
          false,
        );
      }

      // 4b. GET /runs/{id}/attempts/1/jobs
      if (parsed.pathname === jobsPath && isValidPaginationQuery(parsed.searchParams)) {
        getCount += 1;
        return executeFetch(
          req.url,
          "GET",
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          undefined,
          maxJsonBytes,
          effectiveTimeoutMs,
          (res) => {
            const link = res.headers.get("link");
            return link !== null ? { link } : {};
          },
          false,
          false,
        );
      }

      // 4c. GET /runs/{id}/artifacts
      if (parsed.pathname === artsPath && isValidPaginationQuery(parsed.searchParams)) {
        getCount += 1;
        const res = await executeFetch(
          req.url,
          "GET",
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          undefined,
          maxJsonBytes,
          effectiveTimeoutMs,
          (r) => {
            const link = r.headers.get("link");
            return link !== null ? { link } : {};
          },
          false,
          false,
        );
        if (res.status === 200) {
          try {
            const page = normalizeArtifactsPageResponse(res.body);
            const expectedBuild = `sqf-build-${runIdStr}-1`;
            const expectedRaw = `sqf-raw-${runIdStr}-1`;
            for (const art of page.artifacts) {
              if (
                !art.expired &&
                art.run_id === runId &&
                art.repository_id === target.repository_id &&
                art.head_sha === target.head_sha &&
                (art.name === expectedBuild || art.name === expectedRaw)
              ) {
                allowedArtifactIds.add(art.id.toString(10));
              }
            }
          } catch {
            // Invalid artifacts page will be handled by executeCiCollection.
          }
        }
        return res;
      }

      // 4d. GET /artifacts/{verified_id}/zip
      if (
        parsed.search === "" &&
        parsed.pathname.startsWith(dlPrefix) &&
        parsed.pathname.endsWith(dlSuffix)
      ) {
        const idStr = parsed.pathname.slice(dlPrefix.length, parsed.pathname.length - dlSuffix.length);
        if (!DECIMAL_INT_RE.test(idStr) || !allowedArtifactIds.has(idStr) || usedArtifactIds.has(idStr)) {
          fail("unexpected_path");
        }
        usedArtifactIds.add(idStr);
        getCount += 1;
        let redirectError: RedirectRejectionReason | undefined;
        const dlRes = await executeFetch(
          req.url,
          "GET",
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          undefined,
          maxZipBytes,
          effectiveTimeoutMs,
          (r) => {
            if (r.status === 302) {
              const loc = getHeaderInsensitive(
                Object.fromEntries(r.headers.entries()),
                "location",
              );
              const validated = validateRedirectUrl(loc, target.allowed_storage_hosts, "live");
              if (validated.ok) {
                pendingBlobUrl = validated.url.toString();
                return { location: validated.url.toString() };
              }
              // Never return an invalid/unapproved Location header value; only the fixed code.
              redirectError = validated.reason as RedirectRejectionReason;
              return {};
            }
            return {};
          },
          false,
          true,
        );
        return redirectError !== undefined ? { ...dlRes, redirectError } : dlRes;
      }

      stopped = true;
      throw new GitHubRestTransportError("unexpected_path");
    },
  };
}

export interface GitHubRestRecoveryTransportOptions {
  readonly token: string;
  readonly target: TargetBinding;
  readonly runId: bigint;
  readonly fetchImpl?: typeof fetch;
  readonly clock?: CiClock;
  readonly timeoutMs?: number;
  readonly deadlineMs?: number;
  readonly maxJsonBytes?: number;
  readonly maxZipBytes?: number;
}

export type GitHubRestRecoveryTransport = CiTransport & {
  readonly getCount: number;
  readonly postCount: number;
  readonly stopped: boolean;
};

/**
 * Dedicated GET-only GitHub REST transport for `sqf collect-ci recover`.
 * Completely separate from dispatch execution and planning transports.
 * Never permits POST, never follows redirects automatically, allows at most
 * one validated 302 per artifact ZIP to target.allowed_storage_hosts, forbids
 * second redirects, and isolates credentials strictly to api.github.com.
 */
export function createGitHubRestRecoveryTransport(
  opts: GitHubRestRecoveryTransportOptions,
): GitHubRestRecoveryTransport {
  const { target, runId } = opts;
  const token = opts.token;
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;
  const clock = opts.clock ?? defaultMonoClock();
  const timeoutMs = opts.timeoutMs ?? DEFAULT_HTTP_TIMEOUT_MS;
  const deadlineMs = opts.deadlineMs ?? DEFAULT_DEADLINE_MS;
  const maxJsonBytes = opts.maxJsonBytes ?? MAX_JSON_BYTES;
  const maxZipBytes = opts.maxZipBytes ?? MAX_ZIP_BYTES;

  if (typeof token !== "string" || token.length === 0) {
    throw new GitHubRestTransportError("missing_token");
  }
  if (TOKEN_FORBIDDEN_CHAR_RE.test(token)) {
    throw new GitHubRestTransportError("invalid_token");
  }
  if (!areAllowedStorageHostsValid(target.allowed_storage_hosts)) {
    throw new GitHubRestTransportError("storage_policy_unconfigured");
  }
  if (typeof runId !== "bigint" || runId <= 0n) {
    throw new GitHubRestTransportError("invalid_config");
  }
  if (typeof fetchImpl !== "function") {
    throw new GitHubRestTransportError("invalid_config");
  }
  if (
    !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0 ||
    !Number.isSafeInteger(deadlineMs) || deadlineMs <= 0 ||
    !Number.isSafeInteger(maxJsonBytes) || maxJsonBytes <= 0 ||
    !Number.isSafeInteger(maxZipBytes) || maxZipBytes <= 0
  ) {
    throw new GitHubRestTransportError("invalid_config");
  }

  const runIdStr = runId.toString(10);
  const runPath = `/repos/${target.repository}/actions/runs/${runIdStr}`;
  const jobsPath = `${runPath}/attempts/1/jobs`;
  const artsPath = `${runPath}/artifacts`;
  const dlPrefix = `/repos/${target.repository}/actions/artifacts/`;
  const dlSuffix = "/zip";

  const deadlineStart = clock.monotonicMs();
  let getCount = 0;
  let stopped = false;
  let pendingBlobUrl: string | null = null;
  const allowedArtifactIds = new Set<string>();
  const usedArtifactIds = new Set<string>();

  const fail = (code: GitHubRestTransportErrorCode): never => {
    stopped = true;
    throw new GitHubRestTransportError(code);
  };

  const remainingBudgetMs = (): number => {
    const elapsed = Math.max(0, clock.monotonicMs() - deadlineStart);
    return deadlineMs - elapsed;
  };

  const executeGet = async (
    url: string,
    headers: Record<string, string>,
    maxBytes: number,
    effectiveTimeoutMs: number,
    onResponseHeaders?: (res: Response) => Readonly<Record<string, string>>,
    allow302 = false,
    rejectAnyRedirect = false,
  ): Promise<CiTransportResponse> => {
    const controller = new AbortController();
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | null = null;
    const abortPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => {
        timedOut = true;
        controller.abort();
        reject(new GitHubRestTransportError("transport_error"));
      }, effectiveTimeoutMs);
    });
    abortPromise.catch(() => {});

    try {
      const fetchPromise = fetchImpl(url, {
        method: "GET",
        headers,
        redirect: "manual",
        signal: controller.signal,
      });
      const response = await Promise.race([fetchPromise, abortPromise]);
      const rawStatus = response.type === "opaqueredirect" && response.status === 0 ? 302 : response.status;

      if (rawStatus === 403 || rawStatus === 429) {
        stopped = true;
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        return { status: rawStatus, headers: {}, body: new Uint8Array(0) };
      }

      if (rejectAnyRedirect && rawStatus >= 300 && rawStatus < 400) {
        stopped = true;
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        return {
          status: rawStatus,
          headers: {},
          body: new Uint8Array(0),
          redirectError: "second_redirect_forbidden",
        };
      }

      if (allow302 && rawStatus === 302) {
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        const safeHeaders = onResponseHeaders ? onResponseHeaders(response) : {};
        return { status: 302, headers: safeHeaders, body: new Uint8Array(0) };
      }

      if (rawStatus !== 200) {
        stopped = true;
        if (response.body !== null) {
          void response.body.cancel().catch(() => {});
        }
        return { status: rawStatus, headers: {}, body: new Uint8Array(0) };
      }

      const respBody = await readStreamWithLimit(response, maxBytes, abortPromise);
      const safeHeaders = onResponseHeaders ? onResponseHeaders(response) : {};
      return { status: 200, headers: safeHeaders, body: respBody };
    } catch (err) {
      stopped = true;
      if (timedOut) {
        return { status: 0, headers: {}, body: new Uint8Array(0), timeout: true };
      }
      if (err instanceof GitHubRestTransportError) {
        throw err;
      }
      throw new GitHubRestTransportError("transport_error");
    } finally {
      if (timer !== null) {
        clearTimeout(timer);
      }
    }
  };

  return {
    kind: "live",
    get getCount() { return getCount; },
    get postCount() { return 0; },
    get stopped() { return stopped; },
    async request(req: CiTransportRequest): Promise<CiTransportResponse> {
      if (stopped) {
        throw new GitHubRestTransportError("transport_stopped");
      }
      // Strictly GET-only: POST and any other method are unconditionally forbidden.
      if (req.method !== "GET") {
        fail("unexpected_method");
      }

      const remMs = remainingBudgetMs();
      if (remMs <= 0) {
        fail("deadline_exceeded");
      }
      const effectiveTimeoutMs = Math.max(1, Math.min(timeoutMs, remMs));

      // Storage blob GET immediately following one validated 302.
      if (pendingBlobUrl !== null) {
        const expectedBlobUrl = pendingBlobUrl;
        pendingBlobUrl = null;
        if (req.url !== expectedBlobUrl) {
          fail("forbidden_host");
        }
        if (req.sendCredentials !== false || req.body !== undefined || !validateEmptyHeaders(req.headers)) {
          fail("unexpected_request_shape");
        }
        const blobCheck = validateRedirectUrl(expectedBlobUrl, target.allowed_storage_hosts, "live");
        if (!blobCheck.ok) {
          fail("forbidden_host");
        }
        getCount += 1;
        // Zero credentials, zero cookies, zero GitHub headers, forbid any second redirect.
        return executeGet(
          expectedBlobUrl,
          {},
          maxZipBytes,
          effectiveTimeoutMs,
          undefined,
          false,
          true,
        );
      }

      // GitHub API GETs strictly for the pinned runId and verified eligible artifact IDs.
      let parsed: URL;
      try {
        parsed = new URL(req.url);
      } catch {
        stopped = true;
        throw new GitHubRestTransportError("invalid_url");
      }
      if (!isAllowedApiHostUrl(parsed)) fail("forbidden_host");
      if (!validateAndNormalizeHeaders(req.headers, GITHUB_JSON_ACCEPT, target.api_version)) {
        fail("unexpected_header");
      }
      if (req.sendCredentials !== true || req.body !== undefined) {
        fail("unexpected_request_shape");
      }

      // GET /runs/{run_id} (initial or final run)
      if (parsed.pathname === runPath && parsed.search === "") {
        getCount += 1;
        return executeGet(
          req.url,
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          maxJsonBytes,
          effectiveTimeoutMs,
          undefined,
          false,
          false,
        );
      }

      // GET /runs/{run_id}/attempts/1/jobs
      if (parsed.pathname === jobsPath && isValidPaginationQuery(parsed.searchParams)) {
        getCount += 1;
        return executeGet(
          req.url,
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          maxJsonBytes,
          effectiveTimeoutMs,
          (res) => {
            const link = res.headers.get("link");
            return link !== null ? { link } : {};
          },
          false,
          false,
        );
      }

      // GET /runs/{run_id}/artifacts
      if (parsed.pathname === artsPath && isValidPaginationQuery(parsed.searchParams)) {
        getCount += 1;
        const res = await executeGet(
          req.url,
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          maxJsonBytes,
          effectiveTimeoutMs,
          (r) => {
            const link = r.headers.get("link");
            return link !== null ? { link } : {};
          },
          false,
          false,
        );
        if (res.status === 200) {
          try {
            const page = normalizeArtifactsPageResponse(res.body);
            const expectedBuild = `sqf-build-${runIdStr}-1`;
            const expectedRaw = `sqf-raw-${runIdStr}-1`;
            for (const art of page.artifacts) {
              if (
                !art.expired &&
                art.run_id === runId &&
                art.repository_id === target.repository_id &&
                art.head_sha === target.head_sha &&
                (art.name === expectedBuild || art.name === expectedRaw)
              ) {
                allowedArtifactIds.add(art.id.toString(10));
              }
            }
          } catch {
            // Handled by caller.
          }
        }
        return res;
      }

      // GET /artifacts/{verified_id}/zip
      if (
        parsed.search === "" &&
        parsed.pathname.startsWith(dlPrefix) &&
        parsed.pathname.endsWith(dlSuffix)
      ) {
        const idStr = parsed.pathname.slice(dlPrefix.length, parsed.pathname.length - dlSuffix.length);
        if (!DECIMAL_INT_RE.test(idStr) || !allowedArtifactIds.has(idStr) || usedArtifactIds.has(idStr)) {
          fail("unexpected_path");
        }
        usedArtifactIds.add(idStr);
        getCount += 1;
        let redirectError: RedirectRejectionReason | undefined;
        const dlRes = await executeGet(
          req.url,
          {
            accept: GITHUB_JSON_ACCEPT,
            "x-github-api-version": target.api_version,
            authorization: `Bearer ${token}`,
            "user-agent": GITHUB_PLAN_USER_AGENT,
          },
          maxZipBytes,
          effectiveTimeoutMs,
          (r) => {
            if (r.status === 302) {
              const loc = getHeaderInsensitive(
                Object.fromEntries(r.headers.entries()),
                "location",
              );
              const validated = validateRedirectUrl(loc, target.allowed_storage_hosts, "live");
              if (validated.ok) {
                pendingBlobUrl = validated.url.toString();
                return { location: validated.url.toString() };
              }
              redirectError = validated.reason as RedirectRejectionReason;
              return {};
            }
            return {};
          },
          true,
          false,
        );
        return redirectError !== undefined ? { ...dlRes, redirectError } : dlRes;
      }

      stopped = true;
      throw new GitHubRestTransportError("unexpected_path");
    },
  };
}
