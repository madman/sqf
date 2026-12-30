import {
  DEFAULT_HTTP_TIMEOUT_MS,
  GITHUB_API_HOST,
  GITHUB_JSON_ACCEPT,
  GITHUB_RAW_ACCEPT,
  MAX_JSON_BYTES,
  type CiTransport,
  type CiTransportRequest,
  type CiTransportResponse,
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
  | "transport_stopped"
  | "unexpected_method"
  | "unexpected_order"
  | "invalid_url"
  | "forbidden_host"
  | "unexpected_path"
  | "unexpected_header"
  | "unexpected_request_shape"
  | "response_too_large"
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
