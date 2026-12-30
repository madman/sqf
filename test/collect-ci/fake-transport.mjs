/**
 * In-memory fake GitHub REST + storage transport for B13.75 tests ONLY.
 * Located under test/ so it is never compiled into dist/ or packed into npm.
 */
import { createHash } from "node:crypto";

export const DEFAULT_ALLOWED_STORAGE_HOST = "storage.sqf-probe.invalid";
export const GITHUB_API_HOST = "api.github.com";

export function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

export function utf8(str) {
  return new TextEncoder().encode(str);
}

/**
 * Serialize JSON with raw bigint literals intact (preserving 9007199254740993).
 */
export function jsonBytes(value) {
  const ser = (v) => {
    if (v === null) return "null";
    if (typeof v === "bigint") return v.toString(10);
    if (typeof v === "boolean") return v ? "true" : "false";
    if (typeof v === "number") return String(v);
    if (typeof v === "string") return JSON.stringify(v);
    if (Array.isArray(v)) return `[${v.map(ser).join(",")}]`;
    if (typeof v === "object") {
      return `{${Object.entries(v)
        .filter(([, x]) => x !== undefined)
        .map(([k, x]) => `${JSON.stringify(k)}:${ser(x)}`)
        .join(",")}}`;
    }
    throw new Error(`Unsupported value type: ${typeof v}`);
  };
  return utf8(ser(value));
}

export function createFakeClock(startMs = Date.parse("2026-12-30T09:00:00.000Z")) {
  let now = startMs;
  let mono = 0;
  return {
    nowMs: () => now,
    monotonicMs: () => mono,
    async sleep(ms) {
      now += ms;
      mono += ms;
    },
    advance(ms) {
      now += ms;
      mono += ms;
    },
  };
}

export function createFakeTransport(opts) {
  const {
    target,
    actorId,
    workflowYamlBytes,
    dispatchHandler,
    pollResponses = [],
    jobsPages = [],
    artifactsPages = [],
    artifactZips = new Map(),
    finalRun = null,
    redirectMode = "direct", // "direct" | "approved302" | "unknownHost302" | "second302"
    allowedStorageHost = DEFAULT_ALLOWED_STORAGE_HOST,
    unknownHost = "evil.example.invalid",
    canaryToken = "ghp_CANARY_SECRET_TOKEN_1234567890",
    canarySignedUrl = `https://${DEFAULT_ALLOWED_STORAGE_HOST}/blob?sig=CANARY_SIGNED_URL_SECRET_999`,
    preflightOverride = null,
    pollStatusOverride = null,
    extraHeaders = {},
  } = opts;

  const recorded = [];
  let postCount = 0;
  let pollIdx = 0;

  const allowlistedPaths = new Set([
    "/user",
    `/repos/${target.repository}`,
    `/repos/${target.repository}/git/ref/heads/${target.ref}`,
    `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}`,
    `/repos/${target.repository}/contents/${target.path}`,
    `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}/dispatches`,
  ]);

  const transport = {
    kind: "fixture",
    recorded,
    get postCount() {
      return postCount;
    },
    async request(req) {
      recorded.push({
        method: req.method,
        url: req.url,
        sendCredentials: req.sendCredentials,
        headers: { ...req.headers },
        body: req.body ? Buffer.from(req.body).toString("utf8") : undefined,
      });

      const parsed = new URL(req.url);
      const host = parsed.hostname.toLowerCase();
      const path = parsed.pathname;

      // Storage blob host (for approved 302 redirect)
      if (host === allowedStorageHost.toLowerCase() && req.method === "GET") {
        // Ensure zero credentials / GitHub headers were sent on redirect target!
        if (req.sendCredentials) {
          throw new Error("SECURITY VIOLATION: credentials sent to storage host!");
        }
        const m = /^\/blob\/(\d+)$/.exec(path);
        if (!m) {
          return { status: 404, headers: { ...extraHeaders }, body: utf8("not found") };
        }
        if (redirectMode === "second302") {
          return {
            status: 302,
            headers: { location: `https://${allowedStorageHost}/second`, ...extraHeaders },
            body: utf8(""),
          };
        }
        const idStr = m[1];
        const zip = artifactZips.get(idStr);
        if (!zip) {
          return { status: 404, headers: { ...extraHeaders }, body: utf8("missing zip") };
        }
        return {
          status: 200,
          headers: { "content-type": "application/zip", ...extraHeaders },
          body: new Uint8Array(zip),
        };
      }

      if (host !== GITHUB_API_HOST) {
        throw new Error(`UNEXPECTED HOST IN FAKE TRANSPORT: ${host}`);
      }

      // Check preflight endpoints
      if (req.method === "GET" && path === "/user") {
        const body = preflightOverride?.user ?? { id: actorId };
        return { status: 200, headers: { ...extraHeaders, "x-canary": canaryToken }, body: jsonBytes(body) };
      }
      if (req.method === "GET" && path === `/repos/${target.repository}`) {
        const body = preflightOverride?.repo ?? {
          id: target.repository_id,
          full_name: target.repository,
          default_branch: target.ref,
        };
        return { status: 200, headers: { ...extraHeaders }, body: jsonBytes(body) };
      }
      if (req.method === "GET" && path === `/repos/${target.repository}/git/ref/heads/${target.ref}`) {
        const sha = preflightOverride?.mainSha ?? target.head_sha;
        return { status: 200, headers: { ...extraHeaders }, body: jsonBytes({ object: { sha } }) };
      }
      if (req.method === "GET" && path === `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}`) {
        const body = preflightOverride?.workflow ?? {
          id: target.workflow_id,
          path: target.path,
          state: "active",
        };
        return { status: 200, headers: { ...extraHeaders }, body: jsonBytes(body) };
      }
      if (req.method === "GET" && path === `/repos/${target.repository}/contents/${target.path}`) {
        const bytes = preflightOverride?.workflowYamlBytes ?? workflowYamlBytes;
        return { status: 200, headers: { ...extraHeaders }, body: new Uint8Array(bytes) };
      }

      // Dispatch POST
      if (req.method === "POST" && path === `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}/dispatches`) {
        postCount += 1;
        if (postCount > 1) {
          throw new Error("VIOLATION: more than one POST dispatch attempted!");
        }
        return dispatchHandler(req);
      }

      // Poll / final run
      const runMatch = new RegExp(`^/repos/${target.repository}/actions/runs/(\\d+)$`).exec(path);
      if (req.method === "GET" && runMatch) {
        if (pollStatusOverride !== null) {
          return { status: pollStatusOverride, headers: { ...extraHeaders }, body: jsonBytes({ message: "limited" }) };
        }
        if (pollIdx < pollResponses.length) {
          const item = pollResponses[pollIdx++];
          if (item && item.timeout) {
            return { status: 0, headers: {}, body: utf8(""), timeout: true };
          }
          return { status: 200, headers: { ...extraHeaders }, body: jsonBytes(item) };
        }
        const f = finalRun ?? pollResponses[pollResponses.length - 1];
        return { status: 200, headers: { ...extraHeaders }, body: jsonBytes(f) };
      }

      // Jobs pages
      const jobsMatch = new RegExp(`^/repos/${target.repository}/actions/runs/(\\d+)/attempts/1/jobs$`).exec(path);
      if (req.method === "GET" && jobsMatch) {
        const pageNum = Number(parsed.searchParams.get("page") ?? "1");
        const entry = jobsPages[pageNum - 1];
        if (!entry) {
          return { status: 404, headers: {}, body: utf8("missing page") };
        }
        const headers = { ...extraHeaders };
        if (entry.link) headers.link = entry.link;
        return { status: entry.status ?? 200, headers, body: jsonBytes(entry.body) };
      }

      // Artifacts pages
      const artsMatch = new RegExp(`^/repos/${target.repository}/actions/runs/(\\d+)/artifacts$`).exec(path);
      if (req.method === "GET" && artsMatch) {
        const pageNum = Number(parsed.searchParams.get("page") ?? "1");
        const entry = artifactsPages[pageNum - 1];
        if (!entry) {
          return { status: 404, headers: {}, body: utf8("missing page") };
        }
        const headers = { ...extraHeaders };
        if (entry.link) headers.link = entry.link;
        return { status: entry.status ?? 200, headers, body: jsonBytes(entry.body) };
      }

      // Artifact ZIP download
      const dlMatch = new RegExp(`^/repos/${target.repository}/actions/artifacts/(\\d+)/zip$`).exec(path);
      if (req.method === "GET" && dlMatch) {
        const idStr = dlMatch[1];
        if (redirectMode === "unknownHost302") {
          return {
            status: 302,
            headers: { location: `https://${unknownHost}/blob/${idStr}?sig=CANARY_SIGNED_URL_SECRET_999` },
            body: utf8(""),
          };
        }
        if (redirectMode === "approved302" || redirectMode === "second302") {
          return {
            status: 302,
            headers: { location: `https://${allowedStorageHost}/blob/${idStr}?sig=CANARY_SIGNED_URL_SECRET_999` },
            body: utf8(""),
          };
        }
        const zip = artifactZips.get(idStr);
        if (!zip) {
          return { status: 404, headers: {}, body: utf8("missing zip") };
        }
        return {
          status: 200,
          headers: { "content-type": "application/zip", ...extraHeaders },
          body: new Uint8Array(zip),
        };
      }

      if (!allowlistedPaths.has(path)) {
        throw new Error(`DISALLOWED TRANSPORT CALL: ${req.method} ${req.url}`);
      }
      throw new Error(`UNHANDLED TRANSPORT CALL: ${req.method} ${req.url}`);
    },
  };

  return transport;
}
