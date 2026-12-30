import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

import { formatPlanCliResultJson, runCollectCiPlan } from "../dist/collect-ci/cli-plan.js";
import { executeCiCollection } from "../dist/collect-ci/execute.js";
import {
  buildExpectedPlanSteps,
  createGitHubRestPlanTransport,
  GitHubRestTransportError,
  readGitHubTokenFromEnv,
} from "../dist/collect-ci/github-rest.js";
import { planCiCollection } from "../dist/collect-ci/plan.js";
import { B13_74_EXPECTED, B13_74_TARGET } from "../dist/collect-ci/target.js";
import { GITHUB_JSON_ACCEPT, GITHUB_RAW_ACCEPT } from "../dist/collect-ci/types.js";

const CLI = resolve(process.cwd(), "dist/cli.js");
const SYNTHETIC_TOKEN = "ghp_SYNTHETIC_TEST_TOKEN_DO_NOT_LEAK_987654";
const SECRET_USER_EMAIL = "operator-private-secret@example.invalid";
const SECRET_USER_LOGIN = "private-operator-login-marker";
const BIG_ACTOR_ID = 9007199254740993123n; // > 2^53 (Number.MAX_SAFE_INTEGER)
const FIXED_UUID = "11111111-2222-4333-8444-555555555555";
const FIXED_NOW_MS = Date.parse("2026-12-30T18:00:00.000Z");

const SYNTHETIC_YAML_BYTES = new TextEncoder().encode("name: ci-probe\non: workflow_dispatch\n");
const SYNTHETIC_YAML_SHA = createHash("sha256").update(SYNTHETIC_YAML_BYTES).digest("hex");

const TEST_TARGET = {
  ...B13_74_TARGET,
  workflow_sha256: SYNTHETIC_YAML_SHA,
};

function makeFixedClock(startMs = FIXED_NOW_MS) {
  let now = startMs;
  let mono = 100;
  return {
    nowMs: () => now,
    monotonicMs: () => {
      mono += 5;
      return mono;
    },
    sleep: async (ms) => {
      now += ms;
    },
  };
}

function sha256Hex(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function makeTempDir() {
  return mkdtempSync(join(tmpdir(), "sqf-b1381-"));
}

function jsonResponse(rawText, status = 200, extraHeaders = {}) {
  return new Response(rawText, {
    status,
    headers: { "content-type": "application/json", ...extraHeaders },
  });
}

function bytesResponse(bytes, status = 200, extraHeaders = {}) {
  return new Response(bytes, {
    status,
    headers: { "content-type": "application/octet-stream", ...extraHeaders },
  });
}

function makeContentsJsonWrapper(rawBytes) {
  return JSON.stringify({
    name: "ci-probe.yml",
    path: TEST_TARGET.path,
    sha: "deadbeef",
    size: rawBytes.byteLength,
    encoding: "base64",
    content: Buffer.from(rawBytes).toString("base64"),
  });
}

function makeHappyFakeFetch(target = TEST_TARGET, overrides = {}) {
  const recorded = [];
  const actorIdStr = (overrides.actorId ?? BIG_ACTOR_ID).toString(10);
  const repoIdStr = (overrides.repoId ?? target.repository_id).toString(10);
  const refSha = overrides.refSha ?? target.head_sha;
  const wfIdStr = (overrides.wfId ?? target.workflow_id).toString(10);
  const wfState = overrides.wfState ?? "active";
  const yamlBytes = overrides.yamlBytes ?? SYNTHETIC_YAML_BYTES;

  const fetchImpl = async (url, init) => {
    const reqInit = init ?? {};
    const headersObj = reqInit.headers ?? {};
    recorded.push({
      url: String(url),
      method: reqInit.method,
      redirect: reqInit.redirect,
      headers: { ...headersObj },
      hasSignal: reqInit.signal instanceof AbortSignal,
    });

    if (overrides.onRequest) {
      const custom = await overrides.onRequest(recorded.length, String(url), reqInit);
      if (custom !== undefined) return custom;
    }

    const u = new URL(String(url));
    if (u.pathname === "/user") {
      return jsonResponse(
        `{"id":${actorIdStr},"login":"${SECRET_USER_LOGIN}","email":"${SECRET_USER_EMAIL}"}`,
      );
    }
    if (u.pathname === `/repos/${target.repository}`) {
      return jsonResponse(
        `{"id":${repoIdStr},"full_name":"${target.repository}","default_branch":"main"}`,
      );
    }
    if (u.pathname === `/repos/${target.repository}/git/ref/heads/${target.ref}`) {
      return jsonResponse(`{"ref":"refs/heads/${target.ref}","object":{"sha":"${refSha}"}}`);
    }
    if (u.pathname === `/repos/${target.repository}/actions/workflows/${wfIdStr}`) {
      return jsonResponse(`{"id":${wfIdStr},"path":"${target.path}","state":"${wfState}"}`);
    }
    if (u.pathname === `/repos/${target.repository}/contents/${target.path}`) {
      const accept = headersObj.accept ?? headersObj.Accept;
      if (accept === GITHUB_RAW_ACCEPT) {
        return bytesResponse(yamlBytes);
      }
      // Standard JSON Accept returns a JSON wrapper (NOT raw YAML bytes).
      return jsonResponse(makeContentsJsonWrapper(yamlBytes));
    }
    return jsonResponse(`{"message":"unexpected"}`, 404);
  };

  return { fetchImpl, recorded };
}

function assertNoLeak(text) {
  assert.equal(text.includes(SYNTHETIC_TOKEN), false, "synthetic token leaked!");
  assert.equal(text.includes(SECRET_USER_EMAIL), false, "/user email leaked!");
  assert.equal(text.includes(SECRET_USER_LOGIN), false, "/user login leaked!");
}

test("B13.74 target has empty allowed_storage_hosts for planning", () => {
  assert.equal(B13_74_TARGET.repository, "madman/sqf-probe");
  assert.equal(B13_74_TARGET.repository_id, 1515688789n);
  assert.equal(B13_74_TARGET.workflow_id, 474115480n);
  assert.equal(B13_74_TARGET.path, ".github/workflows/ci-probe.yml");
  assert.equal(B13_74_TARGET.ref, "main");
  assert.equal(B13_74_TARGET.api_version, "2026-03-10");
  assert.deepEqual(B13_74_TARGET.allowed_storage_hosts, []);
  assert.equal(B13_74_EXPECTED[0].size, 82n);
  assert.equal(B13_74_EXPECTED[1].size, 16n);
});

test("readGitHubTokenFromEnv rejects missing, empty, whitespace, and control chars", () => {
  assert.equal(readGitHubTokenFromEnv({}), null);
  assert.equal(readGitHubTokenFromEnv({ SQF_GITHUB_TOKEN: "" }), null);
  assert.equal(readGitHubTokenFromEnv({ SQF_GITHUB_TOKEN: "   " }), null);
  assert.equal(readGitHubTokenFromEnv({ SQF_GITHUB_TOKEN: "abc\ndef" }), null);
  assert.equal(readGitHubTokenFromEnv({ SQF_GITHUB_TOKEN: "abc def" }), null);
  assert.equal(readGitHubTokenFromEnv({ SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN }), SYNTHETIC_TOKEN);
});

test("happy path: 5 GET, 0 POST, exact order & headers, independent digest, bigint actor_id > 2^53", async () => {
  const workDir = makeTempDir();
  try {
    const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, { actorId: BIG_ACTOR_ID });
    const res = await runCollectCiPlan({
      worktreeRoot: workDir,
      env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
      target: TEST_TARGET,
      expected: B13_74_EXPECTED,
      fetchImpl,
      clock: makeFixedClock(),
      uuid: () => FIXED_UUID,
    });

    assert.equal(res.ok, true);
    assert.equal(res.status, "planned");
    assert.equal(res.evidence_collected, false);
    assert.equal(res.dispatched, false);
    assert.equal(res.origin, "github_rest");
    assert.equal(res.mode, "live");
    assert.equal(res.schema, "sqf-ci-plan/2");
    assert.equal(res.request_id, FIXED_UUID);
    assert.equal(res.actor_id, BIG_ACTOR_ID.toString(10));
    assert.equal(res.repository_id, TEST_TARGET.repository_id.toString(10));
    assert.equal(res.workflow_id, TEST_TARGET.workflow_id.toString(10));
    assert.equal(res.get_count, 5);
    assert.equal(res.post_count, 0);
    assert.equal(Date.parse(res.expires_at) - Date.parse(res.created_at), 30 * 60 * 1000);

    // Check exact 5 requests in order
    const expectedSteps = buildExpectedPlanSteps(TEST_TARGET);
    assert.equal(recorded.length, 5);
    for (let i = 0; i < 5; i += 1) {
      assert.equal(recorded[i].method, "GET");
      assert.equal(recorded[i].url, expectedSteps[i].url);
      assert.equal(recorded[i].redirect, "manual");
      assert.equal(recorded[i].hasSignal, true);
      assert.equal(recorded[i].headers["x-github-api-version"], TEST_TARGET.api_version);
      assert.equal(recorded[i].headers.authorization, `Bearer ${SYNTHETIC_TOKEN}`);
      assert.equal(recorded[i].headers.accept, i === 4 ? GITHUB_RAW_ACCEPT : GITHUB_JSON_ACCEPT);
    }

    // Independent SHA-256 verification of exact plan.json bytes and bigint token preservation
    const planBytes = readFileSync(res.plan_path);
    assert.equal(sha256Hex(planBytes), res.plan_sha256);
    const planText = planBytes.toString("utf8");
    assert.ok(planText.includes(`"actor_id":${BIG_ACTOR_ID.toString(10)}`));
    assert.ok(planText.includes(`"origin":"github_rest"`));
    assert.ok(planText.includes(`"mode":"live"`));

    // Check no leaks in formatted stdout or any saved file under .sqf/runs/<id>
    assertNoLeak(formatPlanCliResultJson(res));
    const runDir = join(workDir, ".sqf", "runs", FIXED_UUID);
    for (const file of readdirSync(runDir)) {
      assertNoLeak(readFileSync(join(runDir, file), "utf8"));
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("Contents Accept header: JSON wrapper stops planCiCollection; executeCiCollection also sends raw+json", async () => {
  const workDir = makeTempDir();
  try {
    // 1. Simulate a transport where Contents returns a JSON wrapper for standard JSON Accept.
    const seenAccepts = [];
    const wrapperTransport = {
      kind: "live",
      async request(req) {
        const u = new URL(req.url);
        const accept = req.headers.accept ?? req.headers.Accept;
        seenAccepts.push({ path: u.pathname, accept });
        if (u.pathname === "/user") {
          return { status: 200, headers: {}, body: new TextEncoder().encode(`{"id":${BIG_ACTOR_ID.toString(10)}}`) };
        }
        if (u.pathname === `/repos/${TEST_TARGET.repository}`) {
          return {
            status: 200,
            headers: {},
            body: new TextEncoder().encode(`{"id":${TEST_TARGET.repository_id.toString(10)},"full_name":"${TEST_TARGET.repository}","default_branch":"main"}`),
          };
        }
        if (u.pathname === `/repos/${TEST_TARGET.repository}/git/ref/heads/${TEST_TARGET.ref}`) {
          return {
            status: 200,
            headers: {},
            body: new TextEncoder().encode(`{"object":{"sha":"${TEST_TARGET.head_sha}"}}`),
          };
        }
        if (u.pathname === `/repos/${TEST_TARGET.repository}/actions/workflows/${TEST_TARGET.workflow_id.toString(10)}`) {
          return {
            status: 200,
            headers: {},
            body: new TextEncoder().encode(`{"id":${TEST_TARGET.workflow_id.toString(10)},"path":"${TEST_TARGET.path}","state":"active"}`),
          };
        }
        if (u.pathname === `/repos/${TEST_TARGET.repository}/contents/${TEST_TARGET.path}`) {
          // Force wrapper even for raw+json to verify hash mismatch stops planning
          return { status: 200, headers: {}, body: new TextEncoder().encode(makeContentsJsonWrapper(SYNTHETIC_YAML_BYTES)) };
        }
        return { status: 404, headers: {}, body: new Uint8Array(0) };
      },
    };

    const planRes = await planCiCollection({
      worktreeRoot: workDir,
      target: TEST_TARGET,
      expected: B13_74_EXPECTED,
      transport: wrapperTransport,
      clock: makeFixedClock(),
      uuid: () => FIXED_UUID,
    });
    assert.equal(planRes.ok, false);
    assert.equal(planRes.reason, "workflow_yaml_sha256_mismatch");
    assert.equal(seenAccepts[4].accept, GITHUB_RAW_ACCEPT);
    assert.equal(existsSync(join(workDir, ".sqf", "runs", FIXED_UUID)), false);

    // 2. Now create a valid plan with raw YAML bytes, then check executeCiCollection preflight uses raw+json too.
    const { fetchImpl } = makeHappyFakeFetch(TEST_TARGET);
    const created = await runCollectCiPlan({
      worktreeRoot: workDir,
      env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
      target: TEST_TARGET,
      expected: B13_74_EXPECTED,
      fetchImpl,
      clock: makeFixedClock(),
      uuid: () => FIXED_UUID,
    });
    assert.equal(created.ok, true);

    const execSeen = [];
    const execTransport = {
      kind: "live",
      async request(req) {
        const u = new URL(req.url);
        execSeen.push({ method: req.method, path: u.pathname, accept: req.headers.accept ?? req.headers.Accept });
        if (req.method === "GET" && u.pathname === "/user") {
          return { status: 200, headers: {}, body: new TextEncoder().encode(`{"id":${BIG_ACTOR_ID.toString(10)}}`) };
        }
        if (req.method === "GET" && u.pathname === `/repos/${TEST_TARGET.repository}`) {
          return {
            status: 200,
            headers: {},
            body: new TextEncoder().encode(`{"id":${TEST_TARGET.repository_id.toString(10)},"full_name":"${TEST_TARGET.repository}","default_branch":"main"}`),
          };
        }
        if (req.method === "GET" && u.pathname === `/repos/${TEST_TARGET.repository}/git/ref/heads/${TEST_TARGET.ref}`) {
          return {
            status: 200,
            headers: {},
            body: new TextEncoder().encode(`{"object":{"sha":"${TEST_TARGET.head_sha}"}}`),
          };
        }
        if (req.method === "GET" && u.pathname === `/repos/${TEST_TARGET.repository}/actions/workflows/${TEST_TARGET.workflow_id.toString(10)}`) {
          return {
            status: 200,
            headers: {},
            body: new TextEncoder().encode(`{"id":${TEST_TARGET.workflow_id.toString(10)},"path":"${TEST_TARGET.path}","state":"active"}`),
          };
        }
        if (req.method === "GET" && u.pathname === `/repos/${TEST_TARGET.repository}/contents/${TEST_TARGET.path}`) {
          // Return wrapper so execute stops before creating intent or POST!
          return { status: 200, headers: {}, body: new TextEncoder().encode(makeContentsJsonWrapper(SYNTHETIC_YAML_BYTES)) };
        }
        throw new Error("unexpected request");
      },
    };

    const execRes = await executeCiCollection({
      worktreeRoot: workDir,
      target: { ...TEST_TARGET, allowed_storage_hosts: ["storage.invalid"] },
      planDir: join(workDir, ".sqf", "runs", FIXED_UUID),
      approvedPlanSha256: created.plan_sha256,
      transport: execTransport,
      clock: makeFixedClock(),
      executorMode: "live",
    });
    assert.equal(execRes.ok, false);
    assert.equal(execRes.postCount, 0);
    assert.equal(execRes.reason, "workflow_yaml_changed_after_plan");
    assert.equal(execSeen.length, 5);
    assert.equal(execSeen[4].accept, GITHUB_RAW_ACCEPT);
    for (let i = 0; i < 4; i += 1) {
      assert.equal(execSeen[i].accept, GITHUB_JSON_ACCEPT);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("adapter rejects unexpected method, foreign host, wrong path, extra header, and 6th call before HTTP", async () => {
  const cases = [
    {
      name: "POST method",
      req: {
        method: "POST",
        url: `https://api.github.com/user`,
        headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
        sendCredentials: true,
      },
      code: "unexpected_method",
    },
    {
      name: "foreign host",
      req: {
        method: "GET",
        url: `https://evil.example/user`,
        headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
        sendCredentials: true,
      },
      code: "forbidden_host",
    },
    {
      name: "http scheme",
      req: {
        method: "GET",
        url: `http://api.github.com/user`,
        headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
        sendCredentials: true,
      },
      code: "forbidden_host",
    },
    {
      name: "non-default port",
      req: {
        method: "GET",
        url: `https://api.github.com:8443/user`,
        headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
        sendCredentials: true,
      },
      code: "forbidden_host",
    },
    {
      name: "wrong path",
      req: {
        method: "GET",
        url: `https://api.github.com/repos/${TEST_TARGET.repository}`,
        headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
        sendCredentials: true,
      },
      code: "unexpected_path",
    },
    {
      name: "extraneous header",
      req: {
        method: "GET",
        url: `https://api.github.com/user`,
        headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version, cookie: "a=b" },
        sendCredentials: true,
      },
      code: "unexpected_header",
    },
    {
      name: "wrong accept on step 1",
      req: {
        method: "GET",
        url: `https://api.github.com/user`,
        headers: { accept: GITHUB_RAW_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
        sendCredentials: true,
      },
      code: "unexpected_header",
    },
  ];

  for (const tc of cases) {
    let calls = 0;
    const transport = createGitHubRestPlanTransport({
      token: SYNTHETIC_TOKEN,
      target: TEST_TARGET,
      fetchImpl: async () => {
        calls += 1;
        return jsonResponse("{}");
      },
    });
    await assert.rejects(
      () => transport.request(tc.req),
      (err) => err instanceof GitHubRestTransportError && err.code === tc.code,
      tc.name,
    );
    assert.equal(calls, 0, `${tc.name}: HTTP client must not be called`);

    // Verify subsequent calls are permanently blocked after error.
    await assert.rejects(
      () =>
        transport.request({
          method: "GET",
          url: "https://api.github.com/user",
          headers: { accept: GITHUB_JSON_ACCEPT, "x-github-api-version": TEST_TARGET.api_version },
          sendCredentials: true,
        }),
      (err) => err instanceof GitHubRestTransportError && err.code === "transport_stopped",
      `${tc.name}: subsequent call must be blocked`,
    );
    assert.equal(calls, 0);
  }
});

test("negative cases: missing token, 302, 401/403/429, timeout, oversized stream, raw error leak, invalid JSON, binding mismatches, overwrite", async () => {
  const workDir = makeTempDir();
  try {
    // 1. Missing token stops before network & storage
    let called = 0;
    const noTok = await runCollectCiPlan({
      worktreeRoot: workDir,
      env: {},
      target: TEST_TARGET,
      fetchImpl: async () => {
        called += 1;
        return jsonResponse("{}");
      },
      clock: makeFixedClock(),
      uuid: () => FIXED_UUID,
    });
    assert.equal(noTok.ok, false);
    assert.equal(noTok.reason, "missing_github_token");
    assert.equal(called, 0);
    assert.equal(existsSync(join(workDir, ".sqf")), false);

    // 2. 302, 401, 403, 429 — stop after 1 call, no retries, no token leak
    for (const status of [302, 401, 403, 429]) {
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async () =>
          new Response(`error body ${SYNTHETIC_TOKEN}`, {
            status,
            headers: status === 302 ? { location: "https://evil.example/steal" } : {},
          }),
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, `plan_user_status_${status}`);
      assert.equal(recorded.length, 1, `status ${status} must not trigger subsequent calls`);
      assertNoLeak(formatPlanCliResultJson(res));
    }

    // 3. Timeout during stalled fetch
    {
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async () => new Promise(() => {}),
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        timeoutMs: 30,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "plan_user_timeout");
      assert.equal(recorded.length, 1);
      assertNoLeak(formatPlanCliResultJson(res));
    }

    // 4. Oversized response via Content-Length
    {
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async () =>
          new Response("small", { status: 200, headers: { "content-length": "2000000" } }),
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        maxResponseBytes: 1024,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "response_too_large");
      assert.equal(recorded.length, 1);
    }

    // 5. Oversized response via streaming chunks (no Content-Length)
    {
      let canceled = false;
      let chunksEmitted = 0;
      const stream = new ReadableStream({
        pull(controller) {
          chunksEmitted += 1;
          controller.enqueue(new Uint8Array(600));
        },
        cancel() {
          canceled = true;
        },
      });
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async () => new Response(stream, { status: 200 }),
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        maxResponseBytes: 1024,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "response_too_large");
      assert.equal(recorded.length, 1);
      assert.equal(canceled, true, "oversized stream must be canceled");
      assert.ok(chunksEmitted <= 3, "must stop reading immediately after exceeding limit");
    }

    // 6. Raw network error containing synthetic token must NOT leak
    {
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async () => {
          throw new Error(`network failure bearer=${SYNTHETIC_TOKEN}`);
        },
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "transport_error");
      assert.equal(recorded.length, 1);
      assertNoLeak(formatPlanCliResultJson(res));
    }

    // 7. Malformed JSON
    {
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async () => jsonResponse("{not-json"),
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "plan_user_invalid");
      assert.equal(recorded.length, 1);
    }

    // 8. Binding mismatches: repo ID, ref SHA, workflow state, YAML bytes
    const mismatches = [
      { name: "repo ID", overrides: { repoId: 999n }, expectedReason: "repository_binding_mismatch", expectedCalls: 2 },
      { name: "ref SHA", overrides: { refSha: "0".repeat(64) }, expectedReason: "main_head_mismatch", expectedCalls: 3 },
      { name: "workflow state", overrides: { wfState: "disabled_manually" }, expectedReason: "workflow_binding_mismatch", expectedCalls: 4 },
      { name: "YAML bytes", overrides: { yamlBytes: new TextEncoder().encode("name: tampered\n") }, expectedReason: "workflow_yaml_sha256_mismatch", expectedCalls: 5 },
    ];
    for (const m of mismatches) {
      const { fetchImpl, recorded } = makeHappyFakeFetch(TEST_TARGET, m.overrides);
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false, m.name);
      assert.equal(res.reason, m.expectedReason, m.name);
      assert.equal(recorded.length, m.expectedCalls, m.name);
      assert.equal(existsSync(join(workDir, ".sqf", "runs", FIXED_UUID)), false, m.name);
    }

    // 9. Storage overwrite forbidden when <request_id> directory already exists
    {
      const existingDir = join(workDir, ".sqf", "runs", FIXED_UUID);
      mkdirSync(existingDir, { recursive: true });
      const sentinelPath = join(existingDir, "plan.json");
      writeFileSync(sentinelPath, "ORIGINAL_PLAN_SENTINEL");

      const { fetchImpl } = makeHappyFakeFetch(TEST_TARGET);
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "run_directory_already_exists");
      assert.equal(readFileSync(sentinelPath, "utf8"), "ORIGINAL_PLAN_SENTINEL");
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("CLI: collect-ci rejects missing token, bare run subcommand, and token in args", () => {
  const workDir = makeTempDir();
  try {
    // Missing token
    const noTok = spawnSync(process.execPath, [CLI, "collect-ci", "plan"], {
      cwd: workDir,
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    assert.equal(noTok.status, 1);
    const parsed = JSON.parse(noTok.stdout);
    assert.equal(parsed.ok, false);
    assert.equal(parsed.reason, "missing_github_token");
    assert.equal(parsed.post_count, 0);
    assert.equal(parsed.get_count, 0);

    // Bare `collect-ci run` without REQUEST_ID --approve PLAN_SHA256 is rejected
    const runCmd = spawnSync(process.execPath, [CLI, "collect-ci", "run"], {
      cwd: workDir,
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    assert.equal(runCmd.status, 2);

    // Extra token argument rejected and not echoed
    const argTok = spawnSync(process.execPath, [CLI, "collect-ci", "plan", "--token", SYNTHETIC_TOKEN], {
      cwd: workDir,
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    assert.equal(argTok.status, 2);
    assertNoLeak(argTok.stdout + argTok.stderr);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("B13.82 #1: git child processes do not inherit SQF_GITHUB_TOKEN (fresh repo and already-ignored runs/)", () => {
  const workDir = makeTempDir();
  try {
    const cliPlanUrl = new URL("../dist/collect-ci/cli-plan.js", import.meta.url).href;
    const targetUrl = new URL("../dist/collect-ci/target.js", import.meta.url).href;
    const script = `
      import assert from "node:assert/strict";
      import cp from "node:child_process";
      import { createHash } from "node:crypto";
      import { syncBuiltinESMExports } from "node:module";

      const orig = cp.spawnSync;
      const calls = [];
      const token = ${JSON.stringify(SYNTHETIC_TOKEN)};
      cp.spawnSync = (exe, args, opt) => {
        if (exe === "git") {
          const env = opt?.env ?? process.env;
          const leaked = Object.keys(env).some((k) => k.toUpperCase() === "SQF_GITHUB_TOKEN");
          calls.push({ args, leaked });
        }
        return orig(exe, args, opt);
      };
      syncBuiltinESMExports();

      orig("git", ["init", "-q", ${JSON.stringify(workDir)}], { env: { PATH: process.env.PATH ?? "" } });
      process.env.SQF_GITHUB_TOKEN = token;

      const { runCollectCiPlan } = await import(${JSON.stringify(cliPlanUrl)});
      const { B13_74_EXPECTED, B13_74_TARGET } = await import(${JSON.stringify(targetUrl)});
      const yaml = new TextEncoder().encode("name: ci-probe\\n");
      const target = { ...B13_74_TARGET, workflow_sha256: createHash("sha256").update(yaml).digest("hex") };
      const fetchImpl = async (url) => {
        const p = new URL(String(url)).pathname;
        if (p === "/user") return new Response('{"id":9007199254740993}');
        if (p === \`/repos/\${target.repository}\`) return new Response(\`{"id":\${target.repository_id},"full_name":"\${target.repository}","default_branch":"main"}\`);
        if (p === \`/repos/\${target.repository}/git/ref/heads/\${target.ref}\`) return new Response(\`{"object":{"sha":"\${target.head_sha}"}}\`);
        if (p === \`/repos/\${target.repository}/actions/workflows/\${target.workflow_id}\`) return new Response(\`{"id":\${target.workflow_id},"path":"\${target.path}","state":"active"}\`);
        if (p === \`/repos/\${target.repository}/contents/\${target.path}\`) return new Response(yaml);
        return new Response("{}", { status: 404 });
      };

      // First run: fresh Git repo (creates .sqf/.gitignore)
      const r1 = await runCollectCiPlan({
        worktreeRoot: ${JSON.stringify(workDir)},
        target,
        expected: B13_74_EXPECTED,
        fetchImpl,
        uuid: () => "11111111-2222-4333-8444-555555555555",
      });
      assert.equal(r1.ok, true);
      const countAfterFirst = calls.length;
      assert.ok(countAfterFirst > 0, "expected git calls on first plan");
      assert.equal(calls.filter((c) => c.leaked).length, 0, "SQF_GITHUB_TOKEN leaked to git on first plan");
      assert.equal(process.env.SQF_GITHUB_TOKEN, token, "parent process env must remain unchanged");

      // Second run: .sqf/runs is already ignored
      const r2 = await runCollectCiPlan({
        worktreeRoot: ${JSON.stringify(workDir)},
        target,
        expected: B13_74_EXPECTED,
        fetchImpl,
        uuid: () => "11111111-2222-4333-8444-666666666666",
      });
      assert.equal(r2.ok, true);
      assert.ok(calls.length > countAfterFirst, "expected git calls on second plan");
      assert.equal(calls.filter((c) => c.leaked).length, 0, "SQF_GITHUB_TOKEN leaked to git when runs/ already ignored");
      assert.equal(process.env.SQF_GITHUB_TOKEN, token, "parent process env must remain unchanged");
    `;
    const res = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
      cwd: process.cwd(),
      encoding: "utf8",
    });
    assert.equal(res.status, 0, `gitEnv subprocess failed: ${res.stderr}\n${res.stdout}`);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("B13.82 #2: get_count matches HTTP calls dispatched on throw (3rd GET) and oversized response (5th GET)", async () => {
  const workDir = makeTempDir();
  try {
    // Throw on 3rd GET
    {
      let calls = 0;
      const { fetchImpl } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async (idx) => {
          calls = idx;
          if (idx === 3) {
            throw new Error(SYNTHETIC_TOKEN);
          }
          return undefined;
        },
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "transport_error");
      assert.equal(calls, 3);
      assert.equal(res.get_count, 3);
      assert.equal(res.post_count, 0);
      assertNoLeak(formatPlanCliResultJson(res));
    }

    // Oversized Content-Length on 5th GET
    {
      let calls = 0;
      const { fetchImpl } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async (idx) => {
          calls = idx;
          if (idx === 5) {
            return new Response("x", { status: 200, headers: { "content-length": "2097152" } });
          }
          return undefined;
        },
      });
      const res = await runCollectCiPlan({
        worktreeRoot: workDir,
        env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
        target: TEST_TARGET,
        fetchImpl,
        clock: makeFixedClock(),
        uuid: () => FIXED_UUID,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "response_too_large");
      assert.equal(calls, 5);
      assert.equal(res.get_count, 5);
      assert.equal(res.post_count, 0);
      assertNoLeak(formatPlanCliResultJson(res));
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("B13.82 #3: never-resolving stream.cancel() does not hang on 403 or body timeout", async () => {
  const workDir = makeTempDir();
  try {
    for (const tc of [
      { name: "slowCancel", status: 403, expectedReason: "plan_user_status_403" },
      { name: "slowBody", status: 200, expectedReason: "plan_user_timeout" },
    ]) {
      let calls = 0;
      const { fetchImpl } = makeHappyFakeFetch(TEST_TARGET, {
        onRequest: async (idx) => {
          calls = idx;
          return new Response(
            new ReadableStream({
              cancel() {
                return new Promise(() => {});
              },
            }),
            { status: tc.status },
          );
        },
      });
      let timer;
      const res = await Promise.race([
        runCollectCiPlan({
          worktreeRoot: workDir,
          env: { SQF_GITHUB_TOKEN: SYNTHETIC_TOKEN },
          target: TEST_TARGET,
          fetchImpl,
          timeoutMs: 50,
          clock: makeFixedClock(),
          uuid: () => FIXED_UUID,
        }),
        new Promise((resolveTimeout) => {
          timer = setTimeout(() => resolveTimeout(null), 500);
        }),
      ]);
      clearTimeout(timer);
      assert.notEqual(res, null, `${tc.name}: hung waiting for stream.cancel()`);
      assert.equal(res.ok, false, tc.name);
      assert.equal(res.reason, tc.expectedReason, tc.name);
      assert.equal(calls, 1, tc.name);
      assert.equal(res.get_count, 1, tc.name);
      assert.equal(res.post_count, 0, tc.name);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});
