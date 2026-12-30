import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdtempSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { deflateRawSync } from "node:zlib";
import { runCollectCiRun } from "../dist/collect-ci/cli-run.js";
import { executeCiCollection } from "../dist/collect-ci/execute.js";
import {
  createGitHubRestExecutionTransport,
  GitHubRestTransportError,
} from "../dist/collect-ci/github-rest.js";
import { replayCollectionPackage } from "../dist/collect-ci/replay.js";
import { encodeExactJsonBytes, stringifyExactJson } from "../dist/collect-ci/sanitize.js";
import { B13_74_EXPECTED, B13_74_TARGET, PILOT_RUN_TARGET } from "../dist/collect-ci/target.js";
import { DEFAULT_PLAN_TTL_MS, REDACTED_STORAGE_PATH } from "../dist/collect-ci/types.js";
import { EXIT_CODE_BY_STATUS } from "../dist/replay-ci/types.js";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;

const SECRET_TOKEN = "ghp_SYNTHETIC_RUN_TOKEN_B1386_9999999";
const SECRET_COOKIE = "session_SECRET_COOKIE_B1386_8888888";
const SECRET_LOC_PATH = "SECRET_STORAGE_PATH_B1386_7777777";
const SECRET_LOC_QUERY = "SECRET_SAS_QUERY_B1386_6666666";
const SECRET_ERR = "SECRET_EXCEPTION_TEXT_B1386_5555555";
const SECRETS = [SECRET_TOKEN, SECRET_COOKIE, SECRET_LOC_PATH, SECRET_LOC_QUERY, SECRET_ERR];

const TEST_REQUEST_ID = "11111111-2222-4333-8444-555555555555";
const TEST_OTHER_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const TEST_ACTOR_ID = 424242n;
const LARGE_RUN_ID = 9007199254740993n; // > 2^53 (Number.MAX_SAFE_INTEGER)
const BUILD_ART_ID = 9007199254741001n;
const RAW_ART_ID = 9007199254741002n;
const BASE_NOW_MS = Date.parse("2026-12-30T12:00:00.000Z");

const LIVE_TEST_TARGET = {
  ...B13_74_TARGET,
  allowed_storage_hosts: ["storage.invalid"],
};

const BUILD_BYTES = Buffer.from(
  '{"build_id":"b13-74","commit":"3527752cd1e412e37cb58a38895d7bfe23a81ff2a44e6049","status":"ok"}\n',
  "utf8",
);
const RAW_BYTES = Buffer.from("row-1\nrow-2\nok!\n", "utf8");
// Check actual sizes/hashes match B13_74_EXPECTED; if not, compute exact expected from B13_74_EXPECTED?
// Use exact bytes matching B13_74_EXPECTED sizes/hashes when available; otherwise use custom expected in unit tests.
const TEST_BUILD_CONTENT = Buffer.from("a".repeat(Number(B13_74_EXPECTED[0].size)), "utf8");
const TEST_RAW_CONTENT = Buffer.from("b".repeat(Number(B13_74_EXPECTED[1].size)), "utf8");

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makeTestExpected(buildBuf = TEST_BUILD_CONTENT, rawBuf = TEST_RAW_CONTENT) {
  return [
    { role: "build", path: "build.json", size: BigInt(buildBuf.byteLength), sha256: sha256(buildBuf) },
    { role: "raw", path: "rows.txt", size: BigInt(rawBuf.byteLength), sha256: sha256(rawBuf) },
  ];
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c ^= buf[i];
    for (let k = 0; k < 8; k += 1) {
      c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeZipBuffer(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const { name, data, deflate = false } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const rawBuf = Buffer.from(data);
    const compBuf = deflate ? deflateRawSync(rawBuf) : rawBuf;
    const method = deflate ? 8 : 0;
    const crc = crc32(rawBuf);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compBuf.length, 18);
    local.writeUInt32LE(rawBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    localParts.push(local, nameBuf, compBuf);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compBuf.length, 20);
    central.writeUInt32LE(rawBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centralParts.push(central, nameBuf);

    offset += local.length + nameBuf.length + compBuf.length;
  }

  const centralSize = centralParts.reduce((s, b) => s + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralSize, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function makeTempDir() {
  return mkdtempSync(join(tmpdir(), "sqf-run-test-"));
}

function initGitRepo(workDir, ignoreRuns = true) {
  spawnSync("git", ["init", "-q"], { cwd: workDir });
  spawnSync("git", ["config", "user.email", "test@example.invalid"], { cwd: workDir });
  spawnSync("git", ["config", "user.name", "Test"], { cwd: workDir });
  if (ignoreRuns) {
    writeFileSync(join(workDir, ".gitignore"), ".sqf/runs/\n", "utf8");
  }
}

function makeClock(startMs = BASE_NOW_MS) {
  let now = startMs;
  let mono = 1000;
  return {
    nowMs: () => now,
    monotonicMs: () => mono,
    sleep: async (ms) => {
      now += ms;
      mono += ms;
    },
    advance: (ms) => {
      now += ms;
      mono += ms;
    },
    setNow: (ms) => {
      now = ms;
    },
  };
}

function seedPlanPackage(workDir, opts = {}) {
  const requestId = opts.requestId ?? TEST_REQUEST_ID;
  const createdMs = opts.createdMs ?? BASE_NOW_MS;
  const ttlMs = opts.ttlMs ?? DEFAULT_PLAN_TTL_MS;
  const target = opts.target ?? B13_74_TARGET;
  const expected = opts.expected ?? makeTestExpected();
  const planDir = join(workDir, ".sqf", "runs", requestId);
  mkdirSync(planDir, { recursive: true, mode: 0o700 });

  const plan = {
    schema: "sqf-ci-plan/2",
    profile: "ci-live",
    origin: opts.origin ?? "github_rest",
    mode: opts.mode ?? "live",
    api_version: opts.api_version ?? target.api_version,
    repository: opts.repository ?? target.repository,
    repository_id: opts.repository_id ?? target.repository_id,
    workflow_id: opts.workflow_id ?? target.workflow_id,
    path: opts.path ?? target.path,
    ref: opts.ref ?? target.ref,
    head_sha: opts.head_sha ?? target.head_sha,
    workflow_sha256: opts.workflow_sha256 ?? target.workflow_sha256,
    actor_id: opts.actor_id ?? TEST_ACTOR_ID,
    request_id: requestId,
    created_at: new Date(createdMs).toISOString(),
    expires_at: new Date(createdMs + ttlMs).toISOString(),
    expected,
    ...(opts.planOverrides ?? {}),
  };
  const planBytes = encodeExactJsonBytes(plan);
  const planSha256 = sha256(planBytes);
  writeFileSync(join(planDir, "plan.json"), planBytes, { mode: 0o600 });

  const subject = {
    schema: "sqf-ci-subject/1",
    repository: target.repository,
    repository_id: target.repository_id,
    workflow_id: target.workflow_id,
    path: target.path,
    ref: target.ref,
    head_sha: target.head_sha,
    workflow_sha256: target.workflow_sha256,
    api_version: target.api_version,
    ...(opts.subjectOverrides ?? {}),
  };
  writeFileSync(join(planDir, "subject.json"), encodeExactJsonBytes(subject), { mode: 0o600 });

  const runState = {
    schema: "sqf-ci-run/1",
    collection_schema: "sqf-ci-collection/1",
    request_id: requestId,
    run_id: null,
    state: "planned",
    origin: plan.origin,
    mode: plan.mode,
    method: plan.mode === "simulation" ? "simulation" : "live_collection",
    updated_at: new Date(createdMs).toISOString(),
    ...(opts.runOverrides ?? {}),
  };
  writeFileSync(join(planDir, "run.json"), encodeExactJsonBytes(runState), { mode: 0o600 });

  return { planDir, planBytes, planSha256, plan, requestId, expected };
}

function makeYamlBytesMatchingHash() {
  // For mock fetch tests, we override workflow_sha256 in the test target or use exact yaml bytes.
  const yaml = Buffer.from("name: sqf-probe\non:\n  workflow_dispatch:\n", "utf8");
  return yaml;
}

function makeLiveTestFixture(opts = {}) {
  const yamlBytes = makeYamlBytesMatchingHash();
  const yamlSha = sha256(yamlBytes);
  const buildBuf = opts.buildBuf ?? TEST_BUILD_CONTENT;
  const rawBuf = opts.rawBuf ?? TEST_RAW_CONTENT;
  const expected = opts.expected ?? makeTestExpected(buildBuf, rawBuf);
  const target = {
    ...LIVE_TEST_TARGET,
    workflow_sha256: yamlSha,
    ...(opts.targetOverrides ?? {}),
  };
  const buildZip = opts.buildZip ?? makeZipBuffer([{ name: "build.json", data: buildBuf }]);
  const rawZip = opts.rawZip ?? makeZipBuffer([{ name: "rows.txt", data: rawBuf }]);
  return { yamlBytes, yamlSha, buildBuf, rawBuf, expected, target, buildZip, rawZip };
}

function jsonResponse(body, status = 200, headers = {}) {
  const text = typeof body === "string" ? body : `${stringifyExactJson(body)}\n`;
  return new Response(text, {
    status,
    headers: { "content-type": "application/json", ...headers },
  });
}

function makeMockFetch(fixture, planSha256, opts = {}) {
  const requestId = opts.requestId ?? TEST_REQUEST_ID;
  const runId = opts.runId ?? LARGE_RUN_ID;
  const target = fixture.target;
  const recorded = [];
  const handlers = opts.handlers ?? {};

  const defaultRunObj = {
    id: runId,
    repository: { id: target.repository_id, full_name: target.repository },
    workflow_id: target.workflow_id,
    path: target.path,
    head_branch: target.ref,
    head_sha: target.head_sha,
    actor: { id: opts.actorId ?? TEST_ACTOR_ID },
    event: "workflow_dispatch",
    display_title: opts.displayTitle ?? `sqf-probe ${requestId} ${planSha256}`,
    run_attempt: opts.runAttempt ?? 1n,
    status: opts.runStatus ?? "completed",
    conclusion: opts.runConclusion ?? "success",
    ...(opts.runOverrides ?? {}),
  };

  const defaultJobs = opts.jobs ?? [
    { id: 7001n, run_id: runId, run_attempt: 1n, name: "measure", status: "completed", conclusion: "success" },
  ];

  const defaultArtifacts = opts.artifacts ?? [
    {
      id: BUILD_ART_ID,
      name: `sqf-build-${runId.toString(10)}-1`,
      expired: false,
      digest: `sha256:${sha256(fixture.buildZip)}`,
      size_in_bytes: BigInt(fixture.buildZip.byteLength),
      workflow_run: { id: runId, repository_id: target.repository_id, head_sha: target.head_sha },
    },
    {
      id: RAW_ART_ID,
      name: `sqf-raw-${runId.toString(10)}-1`,
      expired: false,
      digest: `sha256:${sha256(fixture.rawZip)}`,
      size_in_bytes: BigInt(fixture.rawZip.byteLength),
      workflow_run: { id: runId, repository_id: target.repository_id, head_sha: target.head_sha },
    },
  ];

  let runGetCount = 0;

  const fetchImpl = async (url, init = {}) => {
    const method = init.method ?? "GET";
    const headers = init.headers ?? {};
    recorded.push({ url: String(url), method, headers: { ...headers }, body: init.body });

    const u = new URL(String(url));
    const key = `${method} ${u.pathname}`;
    if (handlers[key]) {
      return handlers[key](u, init, recorded.length);
    }

    if (u.hostname === "storage.invalid") {
      if (handlers.blob) return handlers.blob(u, init, recorded.length);
      if (u.pathname.includes("/build/")) {
        return new Response(fixture.buildZip, { status: 200, headers: { "set-cookie": SECRET_COOKIE } });
      }
      return new Response(fixture.rawZip, { status: 200, headers: { "set-cookie": SECRET_COOKIE } });
    }

    if (method === "GET" && u.pathname === "/user") {
      return jsonResponse({ id: opts.preflightActorId ?? TEST_ACTOR_ID }, 200, { "set-cookie": SECRET_COOKIE });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}`) {
      return jsonResponse({ id: target.repository_id, full_name: target.repository, default_branch: "main" });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/git/ref/heads/${target.ref}`) {
      return jsonResponse({ object: { sha: target.head_sha } });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}`) {
      return jsonResponse({ id: target.workflow_id, path: target.path, state: "active" });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/contents/${target.path}`) {
      return new Response(fixture.yamlBytes, { status: 200 });
    }
    if (method === "POST" && u.pathname === `/repos/${target.repository}/actions/workflows/${target.workflow_id.toString(10)}/dispatches`) {
      if (handlers.dispatch) return handlers.dispatch(u, init);
      return jsonResponse({ workflow_run_id: runId });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/actions/runs/${runId.toString(10)}`) {
      runGetCount += 1;
      if (runGetCount >= 2 && handlers.final_run) return handlers.final_run(u, init);
      return jsonResponse(defaultRunObj);
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/actions/runs/${runId.toString(10)}/attempts/1/jobs`) {
      return jsonResponse({ total_count: BigInt(defaultJobs.length), jobs: defaultJobs });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/actions/runs/${runId.toString(10)}/artifacts`) {
      return jsonResponse({ total_count: BigInt(defaultArtifacts.length), artifacts: defaultArtifacts });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/actions/artifacts/${BUILD_ART_ID.toString(10)}/zip`) {
      return new Response(null, {
        status: 302,
        headers: {
          location: `https://storage.invalid/${SECRET_LOC_PATH}/build/artifact.zip?sig=${SECRET_LOC_QUERY}`,
          "set-cookie": SECRET_COOKIE,
        },
      });
    }
    if (method === "GET" && u.pathname === `/repos/${target.repository}/actions/artifacts/${RAW_ART_ID.toString(10)}/zip`) {
      return new Response(null, {
        status: 302,
        headers: {
          location: `https://storage.invalid/${SECRET_LOC_PATH}/raw/artifact.zip?sig=${SECRET_LOC_QUERY}`,
          "set-cookie": SECRET_COOKIE,
        },
      });
    }
    throw new Error(`unexpected fetch call: ${method} ${url}`);
  };

  return { fetchImpl, recorded };
}

function assertNoSecrets(text, label = "output") {
  for (const s of SECRETS) {
    assert.ok(!text.includes(s), `secret leaked in ${label}`);
  }
}

function scanDirForSecrets(dir) {
  const walk = (cur) => {
    for (const name of readdirSync(cur, { withFileTypes: true })) {
      const full = join(cur, name.name);
      if (name.isDirectory()) {
        walk(full);
      } else if (name.isFile()) {
        const content = readFileSync(full, "utf8");
        assertNoSecrets(content, full);
      }
    }
  };
  walk(dir);
}

test("explicit empty storage policy blocks CLI adapter and direct executeCiCollection before intent and HTTP", async () => {
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const { planDir, planSha256 } = seedPlanPackage(workDir);
    let fetchCalls = 0;

    const blocked = await runCollectCiRun({
      worktreeRoot: workDir, requestId: TEST_REQUEST_ID, approvedPlanSha256: planSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, target: B13_74_TARGET,
      fetchImpl: async () => { fetchCalls++; throw Error("unexpected fetch"); },
    });
    assert.equal(blocked.reason, "storage_policy_unconfigured");
    assert.equal(blocked.exit_code, 1);
    assert.equal(blocked.get_count, 0);
    assert.equal(blocked.post_count, 0);
    assert.equal(blocked.dispatch_state, "not_attempted");
    assert.equal(existsSync(join(planDir, "intent.json")), false);

    // The public run command now reaches local verification. Never approve a real plan.
    const cliRes = spawnSync(
      process.execPath,
      [CLI, "collect-ci", "run", TEST_REQUEST_ID, "--approve", "0".repeat(64)],
      {
        cwd: workDir,
        env: { PATH: process.env.PATH ?? "", SQF_GITHUB_TOKEN: SECRET_TOKEN },
        encoding: "utf8",
      },
    );
    assert.equal(cliRes.status, 1);
    const cliOut = JSON.parse(cliRes.stdout);
    assert.equal(cliOut.ok, false);
    assert.equal(cliOut.status, "stop");
    assert.equal(cliOut.reason, "plan_digest_mismatch");
    assert.equal(cliOut.get_count, 0);
    assert.equal(cliOut.post_count, 0);
    assert.equal(cliOut.dispatch_state, "not_attempted");
    assert.equal(existsSync(join(planDir, "intent.json")), false);
    assertNoSecrets(cliRes.stdout + cliRes.stderr, "cli default stop");

    // 2. Direct executeCiCollection with live transport and empty policy
    const dummyTransport = {
      kind: "live",
      async request() {
        fetchCalls += 1;
        throw new Error("should never be called");
      },
    };
    const directRes = await executeCiCollection({
      worktreeRoot: workDir,
      target: B13_74_TARGET,
      expected: B13_74_EXPECTED,
      planDir,
      approvedPlanSha256: planSha256,
      transport: dummyTransport,
      clock: makeClock(),
      executorMode: "live",
    });
    assert.equal(directRes.ok, false);
    assert.equal(directRes.reason, "storage_policy_unconfigured");
    assert.equal(directRes.postCount, 0);
    assert.equal(fetchCalls, 0);
    assert.equal(existsSync(join(planDir, "intent.json")), false);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("CLI rejects missing token, extra args, traversal, repeated flags, and tokens in args", () => {
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const { planSha256 } = seedPlanPackage(workDir);

    const badArgCases = [
      ["collect-ci", "run"],
      ["collect-ci", "run", TEST_REQUEST_ID],
      ["collect-ci", "run", "../" + TEST_REQUEST_ID, "--approve", planSha256],
      ["collect-ci", "run", TEST_OTHER_ID.toUpperCase(), "--approve", planSha256],
      ["collect-ci", "run", TEST_REQUEST_ID, "--approve", planSha256.toUpperCase()],
      ["collect-ci", "run", TEST_REQUEST_ID, "--approve", planSha256, "--approve", planSha256],
      ["collect-ci", "run", TEST_REQUEST_ID, "--approve", planSha256, "--token", SECRET_TOKEN],
      ["collect-ci", "run", TEST_REQUEST_ID, "--approve", planSha256, "--allow-host", "storage.invalid"],
    ];

    for (const args of badArgCases) {
      const r = spawnSync(process.execPath, [CLI, ...args], {
        cwd: workDir,
        env: { PATH: process.env.PATH ?? "", SQF_GITHUB_TOKEN: SECRET_TOKEN },
        encoding: "utf8",
      });
      assert.equal(r.status, 2, `expected usage exit 2 for ${args.join(" ")}`);
      assertNoSecrets(r.stdout + r.stderr, "bad args");
    }

    // Missing token
    const noTok = spawnSync(
      process.execPath,
      [CLI, "collect-ci", "run", TEST_REQUEST_ID, "--approve", planSha256],
      { cwd: workDir, env: { PATH: process.env.PATH ?? "" }, encoding: "utf8" },
    );
    assert.equal(noTok.status, 1);
    const parsed = JSON.parse(noTok.stdout);
    assert.equal(parsed.reason, "missing_github_token");
    assert.equal(parsed.get_count, 0);
    assert.equal(parsed.post_count, 0);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("pre-network rejections: symlink, git tracking, digest mismatch, fixture, subject/run drift, TTL boundaries", async () => {
  const fixture = makeLiveTestFixture();
  const cases = [
    {
      name: "symlink plan.json",
      setup: (workDir) => {
        const seeded = seedPlanPackage(workDir, { target: fixture.target, expected: fixture.expected });
        const real = join(workDir, "real-plan.json");
        writeFileSync(real, seeded.planBytes);
        rmSync(join(seeded.planDir, "plan.json"));
        symlinkSync(real, join(seeded.planDir, "plan.json"));
        return seeded;
      },
      expectedReason: "storage_symlink_forbidden",
    },
    {
      name: "git-tracked plan.json",
      setup: (workDir) => {
        const seeded = seedPlanPackage(workDir, { target: fixture.target, expected: fixture.expected });
        spawnSync("git", ["add", "-f", join(".sqf/runs", seeded.requestId, "plan.json")], { cwd: workDir });
        return seeded;
      },
      expectedReason: "storage_git_tracked",
    },
    {
      name: "plan changed by 1 byte",
      setup: (workDir) => {
        const seeded = seedPlanPackage(workDir, { target: fixture.target, expected: fixture.expected });
        const modified = Buffer.from(seeded.planBytes);
        modified[modified.length - 1] = 0x20;
        writeFileSync(join(seeded.planDir, "plan.json"), modified);
        return seeded;
      },
      expectedReason: "plan_digest_mismatch",
    },
    {
      name: "fixture plan rejected",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          origin: "fixture",
          mode: "simulation",
        }),
      expectedReason: "synthetic_plan_rejected_for_live",
    },
    {
      name: "UUID directory mismatch",
      setup: (workDir) => {
        const seeded = seedPlanPackage(workDir, {
          requestId: TEST_OTHER_ID,
          target: fixture.target,
          expected: fixture.expected,
        });
        return { ...seeded, callRequestId: TEST_REQUEST_ID };
      },
      expectedReason: "plan_directory_missing",
    },
    {
      name: "recomputed digest with altered expected",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: [
            { role: "build", path: "build.json", size: 10n, sha256: "0".repeat(64) },
            fixture.expected[1],
          ],
        }),
      expectedReason: "expected_artifact_mismatch",
    },
    {
      name: "recomputed digest with altered ref",
      setup: (workDir) =>
        seedPlanPackage(workDir, { target: fixture.target, expected: fixture.expected, ref: "develop" }),
      expectedReason: "subject_binding_mismatch",
    },
    {
      name: "recomputed digest with altered api_version",
      setup: (workDir) =>
        seedPlanPackage(workDir, { target: fixture.target, expected: fixture.expected, api_version: "2022-11-28" }),
      expectedReason: "subject_binding_mismatch",
    },
    {
      name: "subject.json mismatch",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          subjectOverrides: { api_version: "2022-11-28" },
        }),
      expectedReason: "subject_binding_mismatch",
    },
    {
      name: "run.json already dispatched",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          runOverrides: { state: "dispatched", run_id: "123" },
        }),
      expectedReason: "run_state_not_planned",
    },
    {
      name: "future created_at",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          createdMs: BASE_NOW_MS + 1,
        }),
      expectedReason: "plan_expired",
    },
    {
      name: "TTL -1 ms",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          ttlMs: DEFAULT_PLAN_TTL_MS - 1,
        }),
      expectedReason: "plan_ttl_invalid",
    },
    {
      name: "TTL +1 ms",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          ttlMs: DEFAULT_PLAN_TTL_MS + 1,
        }),
      expectedReason: "plan_ttl_invalid",
    },
    {
      name: "now equals expires_at",
      setup: (workDir) =>
        seedPlanPackage(workDir, {
          target: fixture.target,
          expected: fixture.expected,
          createdMs: BASE_NOW_MS - DEFAULT_PLAN_TTL_MS,
        }),
      expectedReason: "plan_expired",
    },
  ];

  for (const tc of cases) {
    const workDir = makeTempDir();
    try {
      initGitRepo(workDir);
      const seeded = tc.setup(workDir);
      const mock = makeMockFetch(fixture, seeded.planSha256);
      const res = await runCollectCiRun({
        worktreeRoot: workDir,
        requestId: seeded.callRequestId ?? seeded.requestId,
        approvedPlanSha256: seeded.planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        target: fixture.target,
        expected: fixture.expected,
        fetchImpl: mock.fetchImpl,
        clock: makeClock(BASE_NOW_MS),
      });
      assert.equal(res.ok, false, tc.name);
      assert.equal(res.reason, tc.expectedReason, `${tc.name}: expected ${tc.expectedReason}, got ${res.reason}`);
      assert.equal(mock.recorded.length, 0, `${tc.name}: expected 0 HTTP calls`);
      assert.equal(res.get_count, 0, tc.name);
      assert.equal(res.post_count, 0, tc.name);
      assert.equal(existsSync(join(seeded.planDir, "intent.json")), false, `${tc.name}: no intent allowed`);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
});

test("positive live E2E: int64 run_id, 13 GET + 1 POST, isolated storage headers, redacted path, replay match", async () => {
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const fixture = makeLiveTestFixture();
    const { planDir, planSha256 } = seedPlanPackage(workDir, {
      target: fixture.target,
      expected: fixture.expected,
    });
    const mock = makeMockFetch(fixture, planSha256);
    const res = await runCollectCiRun({
      worktreeRoot: workDir,
      requestId: TEST_REQUEST_ID,
      approvedPlanSha256: planSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      target: fixture.target,
      expected: fixture.expected,
      fetchImpl: mock.fetchImpl,
      clock: makeClock(BASE_NOW_MS),
    });

    assert.equal(res.ok, true);
    assert.equal(res.status, "consistent");
    assert.equal(res.exit_code, EXIT_CODE_BY_STATUS.consistent);
    assert.equal(res.run_id, LARGE_RUN_ID.toString(10));
    assert.equal(res.dispatch_state, "run_id_received");
    assert.equal(res.get_count, 13);
    assert.equal(res.post_count, 1);
    assert.equal(res.record_complete, true);
    assert.equal(res.data_complete, true);
    assert.equal(res.package_path, planDir);

    // Check storage requests have ZERO Authorization, Cookie, Referer, or GitHub headers
    const storageCalls = mock.recorded.filter((c) => new URL(c.url).hostname === "storage.invalid");
    assert.equal(storageCalls.length, 2);
    for (const sc of storageCalls) {
      const lowerKeys = Object.keys(sc.headers).map((k) => k.toLowerCase());
      assert.ok(!lowerKeys.includes("authorization"));
      assert.ok(!lowerKeys.includes("cookie"));
      assert.ok(!lowerKeys.includes("referer"));
      assert.ok(!lowerKeys.some((k) => k.startsWith("x-github-")));
    }

    // Check evidence.json uses REDACTED_STORAGE_PATH for blob calls
    const evidence = JSON.parse(readFileSync(join(planDir, "evidence.json"), "utf8"));
    const blobEvidence = evidence.calls.filter((c) => c.phase.endsWith("_blob"));
    assert.equal(blobEvidence.length, 2);
    for (const bc of blobEvidence) {
      assert.equal(bc.path, REDACTED_STORAGE_PATH);
    }

    // Scan entire package directory for secrets
    scanDirForSecrets(planDir);

    // Verify offline replay matches live report
    const liveReport = JSON.parse(readFileSync(join(planDir, "report.json"), "utf8"));
    const replayReport = replayCollectionPackage(planDir);
    assert.equal(replayReport.result, liveReport.result);
    assert.equal(replayReport.method, "offline_replay");
    assert.equal(replayReport.history, "visible_only");
    assert.equal(replayReport.independent_witness, false);
    assert.equal(replayReport.trusted_time, false);
    assert.equal(replayReport.job_upload_binding, "unverified");
    assert.equal(replayReport.decision, null);
    assert.equal(replayReport.native_c1, null);
    assert.equal(replayReport.delivery, null);
    assert.deepEqual(replayReport.executed_actions, []);
    // Every live check must match the offline replay check identically (status, reason, sources).
    const replayById = new Map(replayReport.checks.map((c) => [c.id, c]));
    for (const liveCheck of liveReport.checks) {
      assert.deepEqual(replayById.get(liveCheck.id), liveCheck, `check mismatch for ${liveCheck.id}`);
    }
    for (const rc of replayReport.checks) {
      assert.equal(rc.status, "consistent", `replay check ${rc.id} must be consistent`);
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("preflight drift, plan mutation during GET, and TTL expiry after GET #5 emit 0 POST", async () => {
  const fixture = makeLiveTestFixture();
  const cases = [
    {
      name: "actor changed",
      opts: { preflightActorId: 999999n },
      expectedReason: "actor_changed_after_plan",
    },
    {
      name: "plan mutated during GET",
      mutateDuringGet: true,
      expectedReason: "plan_changed_during_preflight",
    },
    {
      name: "TTL expired after GET #5",
      expireAfterGet5: true,
      expectedReason: "plan_expired",
    },
  ];

  for (const tc of cases) {
    const workDir = makeTempDir();
    try {
      initGitRepo(workDir);
      const clock = makeClock(BASE_NOW_MS);
      const { planDir, planSha256 } = seedPlanPackage(workDir, {
        target: fixture.target,
        expected: fixture.expected,
      });
      const handlers = {};
      if (tc.mutateDuringGet) {
        handlers[`GET /repos/${fixture.target.repository}/contents/${fixture.target.path}`] = () => {
          writeFileSync(join(planDir, "plan.json"), Buffer.from("{}\n"));
          return new Response(fixture.yamlBytes, { status: 200 });
        };
      }
      if (tc.expireAfterGet5) {
        handlers[`GET /repos/${fixture.target.repository}/contents/${fixture.target.path}`] = () => {
          clock.advance(DEFAULT_PLAN_TTL_MS);
          return new Response(fixture.yamlBytes, { status: 200 });
        };
      }
      const mock = makeMockFetch(fixture, planSha256, { ...(tc.opts ?? {}), handlers });
      const res = await runCollectCiRun({
        worktreeRoot: workDir,
        requestId: TEST_REQUEST_ID,
        approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        target: fixture.target,
        expected: fixture.expected,
        fetchImpl: mock.fetchImpl,
        clock,
      });
      assert.equal(res.ok, false, tc.name);
      assert.equal(res.reason, tc.expectedReason, tc.name);
      assert.equal(res.post_count, 0, tc.name);
      assert.equal(existsSync(join(planDir, "intent.json")), false, tc.name);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
});

test("dispatch ambiguity (204, missing/zero/fractional/duplicate ID, 302, throw) yields 1 POST, 0 poll, incomplete, intent kept", async () => {
  const fixture = makeLiveTestFixture();
  const dispatchCases = [
    { name: "204", fn: () => new Response(null, { status: 204 }) },
    { name: "200 without id", fn: () => jsonResponse({}) },
    { name: "200 zero id", fn: () => jsonResponse({ workflow_run_id: 0 }) },
    { name: "200 fractional id", fn: () => new Response('{"workflow_run_id":1.5}\n', { status: 200 }) },
    { name: "200 duplicate id", fn: () => new Response('{"workflow_run_id":1,"workflow_run_id":2}\n', { status: 200 }) },
    { name: "302 redirect POST", fn: () => new Response(null, { status: 302, headers: { location: "https://storage.invalid/x" } }) },
    { name: "throw on POST", fn: () => { throw new Error(SECRET_ERR); } },
  ];

  for (const tc of dispatchCases) {
    const workDir = makeTempDir();
    try {
      initGitRepo(workDir);
      const { planDir, planSha256 } = seedPlanPackage(workDir, {
        target: fixture.target,
        expected: fixture.expected,
      });
      const mock = makeMockFetch(fixture, planSha256, {
        handlers: { dispatch: tc.fn },
      });
      const res = await runCollectCiRun({
        worktreeRoot: workDir,
        requestId: TEST_REQUEST_ID,
        approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        target: fixture.target,
        expected: fixture.expected,
        fetchImpl: mock.fetchImpl,
        clock: makeClock(BASE_NOW_MS),
      });
      assert.equal(res.post_count, 1, tc.name);
      assert.equal(res.get_count, 5, `${tc.name}: no polling GETs allowed`);
      assert.equal(res.status, "incomplete", tc.name);
      assert.equal(res.dispatch_state, "unconfirmed", tc.name);
      assert.equal(existsSync(join(planDir, "intent.json")), true, tc.name);
      scanDirForSecrets(planDir);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }
});

test("403/429 stops immediately and hanging cancel does not block", async () => {
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const fixture = makeLiveTestFixture();
    const { planDir, planSha256 } = seedPlanPackage(workDir, {
      target: fixture.target,
      expected: fixture.expected,
    });
    const mock = makeMockFetch(fixture, planSha256, {
      handlers: {
        [`GET /repos/${fixture.target.repository}/actions/runs/${LARGE_RUN_ID.toString(10)}/attempts/1/jobs`]: () =>
          new Response(
            new ReadableStream({
              start() {},
              cancel() {
                // Intentionally never resolves to verify non-blocking cancel.
                return new Promise(() => {});
              },
            }),
            { status: 429 },
          ),
      },
    });
    const start = Date.now();
    const res = await runCollectCiRun({
      worktreeRoot: workDir,
      requestId: TEST_REQUEST_ID,
      approvedPlanSha256: planSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      target: fixture.target,
      expected: fixture.expected,
      fetchImpl: mock.fetchImpl,
      clock: makeClock(BASE_NOW_MS),
    });
    const elapsed = Date.now() - start;
    assert.ok(elapsed < 2000, `hanging cancel blocked for ${elapsed}ms`);
    assert.equal(res.status, "incomplete");
    assert.equal(res.post_count, 1);
    assert.equal(res.get_count, 7); // 5 preflight + 1 poll + 1 jobs (429) -> stop!
    assert.equal(existsSync(join(planDir, "intent.json")), true);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("redirect security: lookalike host, HTTP, userinfo, port, fragment, second redirect, oversized stream", async () => {
  const fixture = makeLiveTestFixture();
  const badLocations = [
    "https://storage.invalid.evil.example/a.zip",
    "http://storage.invalid/a.zip",
    "https://user:pass@storage.invalid/a.zip",
    "https://storage.invalid:8443/a.zip",
    "https://storage.invalid/a.zip#frag",
  ];
  for (const loc of badLocations) {
    const workDir = makeTempDir();
    try {
      initGitRepo(workDir);
      const { planSha256 } = seedPlanPackage(workDir, {
        target: fixture.target,
        expected: fixture.expected,
      });
      const mock = makeMockFetch(fixture, planSha256, {
        handlers: {
          [`GET /repos/${fixture.target.repository}/actions/artifacts/${BUILD_ART_ID.toString(10)}/zip`]: () =>
            new Response(null, { status: 302, headers: { location: loc } }),
        },
      });
      const res = await runCollectCiRun({
        worktreeRoot: workDir,
        requestId: TEST_REQUEST_ID,
        approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        target: fixture.target,
        expected: fixture.expected,
        fetchImpl: mock.fetchImpl,
        clock: makeClock(BASE_NOW_MS),
      });
      assert.notEqual(res.status, "consistent", loc);
      const followedBad = mock.recorded.some((c) => c.url === loc);
      assert.equal(followedBad, false, `must not follow bad location ${loc}`);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }

  // Oversized stream without Content-Length
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const { planSha256 } = seedPlanPackage(workDir, {
      target: fixture.target,
      expected: fixture.expected,
    });
    const mock = makeMockFetch(fixture, planSha256, {
      handlers: {
        blob: () =>
          new Response(
            new ReadableStream({
              start(controller) {
                controller.enqueue(new Uint8Array(70 * 1024));
                controller.close();
              },
            }),
            { status: 200 },
          ),
      },
    });
    const res = await runCollectCiRun({
      worktreeRoot: workDir,
      requestId: TEST_REQUEST_ID,
      approvedPlanSha256: planSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      target: fixture.target,
      expected: fixture.expected,
      fetchImpl: mock.fetchImpl,
      clock: makeClock(BASE_NOW_MS),
    });
    assert.notEqual(res.status, "consistent");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("digest mismatch beats incomplete when one artifact digest is missing and the other ZIP is corrupted", async () => {
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const fixture = makeLiveTestFixture();
    const { planSha256 } = seedPlanPackage(workDir, {
      target: fixture.target,
      expected: fixture.expected,
    });
    const mock = makeMockFetch(fixture, planSha256, {
      artifacts: [
        {
          id: BUILD_ART_ID,
          name: `sqf-build-${LARGE_RUN_ID.toString(10)}-1`,
          expired: false,
          digest: null,
          size_in_bytes: BigInt(fixture.buildZip.byteLength),
          workflow_run: { id: LARGE_RUN_ID, repository_id: fixture.target.repository_id, head_sha: fixture.target.head_sha },
        },
        {
          id: RAW_ART_ID,
          name: `sqf-raw-${LARGE_RUN_ID.toString(10)}-1`,
          expired: false,
          digest: `sha256:${"f".repeat(64)}`,
          size_in_bytes: BigInt(fixture.rawZip.byteLength),
          workflow_run: { id: LARGE_RUN_ID, repository_id: fixture.target.repository_id, head_sha: fixture.target.head_sha },
        },
      ],
    });
    const res = await runCollectCiRun({
      worktreeRoot: workDir,
      requestId: TEST_REQUEST_ID,
      approvedPlanSha256: planSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      target: fixture.target,
      expected: fixture.expected,
      fetchImpl: mock.fetchImpl,
      clock: makeClock(BASE_NOW_MS),
    });
    assert.equal(res.status, "mismatch");
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("race between two separate processes yields exactly 1 POST total, and retry yields 0 POST", async () => {
  const workDir = makeTempDir();
  try {
    initGitRepo(workDir);
    const fixture = makeLiveTestFixture();
    const { planDir, planSha256 } = seedPlanPackage(workDir, {
      target: fixture.target,
      expected: fixture.expected,
    });
    const counterFile = join(workDir, "post-count.log");
    const workerCode = `
      import { appendFileSync } from "node:fs";
      import { runCollectCiRun } from ${JSON.stringify(new URL("../dist/collect-ci/cli-run.js", import.meta.url).href)};
      const fixture = {
        target: ${JSON.stringify({
          ...fixture.target,
          repository_id: fixture.target.repository_id.toString(10),
          workflow_id: fixture.target.workflow_id.toString(10),
        })},
        expected: ${JSON.stringify(fixture.expected.map((e) => ({ ...e, size: e.size.toString(10) })))},
      };
      fixture.target.repository_id = BigInt(fixture.target.repository_id);
      fixture.target.workflow_id = BigInt(fixture.target.workflow_id);
      fixture.expected = fixture.expected.map((e) => ({ ...e, size: BigInt(e.size) }));
      const yamlBytes = Buffer.from("name: sqf-probe\\non:\\n  workflow_dispatch:\\n", "utf8");
      const fetchImpl = async (url, init = {}) => {
        const u = new URL(String(url));
        if (u.pathname === "/user") return new Response('{"id":424242}\\n', { status: 200 });
        if (u.pathname === "/repos/" + fixture.target.repository) return new Response(JSON.stringify({ id: 1515688789, full_name: fixture.target.repository, default_branch: "main" }), { status: 200 });
        if (u.pathname.endsWith("/git/ref/heads/main")) return new Response(JSON.stringify({ object: { sha: fixture.target.head_sha } }), { status: 200 });
        if (u.pathname.includes("/actions/workflows/") && init.method !== "POST") return new Response(JSON.stringify({ id: 474115480, path: fixture.target.path, state: "active" }), { status: 200 });
        if (u.pathname.includes("/contents/")) return new Response(yamlBytes, { status: 200 });
        if (init.method === "POST") {
          appendFileSync(${JSON.stringify(counterFile)}, "POST\\n");
          return new Response(null, { status: 204 });
        }
        return new Response("{}", { status: 500 });
      };
      const clock = { nowMs: () => ${BASE_NOW_MS}, monotonicMs: () => 1000, sleep: async () => {} };
      const res = await runCollectCiRun({
        worktreeRoot: ${JSON.stringify(workDir)},
        requestId: ${JSON.stringify(TEST_REQUEST_ID)},
        approvedPlanSha256: ${JSON.stringify(planSha256)},
        env: { SQF_GITHUB_TOKEN: ${JSON.stringify(SECRET_TOKEN)} },
        target: fixture.target,
        expected: fixture.expected,
        fetchImpl,
        clock,
      });
      process.stdout.write(JSON.stringify(res));
    `;

    const runWorker = () =>
      new Promise((resolve, reject) => {
        const child = spawn(process.execPath, ["--input-type=module", "-e", workerCode], {
          stdio: ["ignore", "pipe", "pipe"],
        });
        let out = "";
        let err = "";
        child.stdout.on("data", (d) => (out += d));
        child.stderr.on("data", (d) => (err += d));
        child.on("close", (code) => {
          if (code !== 0) reject(new Error(err || `exit ${code}`));
          else resolve(JSON.parse(out));
        });
      });

    const [r1, r2] = await Promise.all([runWorker(), runWorker()]);
    const posts = existsSync(counterFile)
      ? readFileSync(counterFile, "utf8").trim().split("\n").filter(Boolean).length
      : 0;
    assert.equal(posts, 1, "race across two processes must emit exactly 1 POST");
    assert.equal(r1.post_count + r2.post_count, 1);

    // Retry with same state -> 0 new POSTs
    const mock = makeMockFetch(fixture, planSha256);
    const retry = await runCollectCiRun({
      worktreeRoot: workDir,
      requestId: TEST_REQUEST_ID,
      approvedPlanSha256: planSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      target: fixture.target,
      expected: fixture.expected,
      fetchImpl: mock.fetchImpl,
      clock: makeClock(BASE_NOW_MS),
    });
    assert.equal(retry.ok, false);
    assert.equal(retry.reason, "intent_already_exists");
    assert.equal(retry.post_count, 0);
    assert.equal(mock.recorded.length, 0);
    assert.equal(existsSync(join(planDir, "intent.json")), true);
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
});

test("transport counts thrown fetch exceptions (B13.82) and stops cleanly", async () => {
  const fixture = makeLiveTestFixture();
  const t = createGitHubRestExecutionTransport({
    token: SECRET_TOKEN,
    target: fixture.target,
    fetchImpl: async () => {
      throw new Error(SECRET_ERR);
    },
    clock: makeClock(BASE_NOW_MS),
  });
  await assert.rejects(
    () =>
      t.request({
        method: "GET",
        url: "https://api.github.com/user",
        headers: { accept: "application/vnd.github+json", "x-github-api-version": "2026-03-10" },
        sendCredentials: true,
      }),
    (err) => err instanceof GitHubRestTransportError && err.code === "transport_error" && !err.message.includes(SECRET_ERR),
  );
  assert.equal(t.getCount, 1);
  assert.equal(t.stopped, true);
});

for (const mode of [
  "baseline", "report.json", "complete.json", "attempts", "changeSubject", "changeRun",
  "missingLocation", "untrusted", "double", "broken", "oversize", "interrupt",
]) {
  test("B13.87 " + mode, async () => {
    const root = makeTempDir();
    try {
      initGitRepo(root);
      const fixture = makeLiveTestFixture();
      const { target, expected } = fixture;
      const { planDir, planSha256 } = seedPlanPackage(root, { target, expected });
      const mock = makeMockFetch(fixture, planSha256);
      const collision = ["report.json", "complete.json", "attempts"].includes(mode);
      if (collision) writeFileSync(join(planDir, mode), "existing");
      const methods = [];
      const fetchImpl = async (url, init) => {
        methods.push(init.method);
        const path = new URL(url).pathname;
        if (path.includes("/contents/") && mode.startsWith("change")) {
          writeFileSync(join(planDir, mode === "changeSubject" ? "subject.json" : "run.json"), "{}");
        }
        if (path.endsWith("/" + BUILD_ART_ID + "/zip")) {
          if (mode === "missingLocation") return new Response(null, { status: 302 });
          if (mode === "untrusted") return new Response(null, {
            status: 302, headers: { location: "https://other.invalid/x" },
          });
        }
        if (new URL(url).hostname === "storage.invalid" && path.includes("/build/")) {
          if (mode === "double") return new Response(null, {
            status: 302, headers: { location: "https://storage.invalid/2" },
          });
          if (mode === "broken") throw Error("offline");
          if (mode === "oversize") return new Response(new Uint8Array(65537));
        }
        return mock.fetchImpl(url, init);
      };
      const result = await runCollectCiRun({
        worktreeRoot: root, requestId: TEST_REQUEST_ID, approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, target, expected, fetchImpl,
        clock: makeClock(BASE_NOW_MS), interruptBeforeComplete: mode === "interrupt",
      });
      if (collision || mode.startsWith("change")) {
        assert.equal(methods.includes("POST"), false, "must stop before dispatch");
        assert.equal(existsSync(join(planDir, "intent.json")), false);
        if (collision) {
          assert.equal(methods.length, 0);
          assert.equal(readFileSync(join(planDir, mode), "utf8"), "existing");
        }
        return;
      }
      if (mode === "interrupt") {
        assert.equal(result.record_complete, false);
        assert.notEqual(result.exit_code, 0, "unfinished package must not signal success");
        return;
      }
      assert.equal(result.record_complete, true);
      const evidence = JSON.parse(readFileSync(join(planDir, "evidence.json"), "utf8"));
      assert.deepEqual(evidence.calls.map(c => c.method), methods, "record only attempted HTTP calls");
      const replay = replayCollectionPackage(planDir);
      if (mode === "baseline") assert.equal(result.status, "consistent");
      if (["missingLocation", "untrusted", "double"].includes(mode)) {
        assert.equal(result.status, "invalid");
      }
      assert.equal(replay.result, result.status);
      scanDirForSecrets(planDir);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

for (const output of ["report.json", "complete.json", "attempts/1/dispatch.json"]) {
  test("B13.89 preserve late collision " + output, async () => {
    const root = makeTempDir();
    try {
      initGitRepo(root);
      const fixture = makeLiveTestFixture();
      const { target, expected } = fixture;
      const { planDir, planSha256 } = seedPlanPackage(root, { target, expected });
      const mock = makeMockFetch(fixture, planSha256);
      const dest = join(planDir, output);
      const fetchImpl = async (url, init) => {
        if (init.method === "POST") {
          assert.ok(existsSync(join(planDir, "intent.json")));
          if (output.startsWith("attempts/")) mkdirSync(join(planDir, "attempts", "1"), { recursive: true });
          writeFileSync(dest, "existing", { flag: "wx" });
        }
        return mock.fetchImpl(url, init);
      };
      const run = () => runCollectCiRun({
        worktreeRoot: root, requestId: TEST_REQUEST_ID, approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, target, expected, fetchImpl,
        clock: makeClock(BASE_NOW_MS),
      });
      const result = await run();
      assert.equal(result.post_count, 1);
      assert.equal(readFileSync(dest, "utf8") === "existing", true,
        "existing output must survive, got " + result.status + " exit " + result.exit_code);
      assert.equal(result.record_complete, false);
      assert.notEqual(result.exit_code, 0);
      assert.ok(existsSync(join(planDir, "intent.json")));
      assert.equal((await run()).post_count, 0);
      assert.equal(mock.recorded.filter(c => c.method === "POST").length, 1);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

for (const [kind, reason] of [
  ["missing", "redirect_location_missing"],
  ["foreign", "redirect_host_not_allowed"],
]) {
  test("B13.89 preserve redirect reason " + kind, async () => {
    const root = makeTempDir();
    try {
      initGitRepo(root);
      const fixture = makeLiveTestFixture();
      const { target, expected } = fixture;
      const { planDir, planSha256 } = seedPlanPackage(root, { target, expected });
      const mock = makeMockFetch(fixture, planSha256);
      const fetchImpl = async (url, init) => {
        if (new URL(url).pathname.endsWith("/" + BUILD_ART_ID + "/zip")) {
          const headers = kind === "missing" ? {} : {
            location: "https://other.invalid/" + SECRET_LOC_PATH + "?sig=" + SECRET_LOC_QUERY,
          };
          return new Response(null, { status: 302, headers });
        }
        return mock.fetchImpl(url, init);
      };
      const result = await runCollectCiRun({
        worktreeRoot: root, requestId: TEST_REQUEST_ID, approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, target, expected, fetchImpl,
        clock: makeClock(BASE_NOW_MS),
      });
      assert.equal(result.status, "invalid");
      scanDirForSecrets(planDir);
      const live = JSON.parse(readFileSync(join(planDir, "report.json"), "utf8"));
      const replay = replayCollectionPackage(planDir);
      for (const report of [live, replay]) {
        assert.equal(report.checks.find(c => c.id === "archive_digests").reason, reason);
      }
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

const pilotHost = "productionresultssa6.blob.core.windows.net";

test("B13.95 only run uses the single frozen pilot host", () => {
  assert.deepEqual(B13_74_TARGET.allowed_storage_hosts, []);
  assert.deepEqual(PILOT_RUN_TARGET, { ...B13_74_TARGET, allowed_storage_hosts: [pilotHost] });
  assert.ok(Object.isFrozen(PILOT_RUN_TARGET));
  assert.ok(Object.isFrozen(PILOT_RUN_TARGET.allowed_storage_hosts));
});

for (const host of [pilotHost, "productionresultssa7.blob.core.windows.net",
  "other.blob.core.windows.net", "sub." + pilotHost, pilotHost + ".invalid", pilotHost + "."]) {
  test("B13.95 offline run redirect " + host, async () => {
    const root = makeTempDir();
    try {
      initGitRepo(root);
      const fixture = makeLiveTestFixture({ targetOverrides: { allowed_storage_hosts: PILOT_RUN_TARGET.allowed_storage_hosts } });
      const { target, expected } = fixture;
      const { planDir, planSha256 } = seedPlanPackage(root, { target, expected });
      const mock = makeMockFetch(fixture, planSha256);
      const storage = [];
      const fetchImpl = async (url, init) => {
        const u = new URL(url);
        if (u.hostname !== "api.github.com") {
          storage.push({ host: u.hostname, method: init.method, headers: init.headers, redirect: init.redirect });
          return new Response(u.pathname.endsWith("/build") ? fixture.buildZip : fixture.rawZip);
        }
        if (u.pathname.endsWith("/zip")) {
          const role = u.pathname.endsWith("/" + BUILD_ART_ID + "/zip") ? "build" : "raw";
          return new Response(null, { status: 302, headers: {
            location: "https://" + host + "/" + SECRET_LOC_PATH + "/" + role + "?sig=" + SECRET_LOC_QUERY,
          } });
        }
        return mock.fetchImpl(url, init);
      };
      const result = await runCollectCiRun({
        worktreeRoot: root, requestId: TEST_REQUEST_ID, approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, target, expected, fetchImpl, clock: makeClock(),
      });
      const allowed = host === pilotHost;
      assert.equal(result.status, allowed ? "consistent" : "invalid");
      assert.equal(result.post_count, 1);
      assert.equal(storage.length, allowed ? 2 : 0);
      for (const call of storage) {
        assert.deepEqual(call, { host: pilotHost, method: "GET", headers: {}, redirect: "manual" });
      }
      const replay = replayCollectionPackage(planDir);
      assert.equal(replay.result, result.status);
      if (!allowed) {
        assert.equal(replay.checks.find(c => c.id === "archive_digests").reason, "redirect_host_not_allowed");
      }
      scanDirForSecrets(planDir);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}

// B13.100: the first GET of run 52834869752 returned the static workflow name.
for (const scenario of ["ready", "twice", "timeout", "wrong", "attempt", "actor", "sha",
  "active", "conclusion", "completed", "regression", "wrong-final", "other-yaml"]) {
  test("B13.101 queued title: " + scenario, async () => {
    const root = makeTempDir();
    try {
      initGitRepo(root);
      const fixture = makeLiveTestFixture();
      if (scenario !== "other-yaml") {
        fixture.yamlBytes = readFileSync(new URL("../testdata/ci-probe-yaml.txt", import.meta.url));
        assert.equal(sha256(fixture.yamlBytes), B13_74_TARGET.workflow_sha256);
        fixture.target.workflow_sha256 = B13_74_TARGET.workflow_sha256;
      }
      const { target, expected } = fixture;
      const { planDir, planSha256 } = seedPlanPackage(root, { target, expected });
      const mock = makeMockFetch(fixture, planSha256);
      const clock = makeClock();
      let polls = 0;
      let downstream = 0;
      const fetchImpl = async (url, init) => {
        const path = new URL(url).pathname;
        if (path.endsWith("/runs/" + LARGE_RUN_ID)) {
          polls++;
          if (polls === 1 || (polls === 2 && ["twice", "regression", "wrong-final"].includes(scenario))) {
            const queued = {
              status: "queued", conclusion: null, display_title: "SQF synthetic CI probe",
            };
            if (scenario === "wrong") queued.display_title = "unrelated";
            if (scenario === "attempt") queued.run_attempt = 2n;
            if (scenario === "actor") queued.actor = { id: TEST_ACTOR_ID + 1n };
            if (scenario === "sha") queued.head_sha = "a".repeat(64);
            if (scenario === "active") queued.status = "in_progress";
            if (scenario === "conclusion") queued.conclusion = "success";
            if (scenario === "completed" || (scenario === "wrong-final" && polls === 2)) {
              queued.status = "completed";
              queued.conclusion = "success";
            }
            if (scenario === "regression" && polls === 1) delete queued.display_title;
            return makeMockFetch(fixture, planSha256, { runOverrides: queued }).fetchImpl(url, init);
          }
        } else if (polls > 0) {
          downstream++;
        }
        return mock.fetchImpl(url, init);
      };
      const r = await runCollectCiRun({
        worktreeRoot: root, requestId: TEST_REQUEST_ID, approvedPlanSha256: planSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, target, expected, fetchImpl, clock,
        deadlineMs: scenario === "timeout" ? 4000 : 1800000,
      });
      const success = ["ready", "twice"].includes(scenario);
      const status = success ? "consistent" : scenario === "timeout" ? "incomplete" : "mismatch";
      assert.equal(r.status, status);
      assert.equal(r.post_count, 1);
      assert.equal(r.record_complete, true);
      assert.equal(polls, success ? (scenario === "ready" ? 3 : 4) :
        ["regression", "wrong-final"].includes(scenario) ? 2 : 1);
      if (!success) assert.equal(downstream, 0);
      const first = JSON.parse(readFileSync(join(planDir, "attempts/1/poll-1.json"), "utf8"));
      if (!["wrong", "regression"].includes(scenario)) assert.equal(first.display_title, "SQF synthetic CI probe");
      const replay = replayCollectionPackage(planDir);
      assert.equal(replay.result, status);
      assert.equal(replay.checks.find(c => c.id === "poll_run").status, status);
      scanDirForSecrets(planDir);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
}
