import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { createGitHubRestRecoveryTransport } from "../dist/collect-ci/github-rest.js";
import {
  parseCollectCiRecoverArgs,
  replayRecoverySupplement,
  runCollectCiRecover,
} from "../dist/collect-ci/recover.js";
import { encodeExactJsonBytes } from "../dist/collect-ci/sanitize.js";
import {
  B13_74_EXPECTED,
  B13_74_TARGET,
  PILOT_RUN_TARGET,
  RECOVERY_ALLOWED_STORAGE_HOSTS,
  RECOVERY_RUN_TARGET,
} from "../dist/collect-ci/target.js";
import {
  COLLECTION_COMPLETE_SCHEMA,
  COLLECTION_EVIDENCE_SCHEMA,
  COLLECTION_INTENT_SCHEMA,
  COLLECTION_RUN_SCHEMA,
  COLLECTION_SCHEMA,
  COLLECTION_SUBJECT_SCHEMA,
  GITHUB_API_HOST,
  PILOT_SUPPLEMENT_SCHEMA,
  PLAN_LIVE_PROFILE,
  PLAN_V2_SCHEMA,
  RECOVERY_SUPPLEMENT_SCHEMA,
} from "../dist/collect-ci/types.js";
import { expectedDisplayTitle } from "../dist/replay-ci/checks.js";

const CLI = new URL("../dist/cli.js", import.meta.url).pathname;

const SECRET_TOKEN = "ghp_SYNTHETIC_RECOVER_TOKEN_B13109_0001";
const SECRET_SAS = "sv=2025-01-01&sig=SECRET_SAS_SIGNATURE_B13109_9999";
const TEST_REQUEST_ID = "22222222-3333-4444-8555-666666666666";
const TEST_ACTOR_ID = 987654n;
const TEST_RUN_ID = 9007199254742001n;
const TEST_JOB_ID = 9007199254742002n;
const BUILD_ART_ID = 9007199254742010n;
const RAW_ART_ID = 9007199254742011n;

const HOST_SA6 = "productionresultssa6.blob.core.windows.net";
const HOST_SA12 = "productionresultssa12.blob.core.windows.net";

const BUILD_CONTENT = Buffer.from(
  '{"commit":"3527752cd1e412e37cb58a38895d7bfe23a81ff2","mode":"synthetic","ok":true}\n',
  "utf8",
);
const RAW_CONTENT = Buffer.from("r1,10\nr2,20\nok!\n", "utf8");

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function makeTestExpected() {
  return [
    { role: "build", path: "build.json", size: BigInt(BUILD_CONTENT.byteLength), sha256: sha256(BUILD_CONTENT) },
    { role: "raw", path: "rows.txt", size: BigInt(RAW_CONTENT.byteLength), sha256: sha256(RAW_CONTENT) },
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
  for (const { name, data } of entries) {
    const nameBuf = Buffer.from(name, "utf8");
    const rawBuf = Buffer.from(data);
    const crc = crc32(rawBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(rawBuf.length, 18);
    local.writeUInt32LE(rawBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);
    localParts.push(local, rawBuf);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(0x0314, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(rawBuf.length, 20);
    central.writeUInt32LE(rawBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);
    centralParts.push(central);
    offset += local.length + rawBuf.length;
  }
  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function snapshotDir(dir) {
  const out = new Map();
  const walk = (base, rel) => {
    const full = rel ? join(base, rel) : base;
    for (const name of readdirSync(full).sort()) {
      const r = rel ? `${rel}/${name}` : name;
      const p = join(base, r);
      try {
        const bytes = readFileSync(p);
        out.set(r, sha256(bytes));
      } catch {
        walk(base, r);
      }
    }
  };
  walk(dir, "");
  return out;
}

function createSyntheticQueuedSource(opts = {}) {
  const expected = opts.expected ?? makeTestExpected();
  const worktree = mkdtempSync(join(tmpdir(), "sqf-recover-test-"));
  const runsDir = join(worktree, ".sqf", "runs");
  const sourceDir = join(runsDir, TEST_REQUEST_ID);
  const attemptDir = join(sourceDir, "attempts", "1");
  mkdirSync(attemptDir, { recursive: true });
  writeFileSync(join(worktree, ".sqf", ".gitignore"), "runs/\n.gitignore\n");

  const plan = {
    schema: PLAN_V2_SCHEMA,
    profile: PLAN_LIVE_PROFILE,
    origin: "github_rest",
    mode: "live",
    api_version: B13_74_TARGET.api_version,
    repository: B13_74_TARGET.repository,
    repository_id: B13_74_TARGET.repository_id,
    workflow_id: B13_74_TARGET.workflow_id,
    path: B13_74_TARGET.path,
    ref: B13_74_TARGET.ref,
    head_sha: B13_74_TARGET.head_sha,
    workflow_sha256: B13_74_TARGET.workflow_sha256,
    actor_id: TEST_ACTOR_ID,
    request_id: TEST_REQUEST_ID,
    created_at: "2026-12-30T10:00:00.000Z",
    expires_at: "2026-12-30T10:30:00.000Z",
    expected,
  };
  const planBytes = encodeExactJsonBytes(plan);
  const planSha256 = sha256(planBytes);

  const subjectBytes = encodeExactJsonBytes({
    schema: COLLECTION_SUBJECT_SCHEMA,
    repository: plan.repository,
    repository_id: plan.repository_id,
    workflow_id: plan.workflow_id,
    path: plan.path,
    ref: plan.ref,
    head_sha: plan.head_sha,
    workflow_sha256: plan.workflow_sha256,
    api_version: plan.api_version,
  });

  const intentBytes = encodeExactJsonBytes({
    schema: COLLECTION_INTENT_SCHEMA,
    request_id: TEST_REQUEST_ID,
    plan_sha256: planSha256,
    workflow_id: plan.workflow_id,
    repository_id: plan.repository_id,
    ref: plan.ref,
    head_sha: plan.head_sha,
    origin: "github_rest",
    mode: "live",
    created_at: "2026-12-30T10:01:00.000Z",
  });

  const runStateBytes = encodeExactJsonBytes({
    schema: COLLECTION_RUN_SCHEMA,
    collection_schema: COLLECTION_SCHEMA,
    request_id: TEST_REQUEST_ID,
    run_id: TEST_RUN_ID.toString(10),
    state: opts.legacy ? "completed" : "incomplete",
    origin: "github_rest",
    mode: "live",
    method: "live_collection",
    updated_at: "2026-12-30T10:02:00.000Z",
  });

  const dispatchBytes = encodeExactJsonBytes({
    status: 200n,
    timed_out: false,
    workflow_run_id: TEST_RUN_ID,
    request_id: TEST_REQUEST_ID,
    plan_sha256: planSha256,
  });

  const pollRun = {
    repository: plan.repository,
    repository_id: plan.repository_id,
    workflow_id: plan.workflow_id,
    path: plan.path,
    head_sha: plan.head_sha,
    actor_id: opts.pollActorId ?? TEST_ACTOR_ID,
    id: TEST_RUN_ID,
    head_branch: plan.ref,
    event: "workflow_dispatch",
    display_title: opts.pollDisplayTitle ?? "SQF synthetic CI probe",
    run_attempt: opts.pollAttempt ?? 1n,
    status: opts.pollStatus ?? "queued",
    conclusion: opts.pollConclusion ?? null,
  };
  const pollBytes = encodeExactJsonBytes(pollRun);

  const reportBytes = encodeExactJsonBytes(opts.legacy ? {
    schema: COLLECTION_SCHEMA, report_schema: "sqf-ci-report/1", result: "mismatch",
    origin: "github_rest", mode: "live", method: "live_collection",
    request_id: TEST_REQUEST_ID, run_id: TEST_RUN_ID.toString(), plan_sha256: planSha256,
    record_complete: true, data_complete: false,
    checks: [
      ["plan_file", "plan.json", planBytes], ["intent_file", "intent.json", intentBytes],
      ["dispatch_response", "attempts/1/dispatch.json", dispatchBytes],
      ["poll_run", "attempts/1/poll-1.json", pollBytes],
    ].map(([id, file, bytes]) => ({
      id, status: id === "poll_run" ? "mismatch" : "consistent",
      reason: id === "poll_run" ? (opts.oldReason ?? "display_title_mismatch") : "ok",
      sources: [{ file, sha256: id === "poll_run" && opts.badRef ? "0".repeat(64) : sha256(bytes) }],
    })),
  } : { ok: false, result: "incomplete" });
  const reportMdBytes = Buffer.from("# Incomplete\n", "utf8");

  const evidenceBytes = encodeExactJsonBytes({
    schema: COLLECTION_EVIDENCE_SCHEMA,
    origin: "github_rest",
    mode: "live",
    request_id: TEST_REQUEST_ID,
    plan_sha256: planSha256,
    run_id: TEST_RUN_ID.toString(10),
    projections: [
      { id: "plan_file", source: "plan.json", pointer: "", sha256: sha256(planBytes), transform: "plan_file" },
      { id: "intent_file", source: "intent.json", pointer: "", sha256: sha256(intentBytes), transform: "intent_file" },
      { id: "dispatch_response", source: "attempts/1/dispatch.json", pointer: "", sha256: sha256(dispatchBytes), transform: "allowlist_projection" },
      { id: "poll_1", source: "attempts/1/poll-1.json", pointer: "", sha256: sha256(pollBytes), transform: "allowlist_projection" },
    ],
    calls: [],
  });

  const filesToWrite = [
    ["plan.json", planBytes],
    ["subject.json", subjectBytes],
    ["run.json", runStateBytes],
    ["intent.json", intentBytes],
    ["evidence.json", evidenceBytes],
    ["report.json", reportBytes],
    ["report.md", reportMdBytes],
    ["attempts/1/dispatch.json", dispatchBytes],
    ["attempts/1/poll-1.json", pollBytes],
  ];

  const completeFiles = [];
  for (const [rel, bytes] of filesToWrite) {
    writeFileSync(join(sourceDir, rel), bytes);
    completeFiles.push({ path: rel, size: bytes.byteLength, sha256: sha256(bytes) });
  }
  completeFiles.sort((a, b) => a.path.localeCompare(b.path));

  const completeBytes = encodeExactJsonBytes({
    schema: COLLECTION_COMPLETE_SCHEMA,
    collection_schema: COLLECTION_SCHEMA,
    origin: "github_rest",
    mode: "live",
    request_id: TEST_REQUEST_ID,
    result: opts.legacy ? "mismatch" : "incomplete",
    files: completeFiles,
  });
  writeFileSync(join(sourceDir, "complete.json"), completeBytes);

  return {
    worktree,
    runsDir,
    sourceDir,
    supplementDir: join(runsDir, `recovery-${TEST_RUN_ID.toString(10)}`),
    plan,
    planSha256,
    sourceCompleteSha256: sha256(completeBytes),
    expected,
  };
}

function makeMockFetch(ctx, opts = {}) {
  const buildHost = opts.buildHost ?? HOST_SA6;
  const rawHost = opts.rawHost ?? HOST_SA12;
  const buildZip = opts.buildZip ?? makeZipBuffer([{ name: "build.json", data: BUILD_CONTENT }]);
  const rawZip = opts.rawZip ?? makeZipBuffer([{ name: "rows.txt", data: RAW_CONTENT }]);
  const buildZipSha = opts.buildDigestOverride ?? sha256(buildZip);
  const rawZipSha = opts.rawDigestOverride ?? sha256(rawZip);

  const runJson = encodeExactJsonBytes({
    id: TEST_RUN_ID,
    repository: { id: ctx.plan.repository_id, full_name: ctx.plan.repository },
    workflow_id: ctx.plan.workflow_id,
    path: ctx.plan.path,
    head_sha: ctx.plan.head_sha,
    actor: { id: TEST_ACTOR_ID },
    head_branch: ctx.plan.ref,
    event: "workflow_dispatch",
    display_title: expectedDisplayTitle(TEST_REQUEST_ID, ctx.planSha256),
    run_attempt: 1n,
    status: "completed",
    conclusion: "success",
  });

  const finalRunJson = encodeExactJsonBytes({
    id: TEST_RUN_ID,
    repository: { id: ctx.plan.repository_id, full_name: ctx.plan.repository },
    workflow_id: ctx.plan.workflow_id,
    path: ctx.plan.path,
    head_sha: ctx.plan.head_sha,
    actor: { id: TEST_ACTOR_ID },
    head_branch: ctx.plan.ref,
    event: "workflow_dispatch",
    display_title: expectedDisplayTitle(TEST_REQUEST_ID, ctx.planSha256),
    run_attempt: opts.finalRunAttempt ?? 1n,
    status: "completed",
    conclusion: "success",
  });

  const jobsJson = encodeExactJsonBytes({
    total_count: 1n,
    jobs: [
      {
        id: TEST_JOB_ID,
        run_id: TEST_RUN_ID,
        run_attempt: 1n,
        name: "measure",
        status: "completed",
        conclusion: "success",
      },
    ],
  });

  const artsJson = encodeExactJsonBytes({
    total_count: 2n,
    artifacts: [
      {
        id: BUILD_ART_ID,
        name: `sqf-build-${TEST_RUN_ID.toString(10)}-1`,
        expired: false,
        digest: `sha256:${buildZipSha}`,
        size_in_bytes: BigInt(buildZip.byteLength),
        workflow_run: {
          id: TEST_RUN_ID,
          repository_id: ctx.plan.repository_id,
          head_sha: ctx.plan.head_sha,
        },
      },
      {
        id: RAW_ART_ID,
        name: `sqf-raw-${TEST_RUN_ID.toString(10)}-1`,
        expired: false,
        digest: `sha256:${rawZipSha}`,
        size_in_bytes: BigInt(rawZip.byteLength),
        workflow_run: {
          id: TEST_RUN_ID,
          repository_id: ctx.plan.repository_id,
          head_sha: ctx.plan.head_sha,
        },
      },
    ],
  });

  const calls = [];
  const fetchImpl = async (url, init) => {
    const parsed = new URL(String(url));
    const method = init?.method ?? "GET";
    const headers = init?.headers ?? {};
    calls.push({ url: String(url), host: parsed.hostname, pathname: parsed.pathname, method, headers });

    if (opts.runStatus !== undefined && parsed.pathname.endsWith(`/runs/${TEST_RUN_ID.toString(10)}`)) {
      return new Response(null, { status: opts.runStatus });
    }

    if (parsed.hostname === GITHUB_API_HOST) {
      assert.equal(headers.authorization, `Bearer ${SECRET_TOKEN}`);
      if (parsed.pathname === `/repos/${ctx.plan.repository}/actions/runs/${TEST_RUN_ID.toString(10)}`) {
        const isFinal = calls.filter((c) => c.pathname === parsed.pathname).length >= 2;
        return new Response(isFinal ? finalRunJson : runJson, { status: 200 });
      }
      if (parsed.pathname === `/repos/${ctx.plan.repository}/actions/runs/${TEST_RUN_ID.toString(10)}/attempts/1/jobs`) {
        const h = opts.jobsNextLink
          ? { link: `<https://api.github.com${parsed.pathname}?page=2>; rel="next"` }
          : {};
        return new Response(jobsJson, { status: 200, headers: h });
      }
      if (parsed.pathname === `/repos/${ctx.plan.repository}/actions/runs/${TEST_RUN_ID.toString(10)}/artifacts`) {
        const h = opts.artsNextLink
          ? { link: `<https://api.github.com${parsed.pathname}?page=2>; rel="next"` }
          : {};
        return new Response(artsJson, { status: 200, headers: h });
      }
      if (parsed.pathname === `/repos/${ctx.plan.repository}/actions/artifacts/${BUILD_ART_ID.toString(10)}/zip`) {
        return new Response(null, {
          status: 302,
          headers: { location: `https://${buildHost}/container/build.zip?${SECRET_SAS}` },
        });
      }
      if (parsed.pathname === `/repos/${ctx.plan.repository}/actions/artifacts/${RAW_ART_ID.toString(10)}/zip`) {
        return new Response(null, {
          status: 302,
          headers: { location: `https://${rawHost}/container/raw.zip?${SECRET_SAS}` },
        });
      }
    }

    // Storage blob requests MUST have zero credentials/cookies/github headers.
    assert.equal(headers.authorization, undefined);
    assert.equal(headers.cookie, undefined);
    assert.equal(headers["x-github-api-version"], undefined);

    if (opts.doubleRedirect) {
      return new Response(null, {
        status: 302,
        headers: { location: `https://${HOST_SA6}/second.zip?${SECRET_SAS}` },
      });
    }
    if (parsed.pathname.endsWith("/build.zip")) {
      return new Response(buildZip, { status: 200 });
    }
    if (parsed.pathname.endsWith("/raw.zip")) {
      return new Response(rawZip, { status: 200 });
    }
    return new Response(null, { status: 404 });
  };

  return { fetchImpl, calls };
}

function assertNoSecretsInTree(dir, secrets) {
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    let buf;
    try {
      buf = readFileSync(p);
    } catch {
      assertNoSecretsInTree(p, secrets);
      continue;
    }
    const text = buf.toString("utf8");
    for (const s of secrets) {
      assert.equal(text.includes(s), false, `secret leaked in ${p}`);
    }
  }
}

test("B13.109: target policies for plan and run are not expanded", () => {
  assert.deepEqual(B13_74_TARGET.allowed_storage_hosts, []);
  assert.deepEqual(PILOT_RUN_TARGET.allowed_storage_hosts, [HOST_SA6]);
  assert.deepEqual(RECOVERY_ALLOWED_STORAGE_HOSTS, [HOST_SA6, HOST_SA12]);
  assert.deepEqual(RECOVERY_RUN_TARGET.allowed_storage_hosts, [HOST_SA6, HOST_SA12]);
});

test("B13.109: parseCollectCiRecoverArgs validates exact CLI syntax", () => {
  const validSha = "a".repeat(64);
  assert.deepEqual(
    parseCollectCiRecoverArgs(["collect-ci", "recover", TEST_REQUEST_ID, "--source-sha256", validSha]),
    { requestId: TEST_REQUEST_ID, sourceCompleteSha256: validSha },
  );
  assert.equal(parseCollectCiRecoverArgs(["collect-ci", "recover", "not-uuid", "--source-sha256", validSha]), null);
  assert.equal(parseCollectCiRecoverArgs(["collect-ci", "recover", TEST_REQUEST_ID, "--approve", validSha]), null);
  assert.equal(parseCollectCiRecoverArgs(["collect-ci", "recover", TEST_REQUEST_ID, "--source-sha256", "bad"]), null);
  assert.equal(parseCollectCiRecoverArgs(["collect-ci", "recover", TEST_REQUEST_ID, "--source-sha256", validSha, "--extra"]), null);
});

for (const [label, buildHost, rawHost] of [
  ["both sa6", HOST_SA6, HOST_SA6],
  ["both sa12", HOST_SA12, HOST_SA12],
  ["mixed sa6 + sa12", HOST_SA6, HOST_SA12],
]) {
  test(`B13.109: synthetic recovery + isolated offline replay (${label})`, async () => {
    const ctx = createSyntheticQueuedSource();
    const beforeSource = snapshotDir(ctx.sourceDir);
    const { fetchImpl, calls } = makeMockFetch(ctx, { buildHost, rawHost });
    try {
      const res = await runCollectCiRecover({
        worktreeRoot: ctx.worktree,
        requestId: TEST_REQUEST_ID,
        sourceCompleteSha256: ctx.sourceCompleteSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        expected: ctx.expected,
        fetchImpl,
      });

      assert.equal(res.ok, true, res.reason);
      assert.equal(res.status, "consistent");
      assert.equal(res.exit_code, 0);
      assert.equal(res.get_count, 8);
      assert.equal(res.post_count, 0);
      assert.equal(res.verified_zips, 2);
      assert.equal(res.supplement_schema, RECOVERY_SUPPLEMENT_SCHEMA);
      assert.equal(res.original_result, "incomplete");
      assert.equal(res.history_gap, true);
      assert.equal(res.job_upload_binding, "unverified");
      assert.equal(res.independent_witness, false);
      assert.equal(res.trusted_time, false);
      assert.equal(res.decision, null);
      assert.equal(calls.length, 8);
      assert.equal(calls.every((c) => c.method === "GET"), true);

      // Source directory must remain byte-for-byte unchanged.
      assert.deepEqual(snapshotDir(ctx.sourceDir), beforeSource);

      // No tokens or SAS query strings in output or on disk.
      const serializedRes = JSON.stringify(res);
      assert.equal(serializedRes.includes(SECRET_TOKEN), false);
      assert.equal(serializedRes.includes(SECRET_SAS), false);
      assertNoSecretsInTree(ctx.supplementDir, [SECRET_TOKEN, SECRET_SAS]);

      // Replay in a separate child process with NO token and a network-blocking preload.
      if (label === "mixed sa6 + sa12") {
        const directReplay = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
        assert.equal(directReplay.result, "consistent");
        assert.equal(directReplay.supplement_sha256, res.supplement_sha256);
        assert.equal(directReplay.verified_zips, 2);
        assert.equal(directReplay.get_count, 0);
        assert.equal(directReplay.post_count, 0);

        const blocker = "data:text/javascript," + encodeURIComponent(
          "globalThis.fetch = () => { throw new Error('NETWORK_FORBIDDEN'); };",
        );
        const child = spawnSync(
          process.execPath,
          ["--import", blocker, CLI, "replay-ci", ctx.supplementDir],
          { env: { PATH: process.env.PATH ?? "" }, encoding: "utf8" },
        );
        // Note: CLI uses pinned B13_74_EXPECTED; test-expected differs, so replay returns mismatch with 0 GET/0 POST
        // and exact same supplement_sha256 computed from disk.
        const parsed = JSON.parse(child.stdout);
        assert.equal(parsed.supplement_sha256, res.supplement_sha256);
        assert.equal(parsed.get_count, 0);
        assert.equal(parsed.post_count, 0);
        assert.equal(parsed.original_result, "incomplete");
        assert.equal(parsed.history_gap, true);
        assert.equal(parsed.job_upload_binding, "unverified");
        assert.equal(parsed.independent_witness, false);
        assert.equal(parsed.trusted_time, false);
        assert.equal(parsed.decision, null);
        assert.equal(child.stdout.includes("NETWORK_FORBIDDEN"), false);
      }
    } finally {
      rmSync(ctx.worktree, { recursive: true, force: true });
    }
  });
}

test("B13.109: child process sqf replay-ci with exact pinned target & network blocker returns consistent", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    const { fetchImpl } = makeMockFetch(ctx, { buildHost: HOST_SA6, rawHost: HOST_SA12 });
    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
    });
    assert.equal(res.ok, true);

    const replayScript = `
      import { replayRecoverySupplement } from ${JSON.stringify(new URL("../dist/collect-ci/recover.js", import.meta.url).href)};
      globalThis.fetch = () => { throw new Error("NETWORK_FORBIDDEN"); };
      const expected = ${JSON.stringify(ctx.expected.map((e) => ({ ...e, size: e.size.toString(10) })))}.map((e) => ({ ...e, size: BigInt(e.size) }));
      const report = replayRecoverySupplement(${JSON.stringify(ctx.supplementDir)}, undefined, expected);
      process.stdout.write(JSON.stringify(report));
    `;
    const child = spawnSync(process.execPath, ["--input-type=module", "-e", replayScript], {
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    assert.equal(child.status, 0, child.stderr);
    const report = JSON.parse(child.stdout);
    assert.equal(report.result, "consistent");
    assert.equal(report.supplement_sha256, res.supplement_sha256);
    assert.equal(report.verified_zips, 2);
    assert.equal(report.get_count, 0);
    assert.equal(report.post_count, 0);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.109: wrong source SHA and tampered source stop before network (0 GET, 0 POST)", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    let fetchCalls = 0;
    const fetchImpl = async () => {
      fetchCalls += 1;
      throw new Error("should not be called");
    };

    const badSha = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: "f".repeat(64),
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
    });
    assert.equal(badSha.ok, false);
    assert.equal(badSha.reason, "source_complete_sha256_mismatch");
    assert.equal(fetchCalls, 0);
    assert.equal(badSha.get_count, 0);
    assert.equal(badSha.post_count, 0);

    // Tamper with source plan.json
    writeFileSync(join(ctx.sourceDir, "plan.json"), Buffer.from("{}\n"));
    const tampered = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
    });
    assert.equal(tampered.ok, false);
    assert.equal(fetchCalls, 0);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.109: non-title source mismatch is rejected before network", async () => {
  const ctx = createSyntheticQueuedSource({ pollActorId: 111111n });
  try {
    let fetchCalls = 0;
    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl: async () => { fetchCalls += 1; throw new Error("unexpected"); },
    });
    assert.equal(res.ok, false);
    assert.equal(fetchCalls, 0);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

for (const [label, opts, expectedReason] of [
  ["foreign host on build zip", { buildHost: "evil.example.com" }, "redirect_host_not_allowed"],
  ["foreign host on raw zip", { rawHost: "evil.example.com" }, "redirect_host_not_allowed"],
  ["double redirect on blob", { doubleRedirect: true }, "second_redirect_forbidden"],
  ["HTTP 403", { runStatus: 403 }, "run_http_403"],
  ["HTTP 429", { runStatus: 429 }, "run_http_429"],
  ["final run_attempt drift", { finalRunAttempt: 2n }, "final_run_changed"],
  ["corrupted zip digest", { buildDigestOverride: "0".repeat(64) }, "zip_digest_mismatch"],
  ["jobs pagination rel=next", { jobsNextLink: true }, "jobs_pagination_unsupported"],
  ["artifacts pagination rel=next", { artsNextLink: true }, "artifacts_pagination_unsupported"],
]) {
  test(`B13.109 negative: ${label}`, async () => {
    const ctx = createSyntheticQueuedSource();
    try {
      const { fetchImpl } = makeMockFetch(ctx, opts);
      const res = await runCollectCiRecover({
        worktreeRoot: ctx.worktree,
        requestId: TEST_REQUEST_ID,
        sourceCompleteSha256: ctx.sourceCompleteSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        expected: ctx.expected,
        fetchImpl,
      });
      assert.equal(res.ok, false);
      assert.equal(res.status, "stop");
      assert.equal(res.reason, expectedReason);
      assert.equal(res.post_count, 0);
      assert.equal(existsSync(ctx.supplementDir), false);
    } finally {
      rmSync(ctx.worktree, { recursive: true, force: true });
    }
  });
}

test("B13.109 negative: existing and partial supplement dir stop before network without deletion", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    mkdirSync(ctx.supplementDir, { recursive: true });
    const sentinel = join(ctx.supplementDir, "run.json");
    writeFileSync(sentinel, "{}");

    let fetchCalls = 0;
    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl: async () => { fetchCalls += 1; throw new Error("unexpected"); },
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "supplement_already_exists");
    assert.equal(fetchCalls, 0);
    assert.equal(res.get_count, 0);
    assert.equal(existsSync(sentinel), true);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.109 negative: corrupted manifest, tampered observation w/ recomputed manifest, extra file, symlink", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    const { fetchImpl } = makeMockFetch(ctx, { buildHost: HOST_SA6, rawHost: HOST_SA12 });
    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
    });
    assert.equal(res.ok, true);

    // 1. Tamper observation.json AND recompute complete.json manifest -> must fail replay!
    const origObs = readFileSync(join(ctx.supplementDir, "observation.json"));
    const origComplete = readFileSync(join(ctx.supplementDir, "complete.json"));
    const obsObj = JSON.parse(origObs.toString("utf8"));
    obsObj.job_id = "9999999999999";
    const tamperedObs = Buffer.from(JSON.stringify(obsObj) + "\n", "utf8");
    writeFileSync(join(ctx.supplementDir, "observation.json"), tamperedObs);
    const completeObj = JSON.parse(origComplete.toString("utf8"));
    const obsEntry = completeObj.files.find((f) => f.path === "observation.json");
    obsEntry.size = tamperedObs.byteLength;
    obsEntry.sha256 = sha256(tamperedObs);
    writeFileSync(join(ctx.supplementDir, "complete.json"), Buffer.from(JSON.stringify(completeObj) + "\n", "utf8"));
    const obsReplay = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
    assert.equal(obsReplay.result, "mismatch");

    // Restore valid files.
    writeFileSync(join(ctx.supplementDir, "observation.json"), origObs);
    writeFileSync(join(ctx.supplementDir, "complete.json"), origComplete);

    // 2. Corrupt manifest hash mismatch.
    writeFileSync(join(ctx.supplementDir, "run.json"), Buffer.from("{}\n"));
    const manReplay = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
    assert.equal(manReplay.result, "mismatch");

    // 3. Extra file rejected.
    const extraPath = join(ctx.supplementDir, "extra.txt");
    writeFileSync(extraPath, "x");
    const extraReplay = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
    assert.equal(extraReplay.result, "mismatch");
    rmSync(extraPath);

    // 4. Symlink rejected.
    const symPath = join(ctx.supplementDir, "evil-link");
    symlinkSync(join(ctx.supplementDir, "complete.json"), symPath);
    const symReplay = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
    assert.equal(symReplay.result, "invalid");
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.109: GET-only recovery transport rejects POST unconditionally", async () => {
  const transport = createGitHubRestRecoveryTransport({
    token: SECRET_TOKEN,
    target: RECOVERY_RUN_TARGET,
    runId: TEST_RUN_ID,
    fetchImpl: async () => { throw new Error("must not call fetch"); },
  });
  await assert.rejects(
    () => transport.request({
      method: "POST",
      url: `https://${GITHUB_API_HOST}/repos/${B13_74_TARGET.repository}/actions/workflows/${B13_74_TARGET.workflow_id.toString(10)}/dispatches`,
      headers: {},
      sendCredentials: true,
    }),
    /unexpected_method/,
  );
  assert.equal(transport.getCount, 0);
  assert.equal(transport.postCount, 0);
});

test("B13.109: replay recognizes pilot schema marker sqf-b13.105-supplement/1", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    const { fetchImpl } = makeMockFetch(ctx, { buildHost: HOST_SA6, rawHost: HOST_SA12 });
    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
    });
    assert.equal(res.ok, true);

    const read = (k) => readFileSync(join(ctx.supplementDir, k));
    const put = (k, v) => writeFileSync(join(ctx.supplementDir, k), encodeExactJsonBytes(v));

    // Rewrite observation.json & complete.json into the exact historical B13.106 pilot layout.
    const calls = ["run", "jobs", "artifacts", "build_redirect", "build_blob", "raw_redirect", "raw_blob", "final_run"]
      .map((phase, i) => ({
        phase,
        started_at: new Date(1700000000000 + i * 1000).toISOString(),
        status: phase.endsWith("redirect") ? 302 : 200,
      }));
    const base = {
      request_id: res.request_id,
      run_id: res.run_id,
      plan_sha256: res.plan_sha256,
      source_complete_sha256: res.source_complete_sha256,
    };
    put("observation.json", {
      ...base,
      method: "later_get_only",
      history_gap: true,
      calls,
      finished_at: new Date(1700000008000).toISOString(),
    });
    const dataFiles = ["run.json", "jobs.json", "artifacts.json", "build.zip", "raw.zip", "final.json", "observation.json"];
    put("complete.json", {
      schema: PILOT_SUPPLEMENT_SCHEMA,
      ...base,
      files: dataFiles.map((name) => ({ name, size: read(name).length, sha256: sha256(read(name)) })),
    });
    const pilotCompleteSha = sha256(read("complete.json"));

    const report = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
    assert.equal(report.result, "consistent");
    assert.equal(report.supplement_schema, PILOT_SUPPLEMENT_SCHEMA);
    assert.equal(report.supplement_sha256, pilotCompleteSha);
    assert.equal(report.verified_zips, 2);
    assert.equal(report.get_count, 0);
    assert.equal(report.post_count, 0);
    assert.equal(report.original_result, "incomplete");
    assert.equal(report.history_gap, true);
    assert.equal(report.job_upload_binding, "unverified");
    assert.equal(report.independent_witness, false);
    assert.equal(report.trusted_time, false);
    assert.equal(report.decision, null);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.110 #1: CLI dist/cli.js replays both new and pilot B13.106 formats offline", async () => {
  // Exercise the actual CLI defaults with a pre-PR22 source and the probe payloads.
  const buildBytes = Buffer.from('{\n  "image": "6f252e1d85c9df6308cbb574aa764fcb8d35d477e9cca0adfa6257617f1fffd7"\n}\n');
  const rawBytes = Buffer.from("synthetic row A\n");
  const expected = B13_74_EXPECTED;
  const ctx = createSyntheticQueuedSource({ expected, legacy: true });
  try {
    const original = snapshotDir(ctx.sourceDir);
    const { fetchImpl } = makeMockFetch(ctx, {
      buildHost: HOST_SA6,
      rawHost: HOST_SA12,
      buildZip: makeZipBuffer([{ name: "build.json", data: buildBytes }]),
      rawZip: makeZipBuffer([{ name: "rows.txt", data: rawBytes }]),
    });
    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected,
      fetchImpl,
    });
    assert.equal(res.ok, true);

    const read = (k) => readFileSync(join(ctx.supplementDir, k));
    const put = (k, v) => writeFileSync(join(ctx.supplementDir, k), encodeExactJsonBytes(v));
    const blocker = "data:text/javascript," + encodeURIComponent("globalThis.fetch = () => { throw new Error('NETWORK_FORBIDDEN'); };");

    // Test contradictory result on new format via CLI: invalid, incomplete, mismatch.
    const origComplete = JSON.parse(read("complete.json").toString("utf8"));
    for (const badResult of ["invalid", "incomplete", "mismatch"]) {
      put("complete.json", { ...origComplete, result: badResult });
      const badCli = spawnSync(process.execPath, ["--import", blocker, CLI, "replay-ci", ctx.supplementDir], {
        env: { PATH: process.env.PATH ?? "" },
        encoding: "utf8",
      });
      assert.notEqual(badCli.status, 0, `expected non-zero exit for result=${badResult}`);
      const badReport = JSON.parse(badCli.stdout);
      assert.equal(badReport.result, "mismatch");
      assert.equal(badReport.checks.find((c) => c.id === "complete_manifest")?.reason, "manifest_result_mismatch");
      assert.equal(badReport.verified_zips, 0);
      assert.equal(badReport.get_count, 0);
      assert.equal(badReport.post_count, 0);
    }

    put("complete.json", origComplete);
    const nativeCli = spawnSync(process.execPath, ["--import", blocker, CLI, "replay-ci", ctx.supplementDir], {
      env: { PATH: process.env.PATH ?? "" }, encoding: "utf8",
    });
    assert.equal(nativeCli.status, 0, nativeCli.stdout);
    assert.equal(JSON.parse(nativeCli.stdout).verified_zips, 2);

    // Verify the original pilot layout against the same historical source.
    const calls = ["run", "jobs", "artifacts", "build_redirect", "build_blob", "raw_redirect", "raw_blob", "final_run"]
      .map((phase, i) => ({
        phase,
        started_at: new Date(1700000000000 + i * 1000).toISOString(),
        status: phase.endsWith("redirect") ? 302 : 200,
      }));
    const base = {
      request_id: res.request_id,
      run_id: res.run_id,
      plan_sha256: res.plan_sha256,
      source_complete_sha256: res.source_complete_sha256,
    };
    put("observation.json", {
      ...base,
      method: "later_get_only",
      history_gap: true,
      calls,
      finished_at: new Date(1700000008000).toISOString(),
    });
    const dataFiles = ["run.json", "jobs.json", "artifacts.json", "build.zip", "raw.zip", "final.json", "observation.json"];
    put("complete.json", {
      schema: PILOT_SUPPLEMENT_SCHEMA,
      ...base,
      files: dataFiles.map((name) => ({ name, size: read(name).length, sha256: sha256(read(name)) })),
    });
    const pilotCli = spawnSync(process.execPath, ["--import", blocker, CLI, "replay-ci", ctx.supplementDir], {
      env: { PATH: process.env.PATH ?? "" },
      encoding: "utf8",
    });
    const pilotReport = JSON.parse(pilotCli.stdout);
    assert.equal(pilotCli.status, 0, pilotCli.stdout);
    assert.equal(pilotReport.result, "consistent");
    assert.equal(pilotReport.verified_zips, 2);
    assert.equal(pilotReport.original_result, "incomplete");
    assert.equal(pilotReport.history_gap, true);
    assert.deepEqual(snapshotDir(ctx.sourceDir), original);
    assert.equal(pilotReport.supplement_schema, PILOT_SUPPLEMENT_SCHEMA);
    assert.equal(pilotReport.supplement_sha256, sha256(read("complete.json")));
    assert.equal(pilotReport.checks.find((c) => c.id === "complete_manifest")?.status, "consistent");
    assert.equal(pilotReport.get_count, 0);
    assert.equal(pilotReport.post_count, 0);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.110 #3: extra fields in REST responses are stripped before saving projections", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    const { fetchImpl: baseFetch } = makeMockFetch(ctx, { buildHost: HOST_SA6, rawHost: HOST_SA12 });
    const CANARY = "SYNTHETIC_EXTRA_URL_SIG_B13110";
    const fetchImpl = async (url, init) => {
      const resp = await baseFetch(url, init);
      const parsed = new URL(String(url));
      if (parsed.hostname === GITHUB_API_HOST && parsed.pathname.endsWith(`/runs/${TEST_RUN_ID.toString(10)}`)) {
        const text = (await resp.text()).trim();
        const injected = text.slice(0, -1) + `,"extra_url":"https://example.invalid/signed?sig=${CANARY}"}`;
        return new Response(injected, { status: 200 });
      }
      return resp;
    };

    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
    });
    assert.equal(res.ok, true);
    assert.equal(JSON.stringify(res).includes(CANARY), false);
    assertNoSecretsInTree(ctx.supplementDir, [CANARY, SECRET_TOKEN, SECRET_SAS]);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

test("B13.110 #4: corrupted second ZIP causes zero extractions in recover and replay", async () => {
  const ctx = createSyntheticQueuedSource();
  try {
    const { fetchImpl } = makeMockFetch(ctx, {
      buildHost: HOST_SA6,
      rawHost: HOST_SA12,
      rawDigestOverride: "0".repeat(64),
    });
    let extractCalls = 0;
    const countingExtract = () => {
      extractCalls += 1;
      throw new Error("should not extract when second archive metadata is invalid");
    };

    const res = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl,
      extractZipImpl: countingExtract,
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "zip_digest_mismatch");
    assert.equal(extractCalls, 0);
    assert.equal(existsSync(ctx.supplementDir), false);

    // Also verify replay does zero extractions when second ZIP on disk is tampered (with recomputed manifest).
    const { fetchImpl: okFetch } = makeMockFetch(ctx, { buildHost: HOST_SA6, rawHost: HOST_SA12 });
    const okRes = await runCollectCiRecover({
      worktreeRoot: ctx.worktree,
      requestId: TEST_REQUEST_ID,
      sourceCompleteSha256: ctx.sourceCompleteSha256,
      env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
      expected: ctx.expected,
      fetchImpl: okFetch,
    });
    assert.equal(okRes.ok, true);

    const rawPath = join(ctx.supplementDir, "raw.zip");
    const tamperedRaw = Buffer.concat([readFileSync(rawPath), Buffer.from("X")]);
    writeFileSync(rawPath, tamperedRaw);
    const compObj = JSON.parse(readFileSync(join(ctx.supplementDir, "complete.json"), "utf8"));
    const rawEntry = compObj.files.find((f) => f.path === "raw.zip");
    rawEntry.size = tamperedRaw.byteLength;
    rawEntry.sha256 = sha256(tamperedRaw);
    writeFileSync(join(ctx.supplementDir, "complete.json"), encodeExactJsonBytes(compObj));

    let replayExtracts = 0;
    const replayReport = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected, () => {
      replayExtracts += 1;
      throw new Error("should not extract in replay when second archive metadata is invalid");
    });
    assert.equal(replayReport.result, "mismatch");
    assert.equal(replayExtracts, 0);
    assert.equal(replayReport.verified_zips, 0);
  } finally {
    rmSync(ctx.worktree, { recursive: true, force: true });
  }
});

for (const variant of ["ignored", "directory", "one-file", "changed"]) {
  test("B13.112: actual recovery paths in Git: " + variant, async () => {
    const ctx = createSyntheticQueuedSource();
    try {
      assert.equal(spawnSync("git", ["init", "-q", ctx.worktree]).status, 0);
      const ignore = join(ctx.worktree, ".sqf", ".gitignore");
      const exception = "runs/*\n!runs/recovery-*/\n";
      if (variant === "directory") writeFileSync(ignore, exception);
      if (variant === "one-file") writeFileSync(ignore, exception + "runs/recovery-*/*\n!runs/recovery-*/raw.zip\n");
      const mock = makeMockFetch(ctx);
      const res = await runCollectCiRecover({
        worktreeRoot: ctx.worktree, requestId: TEST_REQUEST_ID, sourceCompleteSha256: ctx.sourceCompleteSha256,
        env: { SQF_GITHUB_TOKEN: SECRET_TOKEN }, expected: ctx.expected,
        fetchImpl: async (...args) => {
          if (variant === "changed") writeFileSync(ignore, exception);
          return mock.fetchImpl(...args);
        },
      });
      assert.equal(res.ok, variant === "ignored");
      assert.equal(existsSync(ctx.supplementDir), variant === "ignored");
      if (variant !== "ignored") assert.equal(res.reason, "storage_not_git_ignored");
      assert.equal(mock.calls.length, ["ignored", "changed"].includes(variant) ? 8 : 0);
    } finally {
      rmSync(ctx.worktree, { recursive: true, force: true });
    }
  });
}

for (const [name, opts, allowed] of [
  ["queued static title", {}, true],
  ["other original error", { oldReason: "actor_id_mismatch" }, false],
  ["different poll reference", { badRef: true }, false],
  ["other title", { pollDisplayTitle: "not the probe" }, false],
  ["different attempt", { pollAttempt: 2n }, false],
]) {
  test("B13.115 historical mismatch: " + name, async () => {
    const ctx = createSyntheticQueuedSource({ ...opts, legacy: true });
    try {
      const before = snapshotDir(ctx.sourceDir);
      const { fetchImpl, calls } = makeMockFetch(ctx);
      const res = await runCollectCiRecover({
        worktreeRoot: ctx.worktree, requestId: TEST_REQUEST_ID,
        sourceCompleteSha256: ctx.sourceCompleteSha256, env: { SQF_GITHUB_TOKEN: SECRET_TOKEN },
        expected: ctx.expected, fetchImpl,
      });
      assert.equal(res.ok, allowed, res.reason);
      assert.equal(calls.length, allowed ? 8 : 0);
      if (allowed) {
        const replay = replayRecoverySupplement(ctx.supplementDir, RECOVERY_RUN_TARGET, ctx.expected);
        assert.equal(replay.result, "consistent");
        assert.equal(replay.original_result, "incomplete");
        assert.equal(replay.verified_zips, 2);
      }
      assert.deepEqual(snapshotDir(ctx.sourceDir), before);
    } finally {
      rmSync(ctx.worktree, { recursive: true, force: true });
    }
  });
}
