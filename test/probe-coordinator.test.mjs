import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import {
  existsSync,
  mkdtempSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  LOCAL_TEST_ISSUER,
  createPublisherReceiver,
} from "../dist/publisher-receiver/index.js";
import { readExistingReceiverTrialState } from "../dist/publisher-receiver/store.js";
import {
  computePermitDigest,
  computeTrialBindingKey,
  harnessSubmitTrial,
  issueInProcessPermit,
  recoverTrial,
  startTrial,
  verifyExecutionBoundary,
} from "../dist/publisher-receiver/probe/coordinator.js";
import { evaluateProbeDecision as srcEvaluate } from "../dist/publisher-receiver/probe/decision.js";
import {
  BRIDGE_FILE,
  CHECKING_FILE,
  JOURNAL_FILE,
  LOCK_FILE,
  QUARANTINE_FILE,
  RECEIVER_FILE,
  STOP_FILE,
  freezeTrial,
  initBridgeDb,
  initJournalDb,
  initLockDb,
} from "../dist/publisher-receiver/probe/storage.js";
import {
  CONTRACT_VERSION,
  evaluateProbeDecision as refEvaluate,
} from "./probe/evaluate.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = resolve(here, "probe-coordinator/worker.mjs");
const vectorsFixture = JSON.parse(readFileSync(join(here, "probe/vectors.json"), "utf8"));

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}

function deepClone(v) {
  return JSON.parse(JSON.stringify(v));
}

function makeTempDir(prefix = "sqf-b1349-") {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeBaseVectorSnapshot(mode) {
  const expectations = deepClone(vectorsFixture.base_expectations);
  const runner = deepClone(vectorsFixture.base_runner);
  const binding = deepClone(vectorsFixture.base_binding);
  const reader = deepClone(vectorsFixture.base_reader);
  const pins = {
    provenance_verified: true,
    key_pin: expectations.key_pin,
    plan_sha256: expectations.plan_sha256,
    packet_sha256: expectations.packet_sha256,
  };
  return {
    version: CONTRACT_VERSION,
    mode,
    latches: { stop: false, quarantine: false, checking: false },
    permit: { state: "unused" },
    provenance: { ...pins },
    expectations,
    runner,
    reader,
    bridge: {
      history_valid: true,
      updated_rows: 1,
      rows: [{ state: "TAKEN", binding }],
    },
    journal: {
      present: true,
      events: deepClone(vectorsFixture.base_journal_4.events),
    },
    receiver: {
      ...pins,
      present: true,
      registration_id: "reg-0001",
      receipt_id: "rcpt-0001",
      accepted_at_s: 1893456030,
      receipt_complete: true,
    },
    time: {
      precision: "second",
      clock_known: true,
      now_s: 1893456033,
      close_s: 1893457801,
    },
  };
}

function buildVectorSnapshot(vector) {
  const snap = makeBaseVectorSnapshot(vector.mode);
  const p = vector.patch ?? {};
  const has = (k) => Object.prototype.hasOwnProperty.call(p, k);
  if (has("version")) snap.version = p.version;
  if (has("expectations")) Object.assign(snap.expectations, p.expectations);
  if (has("binding")) Object.assign(snap.bridge.rows[0].binding, p.binding);
  if (has("latches")) Object.assign(snap.latches, p.latches);
  if (has("permit")) snap.permit = p.permit;
  if (has("provenance")) Object.assign(snap.provenance, p.provenance);
  if (has("receiver")) Object.assign(snap.receiver, p.receiver);
  if (has("time")) Object.assign(snap.time, p.time);
  if (has("dispatch_latest_ms")) snap.reader.dispatch.latest_ms = p.dispatch_latest_ms;
  if (p.empty_jobs_page) snap.reader.polls[0].jobs.body = { total_count: 0, jobs: [] };
  if (p.extra_job) {
    const copy = deepClone(snap.reader.polls[0].jobs.body.jobs[0]);
    copy.id = "9007199254740999";
    snap.reader.polls[0].jobs.body.jobs.push(copy);
    snap.reader.polls[0].jobs.body.total_count = 2;
  }
  if (has("jobs_complete")) snap.reader.polls[0].jobs.complete = p.jobs_complete;
  if (has("run_attempt")) snap.reader.polls[0].run.body.run_attempt = p.run_attempt;
  if (has("display_title")) snap.reader.polls[0].run.body.display_title = p.display_title;
  if (has("check_run_url")) snap.reader.polls[0].jobs.body.jobs[0].check_run_url = p.check_run_url;
  if (has("poll_receive_ms")) snap.reader.polls[0].receive_ms = p.poll_receive_ms;
  if (has("two_polls_gap_ms")) {
    const second = deepClone(snap.reader.polls[0]);
    snap.reader.polls[0].jobs.body = { total_count: 0, jobs: [] };
    second.send_ms = snap.reader.polls[0].receive_ms + p.two_polls_gap_ms;
    second.receive_ms = second.send_ms + 100;
    snap.reader.polls.push(second);
  }
  if (p.use_raw_json_reader) {
    snap.reader.dispatch = JSON.stringify(snap.reader.dispatch).replace(
      '"workflow_run_id":"9007199254740993"',
      '"workflow_run_id":9007199254740993',
    );
    snap.reader.polls[0] = JSON.stringify(snap.reader.polls[0])
      .replace('"id":"9007199254740993"', '"id":9007199254740993')
      .replace('"id":"9007199254740997"', '"id":9007199254740997')
      .replace('"run_id":"9007199254740993"', '"run_id":9007199254740993');
  }
  if (has("raw_dispatch_override")) snap.reader.dispatch = p.raw_dispatch_override;
  if (has("bridge_rows")) {
    if (p.bridge_rows === 0) {
      snap.bridge.rows = [];
    } else if (p.bridge_rows === 2) {
      snap.bridge.rows.push({
        state: p.bridge_different ? "OPEN" : "TAKEN",
        binding: deepClone(snap.bridge.rows[0].binding),
      });
    }
  }
  if (has("bridge_history_valid")) snap.bridge.history_valid = p.bridge_history_valid;
  if (has("bridge_updated_rows")) snap.bridge.updated_rows = p.bridge_updated_rows;
  if (has("journal_len")) snap.journal.events = snap.journal.events.slice(0, p.journal_len);
  if (has("journal_present")) snap.journal.present = p.journal_present;
  return snap;
}

/** Creates an isolated synthetic trial directory with real SQLite DBs & local-test RSA policy. */
function setupSyntheticTrial(rootDir, opts = {}) {
  const trialDir = join(rootDir, opts.name ?? "trial");
  const { mkdirSync } = require_fs_sync();
  mkdirSync(trialDir, { recursive: true });

  const startS = 1893456016;
  const nowS = 1893456030;
  const closeS = 1893457801;
  const closeMs = closeS * 1000;
  const oid = "a".repeat(64);
  const ref = "refs/heads/main";
  const repo = "madman/sqf-probe";
  const wfRef = `${repo}/.github/workflows/probe.yml@${ref}`;
  const challenge = Buffer.alloc(32, 0x42).toString("base64url");
  const manifestBytes = Buffer.from(
    JSON.stringify({ build: { path: "build.json", sha256: "1".repeat(64), size: 1 } }) + "\n",
  );
  const expectedManifestSha256 = sha256Hex(manifestBytes);
  const planObj = {
    profile: "sqf.github.synthetic.v1-draft",
    publisher: "test-only",
    request_id: "req-b1349-01",
    repository_id: "1515688789",
    repository_owner_id: "1180279",
    workflow_id: "201",
    workflow_ref: wfRef,
    workflow_oid: oid,
    ref,
    job_key: "measure",
    subject: { mode: "synthetic", fixture_id: "offline-49" },
    phase: "finished",
    manifest_sha256: expectedManifestSha256,
    challenge_sha256: sha256Hex(challenge),
  };
  const planBytes = Buffer.from(JSON.stringify(planObj) + "\n");
  const planWireSha = sha256Hex(planBytes);
  const runId = "9007199254740993";
  const checkRunId = "9007199254740995";
  const jobId = "9007199254740997";
  const keyPin = "local-pin-49";

  const packetObj = {
    plan_sha256: planWireSha,
    run_id: runId,
    attempt: "1",
    job_id: jobId,
    check_run_id: checkRunId,
    start: startS,
    end: closeS,
  };
  const packetBytes = Buffer.from(JSON.stringify(packetObj) + "\n");
  const packetSha = sha256Hex(packetBytes);

  const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pubJwk = {
    ...pair.publicKey.export({ format: "jwk" }),
    kid: "local-49",
    alg: "RS256",
    use: "sig",
  };
  const privateJwk = pair.privateKey.export({ format: "jwk" });

  const policy = {
    mode: "local-test",
    iss: LOCAL_TEST_ISSUER,
    sub: `repo:${repo}:ref:${ref}`,
    keys: [pubJwk],
    version: "local-49",
    repository: {
      repository_id: planObj.repository_id,
      repository_owner_id: planObj.repository_owner_id,
      format: "git-sha256",
    },
  };

  const identity = {
    repository_id: planObj.repository_id,
    request_id: planObj.request_id,
    run_id: runId,
    attempt: "1",
    plan_sha256: planWireSha,
    packet_sha256: packetSha,
    job_id: jobId,
    check_run_id: checkRunId,
  };

  const expectations = {
    repository: repo,
    repository_id: planObj.repository_id,
    owner_id: planObj.repository_owner_id,
    workflow_id: planObj.workflow_id,
    actor_id: "57",
    request_id: planObj.request_id,
    plan_sha256: planWireSha,
    plan_sha256_kind: "plan_wire_sha256",
    packet_sha256: packetSha,
    key_pin: keyPin,
    job_name: "measure",
    receipt_latest_ms: 1893456000000,
    start_end_ms: 1893456900000,
    close_ms: closeMs,
  };

  const binding = {
    request_id: planObj.request_id,
    plan_sha256: planWireSha,
    repository_id: planObj.repository_id,
    run_id: runId,
    attempt: "1",
    job_id: jobId,
    check_run_id: checkRunId,
    packet_sha256: packetSha,
    key_pin: keyPin,
  };

  const provenance = {
    provenance_verified: true,
    key_pin: keyPin,
    plan_sha256: planWireSha,
    packet_sha256: packetSha,
  };

  // Initialize separate local stores.
  initLockDb(join(trialDir, LOCK_FILE));
  initJournalDb(join(trialDir, JOURNAL_FILE));
  initBridgeDb(join(trialDir, BRIDGE_FILE), JSON.stringify(binding), "BOUND", 100);
  // Initialize empty receiver DB with schema (same as reference42 setup).
  const rx = createPublisherReceiver({
    dbPath: join(trialDir, RECEIVER_FILE),
    policy,
    clock: () => nowS,
  });
  rx.close();

  const config = {
    trialDir,
    planBytesBase64: planBytes.toString("base64"),
    manifestBytesBase64: manifestBytes.toString("base64"),
    packetBytesBase64: packetBytes.toString("base64"),
    challenge,
    expectedManifestSha256,
    policy,
    privateJwk,
    identity,
    expectations,
    provenance,
    defaultNowMs: nowS * 1000,
    defaultNowS: nowS,
    artifact: {
      start_s: startS,
      end_s: closeS,
      binding: {
        request_id: identity.request_id,
        plan_sha256: identity.plan_sha256,
        repository_id: identity.repository_id,
        run_id: identity.run_id,
        attempt: "1",
        job_id: identity.job_id,
        check_run_id: identity.check_run_id,
      },
      key_pin: keyPin,
    },
    jti: "b1349-jti-1",
  };
  const configPath = join(rootDir, `${opts.name ?? "trial"}.config.json`);
  writeFileSync(configPath, JSON.stringify(config), "utf8");

  return {
    trialDir,
    configPath,
    config,
    planBytes,
    manifestBytes,
    packetBytes,
    challenge,
    expectedManifestSha256,
    policy,
    privateJwk,
    identity,
    expectations,
    provenance,
    bindingKey: computeTrialBindingKey(identity),
    nowS,
    closeS,
    openReceiver: (dbPath, clockFn = () => nowS, testHooks = undefined) =>
      createPublisherReceiver({
        dbPath,
        policy,
        clock: clockFn,
        busyTimeoutMs: 5000,
        ...(testHooks ? { testHooks } : {}),
      }),
    makeSubmitInput: (jti = "b1349-jti-1", t = nowS) => {
      const bodyObj = {
        profile: planObj.profile,
        publisher: planObj.publisher,
        request_id: planObj.request_id,
        repository_id: planObj.repository_id,
        workflow_id: planObj.workflow_id,
        workflow_ref: planObj.workflow_ref,
        workflow_oid: planObj.workflow_oid,
        job_key: planObj.job_key,
        subject: planObj.subject,
        phase: planObj.phase,
        manifest_sha256: planObj.manifest_sha256,
        plan_sha256: planWireSha,
        challenge,
        run_id: identity.run_id,
        attempt: identity.attempt,
        job_id: identity.job_id,
        check_run_id: identity.check_run_id,
        uploads: [
          { role: "build", step_id: "upload_build", artifact_id: "7001", sha256: "2".repeat(64) },
          { role: "raw", step_id: "upload_raw", artifact_id: "7002", sha256: "3".repeat(64) },
        ],
      };
      const body = new Uint8Array(Buffer.from(JSON.stringify(bodyObj) + "\n"));
      const payload = {
        iss: LOCAL_TEST_ISSUER,
        sub: policy.sub,
        iat: t - 1,
        nbf: t - 1,
        exp: t + 60,
        jti,
        repository_id: planObj.repository_id,
        repository_owner_id: planObj.repository_owner_id,
        event_name: "workflow_dispatch",
        ref,
        sha: oid,
        workflow_ref: wfRef,
        workflow_sha: oid,
        run_id: identity.run_id,
        run_attempt: identity.attempt,
        runner_environment: "github-hosted",
        aud: `urn:sqf:publisher:v1:${challenge}:${sha256Hex(body)}`,
      };
      const input = `${b64url({ alg: "RS256", kid: "local-49", typ: "JWT" })}.${b64url(payload)}`;
      const sig = sign("sha256", Buffer.from(input), { key: privateJwk, format: "jwk" }).toString("base64url");
      return { body, jwt: `${input}.${sig}` };
    },
  };
}

import { mkdirSync as fsMkdirSync } from "node:fs";
function require_fs_sync() {
  return { mkdirSync: fsMkdirSync };
}

function runWorkerSync(configPath, mode, opts = {}) {
  const args = [
    WORKER_PATH,
    configPath,
    mode,
    opts.fault ?? "",
    opts.pipeToken ? "pipe" : "direct",
    opts.nowMs !== undefined ? String(opts.nowMs) : "",
    opts.nowS !== undefined ? String(opts.nowS) : "",
    opts.clockKnown === false ? "unknown" : "known",
  ];
  const stdio = opts.pipeToken ? ["pipe", "pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"];
  const res = spawnSync(process.execPath, args, {
    stdio,
    timeout: 15000,
  });
  return res;
}

function startViaPipe(t, opts = {}) {
  const pipeToken = opts.pipeToken ?? computePermitDigest(t.trialDir, t.bindingKey);
  return runWorkerAsync(t.configPath, "start", { ...opts, pipeToken });
}

function runWorkerAsync(configPath, mode, opts = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const args = [
      WORKER_PATH,
      configPath,
      mode,
      opts.fault ?? "",
      opts.pipeToken ? "pipe" : "direct",
      opts.nowMs !== undefined ? String(opts.nowMs) : "",
      opts.nowS !== undefined ? String(opts.nowS) : "",
      opts.clockKnown === false ? "unknown" : "known",
    ];
    const stdio = opts.pipeToken ? ["ignore", "pipe", "pipe", "pipe"] : ["ignore", "pipe", "pipe"];
    const child = spawn(process.execPath, args, { stdio });
    if (opts.pipeToken && child.stdio[3]) {
      child.stdio[3].write(opts.pipeToken);
      child.stdio[3].end();
    }
    let stdout = "";
    let stderr = "";
    child.stdout?.on("data", (d) => { stdout += d.toString("utf8"); });
    child.stderr?.on("data", (d) => { stderr += d.toString("utf8"); });
    child.on("error", rejectPromise);
    child.on("close", (code, signal) => {
      resolvePromise({ code, signal, stdout: stdout.trim(), stderr: stderr.trim() });
    });
  });
}

function queryDb(dbPath, sql, params = []) {
  const db = new DatabaseSync(dbPath);
  try {
    return db.prepare(sql).all(...params);
  } finally {
    db.close();
  }
}

function execDb(dbPath, sql) {
  const db = new DatabaseSync(dbPath);
  try {
    db.exec(sql);
  } finally {
    db.close();
  }
}

function countRx(trialDir) {
  const rxPath = join(trialDir, RECEIVER_FILE);
  const regs = Number(queryDb(rxPath, "SELECT COUNT(*) AS c FROM registrations")[0].c);
  const rcpts = Number(queryDb(rxPath, "SELECT COUNT(*) AS c FROM receipts")[0].c);
  return { regs, rcpts };
}

function journalKinds(trialDir) {
  return queryDb(join(trialDir, JOURNAL_FILE), "SELECT seq, kind, reg_id, receipt_id, stamp FROM events ORDER BY seq");
}

// ---------------------------------------------------------------------------
// 1. Differential tests against unchanged test/probe/evaluate.mjs (43 vectors)
// ---------------------------------------------------------------------------

test("src decision model matches reference evaluate.mjs on all 43 vectors (forward & reverse)", () => {
  assert.equal(vectorsFixture.vectors.length, 43);
  for (const order of ["forward", "reverse"]) {
    const list = order === "forward" ? vectorsFixture.vectors : [...vectorsFixture.vectors].reverse();
    for (const v of list) {
      const snap = buildVectorSnapshot(v);
      const want = refEvaluate(snap);
      const got = srcEvaluate(snap);
      assert.deepEqual(got, want, `${order} ${v.id}`);
    }
  }
});

// ---------------------------------------------------------------------------
// 2. All 38 mutations from acceptance/ (review 23 + followup 7 + edges 8)
// ---------------------------------------------------------------------------

test("src decision model matches reference evaluate.mjs on all 38 acceptance mutations", () => {
  const cases = [];
  const start = (name, fn) => cases.push({ name, mode: "start", fn });
  const recover = (name, fn) => cases.push({ name, mode: "recover", fn });
  const trial = (name, fn) =>
    start(name, (x) => {
      const p = x.reader.polls[0];
      const r = p.run.body;
      const j = p.jobs.body.jobs[0];
      const sha = "a".repeat(64);
      const path = ".github/workflows/probe.yml";
      const ref = "refs/heads/main";
      const wf = `${x.expectations.repository}/${path}@${ref}`;
      Object.assign(x.expectations, {
        ref,
        sha,
        workflow_ref: wf,
        workflow_path: path,
        event_name: "workflow_dispatch",
        api_version: "2026-03-10",
      });
      Object.assign(x.runner, {
        GITHUB_REF: ref,
        GITHUB_SHA: sha,
        GITHUB_WORKFLOW_SHA: sha,
        GITHUB_EVENT_NAME: "workflow_dispatch",
        GITHUB_WORKFLOW_REF: wf,
      });
      Object.assign(r, {
        head_branch: "main",
        head_sha: sha,
        event: "workflow_dispatch",
        path,
        actor: { id: "57" },
        triggering_actor: { id: "57" },
      });
      Object.assign(j, { completed_at: null, head_sha: sha });
      for (const resp of [x.reader.dispatch, p.run, p.jobs]) resp.version = "2026-03-10";
      fn(x, r);
    });

  // 23 review.mjs cases
  start("control-start", () => {});
  start("control-equal-ids", (x) => {
    x.reader.polls[0].jobs.body.jobs[0].id = x.runner.CHECK_ID;
    x.bridge.rows[0].binding.job_id = x.runner.CHECK_ID;
  });
  recover("control-recover", () => {});
  start("control-false-history", (x) => { x.bridge.history_valid = false; });
  start("control-no-permit", (x) => { delete x.permit; });
  recover("control-time", (x) => { x.receiver.accepted_at_s = x.time.now_s + 1; });
  start("A1-history-missing", (x) => { delete x.bridge.history_valid; });
  start("A2-history-null", (x) => { x.bridge.history_valid = null; });
  start("A3-count-missing", (x) => { delete x.bridge.updated_rows; });
  start("A4-provenance-missing", (x) => { delete x.provenance; });
  start("A5-proof-missing", (x) => { delete x.provenance.provenance_verified; });
  recover("B1-incomplete", (x) => { x.receiver.receipt_complete = false; });
  recover("B2-incomplete-3", (x) => { x.journal.events.pop(); x.receiver.receipt_complete = false; });
  recover("B3-id-boolean", (x) => { x.journal.events.pop(); x.receiver.receipt_id = true; });
  recover("B4-unverified", (x) => { delete x.receiver.provenance_verified; });
  recover("B5-past-pinned-close", (x) => {
    x.time.now_s = x.expectations.close_ms / 1000;
    x.time.close_s = x.time.now_s + 100;
  });
  start("C1-actor-drift", (x) => { x.reader.polls[0].run.body.actor = { id: "58" }; });
  start("C2-wrong-check-without-runner", (x) => {
    delete x.runner;
    x.reader.polls[0].jobs.body.jobs[0].check_run_url = "https://example.invalid/";
  });
  start("C3-completed-job", (x) => { x.reader.polls[0].jobs.body.jobs[0].completed_at = "2030-01-01T00:00:14Z"; });
  start("C4-wrong-ref", (x) => {
    x.expectations.ref = "refs/heads/main";
    x.runner.GITHUB_REF = "refs/heads/other";
  });
  start("C5-bad-version", (x) => { x.reader.polls[0].jobs.version = "other"; });
  start("D1-invalid-runner", (x) => { x.runner = "invalid"; });
  start("D2-null-runner-job-check", (x) => {
    x.runner = null;
    x.bridge.rows[0].binding.check_run_id = "1";
  });

  // 7 followup.mjs cases
  trial("positive", () => {});
  trial("actor-conflict", (_x, r) => { r.actor.id = "58"; });
  trial("runner-conflict", (x) => { x.runner.GITHUB_REF = "refs/heads/other"; });
  trial("run-conflict", (_x, r) => { r.head_branch = "other"; });
  trial("actor-missing", (_x, r) => { delete r.actor; });
  trial("trigger-missing", (_x, r) => { delete r.triggering_actor; });
  trial("late-dispatch-response", (x) => { x.reader.dispatch.receive_ms = x.expectations.close_ms + 1; });

  // 8 edges.mjs cases
  trial("nested-ref", (x, r) => {
    x.expectations.ref = x.runner.GITHUB_REF = "refs/heads/release/v1";
    r.head_branch = "release/v1";
    const wf = `${x.expectations.repository}/${x.expectations.workflow_path}@refs/heads/release/v1`;
    x.expectations.workflow_ref = x.runner.GITHUB_WORKFLOW_REF = wf;
  });
  trial("missing-branch", (_x, r) => { delete r.head_branch; });
  trial("null-branch", (_x, r) => { r.head_branch = null; });
  trial("wrong-trigger", (_x, r) => { r.triggering_actor.id = "58"; });
  trial("response-at-first-poll", (x) => { x.reader.dispatch.receive_ms = x.reader.bind_start_ms; });
  trial("response-after-first-poll", (x) => { x.reader.dispatch.receive_ms = x.reader.bind_start_ms + 1; });
  trial("response-at-close", (x) => { x.reader.dispatch.receive_ms = x.expectations.close_ms; });
  trial("null-ref-both", (x) => { x.expectations.ref = x.runner.GITHUB_REF = null; });

  assert.equal(cases.length, 38);
  for (const c of cases) {
    const snap = makeBaseVectorSnapshot(c.mode);
    c.fn(snap);
    assert.deepEqual(srcEvaluate(snap), refEvaluate(snap), c.name);
  }
});

// ---------------------------------------------------------------------------
// 3. Full happy path + separate submit boundary + recover in new child process
// ---------------------------------------------------------------------------

test("happy path: start -> separate harness submit -> recover VERIFIED in new child process", async () => {
  const root = makeTempDir();
  try {
    const t = setupSyntheticTrial(root, { name: "happy" });
    const permit = issueInProcessPermit(t.trialDir, t.bindingKey);
    const startRes = startTrial({
      trialDir: t.trialDir,
      expectations: t.expectations,
      provenance: t.provenance,
      expectedManifestSha256: t.expectedManifestSha256,
      artifact: {
        planBytes: new Uint8Array(t.planBytes),
        manifestBytes: new Uint8Array(t.manifestBytes),
        packetBytes: new Uint8Array(t.packetBytes),
        challenge: t.challenge,
        start_s: t.config.artifact.start_s,
        end_s: t.config.artifact.end_s,
        binding: t.config.artifact.binding,
        key_pin: t.config.artifact.key_pin,
      },
      clockMs: () => t.nowS * 1000,
      clockS: () => t.nowS,
      permit,
      openReceiver: t.openReceiver,
    });
    assert.equal(startRes.status, "REGISTERED");
    assert.equal(startRes.register_calls, 1);
    assert.equal(startRes.submit_calls, 0);
    assert.ok(startRes.registration_id);
    assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });

    // Reusing the same permit must be denied with 0 extra register calls.
    const replayRes = startTrial({
      trialDir: t.trialDir,
      expectations: t.expectations,
      provenance: t.provenance,
      expectedManifestSha256: t.expectedManifestSha256,
      artifact: {
        planBytes: new Uint8Array(t.planBytes),
        manifestBytes: new Uint8Array(t.manifestBytes),
        packetBytes: new Uint8Array(t.packetBytes),
        challenge: t.challenge,
        start_s: t.config.artifact.start_s,
        end_s: t.config.artifact.end_s,
        binding: t.config.artifact.binding,
        key_pin: t.config.artifact.key_pin,
      },
      clockMs: () => t.nowS * 1000,
      clockS: () => t.nowS,
      permit,
      openReceiver: t.openReceiver,
    });
    assert.equal(replayRes.status, "DENIED");
    assert.equal(replayRes.register_calls, 0);

    // Explicit separate harness submit boundary.
    const submitInput = t.makeSubmitInput("b1349-happy-jti", t.nowS);
    const submitRes = await harnessSubmitTrial({
      trialDir: t.trialDir,
      identity: t.identity,
      expectedManifestSha256: t.expectedManifestSha256,
      closeMs: t.expectations.close_ms,
      submitInput,
      clockS: () => t.nowS,
      openReceiver: t.openReceiver,
    });
    assert.equal(submitRes.status, "SUBMITTED");
    assert.equal(submitRes.submit_calls, 1);
    assert.equal(submitRes.registration_id, startRes.registration_id);
    assert.ok(submitRes.receipt_id);
    assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 1 });

    // Verify no JWT, raw challenge, or private key leaked into journal or bridge DB.
    const journalBytes = readFileSync(join(t.trialDir, JOURNAL_FILE));
    const bridgeBytes = readFileSync(join(t.trialDir, BRIDGE_FILE));
    for (const secret of [submitInput.jwt, t.challenge, t.privateJwk.d]) {
      assert.equal(journalBytes.includes(Buffer.from(secret)), false, "secret leaked in journal");
      assert.equal(bridgeBytes.includes(Buffer.from(secret)), false, "secret leaked in bridge");
    }

    // Recover in a brand-new child process.
    const rec = await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 });
    assert.equal(rec.code, 0, rec.stderr);
    const parsed = JSON.parse(rec.stdout);
    assert.equal(parsed.status, "VERIFIED");
    assert.equal(parsed.register_calls, 0);
    assert.equal(parsed.submit_calls, 0);
    assert.equal(parsed.registration_id, startRes.registration_id);
    assert.equal(parsed.receipt_id, submitRes.receipt_id);
    assert.equal(journalKinds(t.trialDir).length, 4);
    assert.equal(existsSync(join(t.trialDir, CHECKING_FILE)), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 4. Execution boundary rejects synthetic_placeholder and tampered bytes
// ---------------------------------------------------------------------------

test("execution boundary rejects synthetic_placeholder and tampered plan/manifest/packet", () => {
  const root = makeTempDir();
  try {
    const t = setupSyntheticTrial(root, { name: "boundary" });
    const artifact = {
      planBytes: new Uint8Array(t.planBytes),
      manifestBytes: new Uint8Array(t.manifestBytes),
      packetBytes: new Uint8Array(t.packetBytes),
      challenge: t.challenge,
      start_s: t.config.artifact.start_s,
      end_s: t.config.artifact.end_s,
      binding: t.config.artifact.binding,
      key_pin: t.config.artifact.key_pin,
    };
    assert.equal(
      verifyExecutionBoundary(artifact, { ...t.expectations, plan_sha256_kind: "synthetic_placeholder" }, t.expectedManifestSha256).ok,
      false,
    );
    assert.equal(
      verifyExecutionBoundary({ ...artifact, planBytes: Buffer.from("{}") }, t.expectations, t.expectedManifestSha256).ok,
      false,
    );
    assert.equal(
      verifyExecutionBoundary({ ...artifact, manifestBytes: Buffer.from("{}") }, t.expectations, t.expectedManifestSha256).ok,
      false,
    );
    assert.equal(
      verifyExecutionBoundary({ ...artifact, packetBytes: Buffer.from("{}") }, t.expectations, t.expectedManifestSha256).ok,
      false,
    );
    assert.equal(
      verifyExecutionBoundary(artifact, t.expectations, t.expectedManifestSha256).ok,
      true,
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 5. Forced SIGKILL crash matrix across all required cut points
// ---------------------------------------------------------------------------

test("SIGKILL crash matrix: before_intent, after_intent, after_register, after_registered, after_submit_intent, before_commit, after_commit, after_confirmed, during_checking", async () => {
  const root = makeTempDir();
  try {
    // 5a. before_intent (anonymous pipe permit consumed)
    {
      const t = setupSyntheticTrial(root, { name: "cut-before-intent" });
      const crashed = await startViaPipe(t, { fault: "before_intent" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.equal(journalKinds(t.trialDir).length, 0);
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 });
      // Restart without permit -> DENIED
      const retry = JSON.parse((await runWorkerAsync(t.configPath, "start")).stdout);
      assert.equal(retry.status, "DENIED");
      assert.equal(retry.register_calls, 0);
      // Even with a fresh supervisor-issued pipe permit, already-TAKEN bridge blocks register with STOP.
      const retryWithFreshPermit = JSON.parse((await startViaPipe(t)).stdout);
      assert.equal(retryWithFreshPermit.status, "STOP");
      assert.equal(retryWithFreshPermit.register_calls, 0);
    }

    // 5b. after_intent -> STOP_GAP
    {
      const t = setupSyntheticTrial(root, { name: "cut-after-intent" });
      const crashed = await startViaPipe(t, { fault: "after_intent" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).map((r) => r.kind), ["INTENT"]);
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 });
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_GAP"]);
      const rec2 = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 })).stdout);
      assert.equal(rec2.status, "LATCHED");
    }

    // 5c. after_register (before REGISTERED) -> STOP_REG_ONLY
    {
      const t = setupSyntheticTrial(root, { name: "cut-after-register" });
      const crashed = await startViaPipe(t, { fault: "after_register" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).map((r) => r.kind), ["INTENT"]);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_REG_ONLY"]);
    }

    // 5d. after_registered -> STOP_REG_ONLY
    {
      const t = setupSyntheticTrial(root, { name: "cut-after-registered" });
      const crashed = await startViaPipe(t, { fault: "after_registered" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).map((r) => r.kind), ["INTENT", "REGISTERED"]);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_REG_ONLY"]);
    }

    // 5e. after_submit_intent -> STOP_UNCERTAIN
    {
      const t = setupSyntheticTrial(root, { name: "cut-after-submit-intent" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      const crashed = await runWorkerAsync(t.configPath, "submit", { fault: "after_submit_intent" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).map((r) => r.kind), ["INTENT", "REGISTERED", "SUBMIT_INTENT"]);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_UNCERTAIN"]);
    }

    // 5f. before_commit (receiver testHook) -> STOP_UNCERTAIN
    {
      const t = setupSyntheticTrial(root, { name: "cut-before-commit" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      const crashed = await runWorkerAsync(t.configPath, "submit", { fault: "before_commit" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).map((r) => r.kind), ["INTENT", "REGISTERED", "SUBMIT_INTENT"]);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_UNCERTAIN"]);
    }

    // 5g. after_commit (receiver testHook) -> RECORDED -> VERIFIED
    {
      const t = setupSyntheticTrial(root, { name: "cut-after-commit" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      const crashed = await runWorkerAsync(t.configPath, "submit", { fault: "after_commit" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).map((r) => r.kind), ["INTENT", "REGISTERED", "SUBMIT_INTENT"]);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 1 });
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "RECORDED");
      assert.equal(journalKinds(t.trialDir).length, 4);
      const rec2 = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 })).stdout);
      assert.equal(rec2.status, "VERIFIED");
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 1 });
    }

    // 5h. after_confirmed -> VERIFIED
    {
      const t = setupSyntheticTrial(root, { name: "cut-after-confirmed" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      const crashed = await runWorkerAsync(t.configPath, "submit", { fault: "after_confirmed" });
      assert.equal(crashed.signal, "SIGKILL");
      assert.deepEqual(journalKinds(t.trialDir).length, 4);
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "VERIFIED");
    }

    // 5i. during_checking -> LATCHED
    {
      const t = setupSyntheticTrial(root, { name: "cut-during-checking" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      const crashed = await runWorkerAsync(t.configPath, "recover", { fault: "during_checking", nowS: t.nowS + 1 });
      assert.equal(crashed.signal, "SIGKILL");
      assert.equal(existsSync(join(t.trialDir, CHECKING_FILE)), true);
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 })).stdout);
      assert.equal(rec.status, "LATCHED");
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 6. Concurrency: 5+ child processes for start, confirm recovery, and rollback
// ---------------------------------------------------------------------------

test("5 concurrent processes: first start admits exactly one registration", async () => {
  const root = makeTempDir();
  try {
    // (a) Single supervisor-issued pipe permit: only that 1 worker succeeds, 4 others DENIED.
    {
      const t = setupSyntheticTrial(root, { name: "race-start-single-permit" });
      const runs = await Promise.all(
        Array.from({ length: 5 }, (_, i) =>
          i === 0 ? startViaPipe(t) : runWorkerAsync(t.configPath, "start"),
        ),
      );
      const parsed = runs.map((r) => {
        assert.equal(r.code, 0, r.stderr);
        return JSON.parse(r.stdout);
      });
      assert.equal(parsed.filter((r) => r.status === "REGISTERED").length, 1);
      assert.equal(parsed.filter((r) => r.status === "DENIED").length, 4);
      assert.equal(parsed.reduce((acc, r) => acc + r.register_calls, 0), 1);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
    }
    // (b) Unique-write serialization: 5 workers each given a pipe token -> still at most 1 registration.
    {
      const t = setupSyntheticTrial(root, { name: "race-start-unique" });
      const runs = await Promise.all(
        Array.from({ length: 5 }, () => startViaPipe(t)),
      );
      const parsed = runs.map((r) => {
        assert.equal(r.code, 0, r.stderr);
        return JSON.parse(r.stdout);
      });
      assert.equal(parsed.filter((r) => r.status === "REGISTERED").length, 1);
      assert.equal(parsed.reduce((acc, r) => acc + r.register_calls, 0), 1);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("5 concurrent processes: recovery appends exactly one CONFIRMED (1 RECORDED, 4 VERIFIED)", async () => {
  const root = makeTempDir();
  try {
    const t = setupSyntheticTrial(root, { name: "race-recover" });
    assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
    const crashed = await runWorkerAsync(t.configPath, "submit", { fault: "after_commit" });
    assert.equal(crashed.signal, "SIGKILL");
    assert.equal(journalKinds(t.trialDir).length, 3);

    const runs = await Promise.all(
      Array.from({ length: 5 }, () => runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 })),
    );
    const parsed = runs.map((r) => {
      assert.equal(r.code, 0, r.stderr);
      return JSON.parse(r.stdout);
    });
    const recorded = parsed.filter((r) => r.status === "RECORDED");
    const verified = parsed.filter((r) => r.status === "VERIFIED");
    assert.equal(recorded.length, 1);
    assert.equal(verified.length, 4);
    assert.equal(journalKinds(t.trialDir).length, 4);
    assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 1 });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("5 concurrent processes: rollback stop produces zero positive effects", async () => {
  const root = makeTempDir();
  try {
    const t = setupSyntheticTrial(root, { name: "race-rollback" });
    assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
    assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
    // Simulate receiver rollback: delete receipt and change registration_id.
    const rxPath = join(t.trialDir, RECEIVER_FILE);
    execDb(rxPath, "DELETE FROM receipts;");
    execDb(rxPath, "UPDATE registrations SET registration_id = '11111111-1111-4111-8111-111111111111';");

    const runs = await Promise.all(
      Array.from({ length: 5 }, () => runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 })),
    );
    const parsed = runs.map((r) => {
      assert.equal(r.code, 0, r.stderr);
      return JSON.parse(r.stdout);
    });
    const stopped = parsed.filter((r) => r.status === "STOP");
    const latched = parsed.filter((r) => r.status === "LATCHED");
    assert.equal(stopped.length, 1);
    assert.equal(stopped[0].reasons[0], "STOP_LOST_RECEIPT+REG_ID");
    assert.equal(latched.length, 4);
    assert.equal(parsed.some((r) => r.status === "RECORDED" || r.status === "VERIFIED"), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 7. Fault injection: STOP/QUARANTINE IO errors, missing stores, bridge guards
// ---------------------------------------------------------------------------

test("STOP IO failures fall back to QUARANTINE (STOP_IO) and latch subsequent attempts", () => {
  const root = makeTempDir();
  try {
    const cases = [
      { name: "open-fail", hooks: { beforeOpenMarker: (n) => { if (n === STOP_FILE) throw new Error("ENOSPC"); } }, wantLatch: true },
      { name: "write-fail", hooks: { beforeWriteMarker: (n) => { if (n === STOP_FILE) throw new Error("ENOSPC"); } }, wantLatch: true },
      { name: "file-sync-fail", hooks: { beforeSyncFile: (n) => { if (n === STOP_FILE) throw new Error("EIO"); } }, wantLatch: true },
      { name: "dir-sync-fail", hooks: { beforeSyncDir: () => { throw new Error("EIO"); } }, wantLatch: true },
      { name: "both-markers-fail", hooks: { beforeOpenMarker: () => { throw new Error("EROFS"); } }, wantLatch: false },
    ];
    for (const c of cases) {
      const t = setupSyntheticTrial(root, { name: `io-${c.name}` });
      const res = freezeTrial(t.trialDir, "STOP_TIME", c.hooks);
      assert.equal(res, "STOP_IO", c.name);
      if (c.wantLatch) {
        assert.equal(
          existsSync(join(t.trialDir, STOP_FILE)) || existsSync(join(t.trialDir, QUARANTINE_FILE)),
          true,
          c.name,
        );
      }
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("missing journal, missing receiver DB, and missing lock DB fail closed without auto-creation", () => {
  const root = makeTempDir();
  try {
    // Missing journal during start
    {
      const t = setupSyntheticTrial(root, { name: "missing-journal" });
      const saved = join(root, "saved-journal.sqlite");
      renameSync(join(t.trialDir, JOURNAL_FILE), saved);
      const permit = issueInProcessPermit(t.trialDir, t.bindingKey);
      const res = startTrial({
        trialDir: t.trialDir,
        expectations: t.expectations,
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact: {
          planBytes: new Uint8Array(t.planBytes),
          manifestBytes: new Uint8Array(t.manifestBytes),
          packetBytes: new Uint8Array(t.packetBytes),
          challenge: t.challenge,
          start_s: t.config.artifact.start_s,
          end_s: t.config.artifact.end_s,
          binding: t.config.artifact.binding,
          key_pin: t.config.artifact.key_pin,
        },
        clockMs: () => t.nowS * 1000,
        clockS: () => t.nowS,
        permit,
        openReceiver: t.openReceiver,
      });
      assert.equal(res.status, "STOP");
      assert.equal(existsSync(join(t.trialDir, JOURNAL_FILE)), false);
      assert.equal(existsSync(join(t.trialDir, STOP_FILE)), true);
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 });
    }

    // Missing receiver DB during recover must NOT be auto-created
    {
      const t = setupSyntheticTrial(root, { name: "missing-rx" });
      const rxPath = join(t.trialDir, RECEIVER_FILE);
      rmSync(rxPath);
      assert.equal(readExistingReceiverTrialState(rxPath, t.identity), null);
      assert.equal(existsSync(rxPath), false);
    }

    // Missing lock DB during recover must NOT be auto-created
    {
      const t = setupSyntheticTrial(root, { name: "missing-lock" });
      const lockPath = join(t.trialDir, LOCK_FILE);
      rmSync(lockPath);
      const rec = recoverTrial({
        trialDir: t.trialDir,
        expectations: t.expectations,
        identity: t.identity,
        expectedManifestSha256: t.expectedManifestSha256,
        clockKnown: true,
        clockS: () => t.nowS + 1,
      });
      assert.equal(rec.status, "STOP");
      assert.equal(existsSync(lockPath), false);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("bridge cardinality, unique index, invalid history, and zero-row update block before register", () => {
  const root = makeTempDir();
  try {
    // Unique index rejects duplicate row directly
    {
      const t = setupSyntheticTrial(root, { name: "bridge-unique" });
      assert.throws(() => execDb(join(t.trialDir, BRIDGE_FILE), "INSERT INTO trial SELECT * FROM trial;"));
    }

    for (const variant of ["empty", "duplicate", "history-invalid", "no-update"]) {
      const t = setupSyntheticTrial(root, { name: `bridge-${variant}` });
      const bridgePath = join(t.trialDir, BRIDGE_FILE);
      if (variant === "empty") execDb(bridgePath, "DELETE FROM trial;");
      else if (variant === "history-invalid") execDb(bridgePath, "UPDATE trial SET history_valid = 0;");
      else if (variant === "no-update") {
        execDb(bridgePath, "CREATE TRIGGER refuse BEFORE UPDATE ON trial BEGIN SELECT RAISE(IGNORE); END;");
      } else if (variant === "duplicate") {
        execDb(bridgePath, "DROP INDEX one_trial; INSERT INTO trial SELECT * FROM trial;");
      }

      const permit = issueInProcessPermit(t.trialDir, t.bindingKey);
      const res = startTrial({
        trialDir: t.trialDir,
        expectations: t.expectations,
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact: {
          planBytes: new Uint8Array(t.planBytes),
          manifestBytes: new Uint8Array(t.manifestBytes),
          packetBytes: new Uint8Array(t.packetBytes),
          challenge: t.challenge,
          start_s: t.config.artifact.start_s,
          end_s: t.config.artifact.end_s,
          binding: t.config.artifact.binding,
          key_pin: t.config.artifact.key_pin,
        },
        clockMs: () => t.nowS * 1000,
        clockS: () => t.nowS,
        permit,
        openReceiver: () => {
          throw new Error("register must never be called on bad bridge");
        },
      });
      assert.equal(res.status, "STOP", variant);
      assert.equal(res.register_calls, 0, variant);
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 }, variant);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("single-ID drift, time boundaries, and unknown clock halt recover with explicit reasons", async () => {
  const root = makeTempDir();
  try {
    // Unknown clock
    {
      const t = setupSyntheticTrial(root, { name: "rec-unknown-clock" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1, clockKnown: false })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_TIME"]);
    }

    // Single receipt_id change
    {
      const t = setupSyntheticTrial(root, { name: "rec-receipt-id" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      execDb(join(t.trialDir, RECEIVER_FILE), "UPDATE receipts SET receipt_id = '99999999-9999-4999-8999-999999999999';");
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_RECEIPT_ID"]);
    }

    // Early accepted_at (before SUBMIT_INTENT)
    {
      const t = setupSyntheticTrial(root, { name: "rec-early-accepted" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      execDb(join(t.trialDir, RECEIVER_FILE), `UPDATE receipts SET accepted_at = ${t.nowS - 3};`);
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 2 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_TIME"]);
    }

    // Equal confirmation boundary (accepted_at === CONFIRMED === now) -> VERIFIED
    {
      const t = setupSyntheticTrial(root, { name: "rec-equal-time" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS })).stdout);
      assert.equal(rec.status, "VERIFIED");
    }

    // Receipt lost only (registration_id intact) -> STOP_LOST_RECEIPT
    {
      const t = setupSyntheticTrial(root, { name: "rec-lost-receipt" });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      execDb(join(t.trialDir, RECEIVER_FILE), "DELETE FROM receipts;");
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP");
      assert.deepEqual(rec.reasons, ["STOP_LOST_RECEIPT"]);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// 8. B13.50 review regressions (findings 01-05)
// ---------------------------------------------------------------------------

test("B13.50-01: async two-process barrier prevents recover from interrupting active submit", async () => {
  const root = makeTempDir();
  try {
    const t = setupSyntheticTrial(root, { name: "b1350-interleave" });
    assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");

    let recoverPromise;
    const submitRes = await harnessSubmitTrial({
      trialDir: t.trialDir,
      identity: t.identity,
      expectedManifestSha256: t.expectedManifestSha256,
      closeMs: t.expectations.close_ms,
      submitInput: t.makeSubmitInput(),
      clockS: () => t.nowS,
      openReceiver: t.openReceiver,
      busyTimeoutMs: 500,
      onFault(point) {
        if (point === "after_submit_intent") {
          // Non-blocking async launch of competing recover worker.
          recoverPromise = runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 });
        }
      },
    });
    assert.equal(submitRes.status, "SUBMITTED");
    assert.equal(submitRes.submit_calls, 1);
    assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 1 });
    assert.ok(recoverPromise);
    const rec = JSON.parse((await recoverPromise).stdout);
    assert.ok(rec.status === "BUSY" || rec.status === "VERIFIED", `unexpected recover status: ${rec.status}`);
    assert.equal(existsSync(join(t.trialDir, STOP_FILE)), false);

    // Pre-existing STOP before submit forbids any submit effect.
    const t2 = setupSyntheticTrial(root, { name: "b1350-stop-before-submit" });
    assert.equal(JSON.parse((await startViaPipe(t2)).stdout).status, "REGISTERED");
    freezeTrial(t2.trialDir, "STOP_MANUAL");
    const blocked = await harnessSubmitTrial({
      trialDir: t2.trialDir,
      identity: t2.identity,
      expectedManifestSha256: t2.expectedManifestSha256,
      closeMs: t2.expectations.close_ms,
      submitInput: t2.makeSubmitInput(),
      clockS: () => t2.nowS,
      openReceiver: t2.openReceiver,
    });
    assert.equal(blocked.status, "LATCHED");
    assert.equal(blocked.submit_calls, 0);
    assert.deepEqual(countRx(t2.trialDir), { regs: 1, rcpts: 0 });
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("B13.50-02/03/04/05: binding mismatch, recovery integrity, 90000ms bind deadline, and no auto-reissued permit", async () => {
  const root = makeTempDir();
  try {
    // 02: mismatched bridge job_id/run_id, packet end_s, packet attempt all stop with 0 registers.
    for (const variant of ["bridge-job", "bridge-run", "packet-end", "packet-attempt"]) {
      const t = setupSyntheticTrial(root, { name: `b1350-${variant}` });
      const artifact = {
        ...t.config.artifact,
        binding: { ...t.config.artifact.binding },
        planBytes: new Uint8Array(t.planBytes),
        manifestBytes: new Uint8Array(t.manifestBytes),
        packetBytes: new Uint8Array(t.packetBytes),
        challenge: t.challenge,
      };
      if (variant === "bridge-job") {
        execDb(join(t.trialDir, BRIDGE_FILE), "UPDATE trial SET binding_json=json_set(binding_json,'$.job_id','1234')");
      } else if (variant === "bridge-run") {
        execDb(join(t.trialDir, BRIDGE_FILE), "UPDATE trial SET binding_json=json_set(binding_json,'$.run_id','1234')");
      } else if (variant === "packet-end") {
        artifact.end_s += 60;
      } else if (variant === "packet-attempt") {
        artifact.binding.attempt = "2";
      }
      const res = startTrial({
        trialDir: t.trialDir,
        expectations: t.expectations,
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact,
        clockMs: () => t.nowS * 1000,
        clockS: () => t.nowS,
        permit: issueInProcessPermit(t.trialDir, t.bindingKey),
        openReceiver: t.openReceiver,
      });
      if (variant === "packet-attempt") {
        // Mismatched attempt invalidates permit key (DENIED) AND fails execution boundary (STOP) even with matching permit.
        assert.equal(res.status, "DENIED", variant);
        assert.equal(res.register_calls, 0, variant);
        const attempt2Key = computeTrialBindingKey({ ...t.identity, attempt: "2" });
        const res2 = startTrial({
          trialDir: t.trialDir,
          expectations: t.expectations,
          provenance: t.provenance,
          expectedManifestSha256: t.expectedManifestSha256,
          artifact,
          clockMs: () => t.nowS * 1000,
          clockS: () => t.nowS,
          permit: issueInProcessPermit(t.trialDir, attempt2Key),
          openReceiver: t.openReceiver,
        });
        assert.equal(res2.status, "STOP", "packet-attempt-with-permit");
        assert.deepEqual(res2.reasons, ["STOP_ATTEMPT"]);
        assert.equal(res2.register_calls, 0, "packet-attempt-with-permit");
      } else {
        assert.equal(res.status, "STOP", variant);
        assert.equal(res.register_calls, 0, variant);
      }
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 }, variant);
    }

    // 03: lost/rolled bridge, bad body_sha256, bad uploads_json, bad registration plan_sha256 all STOP recover.
    for (const variant of ["lost-bridge", "rolled-bridge", "bad-body", "bad-uploads", "bad-registration"]) {
      const t = setupSyntheticTrial(root, { name: `b1350-rec-${variant}` });
      assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
      assert.equal(JSON.parse((await runWorkerAsync(t.configPath, "submit")).stdout).status, "SUBMITTED");
      if (variant === "lost-bridge") rmSync(join(t.trialDir, BRIDGE_FILE));
      else if (variant === "rolled-bridge") execDb(join(t.trialDir, BRIDGE_FILE), "UPDATE trial SET state='BOUND', tick=100");
      else if (variant === "bad-body") execDb(join(t.trialDir, RECEIVER_FILE), "UPDATE receipts SET body_sha256='invalid'");
      else if (variant === "bad-uploads") execDb(join(t.trialDir, RECEIVER_FILE), "UPDATE receipts SET uploads_json='[{},{}]'");
      else if (variant === "bad-registration") execDb(join(t.trialDir, RECEIVER_FILE), "UPDATE registrations SET plan_sha256='other'");
      const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
      assert.equal(rec.status, "STOP", variant);
    }

    // 04: 89999 ms allowed, 90000 ms stopped before register.
    for (const delay of [89999, 90000]) {
      const t = setupSyntheticTrial(root, { name: `b1350-clock-${delay}` });
      const exp = t.expectations;
      const x = makeBaseVectorSnapshot("start");
      const { reader, runner } = x;
      const p = reader.polls[0];
      const api = `https://api.github.com/repos/${exp.repository}`;
      const url = `${api}/actions/runs/${t.identity.run_id}`;
      reader.dispatch.url = `${api}/actions/workflows/${exp.workflow_id}/dispatches`;
      reader.dispatch.body.run_url = url;
      p.run.url = url;
      p.run.body.repository = { id: exp.repository_id, owner: { id: exp.owner_id }, full_name: exp.repository };
      p.run.body.display_title = `sqf-probe ${exp.request_id} ${exp.plan_sha256}`;
      p.jobs.url = `${url}/attempts/1/jobs?per_page=100&page=1`;
      Object.assign(p.jobs.body.jobs[0], { run_url: url, check_run_url: `${api}/check-runs/${t.identity.check_run_id}` });
      Object.assign(runner, {
        GITHUB_REPOSITORY: exp.repository,
        GITHUB_REPOSITORY_ID: exp.repository_id,
        GITHUB_REPOSITORY_OWNER_ID: exp.owner_id,
        REQUEST_ID: exp.request_id,
        PLAN_SHA256: exp.plan_sha256,
      });
      const ms = reader.bind_start_ms + delay;
      const r = startTrial({
        trialDir: t.trialDir,
        expectations: exp,
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact: {
          ...t.config.artifact,
          planBytes: new Uint8Array(t.planBytes),
          manifestBytes: new Uint8Array(t.manifestBytes),
          packetBytes: new Uint8Array(t.packetBytes),
          challenge: t.challenge,
        },
        reader,
        runner,
        clockMs: () => ms,
        clockS: () => Math.floor(ms / 1000),
        permit: issueInProcessPermit(t.trialDir, t.bindingKey),
        openReceiver: t.openReceiver,
      });
      if (delay < 90000) {
        assert.equal(r.status, "REGISTERED");
      } else {
        assert.equal(r.status, "STOP");
        assert.equal(r.register_calls, 0);
        assert.deepEqual(r.reasons, ["STOP_DEADLINE"]);
      }
    }

    // 05: after both markers fail, new direct worker without permit returns DENIED with 0 register calls.
    {
      const t = setupSyntheticTrial(root, { name: "b1350-both-markers" });
      const permit = issueInProcessPermit(t.trialDir, t.bindingKey);
      const opts = {
        trialDir: t.trialDir,
        expectations: t.expectations,
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact: {
          ...t.config.artifact,
          planBytes: new Uint8Array(t.planBytes),
          manifestBytes: new Uint8Array(t.manifestBytes),
          packetBytes: new Uint8Array(t.packetBytes),
          challenge: t.challenge,
        },
        clockMs: () => t.nowS * 1000,
        clockS: () => Number.NaN,
        permit,
        openReceiver: t.openReceiver,
        ioHooks: { beforeOpenMarker() { throw new Error("simulated I/O failure"); } },
      };
      const first = startTrial(opts);
      const same = startTrial(opts);
      const next = JSON.parse((await runWorkerAsync(t.configPath, "start")).stdout);
      assert.equal(first.status, "STOP");
      assert.equal(same.status, "DENIED");
      assert.equal(next.status, "DENIED");
      assert.equal(next.register_calls, 0);
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("B13.51-01/02: SUBMIT_INTENT body/uploads digests verified on recover and optional plan expectations checked before register", async () => {
  const root = makeTempDir();
  try {
    // B13.51-01: valid-format mutation of body_sha256 or upload artifact_id stops BOTH confirmed and unconfirmed recover.
    for (const [id, sql] of [
      ["changed-body", `UPDATE receipts SET body_sha256='${"f".repeat(64)}'`],
      ["changed-upload", "UPDATE receipts SET uploads_json=json_set(uploads_json,'$[0].artifact_id','8101')"],
      ["missing-intent-body-sha", null],
      ["missing-intent-uploads-sha", null],
    ]) {
      for (const crash of [false, true]) {
        const t = setupSyntheticTrial(root, { name: `b1351-${id}-${crash ? "u" : "c"}` });
        assert.equal(JSON.parse((await startViaPipe(t)).stdout).status, "REGISTERED");
        const sub = await runWorkerAsync(t.configPath, "submit", crash ? { fault: "after_commit" } : {});
        if (crash) assert.equal(sub.signal, "SIGKILL");
        else assert.equal(JSON.parse(sub.stdout).status, "SUBMITTED");

        if (sql) {
          execDb(join(t.trialDir, RECEIVER_FILE), sql);
        } else if (id === "missing-intent-body-sha") {
          execDb(join(t.trialDir, JOURNAL_FILE), "UPDATE events SET body_sha256='' WHERE seq=3");
        } else {
          execDb(join(t.trialDir, JOURNAL_FILE), "UPDATE events SET uploads_sha256='' WHERE seq=3");
        }

        const beforeCount = journalKinds(t.trialDir).length;
        const rec = JSON.parse((await runWorkerAsync(t.configPath, "recover", { nowS: t.nowS + 1 })).stdout);
        const afterCount = journalKinds(t.trialDir).length;
        assert.equal(rec.status, "STOP", `${id}-${crash}`);
        assert.equal(afterCount, beforeCount, `${id}-${crash} must not append`);
      }
    }

    // B13.51-02: contradictory optional expectations stop before register in non-reader mode.
    for (const [name, patch] of [
      ["ref", { ref: "refs/heads/other" }],
      ["workflow_ref", { workflow_ref: "other/repo/.github/workflows/other.yml@refs/heads/main" }],
      ["sha", { sha: "d".repeat(64) }],
      ["workflow_path", { workflow_path: ".github/workflows/other.yml" }],
      ["job_name", { job_name: "other" }],
    ]) {
      const t = setupSyntheticTrial(root, { name: `b1351-plan-${name}` });
      const res = startTrial({
        trialDir: t.trialDir,
        expectations: { ...t.expectations, ...patch },
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact: {
          ...t.config.artifact,
          planBytes: new Uint8Array(t.planBytes),
          manifestBytes: new Uint8Array(t.manifestBytes),
          packetBytes: new Uint8Array(t.packetBytes),
          challenge: t.challenge,
        },
        clockMs: () => t.nowS * 1000,
        clockS: () => t.nowS,
        permit: issueInProcessPermit(t.trialDir, t.bindingKey),
        openReceiver: t.openReceiver,
      });
      assert.equal(res.status, "STOP", name);
      assert.equal(res.register_calls, 0, name);
      assert.deepEqual(countRx(t.trialDir), { regs: 0, rcpts: 0 }, name);
    }

    // Positive control with matching optional expectations succeeds.
    {
      const t = setupSyntheticTrial(root, { name: "b1351-plan-match" });
      const planObj = JSON.parse(t.planBytes.toString("utf8"));
      const res = startTrial({
        trialDir: t.trialDir,
        expectations: {
          ...t.expectations,
          ref: planObj.ref,
          workflow_ref: planObj.workflow_ref,
          sha: planObj.workflow_oid,
          workflow_path: ".github/workflows/probe.yml",
          job_name: planObj.job_key,
        },
        provenance: t.provenance,
        expectedManifestSha256: t.expectedManifestSha256,
        artifact: {
          ...t.config.artifact,
          planBytes: new Uint8Array(t.planBytes),
          manifestBytes: new Uint8Array(t.manifestBytes),
          packetBytes: new Uint8Array(t.packetBytes),
          challenge: t.challenge,
        },
        clockMs: () => t.nowS * 1000,
        clockS: () => t.nowS,
        permit: issueInProcessPermit(t.trialDir, t.bindingKey),
        openReceiver: t.openReceiver,
      });
      assert.equal(res.status, "REGISTERED");
      assert.equal(res.register_calls, 1);
      assert.deepEqual(countRx(t.trialDir), { regs: 1, rcpts: 0 });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("src/publisher-receiver/probe modules have no forbidden imports from test/, Python, or kit", () => {
  for (const file of ["types.ts", "strict-json.ts", "decision.ts", "storage.ts", "coordinator.ts"]) {
    const src = readFileSync(resolve(here, "../src/publisher-receiver/probe", file), "utf8");
    assert.equal(/\.\.\/\.\.\/test\//.test(src), false, `${file} imports test/`);
    assert.equal(/\bpython\b/i.test(src), false, `${file} references python`);
    assert.equal(/\bfetch\s*\(/.test(src), false, `${file} calls fetch()`);
    assert.equal(/\bDate\.now\b/.test(src), false, `${file} uses Date.now()`);
  }
});
