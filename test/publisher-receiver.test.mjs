import assert from "node:assert/strict";
import { fork, spawnSync } from "node:child_process";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  LOCAL_TEST_ISSUER,
  ReceiverConfigError,
  createPublisherReceiver,
} from "../dist/publisher-receiver/index.js";
import {
  loadKit,
  safeReceiptProjection,
  scanBufferForLeaks,
  writeJsonIfConfigured,
  writeJsonlIfConfigured,
} from "./publisher-receiver/adapter.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = resolve(__dirname, "publisher-receiver/worker.mjs");

const B1316_DIR = process.env.SQF_B1316_DIR ?? "";
const REQUIRE_KIT = process.env.SQF_B1316_REQUIRE === "1";

const KIT = loadKit(B1316_DIR, REQUIRE_KIT);

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function b64url(buf) {
  return Buffer.from(buf).toString("base64url");
}

function makeTempDir(prefix) {
  return mkdtempSync(join(tmpdir(), prefix));
}

// The B13.16 repository is fixed independently of the vector payload.
const legacyRepository = Object.freeze({
  repository_id: "101", repository_owner_id: "100", format: "git-sha1",
});

function withLegacyRepository(vector) {
  return { ...vector, policy: { ...vector.policy, repository: legacyRepository } };
}

function makeLocalFixture(overrides = {}) {
  const T = overrides.now ?? 1800000000;
  const oid = overrides.oid ?? "a".repeat(40);
  const ref = "refs/heads/main";
  const wf = "example/control/.github/workflows/probe.yml@" + ref;
  const iss = LOCAL_TEST_ISSUER;
  const sub = "repo:example/control:ref:" + ref;
  const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const pub = {
    ...pair.publicKey.export({ format: "jwk" }),
    kid: overrides.kid ?? "local-1",
    alg: "RS256",
    use: "sig",
  };
  const manifestBytes = Buffer.from('{"build":{"path":"build.json","sha256":"' + "1".repeat(64) + '","size":1}}\n');
  const challenge = b64url(Buffer.alloc(32, overrides.nonce ?? 7));
  const planObj = {
    profile: "sqf.github.synthetic.v1-draft",
    publisher: "test-only",
    request_id: overrides.request_id ?? "req-local-0",
    repository_id: "101",
    repository_owner_id: "100",
    workflow_id: overrides.plan_workflow_id ?? "201",
    workflow_ref: wf,
    workflow_oid: oid,
    ref,
    job_key: "measure",
    subject: { mode: "synthetic", fixture_id: "offline-01" },
    phase: "finished",
    manifest_sha256: sha256(manifestBytes),
    challenge_sha256: sha256(challenge),
  };
  const planBytes = Buffer.from(JSON.stringify(planObj) + "\n");
  const run_id = overrides.run_id ?? "401";
  const attempt = overrides.attempt ?? "1";
  const job = {
    job_id: "9007199254740993",
    check_run_id: "9007199254740995",
    job_key: "measure",
    status: "in_progress",
  };
  const registration = {
    plan: new Uint8Array(planBytes),
    challenge,
    run_id,
    attempt,
    jobs: [job],
    active: overrides.active ?? true,
    start: overrides.start ?? T - 30,
    end: overrides.end ?? T + 30,
    manifestBytes: new Uint8Array(manifestBytes),
  };
  const policy = {
    mode: "local-test",
    iss,
    sub,
    keys: [pub],
    version: "local-01",
    repository: legacyRepository,
    ...(overrides.policyExtra ?? {}),
  };
  const stmtObj = {
    profile: planObj.profile,
    publisher: planObj.publisher,
    request_id: planObj.request_id,
    repository_id: planObj.repository_id,
    workflow_id: overrides.stmt_workflow_id ?? planObj.workflow_id,
    workflow_ref: planObj.workflow_ref,
    workflow_oid: overrides.stmtOid ?? planObj.workflow_oid,
    job_key: planObj.job_key,
    subject: overrides.subject ?? { ...planObj.subject },
    phase: planObj.phase,
    manifest_sha256: planObj.manifest_sha256,
    plan_sha256: sha256(planBytes),
    challenge,
    run_id,
    attempt,
    job_id: job.job_id,
    check_run_id: job.check_run_id,
    uploads: [
      { role: "build", step_id: "upload_build", artifact_id: "501", sha256: sha256("mock-build") },
      { role: "raw", step_id: "upload_raw", artifact_id: "502", sha256: sha256("mock-raw") },
    ],
  };
  const body = overrides.rawBody
    ? Buffer.from(overrides.rawBody)
    : Buffer.from(JSON.stringify(stmtObj) + "\n");
  const claims = {
    iss,
    sub,
    iat: T - 10,
    nbf: T - 10,
    exp: T + 20,
    jti: overrides.jti ?? "canary-jti-local-0",
    repository_id: "101",
    repository_owner_id: "100",
    event_name: "workflow_dispatch",
    ref,
    sha: overrides.sha ?? oid,
    workflow_ref: wf,
    workflow_sha: overrides.workflowSha ?? oid,
    run_id,
    run_attempt: attempt,
    runner_environment: "github-hosted",
    aud: `urn:sqf:publisher:v1:${challenge}:${sha256(body)}`,
  };
  const header = { alg: "RS256", kid: overrides.headerKid ?? pub.kid, typ: "JWT" };
  const signingInput = b64url(JSON.stringify(header)) + "." + b64url(JSON.stringify(claims));
  const sig = sign("sha256", Buffer.from(signingInput), pair.privateKey);
  const jwt = signingInput + "." + b64url(sig);
  return {
    now: T,
    policy,
    registration,
    body: new Uint8Array(body),
    jwt,
    receiptKey: {
      repository_id: planObj.repository_id,
      request_id: planObj.request_id,
      run_id,
      attempt,
    },
    privateKey: pair.privateKey,
    pub,
    claims,
    challenge,
    manifestBytes,
  };
}

function runWorker({ policy, dbPath, now, body, jwt, hook, busyTimeoutMs }) {
  return new Promise((resolvePromise, rejectPromise) => {
    const child = fork(WORKER_PATH, [], { stdio: ["ignore", "pipe", "pipe", "ipc"] });
    let stdout = "";
    let stderr = "";
    let message = null;
    child.stdout?.on("data", (c) => {
      stdout += c.toString("utf8");
    });
    child.stderr?.on("data", (c) => {
      stderr += c.toString("utf8");
    });
    child.on("error", rejectPromise);
    child.on("message", (m) => {
      if (m && m.event === "ready") {
        child.send({ cmd: "go" });
      } else {
        message = m;
      }
    });
    child.on("exit", (code) => {
      resolvePromise({ code, message, stdout, stderr });
    });
    child.send({
      cmd: "prepare",
      policy,
      dbPath,
      now,
      bodyBytes: Array.from(body),
      jwt,
      hook,
      busyTimeoutMs,
    });
  });
}

// =====================================================================
// Standalone tests (run with OR without SQF_B1316_DIR)
// =====================================================================

test("standalone: accepts valid local submission and persists receipt across restart", async () => {
  const dir = makeTempDir("sqf-b1316-std-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture();
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });
    const regRes = rx.register(fx.registration);
    assert.equal(regRes.ok, true);
    const res = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.equal(res.outcome, "accepted");
    assert.equal(rx.countReceipts(), 1);
    const r1 = rx.readReceipt(fx.receiptKey);
    assert.deepEqual(r1, res.receipt);
    rx.close();

    const rx2 = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });
    const r2 = rx2.readReceipt(fx.receiptKey);
    assert.deepEqual(r2, res.receipt);
    rx2.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: rejects duplicate JSON key created via unicode escape", async () => {
  const dir = makeTempDir("sqf-b1316-esc-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const base = makeLocalFixture();
    const rawStr = Buffer.from(base.body)
      .toString("utf8")
      .replace('"role":"build"', '"\\u0072ole":"build","role":"build"');
    const fx = makeLocalFixture({ rawBody: rawStr });
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });
    assert.equal(rx.register(fx.registration).ok, true);
    const res = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.deepEqual(res, { outcome: "rejected", reason: "body_format" });
    assert.equal(rx.countReceipts(), 0);
    rx.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: rejects unknown field inside nested subject object", async () => {
  const dir = makeTempDir("sqf-b1316-nested-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture({
      subject: { mode: "synthetic", fixture_id: "offline-01", unexpected: true },
    });
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });
    assert.equal(rx.register(fx.registration).ok, true);
    const res = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.deepEqual(res, { outcome: "rejected", reason: "body_format" });
    assert.equal(rx.countReceipts(), 0);
    rx.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: rejects workflow_id mismatch between plan and statement", async () => {
  const dir = makeTempDir("sqf-b1316-wfid-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture({ plan_workflow_id: "201", stmt_workflow_id: "999" });
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });
    assert.equal(rx.register(fx.registration).ok, true);
    const res = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.deepEqual(res, { outcome: "rejected", reason: "binding" });
    assert.equal(rx.countReceipts(), 0);
    rx.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: rejects duplicate kid in trusted keyset and private JWK material", () => {
  const dir = makeTempDir("sqf-b1316-kid-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture();
    assert.throws(
      () =>
        createPublisherReceiver({
          policy: { ...fx.policy, keys: [fx.pub, { ...fx.pub }] },
          dbPath,
          clock: () => fx.now,
        }),
      (err) => err instanceof ReceiverConfigError && err.reason === "config",
    );

    const privJwk = { ...fx.privateKey.export({ format: "jwk" }), kid: "priv-1", alg: "RS256", use: "sig" };
    assert.throws(
      () =>
        createPublisherReceiver({
          policy: { ...fx.policy, keys: [privJwk] },
          dbPath,
          clock: () => fx.now,
        }),
      (err) => err instanceof ReceiverConfigError && err.reason === "config",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: rejects non-test mode and real GitHub issuer at startup", () => {
  const dir = makeTempDir("sqf-b1316-mode-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture();
    assert.throws(
      () =>
        createPublisherReceiver({
          policy: { ...fx.policy, mode: "production" },
          dbPath,
          clock: () => fx.now,
        }),
      (err) => err instanceof ReceiverConfigError && err.reason === "config",
    );
    assert.throws(
      () =>
        createPublisherReceiver({
          policy: { ...fx.policy, iss: "https://token.actions.githubusercontent.com" },
          dbPath,
          clock: () => fx.now,
        }),
      (err) => err instanceof ReceiverConfigError && err.reason === "config",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: rejects corrupted registration and reports storage_error on closed DB", async () => {
  const dir = makeTempDir("sqf-b1316-corrupt-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture();
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });

    // Corrupted plan bytes
    assert.deepEqual(rx.register({ ...fx.registration, plan: new Uint8Array([0xff, 0x00]) }), {
      ok: false,
      reason: "registration_invalid",
    });
    // Mismatched manifest bytes
    assert.deepEqual(rx.register({ ...fx.registration, manifestBytes: new Uint8Array([1, 2, 3]) }), {
      ok: false,
      reason: "registration_invalid",
    });
    // Start > End
    assert.deepEqual(rx.register({ ...fx.registration, start: fx.now + 100, end: fx.now - 10 }), {
      ok: false,
      reason: "registration_invalid",
    });

    assert.equal(rx.register(fx.registration).ok, true);
    rx.close();

    // Closed storage must yield storage_error, NOT replay
    const closedRes = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.deepEqual(closedRes, { outcome: "rejected", reason: "storage_error" });
    // Reading or counting after close must throw controlled storage_error, not look like "not found"
    assert.throws(
      () => rx.readReceipt(fx.receiptKey),
      (err) => err instanceof ReceiverConfigError && err.reason === "storage_error",
    );
    assert.throws(
      () => rx.countReceipts(),
      (err) => err instanceof ReceiverConfigError && err.reason === "storage_error",
    );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: B13.17-01 captures entry clock synchronously before first await", async () => {
  const dir = makeTempDir("sqf-b1317-clk-");
  try {
    const T = 1800000000;
    // before-start: clock is T-1 on call, advances to T synchronously before await
    {
      const fx = makeLocalFixture({ now: T, start: T, end: T + 30 });
      let now = T - 1;
      const clocks = [];
      const rx = createPublisherReceiver({
        policy: fx.policy,
        dbPath: join(dir, "before-start.sqlite"),
        clock: () => {
          clocks.push(now);
          return now;
        },
      });
      assert.equal(rx.register(fx.registration).ok, true);
      const pending = rx.submit({ body: fx.body, jwt: fx.jwt });
      now = T;
      const res = await pending;
      assert.deepEqual(res, { outcome: "rejected", reason: "window" });
      assert.equal(clocks[0], T - 1);
      assert.equal(rx.countReceipts(), 0);
      rx.close();
    }

    // before-nbf: clock is T-11 on call (iat=nbf=T-10), advances to T synchronously before await
    {
      const fx = makeLocalFixture({ now: T, start: T - 30, end: T + 30 });
      let now = T - 11;
      const clocks = [];
      const rx = createPublisherReceiver({
        policy: fx.policy,
        dbPath: join(dir, "before-nbf.sqlite"),
        clock: () => {
          clocks.push(now);
          return now;
        },
      });
      assert.equal(rx.register(fx.registration).ok, true);
      const pending = rx.submit({ body: fx.body, jwt: fx.jwt });
      now = T;
      const res = await pending;
      assert.deepEqual(res, { outcome: "rejected", reason: "token_time" });
      assert.equal(clocks[0], T - 11);
      assert.equal(rx.countReceipts(), 0);
      rx.close();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: B13.17-02 requires manifestBytes and synthetic profile rejects attempt!=1", async () => {
  const dir = makeTempDir("sqf-b1317-reg-");
  try {
    const fx = makeLocalFixture();
    const rx = createPublisherReceiver({
      policy: fx.policy,
      dbPath: join(dir, "r.sqlite"),
      clock: () => fx.now,
    });
    const noManifest = { ...fx.registration };
    delete noManifest.manifestBytes;
    assert.deepEqual(rx.register(noManifest), { ok: false, reason: "registration_invalid" });
    assert.equal(rx.countReceipts(), 0);

    const fxAttempt2 = makeLocalFixture({ attempt: "2" });
    assert.deepEqual(rx.register(fxAttempt2.registration), {
      ok: false,
      reason: "registration_invalid",
    });
    assert.equal(rx.countReceipts(), 0);

    // Control with valid manifestBytes and attempt="1" passes
    assert.equal(rx.register(fx.registration).ok, true);
    const res = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.equal(res.outcome, "accepted");
    assert.equal(rx.countReceipts(), 1);
    rx.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: mutating caller input buffer during async verify does not alter receipt", async () => {
  const dir = makeTempDir("sqf-b1316-mut-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture();
    const expectedBodySha = sha256(fx.body);
    const mutableBody = new Uint8Array(fx.body);
    const mutablePlan = new Uint8Array(fx.registration.plan);

    const rx = createPublisherReceiver({
      policy: fx.policy,
      dbPath,
      clock: () => fx.now,
      testHooks: {
        afterJwtVerify() {
          // Mutate caller's buffer mid-flight!
          mutableBody.fill(0x20);
        },
      },
    });
    assert.equal(rx.register({ ...fx.registration, plan: mutablePlan }).ok, true);
    mutablePlan.fill(0x20);

    const res = await rx.submit({ body: mutableBody, jwt: fx.jwt });
    assert.equal(res.outcome, "accepted");
    assert.equal(res.receipt.body_sha256, expectedBodySha);
    rx.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: DB enforces all three UNIQUE constraints independently", async () => {
  const dir = makeTempDir("sqf-b1316-uniq-");
  try {
    const dbPath = join(dir, "r.sqlite");
    const fx = makeLocalFixture();
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath, clock: () => fx.now });
    assert.equal(rx.register(fx.registration).ok, true);
    const res = await rx.submit({ body: fx.body, jwt: fx.jwt });
    assert.equal(res.outcome, "accepted");
    rx.close();

    const db = new DatabaseSync(dbPath);
    const base = db.prepare("SELECT * FROM receipts LIMIT 1").get();
    const cols = Object.keys(base);
    const placeholders = cols.map(() => "?").join(", ");
    const insertSql = `INSERT INTO receipts (${cols.join(", ")}) VALUES (${placeholders})`;

    // 1. Duplicate challenge_sha256 (different receipt_id, jti_sha256, business key)
    assert.throws(
      () =>
        db.prepare(insertSql).run(
          ...cols.map((c) => {
            if (c === "receipt_id") return "id-dup-challenge";
            if (c === "jti_sha256") return "1".repeat(64);
            if (c === "request_id") return "req-other-1";
            return base[c];
          }),
        ),
      /UNIQUE constraint failed/,
    );

    // 2. Duplicate (issuer, jti_sha256)
    assert.throws(
      () =>
        db.prepare(insertSql).run(
          ...cols.map((c) => {
            if (c === "receipt_id") return "id-dup-jti";
            if (c === "challenge_sha256") return "2".repeat(64);
            if (c === "request_id") return "req-other-2";
            return base[c];
          }),
        ),
      /UNIQUE constraint failed/,
    );

    // 3. Duplicate business key (repository_id, request_id, run_id, attempt)
    assert.throws(
      () =>
        db.prepare(insertSql).run(
          ...cols.map((c) => {
            if (c === "receipt_id") return "id-dup-biz";
            if (c === "challenge_sha256") return "3".repeat(64);
            if (c === "jti_sha256") return "4".repeat(64);
            return base[c];
          }),
        ),
      /UNIQUE constraint failed/,
    );

    const countRow = db.prepare("SELECT COUNT(*) AS cnt FROM receipts").get();
    assert.equal(countRow.cnt, 1);
    db.close();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("standalone: SQF_B1316_REQUIRE=1 without SQF_B1316_DIR fails non-zero", () => {
  const proc = spawnSync(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      "import { loadKit } from './test/publisher-receiver/adapter.mjs'; loadKit('', true);",
    ],
    {
      cwd: resolve(__dirname, ".."),
      encoding: "utf8",
      env: { ...process.env, SQF_B1316_DIR: "", SQF_B1316_REQUIRE: "1" },
    },
  );
  assert.notEqual(proc.status, 0);
  assert.match(proc.stderr, /SQF_B1316_REQUIRE=1/);
});

// =====================================================================
// External Executor Kit tests (SQF_B1316_DIR)
// =====================================================================

if (KIT) {
  test("kit: B13.17-04 rejects incomplete or tampered SHA256SUMS index", () => {
    const dir = makeTempDir("sqf-b1317-idx-");
    try {
      const makeCopy = (name) => {
        const dst = join(dir, name);
        cpSync(KIT.absDir, dst, { recursive: true });
        return dst;
      };

      // Missing expected.json entry in SHA256SUMS
      const c1 = makeCopy("missing-expected");
      const sums1 = readFileSync(join(c1, "SHA256SUMS"), "utf8");
      writeFileSync(
        join(c1, "SHA256SUMS"),
        sums1
          .split(/\r?\n/)
          .filter((l) => !l.endsWith("expected.json"))
          .join("\n"),
      );
      assert.throws(() => loadKit(c1, true), /Missing required file in SHA256SUMS index: expected\.json/);

      // Missing vectors.mjs entry in SHA256SUMS
      const c2 = makeCopy("missing-vectors");
      const sums2 = readFileSync(join(c2, "SHA256SUMS"), "utf8");
      writeFileSync(
        join(c2, "SHA256SUMS"),
        sums2
          .split(/\r?\n/)
          .filter((l) => !l.endsWith("vectors.mjs"))
          .join("\n"),
      );
      assert.throws(() => loadKit(c2, true), /Missing required file in SHA256SUMS index: vectors\.mjs/);

      // Duplicate line in SHA256SUMS
      const c3 = makeCopy("dup-line");
      const sums3 = readFileSync(join(c3, "SHA256SUMS"), "utf8").trim().split(/\r?\n/);
      writeFileSync(join(c3, "SHA256SUMS"), [...sums3, sums3[0]].join("\n") + "\n");
      assert.throws(() => loadKit(c3, true), /Duplicate entry in SHA256SUMS/);

      // Unindexed file present in kit directory
      const c4 = makeCopy("unindexed");
      writeFileSync(join(c4, "extra.txt"), "unindexed\n");
      assert.throws(() => loadKit(c4, true), /Unindexed file in kit directory/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  const allForbiddenSecrets = new Set(["canary-jti-", "canary-body", "canary-token"]);
  const recordedArtifactsForScan = [];
  const workerStreamsForScan = [];
  const dbBuffersForScan = [];
  let parentWritesScanned = 0;

  const scanDbFilesNow = (dbPath, needles, label) => {
    for (const suffix of ["", "-wal", "-shm"]) {
      const p = dbPath + suffix;
      if (existsSync(p)) {
        const buf = readFileSync(p);
        dbBuffersForScan.push({ label: `${label}${suffix}`, buf });
        const hits = scanBufferForLeaks(buf, needles);
        assert.deepEqual(hits, [], `Secret leak in ${label}${suffix}`);
      }
    }
  };

  test("kit: 58 cases forward and reverse order with fresh DB per case", async () => {
    const { cases, make } = await KIT.importVectors();
    assert.equal(cases.length, 58);

    async function runOrder(orderName, orderedCases) {
      const rows = [];
      let accepted = 0;
      let rejected = 0;

      for (const [caseId] of orderedCases) {
        const dir = makeTempDir(`sqf-b1316-${orderName}-${caseId}-`);
        try {
          const dbPath = join(dir, "receiver.sqlite");
          const v = withLegacyRepository(make(caseId, 0));
          allForbiddenSecrets.add(v.jwt);

          const rx = createPublisherReceiver({
            policy: v.policy,
            dbPath,
            clock: () => v.now,
          });
          const countBefore = rx.countReceipts();
          assert.equal(countBefore, 0);

          const regRes = rx.register({ ...v.registration, manifestBytes: KIT.manifestBytes });
          assert.equal(regRes.ok, true, `${caseId} registration unexpectedly failed: ${regRes.reason}`);

          const res = await rx.submit({ body: v.body, jwt: v.jwt });
          const countAfter = rx.countReceipts();

          // Scan SQLite DB + WAL + SHM BEFORE close() (B13.17-03)
          scanDbFilesNow(
            dbPath,
            [v.jwt, "canary-jti-", "canary-body", "canary-token"],
            `${orderName}-${caseId}-before-close`,
          );
          rx.close();

          const expectedReason = KIT.expected[caseId];
          const actualOutcome = res.outcome;
          const actualReason = res.outcome === "accepted" ? "accepted" : res.reason;

          assert.equal(actualReason, expectedReason, `${orderName} ${caseId}: expected ${expectedReason}, got ${actualReason}`);

          if (actualOutcome === "accepted") {
            accepted += 1;
            assert.equal(countAfter, 1);
          } else {
            rejected += 1;
            assert.equal(countAfter, 0);
          }

          rows.push({
            case_id: caseId,
            order: orderName,
            outcome: actualOutcome,
            reason: actualReason,
            count_before: countBefore,
            count_after: countAfter,
            receipt: actualOutcome === "accepted" ? safeReceiptProjection(res.receipt) : null,
          });

          // Scan again after close() as well
          scanDbFilesNow(
            dbPath,
            [v.jwt, "canary-jti-", "canary-body", "canary-token"],
            `${orderName}-${caseId}-after-close`,
          );
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      assert.equal(accepted, 3, `${orderName}: expected 3 accepted`);
      assert.equal(rejected, 55, `${orderName}: expected 55 rejected`);
      return rows;
    }

    const forwardRows = await runOrder("forward", cases);
    const reverseRows = await runOrder("reverse", [...cases].reverse());

    writeJsonlIfConfigured("results-forward.jsonl", forwardRows);
    writeJsonlIfConfigured("results-reverse.jsonl", reverseRows);
    recordedArtifactsForScan.push(JSON.stringify(forwardRows));
    recordedArtifactsForScan.push(JSON.stringify(reverseRows));

    // Verify forward & reverse produce identical normalized results
    const fwdById = new Map(forwardRows.map((r) => [r.case_id, { ...r, order: "cmp" }]));
    const revById = new Map(reverseRows.map((r) => [r.case_id, { ...r, order: "cmp" }]));
    assert.deepEqual(fwdById, revById);
  });

  test("kit: sequences R01-R15 including 10 rounds of R06 with two processes", async () => {
    const { make } = await KIT.importVectors();
    const seqReport = {};

    const origStdoutWrite = process.stdout.write.bind(process.stdout);
    const origStderrWrite = process.stderr.write.bind(process.stderr);
    const parentCaptured = [];
    const interceptWrite = (orig, streamName) => (chunk, encoding, cb) => {
      parentWritesScanned += 1;
      parentCaptured.push({
        stream: streamName,
        buf: Buffer.isBuffer(chunk) ? Buffer.from(chunk) : Buffer.from(String(chunk), typeof encoding === "string" ? encoding : "utf8"),
      });
      return orig(chunk, encoding, cb);
    };
    process.stdout.write = interceptWrite(origStdoutWrite, "stdout");
    process.stderr.write = interceptWrite(origStderrWrite, "stderr");

    try {
      const makeVec = (id, variant = 0, options = {}) => {
        const v = withLegacyRepository(make(id, variant, options));
        allForbiddenSecrets.add(v.jwt);
        return v;
      };

      const getKey = (v) => {
        const plan = JSON.parse(Buffer.from(v.registration.plan).toString("utf8"));
        return {
          repository_id: plan.repository_id,
          request_id: plan.request_id,
          run_id: v.registration.run_id,
          attempt: v.registration.attempt,
        };
      };

      // R01: submit A, read twice, replay A
      {
        const dir = makeTempDir("sqf-r01-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const rx = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const s1 = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.equal(s1.outcome, "accepted");
          const r1 = rx.readReceipt(getKey(A));
          const r2 = rx.readReceipt(getKey(A));
          assert.deepEqual(r1, r2);
          const s2 = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.deepEqual(s2, { outcome: "rejected", reason: "replay" });
          assert.equal(rx.countReceipts(), 1);
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R01-before-close");
          rx.close();
          seqReport.R01 = { status: "pass", count: 1, replay_reason: s2.reason };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R02: submit A then B (issuer+jti collision)
      {
        const dir = makeTempDir("sqf-r02-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const B = makeVec("A01", 1, { serial: 0 });
          const rx = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          assert.equal(rx.register({ ...B.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const sA = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.equal(sA.outcome, "accepted");
          const sB = await rx.submit({ body: B.body, jwt: B.jwt });
          assert.deepEqual(sB, { outcome: "rejected", reason: "replay" });
          assert.equal(rx.countReceipts(), 1);
          assert.deepEqual(rx.readReceipt(getKey(A)), sA.receipt);
          scanDbFilesNow(dbPath, [A.jwt, B.jwt, "canary-jti-", "canary-body", "canary-token"], "R02-before-close");
          rx.close();
          seqReport.R02 = { status: "pass", count: 1, collision_reason: sB.reason };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R03: submit A then C (challenge collision)
      {
        const dir = makeTempDir("sqf-r03-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const C = makeVec("A01", 1, { nonce: 0 });
          const rx = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const sA = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.equal(sA.outcome, "accepted");
          const regC = rx.register({ ...C.registration, manifestBytes: KIT.manifestBytes });
          assert.deepEqual(regC, { ok: false, reason: "replay" });
          assert.equal(rx.countReceipts(), 1);
          assert.deepEqual(rx.readReceipt(getKey(A)), sA.receipt);
          scanDbFilesNow(dbPath, [A.jwt, C.jwt, "canary-jti-", "canary-body", "canary-token"], "R03-before-close");
          rx.close();
          seqReport.R03 = { status: "pass", count: 1, blocked_at: "register", reason: regC.reason };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R04: submit A then D (business key collision)
      {
        const dir = makeTempDir("sqf-r04-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const D = makeVec("A01", 0, { nonce: 1, serial: 1 });
          const rx = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const sA = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.equal(sA.outcome, "accepted");
          const regD = rx.register({ ...D.registration, manifestBytes: KIT.manifestBytes });
          assert.deepEqual(regD, { ok: false, reason: "replay" });
          assert.equal(rx.countReceipts(), 1);
          assert.deepEqual(rx.readReceipt(getKey(A)), sA.receipt);
          scanDbFilesNow(dbPath, [A.jwt, D.jwt, "canary-jti-", "canary-body", "canary-token"], "R04-before-close");
          rx.close();
          seqReport.R04 = { status: "pass", count: 1, blocked_at: "register", reason: regD.reason };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R05: submit A then E (independent inputs -> 2 receipts)
      {
        const dir = makeTempDir("sqf-r05-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const E = makeVec("A01", 1);
          const rx = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          assert.equal(rx.register({ ...E.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const sA = await rx.submit({ body: A.body, jwt: A.jwt });
          const sE = await rx.submit({ body: E.body, jwt: E.jwt });
          assert.equal(sA.outcome, "accepted");
          assert.equal(sE.outcome, "accepted");
          assert.equal(rx.countReceipts(), 2);
          scanDbFilesNow(dbPath, [A.jwt, E.jwt, "canary-jti-", "canary-body", "canary-token"], "R05-before-close");
          rx.close();
          seqReport.R05 = { status: "pass", count: 2 };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R06: 10 rounds of 2 concurrent child processes with IPC ready barrier
      {
        const rounds = [];
        for (let round = 1; round <= 10; round += 1) {
          const dir = makeTempDir(`sqf-r06-${round}-`);
          try {
            const dbPath = join(dir, "r.sqlite");
            const A = makeVec("A01", round);
            const rxInit = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
            assert.equal(rxInit.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
            rxInit.close();

            const spawnPrepared = (workerIdx) =>
              new Promise((resolveReady, rejectReady) => {
                const child = fork(WORKER_PATH, [], { stdio: ["ignore", "pipe", "pipe", "ipc"] });
                let message = null;
                let stdout = "";
                let stderr = "";
                let ready = false;
                child.stdout?.on("data", (c) => {
                  stdout += c.toString("utf8");
                });
                child.stderr?.on("data", (c) => {
                  stderr += c.toString("utf8");
                });
                const donePromise = new Promise((resolveDone) => {
                  child.on("exit", (code) => {
                    workerStreamsForScan.push({ label: `R06-r${round}-w${workerIdx}-stdout`, buf: Buffer.from(stdout, "utf8") });
                    workerStreamsForScan.push({ label: `R06-r${round}-w${workerIdx}-stderr`, buf: Buffer.from(stderr, "utf8") });
                    resolveDone({ code, message, stdout, stderr });
                  });
                });
                child.on("error", rejectReady);
                child.on("message", (m) => {
                  if (m && m.event === "ready" && !ready) {
                    ready = true;
                    resolveReady({
                      go: () => child.send({ cmd: "go" }),
                      donePromise,
                    });
                  } else {
                    message = m;
                  }
                });
                child.send({
                  cmd: "prepare",
                  policy: A.policy,
                  dbPath,
                  now: A.now,
                  bodyBytes: Array.from(A.body),
                  jwt: A.jwt,
                  busyTimeoutMs: 5000,
                });
              });

            const [w1, w2] = await Promise.all([spawnPrepared(1), spawnPrepared(2)]);
            w1.go();
            w2.go();
            const [res1, res2] = await Promise.all([w1.donePromise, w2.donePromise]);
            assert.equal(res1.code, 0);
            assert.equal(res2.code, 0);

            const outcomes = [res1.message.result.outcome, res2.message.result.outcome].sort();
            assert.deepEqual(outcomes, ["accepted", "rejected"]);
            const rejectedRes =
              res1.message.result.outcome === "rejected" ? res1.message.result : res2.message.result;
            assert.equal(rejectedRes.reason, "replay");

            const rxCheck = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
            const finalCount = rxCheck.countReceipts();
            scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], `R06-r${round}-before-close`);
            rxCheck.close();
            assert.equal(finalCount, 1);

            rounds.push({ round, outcomes, rejected_reason: rejectedRes.reason, final_count: finalCount });
          } finally {
            rmSync(dir, { recursive: true, force: true });
          }
        }
        seqReport.R06 = { status: "pass", rounds_count: rounds.length, rounds };
      }

      // R07: submit A, close, reopen, replay A
      {
        const dir = makeTempDir("sqf-r07-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const rx1 = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx1.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const s1 = await rx1.submit({ body: A.body, jwt: A.jwt });
          assert.equal(s1.outcome, "accepted");
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R07-before-close-1");
          rx1.close();

          const rx2 = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          const s2 = await rx2.submit({ body: A.body, jwt: A.jwt });
          assert.deepEqual(s2, { outcome: "rejected", reason: "replay" });
          const readAfter = rx2.readReceipt(getKey(A));
          assert.deepEqual(readAfter, s1.receipt);
          assert.equal(rx2.countReceipts(), 1);
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R07-before-close-2");
          rx2.close();
          seqReport.R07 = { status: "pass", count: 1, same_receipt: true };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R08: exit before commit A, reopen (0 durable rows), submit A (1 receipt)
      {
        const dir = makeTempDir("sqf-r08-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const rxInit = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rxInit.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          rxInit.close();

          const crash = await runWorker({
            policy: A.policy,
            dbPath,
            now: A.now,
            body: A.body,
            jwt: A.jwt,
            hook: "exit-before-commit",
          });
          assert.equal(crash.code, 99);
          workerStreamsForScan.push({ label: "R08-stdout", buf: Buffer.from(crash.stdout, "utf8") });
          workerStreamsForScan.push({ label: "R08-stderr", buf: Buffer.from(crash.stderr, "utf8") });
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R08-after-crash");

          const rxAfter = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          const countBeforeRetry = rxAfter.countReceipts();
          assert.equal(countBeforeRetry, 0);
          const retry = await rxAfter.submit({ body: A.body, jwt: A.jwt });
          assert.equal(retry.outcome, "accepted");
          const countAfterRetry = rxAfter.countReceipts();
          assert.equal(countAfterRetry, 1);
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R08-before-close");
          rxAfter.close();
          seqReport.R08 = {
            status: "pass",
            worker_exit_code: crash.code,
            count_before_retry: countBeforeRetry,
            count_after_retry: countAfterRetry,
          };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R09: exit after commit A before reply, reopen, read, replay A
      {
        const dir = makeTempDir("sqf-r09-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const rxInit = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rxInit.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          rxInit.close();

          const crash = await runWorker({
            policy: A.policy,
            dbPath,
            now: A.now,
            body: A.body,
            jwt: A.jwt,
            hook: "exit-after-commit",
          });
          assert.equal(crash.code, 98);
          workerStreamsForScan.push({ label: "R09-stdout", buf: Buffer.from(crash.stdout, "utf8") });
          workerStreamsForScan.push({ label: "R09-stderr", buf: Buffer.from(crash.stderr, "utf8") });
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R09-after-crash");

          const rxAfter = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          const countAfterCrash = rxAfter.countReceipts();
          assert.equal(countAfterCrash, 1);
          const existing = rxAfter.readReceipt(getKey(A));
          assert.ok(existing !== null);
          const replay = await rxAfter.submit({ body: A.body, jwt: A.jwt });
          assert.deepEqual(replay, { outcome: "rejected", reason: "replay" });
          assert.equal(rxAfter.countReceipts(), 1);
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R09-before-close");
          rxAfter.close();
          seqReport.R09 = {
            status: "pass",
            worker_exit_code: crash.code,
            count_after_crash: countAfterCrash,
            replay_reason: replay.reason,
          };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R10: reject K07 then submit A
      {
        const dir = makeTempDir("sqf-r10-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const K07 = makeVec("K07", 0);
          const A = makeVec("A01", 0);
          const rx = createPublisherReceiver({ policy: A.policy, dbPath, clock: () => A.now });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const rK07 = await rx.submit({ body: K07.body, jwt: K07.jwt });
          assert.deepEqual(rK07, { outcome: "rejected", reason: "audience" });
          assert.equal(rx.countReceipts(), 0);
          const rA = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.equal(rA.outcome, "accepted");
          assert.equal(rx.countReceipts(), 1);
          scanDbFilesNow(dbPath, [K07.jwt, A.jwt, "canary-jti-", "canary-body", "canary-token"], "R10-before-close");
          rx.close();
          seqReport.R10 = { status: "pass", count_after_k07: 0, count_after_a: 1 };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R11: reject K02 with unavailable refresh
      {
        const dir = makeTempDir("sqf-r11-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const K02 = makeVec("K02", 0);
          let refreshCalls = 0;
          const policy = {
            ...K02.policy,
            refreshKeys: async () => {
              refreshCalls += 1;
              throw new Error("local refresh unavailable");
            },
          };
          const rx = createPublisherReceiver({ policy, dbPath, clock: () => K02.now });
          assert.equal(rx.register({ ...K02.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const res = await rx.submit({ body: K02.body, jwt: K02.jwt });
          assert.deepEqual(res, { outcome: "rejected", reason: "key_unknown" });
          assert.equal(refreshCalls, 1);
          assert.equal(rx.countReceipts(), 0);
          scanDbFilesNow(dbPath, [K02.jwt, "canary-jti-", "canary-body", "canary-token"], "R11-before-close");
          rx.close();
          seqReport.R11 = { status: "pass", refresh_calls: refreshCalls, count: 0 };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R12: open non-test mode with test policy or key
      {
        const dir = makeTempDir("sqf-r12-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          let threw = false;
          try {
            createPublisherReceiver({
              policy: { ...A.policy, mode: "real" },
              dbPath,
              clock: () => A.now,
            });
          } catch (err) {
            threw = err instanceof ReceiverConfigError;
          }
          assert.equal(threw, true);
          seqReport.R12 = { status: "pass", startup_refused: true };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R14: hold write lock past deadline -> controlled storage_error, no partial receipt
      {
        const dir = makeTempDir("sqf-r14-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          const rx = createPublisherReceiver({
            policy: A.policy,
            dbPath,
            clock: () => A.now,
            busyTimeoutMs: 50,
          });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);

          const lockHolder = new DatabaseSync(dbPath);
          lockHolder.exec("BEGIN IMMEDIATE;");
          const res = await rx.submit({ body: A.body, jwt: A.jwt });
          lockHolder.exec("ROLLBACK;");
          lockHolder.close();

          assert.deepEqual(res, { outcome: "rejected", reason: "storage_error" });
          assert.equal(rx.countReceipts(), 0);
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R14-before-close");
          rx.close();
          seqReport.R14 = { status: "pass", reason: res.reason, count: 0 };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }

      // R15: time advancing to exp before commit check -> refuse, 0 receipts
      {
        const dir = makeTempDir("sqf-r15-");
        try {
          const dbPath = join(dir, "r.sqlite");
          const A = makeVec("A01");
          let tick = 0;
          const rx = createPublisherReceiver({
            policy: A.policy,
            dbPath,
            clock: () => {
              tick += 1;
              return tick === 1 ? A.now : A.now + 20;
            },
          });
          assert.equal(rx.register({ ...A.registration, manifestBytes: KIT.manifestBytes }).ok, true);
          const res = await rx.submit({ body: A.body, jwt: A.jwt });
          assert.deepEqual(res, { outcome: "rejected", reason: "token_time" });
          assert.equal(rx.countReceipts(), 0);
          scanDbFilesNow(dbPath, [A.jwt, "canary-jti-", "canary-body", "canary-token"], "R15-before-close");
          rx.close();
          seqReport.R15 = { status: "pass", reason: res.reason, clock_reads: tick, count: 0 };
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }
    } finally {
      process.stdout.write = origStdoutWrite;
      process.stderr.write = origStderrWrite;
    }

    // R13: scan all recorded in-memory artifacts, child worker stdout/stderr, parent writes,
    // SQLite/WAL/SHM, AND (when SQF_B1316_OUT_DIR is set) actual written report files from disk.
    {
      const needles = [...allForbiddenSecrets];
      let totalLeaks = 0;
      const leakSources = [];

      recordedArtifactsForScan.push(JSON.stringify(seqReport));
      for (const [idx, art] of recordedArtifactsForScan.entries()) {
        const hits = scanBufferForLeaks(Buffer.from(art, "utf8"), needles);
        if (hits.length > 0) {
          totalLeaks += hits.length;
          leakSources.push(`artifact-${idx} (${hits.length})`);
        }
      }
      for (const ws of workerStreamsForScan) {
        const hits = scanBufferForLeaks(ws.buf, needles);
        if (hits.length > 0) {
          totalLeaks += hits.length;
          leakSources.push(`${ws.label} (${hits.length})`);
        }
      }
      for (const pw of parentCaptured) {
        const hits = scanBufferForLeaks(pw.buf, needles);
        if (hits.length > 0) {
          totalLeaks += hits.length;
          leakSources.push(`parent-${pw.stream} (${hits.length})`);
        }
      }

      const outDir = process.env.SQF_B1316_OUT_DIR;
      seqReport.R13 = {
        status: totalLeaks === 0 ? "pass" : "fail",
        leaks_found: totalLeaks,
        needles_checked: needles.length,
        worker_streams_scanned: workerStreamsForScan.length,
        db_files_scanned: dbBuffersForScan.length,
        artifacts_scanned: recordedArtifactsForScan.length,
        parent_writes_scanned: parentWritesScanned,
        report_files_status: outDir ? "pending_post_write_scan" : "skipped_no_out_dir",
      };
      writeJsonIfConfigured("sequences-report.json", seqReport);

      // Post-write verification: read back the exact bytes of all 3 written report files
      // without overwriting them afterward. Report final disk-scan status separately.
      let diskFilesScanned = 0;
      let diskLeaksFound = 0;
      const diskLeakSources = [];
      if (outDir) {
        const expectedReportFiles = [
          "results-forward.jsonl",
          "results-reverse.jsonl",
          "sequences-report.json",
        ];
        for (const filename of expectedReportFiles) {
          const filePath = resolve(outDir, filename);
          assert.ok(
            existsSync(filePath),
            `R13 post-write scan missing required report file: ${filename}`,
          );
          let rawBytes;
          try {
            rawBytes = readFileSync(filePath);
          } catch {
            assert.fail(`R13 post-write scan failed to read report file: ${filename}`);
          }
          diskFilesScanned += 1;
          const hits = scanBufferForLeaks(rawBytes, needles);
          if (hits.length > 0) {
            diskLeaksFound += hits.length;
            diskLeakSources.push({ file: filename, hits: hits.length });
            leakSources.push(`report-file:${filename} (${hits.length})`);
          }
        }
        totalLeaks += diskLeaksFound;
      }

      const diskScanSummary = {
        status: totalLeaks === 0 ? "pass" : "fail",
        report_files_status: outDir ? "scanned" : "skipped_no_out_dir",
        report_files_scanned: diskFilesScanned,
        disk_leaks_found: diskLeaksFound,
        disk_leak_sources: diskLeakSources,
        total_leaks_found: totalLeaks,
        needles_checked: needles.length,
      };
      // Safe diagnostic output only (no raw values, tokens, or matched strings)
      console.log(`R13_DISK_SCAN ${JSON.stringify(diskScanSummary)}`);

      assert.equal(
        totalLeaks,
        0,
        `R13 leak detected (${totalLeaks} hits in sources: ${leakSources.join(", ")})`,
      );
    }
  });
}

const oid64 = "a".repeat(40) + "b".repeat(24);
const repository256 = Object.freeze({ ...legacyRepository, format: "git-sha256" });

test("B13.29: repository configuration is explicit and validated before opening storage", () => {
  const fx = makeLocalFixture();
  for (const repository of [
    undefined, null, {}, { ...legacyRepository, format: "unknown" },
    { ...legacyRepository, repository_id: 101 }, { ...legacyRepository, repository_owner_id: "0100" },
  ]) {
    assert.throws(() => createPublisherReceiver({
      policy: { ...fx.policy, repository }, dbPath: ":memory:", clock: () => fx.now,
    }), ReceiverConfigError);
  }
});

test("B13.29: registration binds owner, repository and format independently of plan", () => {
  const fx = makeLocalFixture({ oid: oid64 });
  for (const repository of [
    legacyRepository, { ...repository256, repository_id: "102" },
    { ...repository256, repository_owner_id: "999" },
  ]) {
    const rx = createPublisherReceiver({
      policy: { ...fx.policy, repository }, dbPath: ":memory:", clock: () => fx.now,
    });
    try {
      assert.deepEqual(rx.register(fx.registration), { ok: false, reason: "registration_invalid" });
    } finally { rx.close(); }
  }
  const binding = { ...repository256 };
  const rx = createPublisherReceiver({
    policy: { ...fx.policy, repository: binding }, dbPath: ":memory:", clock: () => fx.now,
  });
  binding.format = "git-sha1";
  try {
    for (const oid of ["a".repeat(40), "a".repeat(41), "a".repeat(63), "a".repeat(65),
      "A".repeat(64), "g".repeat(64), " " + oid64, oid64 + "\n", null, 123]) {
      const plan = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(fx.registration.plan)), workflow_oid: oid }));
      assert.deepEqual(rx.register({ ...fx.registration, plan }), { ok: false, reason: "registration_invalid" });
    }
    assert.equal(rx.register(fx.registration).ok, true);
  } finally { rx.close(); }
});

test("B13.29: SHA-256 survives restart, policy change cannot activate or accept, replay rejected", async () => {
  const dir = makeTempDir("sqf-oid-");
  const fx = makeLocalFixture({ oid: oid64 });
  const open = (repository) => createPublisherReceiver({
    policy: { ...fx.policy, repository }, dbPath: join(dir, "r.sqlite"), clock: () => fx.now,
  });
  const input = { body: fx.body, jwt: fx.jwt };
  let rx = open(repository256);
  try {
    assert.equal(rx.register(fx.registration).ok, true);
    rx.close();
    rx = open(legacyRepository);
    assert.equal(rx.setActive(fx.receiptKey, false).ok, false);
    assert.deepEqual(await rx.submit(input), { outcome: "rejected", reason: "binding" });
    assert.equal(rx.countReceipts(), 0);
    rx.close();
    rx = open(repository256);
    const result = await rx.submit(input);
    assert.equal(result.outcome, "accepted");
    assert.equal(result.receipt.workflow_oid, oid64);
    rx.close();
    rx = open(repository256);
    assert.deepEqual(rx.readReceipt(fx.receiptKey), result.receipt);
    assert.deepEqual(await rx.submit(input), { outcome: "rejected", reason: "replay" });
    assert.equal(rx.countReceipts(), 1);
  } finally {
    rx.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const [field, value, reason, oid = oid64, repository = repository256] of [
  ["stmtOid", oid64, "binding", oid64.slice(0, 40), legacyRepository],
  ["sha", oid64, "claims", oid64.slice(0, 40), legacyRepository],
  ["workflowSha", oid64, "claims", oid64.slice(0, 40), legacyRepository],
  ["stmtOid", oid64.slice(0, 40), "binding"],
  ["stmtOid", oid64.slice(0, 63), "body_format"],
  ["stmtOid", "c".repeat(64), "binding"],
  ["sha", oid64.slice(0, 40), "claims"],
  ["workflowSha", oid64.slice(0, 40), "claims"],
  ["workflowSha", "d".repeat(64), "claims"],
]) {
  test(`B13.29: ${repository.format} reject ${field} mismatch (${value.length} chars, ${reason}) without receipt`, async () => {
    const fx = makeLocalFixture({ oid, [field]: value, policyExtra: { repository } });
    const rx = createPublisherReceiver({ policy: fx.policy, dbPath: ":memory:", clock: () => fx.now });
    try {
      assert.equal(rx.register(fx.registration).ok, true);
      assert.deepEqual(await rx.submit({ body: fx.body, jwt: fx.jwt }), { outcome: "rejected", reason });
      assert.equal(rx.countReceipts(), 0);
    } finally { rx.close(); }
  });
}
