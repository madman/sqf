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
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { crc32, deflateRawSync } from "node:zlib";
import { executeCiCollection } from "../dist/collect-ci/execute.js";
import { planCiCollection } from "../dist/collect-ci/plan.js";
import { replayCollectionPackage } from "../dist/collect-ci/replay.js";
import {
  DEFAULT_ALLOWED_STORAGE_HOST,
  createFakeClock,
  createFakeTransport,
  jsonBytes,
  sha256Hex,
  utf8,
} from "./collect-ci/fake-transport.mjs";

const CLI = resolve(process.cwd(), "dist/cli.js");
const RUN_ID = 9007199254740993n;
const RUN_ID_STR = "9007199254740993";
const REQUEST_ID = "12345678-1234-4234-8234-123456789abc";
const REPO = "madman/sqf-probe";
const REPO_ID = 1515688789n;
const WF_ID = 474115480n;
const WF_PATH = ".github/workflows/ci-probe.yml";
const MAIN_SHA = "3527752cd1e412e37cb58a38895d7bfe23a81ff2a44e60499cf83a1c2a122681";
const OTHER_SHA = "1111111111111111111111111111111111111111111111111111111111111111";
const ACTOR_ID = 789n;

const WF_YAML_BYTES = Buffer.from("name: sqf-probe\non: workflow_dispatch\n", "utf8");
const WF_YAML_SHA = sha256Hex(WF_YAML_BYTES);

const BUILD_BYTES = Buffer.from('{"schema":"sqf-probe-build/1"}\n', "utf8");
const RAW_BYTES = Buffer.from("row-1,10\nrow-2,20\n", "utf8");

function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? "", "utf8");
    const method = entry.method ?? 8;
    const compressed = method === 8 ? deflateRawSync(raw) : raw;
    const crc = crc32(raw) >>> 0;
    const extAttrs = ((entry.unixMode ?? 0o100644) << 16) >>> 0;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0, 6);
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE((3 << 8) | 20, 4);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(extAttrs, 38);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);
    offset += lfh.length + nameBuf.length + compressed.length;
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

const BUILD_ZIP = buildZip([{ name: "build.json", data: BUILD_BYTES }]);
const RAW_ZIP = buildZip([{ name: "rows.txt", data: RAW_BYTES }]);
const BUILD_ZIP_SHA = sha256Hex(BUILD_ZIP);
const RAW_ZIP_SHA = sha256Hex(RAW_ZIP);

const TARGET = {
  repository: REPO,
  repository_id: REPO_ID,
  workflow_id: WF_ID,
  path: WF_PATH,
  ref: "main",
  head_sha: MAIN_SHA,
  workflow_sha256: WF_YAML_SHA,
  api_version: "2026-03-10",
  allowed_storage_hosts: [DEFAULT_ALLOWED_STORAGE_HOST],
};

const EXPECTED = [
  { role: "build", path: "build.json", size: BigInt(BUILD_BYTES.byteLength), sha256: sha256Hex(BUILD_BYTES) },
  { role: "raw", path: "rows.txt", size: BigInt(RAW_BYTES.byteLength), sha256: sha256Hex(RAW_BYTES) },
];

function makeRunObj(planSha, overrides = {}) {
  return {
    id: RUN_ID,
    workflow_id: WF_ID,
    path: WF_PATH,
    head_branch: "main",
    head_sha: MAIN_SHA,
    event: "workflow_dispatch",
    display_title: `sqf-probe ${REQUEST_ID} ${planSha}`,
    run_attempt: 1n,
    status: "completed",
    conclusion: "success",
    repository: { id: REPO_ID, full_name: REPO, default_branch: "main" },
    actor: { id: ACTOR_ID },
    ...overrides,
  };
}

function makeJobObj(overrides = {}) {
  return {
    id: 201n,
    run_id: RUN_ID,
    run_attempt: 1n,
    name: "measure",
    status: "completed",
    conclusion: "success",
    ...overrides,
  };
}

function makeArtObj(id, name, digest, size, overrides = {}) {
  return {
    id,
    name,
    expired: false,
    digest,
    size_in_bytes: BigInt(size),
    workflow_run: { id: RUN_ID, repository_id: REPO_ID, head_sha: MAIN_SHA },
    ...overrides,
  };
}

function makeDefaultZips() {
  return new Map([
    ["101", BUILD_ZIP],
    ["102", RAW_ZIP],
  ]);
}

async function withTempGitRepo(fn) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-collect-ci-"));
  try {
    spawnSync("git", ["init", "-q", dir], { encoding: "utf8" });
    spawnSync("git", ["-C", dir, "config", "user.email", "test@example.invalid"], { encoding: "utf8" });
    spawnSync("git", ["-C", dir, "config", "user.name", "Test"], { encoding: "utf8" });
    writeFileSync(join(dir, "README.md"), "# temp\n");
    spawnSync("git", ["-C", dir, "add", "README.md"], { encoding: "utf8" });
    spawnSync("git", ["-C", dir, "commit", "-q", "-m", "init"], { encoding: "utf8" });
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function planInRepo(worktreeRoot) {
  const clock = createFakeClock();
  const transport = createFakeTransport({
    target: TARGET,
    actorId: ACTOR_ID,
    workflowYamlBytes: WF_YAML_BYTES,
    dispatchHandler: () => {
      throw new Error("plan must never POST");
    },
  });
  const planRes = await planCiCollection({
    worktreeRoot,
    target: TARGET,
    expected: EXPECTED,
    transport,
    clock,
    uuid: () => REQUEST_ID,
  });
  assert.equal(planRes.ok, true, planRes.reason);
  assert.equal(planRes.postCount, 0);
  return { planRes, clock };
}

function scanDirForSecrets(rootDir, secrets) {
  const walk = (d) => {
    for (const name of readdirSync(d)) {
      const full = join(d, name);
      if (name === ".git") continue;
      try {
        const buf = readFileSync(full);
        const text = buf.toString("utf8");
        for (const s of secrets) {
          assert.equal(text.includes(s), false, `Secret '${s}' leaked in ${full}`);
        }
      } catch (err) {
        if (err && err.code === "EISDIR") walk(full);
        else throw err;
      }
    }
  };
  walk(rootDir);
}

// Case 01: plan only -> planned, 0 POST
test("B13.75 case 01: plan only", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes } = await planInRepo(repo);
    assert.equal(planRes.status, "planned");
    assert.equal(planRes.postCount, 0);
    assert.equal(existsSync(join(planRes.planDir, "plan.json")), true);
    assert.equal(existsSync(join(planRes.planDir, "intent.json")), false);
    const gitStatus = spawnSync("git", ["-C", repo, "status", "--porcelain"], { encoding: "utf8" });
    assert.equal(gitStatus.stdout.trim(), "", "local .sqf must be ignored without touching root .gitignore");
  });
});

// Case 02 & 28: full mock + offline replay via CLI without network/credentials + exact 9007199254740993
test("B13.75 cases 02 & 28: full mock + offline replay preserves 9007199254740993", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: (req) => {
        const body = JSON.parse(Buffer.from(req.body).toString("utf8"));
        assert.equal(body.ref, "main");
        assert.deepEqual(Object.keys(body.inputs).sort(), ["plan_sha256", "request_id"]);
        return { status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) };
      },
      pollResponses: [
        makeRunObj(planRes.planSha256, { status: "in_progress", conclusion: null }),
        makeRunObj(planRes.planSha256),
      ],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
      finalRun: makeRunObj(planRes.planSha256),
    });

    const execRes = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(execRes.outcome, "consistent", execRes.reason);
    assert.equal(execRes.postCount, 1);
    assert.equal(execRes.runId, RUN_ID_STR);
    assert.equal(execRes.recordComplete, true);
    assert.equal(execRes.report.origin, "fixture");
    assert.equal(execRes.report.method, "simulation");
    assert.equal(execRes.report.data_complete, true);

    // Offline replay via CLI (clean env, no credentials)
    const cliRes = spawnSync(process.execPath, [CLI, "replay-ci", planRes.planDir], {
      encoding: "utf8",
      env: { PATH: process.env.PATH },
    });
    assert.equal(cliRes.status, 0, cliRes.stderr);
    const replay = JSON.parse(cliRes.stdout);
    assert.equal(replay.schema, "sqf-ci-collection/1");
    assert.equal(replay.result, "consistent");
    assert.equal(replay.scope, "fixture");
    assert.equal(replay.origin, "fixture");
    assert.equal(replay.method, "offline_replay");
    assert.equal(replay.run_id, RUN_ID_STR);
    assert.equal(replay.history, "visible_only");
    assert.equal(replay.independent_witness, false);
    assert.equal(replay.trusted_time, false);
    assert.equal(replay.job_upload_binding, "unverified");
    assert.equal(replay.decision, null);
    assert.equal(replay.native_c1, null);
    assert.equal(replay.delivery, null);
    assert.deepEqual(replay.executed_actions, []);
  });
});

// Case 03: main changed after plan -> stop, 0 POST
test("B13.75 case 03: main changed after plan", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      preflightOverride: { mainSha: OTHER_SHA },
      dispatchHandler: () => {
        throw new Error("must not POST");
      },
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.postCount, 0);
  });
});

// Case 04: repo id, workflow id, path, state or YAML changed separately -> stop, 0 POST
test("B13.75 case 04: repo id, workflow id, path, state or YAML changed", async () => {
  const mutations = [
    { name: "repo_id", preflightOverride: { repo: { id: 999n, full_name: REPO, default_branch: "main" } } },
    { name: "wf_id", preflightOverride: { workflow: { id: 999n, path: WF_PATH, state: "active" } } },
    { name: "wf_path", preflightOverride: { workflow: { id: WF_ID, path: ".github/workflows/other.yml", state: "active" } } },
    { name: "wf_state", preflightOverride: { workflow: { id: WF_ID, path: WF_PATH, state: "disabled_manually" } } },
    { name: "wf_yaml", preflightOverride: { workflowYamlBytes: Buffer.from("name: mutated\n", "utf8") } },
  ];
  for (const m of mutations) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        preflightOverride: m.preflightOverride,
        dispatchHandler: () => {
          throw new Error("must not POST");
        },
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "stop", m.name);
      assert.equal(res.postCount, 0, m.name);
    });
  }
});

// Case 05: digest not equal to user approval -> stop, 0 POST
test("B13.75 case 05: approved digest mismatch", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => {
        throw new Error("must not POST");
      },
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: "0".repeat(64),
      transport,
      clock,
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.postCount, 0);
    assert.equal(transport.recorded.length, 0);
  });
});

// Case 06: intent already exists -> stop, 0 POST
test("B13.75 case 06: intent already exists", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    writeFileSync(join(planRes.planDir, "intent.json"), "{}\n");
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => {
        throw new Error("must not POST");
      },
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.reason, "intent_already_exists");
    assert.equal(res.postCount, 0);
  });
});

// Case 07: concurrent execution of same plan -> at most one winner
test("B13.75 case 07: concurrent execution of same plan", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const mkTransport = () =>
      createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [
          {
            body: {
              total_count: 2n,
              artifacts: [
                makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
                makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
              ],
            },
          },
        ],
        artifactZips: makeDefaultZips(),
      });
    const t1 = mkTransport();
    const t2 = mkTransport();
    const [r1, r2] = await Promise.all([
      executeCiCollection({ worktreeRoot: repo, target: TARGET, planDir: planRes.planDir, approvedPlanSha256: planRes.planSha256, transport: t1, clock }),
      executeCiCollection({ worktreeRoot: repo, target: TARGET, planDir: planRes.planDir, approvedPlanSha256: planRes.planSha256, transport: t2, clock }),
    ]);
    const totalPosts = r1.postCount + r2.postCount;
    assert.equal(totalPosts, 1, `expected exactly 1 winner, got posts=${totalPosts}`);
    const outcomes = [r1.outcome, r2.outcome].sort();
    assert.deepEqual(outcomes, ["consistent", "stop"]);
  });
});

// Case 08: timeout after first POST -> incomplete, 1 POST
test("B13.75 case 08: timeout after first POST", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 0, headers: {}, body: utf8(""), timeout: true }),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "incomplete");
    assert.equal(res.postCount, 1);
    assert.equal(res.recordComplete, true);
    assert.equal(res.report.data_complete, false);
  });
});

// Case 09: 204 or no direct ID -> incomplete, 1 POST
test("B13.75 case 09: 204 or missing workflow_run_id", async () => {
  for (const d of [
    { status: 204, headers: {}, body: utf8("") },
    { status: 200, headers: {}, body: jsonBytes({}) },
  ]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => d,
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "incomplete");
      assert.equal(res.postCount, 1);
    });
  }
});

// Case 10: different run ID, actor, title or SHA -> mismatch, 1 POST
test("B13.75 case 10: mismatched run ID, actor, title or SHA", async () => {
  const cases = [
    { id: 9007199254740992n },
    { actor: { id: 999n } },
    { display_title: "wrong title" },
    { head_sha: OTHER_SHA },
  ];
  for (const ov of cases) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256, ov)],
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "mismatch");
      assert.equal(res.postCount, 1);
    });
  }
});

// Case 11: run_attempt=2 at final read -> mismatch, 1 POST
test("B13.75 case 11: run_attempt=2 at final read", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
      finalRun: makeRunObj(planRes.planSha256, { run_attempt: 2n }),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "mismatch");
    assert.equal(res.postCount, 1);
  });
});

// Case 12: final job failure -> mismatch, 1 POST
test("B13.75 case 12: job failure", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj({ conclusion: "failure" })] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "mismatch");
    assert.equal(res.postCount, 1);
  });
});

// Case 13: one missing page -> incomplete, 1 POST
test("B13.75 case 13: one missing page", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`,
          body: {
            total_count: 2n,
            artifacts: [makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength)],
          },
        },
      ],
      artifactZips: new Map([["101", BUILD_ZIP]]),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "incomplete");
    assert.equal(res.postCount, 1);
  });
});

// Case 14: cycle or foreign Link -> stop before following, 1 POST
test("B13.75 case 14: pagination cycle and foreign Link", async () => {
  for (const link of [
    `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts>; rel="next"`,
    `<https://evil.invalid/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`,
  ]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [
          {
            link,
            body: {
              total_count: 2n,
              artifacts: [makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength)],
            },
          },
        ],
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "invalid");
      assert.equal(res.postCount, 1);
      assert.equal(transport.recorded.some((r) => r.url.includes("evil.invalid")), false);
    });
  }
});

// Case 15: two pages in reverse artifact order -> consistent, 1 POST
test("B13.75 case 15: two pages in reverse artifact order", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`,
          body: {
            total_count: 2n,
            artifacts: [makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength)],
          },
        },
        {
          body: {
            total_count: 2n,
            artifacts: [makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength)],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "consistent", res.reason);
    assert.equal(res.postCount, 1);
  });
});

// Case 16: foreign artifact or duplicate id -> mismatch, 1 POST
test("B13.75 case 16: foreign artifact or duplicate id", async () => {
  for (const arts of [
    [
      makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength, { workflow_run: { id: 999n, repository_id: REPO_ID, head_sha: MAIN_SHA } }),
      makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
    ],
    [
      makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
      makeArtObj(101n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
    ],
  ]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [{ body: { total_count: 2n, artifacts: arts } }],
        artifactZips: makeDefaultZips(),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "mismatch");
      assert.equal(res.postCount, 1);
    });
  }
});

// Case 17: one missing digest -> incomplete, 1 POST
test("B13.75 case 17: one missing digest", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, null, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "incomplete");
    assert.equal(res.postCount, 1);
  });
});

// Case 18: one absent record and changed available ZIP -> mismatch, 1 POST (both roles checked independently!)
test("B13.75 case 18: absent raw + corrupted build ZIP -> mismatch", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const corruptedBuild = Buffer.from(BUILD_ZIP);
    corruptedBuild[corruptedBuild.length - 1] ^= 0xff;
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength)],
          },
        },
      ],
      artifactZips: new Map([["101", corruptedBuild]]),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "mismatch");
    assert.equal(res.postCount, 1);
  });
});

// Case 19: raw expired and build corrupted -> mismatch, 1 POST
test("B13.75 case 19: raw expired and build corrupted -> mismatch", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const corruptedBuild = Buffer.from(BUILD_ZIP);
    corruptedBuild[corruptedBuild.length - 1] ^= 0xff;
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength, { expired: true }),
            ],
          },
        },
      ],
      artifactZips: new Map([["101", corruptedBuild]]),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "mismatch");
    assert.equal(res.postCount, 1);
  });
});

// Case 20: unknown redirect origin -> stop before following, 1 POST
test("B13.75 case 20: unknown redirect host stopped before following", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      redirectMode: "unknownHost302",
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "invalid");
    assert.equal(res.postCount, 1);
    assert.equal(transport.recorded.some((r) => r.url.includes("evil.example.invalid")), false);
  });
});

// Case 21: approved 302 -> redirect without credentials, consistent, 1 POST
test("B13.75 case 21: approved 302 follows without credentials", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      redirectMode: "approved302",
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "consistent", res.reason);
    assert.equal(res.postCount, 1);
    const blobCalls = transport.recorded.filter((r) => r.url.includes(DEFAULT_ALLOWED_STORAGE_HOST));
    assert.equal(blobCalls.length, 2);
    for (const c of blobCalls) {
      assert.equal(c.sendCredentials, false);
      assert.equal(Object.keys(c.headers).length, 0);
    }
  });
});

// Case 22: oversized ZIP stream -> invalid, 1 POST
test("B13.75 case 22: oversized ZIP stream", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const bigZip = Buffer.alloc(65 * 1024, 0x41);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${sha256Hex(bigZip)}`, bigZip.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: new Map([["101", bigZip], ["102", RAW_ZIP]]),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "invalid");
    assert.equal(res.postCount, 1);
  });
});

// Case 23: path traversal inside ZIP -> invalid, 1 POST
test("B13.75 case 23: unsafe ZIP entry path", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const badZip = buildZip([{ name: "../build.json", data: BUILD_BYTES }]);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${sha256Hex(badZip)}`, badZip.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: new Map([["101", badZip], ["102", RAW_ZIP]]),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "invalid");
    assert.equal(res.postCount, 1);
  });
});

// Case 24: token, headers and URL canaries -> no secret in output
test("B13.75 case 24: no canary secrets in saved package or replay output", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const secretToken = "ghp_CANARY_SECRET_TOKEN_1234567890";
    const secretSig = "CANARY_SIGNED_URL_SECRET_999";
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      redirectMode: "approved302",
      canaryToken: secretToken,
      dispatchHandler: () => ({ status: 200, headers: { "set-cookie": "session=CANARY_COOKIE" }, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "consistent");
    scanDirForSecrets(planRes.planDir, [secretToken, secretSig, "CANARY_COOKIE"]);
    const cliRes = spawnSync(process.execPath, [CLI, "replay-ci", planRes.planDir], { encoding: "utf8" });
    assert.equal(cliRes.stdout.includes(secretToken), false);
    assert.equal(cliRes.stderr.includes(secretToken), false);
    assert.equal(cliRes.stdout.includes(secretSig), false);
  });
});

// Case 25: interrupted before complete.json -> unfinished (incomplete on replay)
test("B13.75 case 25: interrupted before complete.json is unfinished", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
      interruptBeforeComplete: true,
    });
    assert.equal(res.recordComplete, false);
    assert.equal(existsSync(join(planRes.planDir, "complete.json")), false);
    const replay = replayCollectionPackage(planRes.planDir);
    assert.equal(replay.result, "incomplete");
    assert.equal(replay.record_complete, false);
    assert.equal(replay.checks.some((c) => c.id === "complete_manifest" && c.reason === "package_unfinished"), true);
  });
});

// Case 26: tracked or symlinked storage -> stop, 0 POST
test("B13.75 case 26: symlinked or git-tracked storage stopped", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    // Replace planDir with symlink
    const realDir = join(repo, "real-plan");
    spawnSync("mv", [planRes.planDir, realDir]);
    symlinkSync(realDir, planRes.planDir);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => {
        throw new Error("must not POST");
      },
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.reason, "storage_symlink_forbidden");
    assert.equal(res.postCount, 0);
  });

  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    spawnSync("git", ["-C", repo, "add", "-f", ".sqf/runs"]);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => {
        throw new Error("must not POST");
      },
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.reason, "storage_git_tracked");
    assert.equal(res.postCount, 0);
  });
});

// Case 27: offline replay after changing source projection -> reject inconsistency
test("B13.75 case 27: offline replay detects tampered projection", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const execRes = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(execRes.outcome, "consistent");

    // Tamper with a saved projection byte
    const pollFile = join(planRes.planDir, "attempts", "1", "poll-1.json");
    writeFileSync(pollFile, readFileSync(pollFile, "utf8") + " ");
    const replay = replayCollectionPackage(planRes.planDir);
    assert.equal(replay.result, "mismatch");
    assert.equal(
      replay.checks.some((c) => c.id === "evidence_projections" && c.status === "mismatch"),
      true,
    );
  });
});

// Case 29: synthetic plan offered to live executor -> stop, 0 POST
test("B13.75 case 29: synthetic plan rejected by live executor", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const fakeLiveTransport = {
      kind: "live",
      async request() {
        throw new Error("must not call transport for synthetic plan!");
      },
    };
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport: fakeLiveTransport,
      clock,
      executorMode: "live",
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.reason, "synthetic_plan_rejected_for_live");
    assert.equal(res.postCount, 0);
  });
});

// Case 30: incomplete poll at deadline, 429 or 403 -> incomplete, 1 POST
test("B13.75 case 30: poll incomplete at 429, 403, or deadline", async () => {
  for (const mode of ["429", "403", "deadline"]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollStatusOverride: mode === "429" ? 429 : mode === "403" ? 403 : null,
        pollResponses: Array.from({ length: 10 }, () => makeRunObj(planRes.planSha256, { status: "in_progress", conclusion: null })),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
        pollIntervalMs: 5000,
        deadlineMs: mode === "deadline" ? 10000 : 60000,
      });
      assert.equal(res.outcome, "incomplete", mode);
      assert.equal(res.postCount, 1, mode);
    });
  }
});

// --- B13.76 Regression Tests (all 5 findings) ---

test("B13.76-1: jobs403, jobs429, artifacts403 stop immediately and replay incomplete", async () => {
  for (const variant of ["jobs403", "jobs429", "artifacts403"]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const x = makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength);
      const y = makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength);
      const pages = [{ body: { total_count: 2n, artifacts: [x, y] }, status: variant === "artifacts403" ? 403 : 200 }];
      let downloads = 0;
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ status: variant === "jobs403" ? 403 : variant === "jobs429" ? 429 : 200, body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: pages,
        artifactZips: makeDefaultZips(),
      });
      const oldReq = transport.request.bind(transport);
      const wrapped = {
        kind: transport.kind,
        async request(req) {
          if (req.url.includes("/zip")) downloads += 1;
          return oldReq(req);
        },
      };
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport: wrapped,
        clock,
      });
      assert.equal(res.outcome, "incomplete", variant);
      assert.equal(res.report.data_complete, false, variant);
      assert.equal(downloads, 0, `${variant} must not download ZIPs after 403/429`);
      const replay = replayCollectionPackage(planRes.planDir);
      assert.equal(replay.result, "incomplete", variant);
      assert.equal(replay.data_complete, false, variant);
      assert.equal(replay.record_complete, true, variant);
    });
  }
});

test("B13.76-1: foreignRepo and foreignSha match between collect and replay with data_complete=false", async () => {
  for (const variant of ["foreignRepo", "foreignSha"]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const x = makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength);
      const y = makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength);
      if (variant === "foreignRepo") x.workflow_run.repository_id = 123n;
      if (variant === "foreignSha") x.workflow_run.head_sha = OTHER_SHA;
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [{ body: { total_count: 2n, artifacts: [x, y] } }],
        artifactZips: makeDefaultZips(),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "mismatch", variant);
      assert.equal(res.report.data_complete, false, variant);
      const replay = replayCollectionPackage(planRes.planDir);
      assert.equal(replay.result, "mismatch", variant);
      assert.equal(replay.data_complete, false, variant);
      const expectedReason = variant === "foreignRepo" ? "artifact_repository_id_mismatch" : "artifact_head_sha_mismatch";
      assert.equal(replay.checks.some((c) => c.reason === expectedReason), true, variant);
    });
  }
});

test("B13.76-1: changed total_count across pagination pages is incomplete", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const x = makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength);
    const y = makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        { link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`, body: { total_count: 2n, artifacts: [x] } },
        { body: { total_count: 3n, artifacts: [y] } },
      ],
      artifactZips: makeDefaultZips(),
    });
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport,
      clock,
    });
    assert.equal(res.outcome, "incomplete");
    assert.equal(res.report.data_complete, false);
    const replay = replayCollectionPackage(planRes.planDir);
    assert.equal(replay.result, "incomplete");
    assert.equal(replay.checks.some((c) => c.reason === "pagination_total_count_changed"), true);
  });
});

test("B13.76-2: emptyManifest and missingJobs fail replay with record_complete=false", async () => {
  for (const variant of ["emptyManifest", "missingJobs"]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [
          {
            body: {
              total_count: 2n,
              artifacts: [
                makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
                makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
              ],
            },
          },
        ],
        artifactZips: makeDefaultZips(),
      });
      await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      const completePath = join(planRes.planDir, "complete.json");
      const m = JSON.parse(readFileSync(completePath, "utf8"));
      m.files = [];
      if (variant === "missingJobs") {
        unlinkSync(join(planRes.planDir, "attempts/1/jobs-page-1.json"));
        const ep = join(planRes.planDir, "evidence.json");
        writeFileSync(ep, readFileSync(ep, "utf8").replace(/"projections":\s*\[.*?\](?=\s*[,}])/s, '"projections":[]'));
      }
      writeFileSync(completePath, JSON.stringify(m));
      const replay = replayCollectionPackage(planRes.planDir);
      assert.equal(replay.result, "invalid", variant);
      assert.equal(replay.record_complete, false, variant);
    });
  }
});

test("B13.76-3: expiredPlan after preflight has 0 POST; lateResponse stops before ZIPs", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => {
        throw new Error("must not POST after TTL expiry");
      },
    });
    const oldReq = transport.request.bind(transport);
    const wrapped = {
      kind: transport.kind,
      async request(req) {
        const r = await oldReq(req);
        if (req.url.includes("/contents/")) clock.advance(3600000);
        return r;
      },
    };
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport: wrapped,
      clock,
    });
    assert.equal(res.outcome, "stop");
    assert.equal(res.reason, "plan_expired");
    assert.equal(res.postCount, 0);
  });

  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    let downloads = 0;
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
      pollResponses: [makeRunObj(planRes.planSha256)],
      jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
      artifactsPages: [
        {
          body: {
            total_count: 2n,
            artifacts: [
              makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
              makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
            ],
          },
        },
      ],
      artifactZips: makeDefaultZips(),
    });
    const oldReq = transport.request.bind(transport);
    const wrapped = {
      kind: transport.kind,
      async request(req) {
        const r = await oldReq(req);
        if (req.url.endsWith("/jobs")) clock.advance(3600000);
        if (req.url.includes("/zip")) downloads += 1;
        return r;
      },
    };
    const res = await executeCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      planDir: planRes.planDir,
      approvedPlanSha256: planRes.planSha256,
      transport: wrapped,
      clock,
    });
    assert.equal(res.outcome, "incomplete");
    assert.equal(downloads, 0);
    assert.equal(replayCollectionPackage(planRes.planDir).result, "incomplete");
  });
});

test("B13.76-4: re-planning with same UUID (sequential and concurrent) preserves original plan", async () => {
  await withTempGitRepo(async (repo) => {
    const { planRes, clock } = await planInRepo(repo);
    const originalPlanBytes = readFileSync(join(planRes.planDir, "plan.json"));
    clock.advance(10000);
    const transport = createFakeTransport({
      target: TARGET,
      actorId: ACTOR_ID,
      workflowYamlBytes: WF_YAML_BYTES,
      dispatchHandler: () => {
        throw new Error("must not POST");
      },
    });
    const retry = await planCiCollection({
      worktreeRoot: repo,
      target: TARGET,
      expected: EXPECTED,
      transport,
      clock,
      uuid: () => REQUEST_ID,
    });
    assert.equal(retry.ok, false);
    assert.equal(retry.reason, "run_directory_already_exists");
    assert.deepEqual(readFileSync(join(planRes.planDir, "plan.json")), originalPlanBytes);
  });

  await withTempGitRepo(async (repo) => {
    const clock = createFakeClock();
    const mk = () =>
      createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => {
          throw new Error("must not POST");
        },
      });
    const [a, b] = await Promise.all([
      planCiCollection({ worktreeRoot: repo, target: TARGET, expected: EXPECTED, transport: mk(), clock, uuid: () => REQUEST_ID }),
      planCiCollection({ worktreeRoot: repo, target: TARGET, expected: EXPECTED, transport: mk(), clock, uuid: () => REQUEST_ID }),
    ]);
    assert.equal([a.ok, b.ok].filter(Boolean).length, 1);
    assert.equal([a.reason, b.reason].includes("run_directory_already_exists"), true);
  });
});

test("B13.76-5: existing .sqf and tracked .sqf/config.yaml work with zero visible runs/ files", async () => {
  for (const trackConfig of [false, true]) {
    await withTempGitRepo(async (repo) => {
      mkdirSync(join(repo, ".sqf"), { recursive: true });
      writeFileSync(join(repo, ".sqf/config.yaml"), "{}\n");
      if (trackConfig) {
        spawnSync("git", ["-C", repo, "add", ".sqf/config.yaml"]);
      }
      const { planRes, clock } = await planInRepo(repo);
      const visible = spawnSync("git", ["-C", repo, "ls-files", "--others", "--exclude-standard", ".sqf/runs"], { encoding: "utf8" });
      assert.equal(visible.stdout.trim(), "", "no runs/ files may appear untracked in git");
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [
          {
            body: {
              total_count: 2n,
              artifacts: [
                makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
                makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
              ],
            },
          },
        ],
        artifactZips: makeDefaultZips(),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      assert.equal(res.outcome, "consistent");
      assert.equal(replayCollectionPackage(planRes.planDir).result, "consistent");
    });
  }
});

// --- B13.77 Regression Tests (3 findings) ---

test("B13.77-1: jobsNext404/Bad, artNext404/Bad replay incomplete; jobsNextOk stays consistent", async () => {
  for (const variant of ["jobsNext404", "jobsNextBad", "jobsNextOk", "artNext404", "artNextBad"]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const x = makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength);
      const y = makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength);
      const jobsPages = variant.startsWith("jobsNext")
        ? [
            { link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/attempts/1/jobs?page=2>; rel="next"`, body: { total_count: 1n, jobs: [makeJobObj()] } },
            variant === "jobsNextOk" ? { body: { total_count: 1n, jobs: [] } } : { status: variant === "jobsNext404" ? 404 : 200, body: {} },
          ]
        : [{ body: { total_count: 1n, jobs: [makeJobObj()] } }];
      const artifactsPages = variant.startsWith("artNext")
        ? [
            { link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`, body: { total_count: 2n, artifacts: [x] } },
            { link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=3>; rel="next"`, body: { total_count: 2n, artifacts: [y] } },
            { status: variant === "artNext404" ? 404 : 200, body: {} },
          ]
        : [{ body: { total_count: 2n, artifacts: [x, y] } }];
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages,
        artifactsPages,
        artifactZips: makeDefaultZips(),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      const expected = variant === "jobsNextOk" ? "consistent" : "incomplete";
      assert.equal(res.outcome, expected, variant);
      const cli = spawnSync(process.execPath, [CLI, "replay-ci", planRes.planDir], { encoding: "utf8" });
      const expectedExit = expected === "consistent" ? 0 : 2;
      assert.equal(cli.status, expectedExit, variant);
      assert.equal(JSON.parse(cli.stdout).result, expected, variant);
    });
  }
});

test("B13.77-2: blob403 and blob429 after approved 302 stop with zero subsequent calls", async () => {
  for (const code of [403, 429]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        redirectMode: "approved302",
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [
          {
            body: {
              total_count: 2n,
              artifacts: [
                makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength),
                makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength),
              ],
            },
          },
        ],
        artifactZips: makeDefaultZips(),
      });
      const oldReq = transport.request.bind(transport);
      let stopped = false;
      let afterStop = 0;
      const wrapped = {
        kind: transport.kind,
        async request(req) {
          if (stopped) afterStop += 1;
          if (req.url.includes(DEFAULT_ALLOWED_STORAGE_HOST)) {
            stopped = true;
            return { status: code, headers: {}, body: utf8("") };
          }
          return oldReq(req);
        },
      };
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport: wrapped,
        clock,
      });
      assert.equal(res.outcome, "incomplete");
      assert.equal(afterStop, 0, `blob${code} must have 0 calls after stop`);
      assert.equal(replayCollectionPackage(planRes.planDir).result, "incomplete");
    });
  }
});

test("B13.77-3: changedTotalForeign returns mismatch (exit 1) while changedTotalOk stays incomplete (exit 2)", async () => {
  for (const foreign of [true, false]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const x = makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength);
      const y = makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength);
      if (foreign) y.workflow_run.id = 42n;
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: [
          { link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`, body: { total_count: 2n, artifacts: [x] } },
          { body: { total_count: 3n, artifacts: [y] } },
        ],
        artifactZips: makeDefaultZips(),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: planRes.planDir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      const expected = foreign ? "mismatch" : "incomplete";
      assert.equal(res.outcome, expected);
      assert.equal(res.report.data_complete, false);
      const cli = spawnSync(process.execPath, [CLI, "replay-ci", planRes.planDir], { encoding: "utf8" });
      assert.equal(cli.status, foreign ? 1 : 2);
      assert.equal(JSON.parse(cli.stdout).result, expected);
    });
  }
});

// --- B13.78 Regression Tests ---

test("B13.78: gap, double page, missingNext, and projection ref tampering are rejected; ok and prev stay consistent", async () => {
  for (const variant of ["ok", "gap", "double", "projection", "missingNext", "prev"]) {
    await withTempGitRepo(async (repo) => {
      const { planRes, clock } = await planInRepo(repo);
      const dir = planRes.planDir;
      const x = makeArtObj(101n, `sqf-build-${RUN_ID_STR}-1`, `sha256:${BUILD_ZIP_SHA}`, BUILD_ZIP.byteLength);
      const y = makeArtObj(102n, `sqf-raw-${RUN_ID_STR}-1`, `sha256:${RAW_ZIP_SHA}`, RAW_ZIP.byteLength);
      const pages = [
        { link: `<https://api.github.com/repos/${REPO}/actions/runs/${RUN_ID_STR}/artifacts?page=2>; rel="next"`, body: { total_count: 2n, artifacts: [x] } },
        { body: { total_count: 2n, artifacts: [y] } },
      ];
      if (variant === "gap") {
        pages[0].link = pages[0].link.replace("page=2", "page=3");
        pages.splice(1, 0, { body: { total_count: 2n, artifacts: [] } });
      }
      if (variant === "double") {
        pages[0].link = pages[0].link.replace("page=2", "page=2&page=3");
      }
      if (variant === "missingNext") {
        pages[1].link = `${pages[0].link.replace("page=2", "page=3")}; type="application/json"`;
      }
      if (variant === "prev") {
        pages[1].link = pages[0].link.replace("page=2", "page=1").replace("next", "prev");
      }
      const transport = createFakeTransport({
        target: TARGET,
        actorId: ACTOR_ID,
        workflowYamlBytes: WF_YAML_BYTES,
        dispatchHandler: () => ({ status: 200, headers: {}, body: jsonBytes({ workflow_run_id: RUN_ID }) }),
        pollResponses: [makeRunObj(planRes.planSha256)],
        jobsPages: [{ status: 200, body: { total_count: 1n, jobs: [makeJobObj()] } }],
        artifactsPages: pages,
        artifactZips: makeDefaultZips(),
        finalRun: makeRunObj(planRes.planSha256),
      });
      const res = await executeCiCollection({
        worktreeRoot: repo,
        target: TARGET,
        planDir: dir,
        approvedPlanSha256: planRes.planSha256,
        transport,
        clock,
      });
      if (variant === "projection") {
        const ep = join(dir, "evidence.json");
        const cp = join(dir, "complete.json");
        const before = readFileSync(ep, "utf8");
        const after = before.replace(/("projection_id"\s*:\s*")[^"]+"/, '$1missing-ref"');
        assert.notEqual(before, after);
        writeFileSync(ep, after);
        const manifest = JSON.parse(readFileSync(cp, "utf8"));
        const e = manifest.files.find((o) => o.path === "evidence.json");
        e.size = Buffer.byteLength(after);
        e.sha256 = sha256Hex(Buffer.from(after));
        writeFileSync(cp, JSON.stringify(manifest));
      }
      const cli = spawnSync(process.execPath, [CLI, "replay-ci", dir], { encoding: "utf8" });
      const rep = JSON.parse(cli.stdout);
      if (variant === "ok" || variant === "prev") {
        assert.equal(res.outcome, "consistent", variant);
        assert.equal(rep.result, "consistent", variant);
        assert.equal(cli.status, 0, variant);
      } else {
        assert.notEqual(rep.result, "consistent", variant);
        if (variant !== "projection") {
          assert.notEqual(res.outcome, "consistent", variant);
        }
      }
    });
  }
});
