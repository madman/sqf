import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  cpSync,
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
import { join, resolve } from "node:path";
import test from "node:test";
import { loadB13RawInput } from "../dist/verify-snapshot/load.js";
import { classifyB13Replay } from "../dist/verify-snapshot/replay.js";
import { verifyB13Snapshot } from "../dist/verify-snapshot/verify.js";

const REF_DIR = process.env.SQF_B13_REF_DIR ?? "";
const REG_DIR = process.env.SQF_B13_REG_DIR ?? "";
const REQUIRE_EXTERNAL = process.env.SQF_B13_REQUIRE_REF === "1";
const HAS_REF = REF_DIR.length > 0 && existsSync(resolve(REF_DIR, "index.json"));
const HAS_REG = REG_DIR.length > 0 && existsSync(resolve(REG_DIR, "cases"));

if (REQUIRE_EXTERNAL && (!HAS_REF || !HAS_REG)) {
  throw new Error(
    `SQF_B13_REQUIRE_REF=1 requires valid SQF_B13_REF_DIR (${REF_DIR}) and SQF_B13_REG_DIR (${REG_DIR})`,
  );
}

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function encJson(obj) {
  return new Uint8Array(Buffer.from(JSON.stringify(obj, null, 2) + "\n", "utf8"));
}

function buildSnapshotBytes(fileMap, overrides = {}) {
  const files = [...fileMap.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([path, bytes]) => ({
      path,
      sha256: sha256(bytes),
      size: bytes.byteLength,
    }));
  const snap = {
    version: "b13-snapshot/1",
    origin: "fixture",
    captured_at: "2026-12-26T10:07:00Z",
    stable: true,
    query: {
      repository_id: "101",
      start: "2026-12-26T10:00:00Z",
      end: "2026-12-26T10:05:00Z",
    },
    files,
    ...overrides,
  };
  return encJson(snap);
}

/**
 * Builds a minimal valid synthetic B13.2 fixture in memory (no external files required).
 */
function makeSyntheticBase() {
  const profileBytes = encJson({
    finished: ["build", "raw"],
    id: "goshort-redirect",
    method: "GET /{code}",
    percentile: 95,
    primary: ["goshort-redirect-p95"],
    producer: "fixture-worker",
    recipe: "mock-build-1",
    repeat: [],
    rounding: "ceil_ms",
    seconds: 30,
    slots: 300,
    startup_failed: ["build", "startup"],
    verification: "job+digest",
    version: "mock-1",
    warmup: 50,
  });
  const workflowBytes = new Uint8Array(Buffer.from("name: demo\non: workflow_dispatch\n", "utf8"));
  const planObj = {
    version: "b13-plan/1",
    origin: "fixture",
    provider: "github-actions-mock",
    request_id: "req-synth-1",
    workflow_id: "705",
    path: ".github/workflows/demo.yml",
    workflow_sha256: sha256(workflowBytes),
    actor_id: "19",
    ref: "refs/heads/main",
    event: "workflow_dispatch",
    mode: "reporting",
    attempt: "1",
    start: "2026-12-26T10:00:00Z",
    end: "2026-12-26T10:05:00Z",
    deadline: "2026-12-26T10:10:00Z",
    roles: {
      baseline: {
        format: "git-sha256",
        host: "example.invalid",
        name: "fixture/base",
        object_type: "commit",
        oid: "f".repeat(64),
        repository_id: "106",
      },
      control: {
        format: "git-sha256",
        host: "example.invalid",
        name: "fixture/control",
        object_type: "commit",
        oid: "d".repeat(64),
        repository_id: "104",
      },
      product: {
        format: "git-sha1",
        host: "example.invalid",
        name: "fixture/goshort",
        object_type: "commit",
        oid: "a".repeat(40),
        repository_id: "101",
      },
      sqf: {
        format: "git-sha256",
        host: "example.invalid",
        name: "fixture/sqf",
        object_type: "commit",
        oid: "b".repeat(64),
        repository_id: "102",
      },
      verifier: {
        format: "git-sha1",
        host: "example.invalid",
        name: "fixture/verifier",
        object_type: "commit",
        oid: "e".repeat(40),
        repository_id: "105",
      },
      workflow: {
        format: "git-sha1",
        host: "example.invalid",
        name: "fixture/goshort",
        object_type: "commit",
        oid: "c".repeat(40),
        repository_id: "101",
      },
    },
    profile_sha256: sha256(profileBytes),
    obligation: {
      id: "goshort-redirect-p95",
      limit_ms: 100,
      revision: "1",
      rps: 10,
      rule: "demo.p95",
      target: "GET /{code}",
    },
    allow_unverified: true,
  };
  const planBytes = encJson(planObj);
  const planSha = sha256(planBytes);
  const c0Obj = {
    version: "b13-c0/1",
    origin: "fixture",
    plan_sha256: planSha,
    operation: "assessment",
    trusted_clock: "mock-clock",
    policy: "reporting-only",
  };
  const c0Bytes = encJson(c0Obj);

  const zip801 = new Uint8Array(Buffer.from("FAKEZIP-BUILD", "utf8"));
  const zip802 = new Uint8Array(Buffer.from("FAKEZIP-RAW", "utf8"));
  const title = `${planObj.request_id}/${planObj.mode}/${planSha}`;
  const runItem = {
    id: "901",
    repository_id: "101",
    workflow_id: "705",
    path: ".github/workflows/demo.yml",
    event: "workflow_dispatch",
    head_branch: "main",
    head_sha: "c".repeat(40),
    actor_id: "19",
    created_at: "2026-12-26T10:00:01Z",
    run_attempt: "1",
    display_title: title,
  };
  const attemptObj = {
    ...runItem,
    run_started_at: "2026-12-26T10:00:02Z",
    status: "completed",
  };
  const dispatchObj = {
    request_id: planObj.request_id,
    plan_sha256: planSha,
    ref: "refs/heads/main",
    mode: "reporting",
    sent_at: "2026-12-26T10:00:00Z",
    response_id: "901",
  };
  const jobsObj = [
    {
      page: 1,
      next: null,
      total_count: 1,
      items: [
        {
          id: "701",
          run_id: "901",
          run_attempt: "1",
          started_at: "2026-12-26T10:00:03Z",
          completed_at: "2026-12-26T10:05:30Z",
          phase: "finished",
          uploads: [
            { artifact_id: "801", digest: `sha256:${sha256(zip801)}` },
            { artifact_id: "802", digest: `sha256:${sha256(zip802)}` },
          ],
        },
      ],
    },
  ];
  const artifactsObj = [
    {
      page: 1,
      next: null,
      total_count: 2,
      items: [
        {
          id: "801",
          name: "build",
          workflow_run_id: "901",
          expired: false,
          size_in_bytes: zip801.byteLength,
          digest: `sha256:${sha256(zip801)}`,
        },
        {
          id: "802",
          name: "raw",
          workflow_run_id: "901",
          expired: false,
          size_in_bytes: zip802.byteLength,
          digest: `sha256:${sha256(zip802)}`,
        },
      ],
    },
  ];

  const files = new Map([
    ["workflow.txt", workflowBytes],
    ["dispatch.json", encJson(dispatchObj)],
    ["roles.json", encJson(planObj.roles)],
    ["runs.json", encJson([{ page: 1, next: null, total_count: 1, items: [runItem] }])],
    ["attempt.json", encJson(attemptObj)],
    ["jobs.json", encJson(jobsObj)],
    ["artifacts.json", encJson(artifactsObj)],
    ["801.zip", zip801],
    ["802.zip", zip802],
  ]);

  return {
    c0Obj,
    planObj,
    profileBytes,
    c0Bytes,
    planBytes,
    dispatchObj,
    attemptObj,
    runItem,
    jobsObj,
    artifactsObj,
    zip801,
    zip802,
    workflowBytes,
    files,
    toInput(snapOverrides = {}) {
      return {
        trusted: { c0: this.c0Bytes, plan: this.planBytes, profile: this.profileBytes },
        untrusted: {
          snapshot: buildSnapshotBytes(this.files, snapOverrides),
          files: this.files,
        },
      };
    },
  };
}

function loadIsolatedCaseFromDir(caseDir, workRoot) {
  const trustedDir = mkdtempSync(join(workRoot, "trusted-"));
  const snapDir = mkdtempSync(join(workRoot, "snap-"));
  const entries = readdirSync(caseDir).sort();
  const indexedNames = [];
  for (const name of entries) {
    // Explicitly strip expected.json so selection logic never sees it.
    if (name === "expected.json") continue;
    if (name === "c0.json" || name === "plan.json" || name === "profile.json") {
      cpSync(resolve(caseDir, name), resolve(trustedDir, name));
    } else if (name === "snapshot.json") {
      cpSync(resolve(caseDir, name), resolve(snapDir, name));
    } else {
      cpSync(resolve(caseDir, name), resolve(snapDir, name));
      indexedNames.push(name);
    }
  }
  return loadB13RawInput({
    trustedDir,
    snapshotDir: snapDir,
    indexedFileNames: indexedNames,
  });
}

test("synthetic base fixture selects cleanly with expected C1", () => {
  const base = makeSyntheticBase();
  const res = verifyB13Snapshot(base.toInput());
  assert.equal(res.version, "b13-result/1");
  assert.equal(res.status, "selected");
  assert.equal(res.reason, "ok");
  assert.equal(res.time_binding, "unverified");
  assert.equal(res.decision, null);
  assert.deepEqual(res.executed_actions, []);
  assert.equal(res.scope, "listed_obligations_only");
  assert.equal(res.product_completeness, "not_established");
  assert.equal(res.delivery, null);
  assert.ok(res.c1 !== null);
  assert.deepEqual(res.c1.artifact_ids, ["801", "802"]);
  assert.deepEqual(res.c1.key, ["github-actions-mock", "101", "901", "1"]);
});

test("negative: duplicate JSON key is rejected as invalid_input", () => {
  const base = makeSyntheticBase();
  const dup = new Uint8Array(
    Buffer.from(
      '{"version":"b13-c0/1","version":"b13-c0/1","origin":"fixture","plan_sha256":"' +
        "0".repeat(64) +
        '","operation":"assessment","trusted_clock":"mock-clock","policy":"reporting-only"}',
      "utf8",
    ),
  );
  const inp = base.toInput();
  const res = verifyB13Snapshot({
    trusted: { ...inp.trusted, c0: dup },
    untrusted: inp.untrusted,
  });
  assert.equal(res.status, "rejected");
  assert.equal(res.reason, "invalid_input");
  assert.equal(res.c1, null);
});

test("negative: UTF-8 BOM is rejected as invalid_input", () => {
  const base = makeSyntheticBase();
  const bom = Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(base.c0Bytes)]);
  const inp = base.toInput();
  const res = verifyB13Snapshot({
    trusted: { ...inp.trusted, c0: new Uint8Array(bom) },
    untrusted: inp.untrusted,
  });
  assert.equal(res.status, "rejected");
  assert.equal(res.reason, "invalid_input");
});

test("negative: unsafe path and symlink rejected", () => {
  const base = makeSyntheticBase();
  const filesWithTraversal = new Map(base.files);
  filesWithTraversal.set("../evil.json", new Uint8Array(Buffer.from("{}", "utf8")));
  const res = verifyB13Snapshot({
    trusted: { c0: base.c0Bytes, plan: base.planBytes, profile: base.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(base.files), files: filesWithTraversal },
  });
  assert.equal(res.status, "rejected");
  assert.equal(res.reason, "invalid_input");

  const tmp = mkdtempSync(join(tmpdir(), "sqf-b13-sym-"));
  try {
    const trustedDir = join(tmp, "trusted");
    const snapDir = join(tmp, "snap");
    mkdirSync(trustedDir);
    mkdirSync(snapDir);
    writeFileSync(join(trustedDir, "c0.json"), base.c0Bytes);
    writeFileSync(join(trustedDir, "plan.json"), base.planBytes);
    writeFileSync(join(trustedDir, "profile.json"), base.profileBytes);
    writeFileSync(join(snapDir, "snapshot.json"), buildSnapshotBytes(base.files));
    writeFileSync(join(tmp, "outside.txt"), "secret");
    symlinkSync(join(tmp, "outside.txt"), join(snapDir, "workflow.txt"));
    assert.throws(() =>
      loadB13RawInput({ trustedDir, snapshotDir: snapDir, indexedFileNames: ["workflow.txt"] }),
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("negative: duplicate file entry in snapshot.files or loader is rejected", () => {
  const base = makeSyntheticBase();
  const snapObj = JSON.parse(Buffer.from(buildSnapshotBytes(base.files)).toString("utf8"));
  snapObj.files.push(snapObj.files[0]);
  const res = verifyB13Snapshot({
    trusted: { c0: base.c0Bytes, plan: base.planBytes, profile: base.profileBytes },
    untrusted: { snapshot: encJson(snapObj), files: base.files },
  });
  assert.equal(res.status, "rejected");
  assert.equal(res.reason, "invalid_input");

  const resDupFlag = verifyB13Snapshot({
    trusted: { c0: base.c0Bytes, plan: base.planBytes, profile: base.profileBytes },
    untrusted: {
      snapshot: buildSnapshotBytes(base.files),
      files: base.files,
      duplicateFilePaths: ["workflow.txt"],
    },
  });
  assert.equal(resDupFlag.status, "rejected");
  assert.equal(resDupFlag.reason, "invalid_input");
});

test("negative: missing primary record (roles/dispatch/attempt) returns selection_unverified", () => {
  for (const drop of ["roles.json", "dispatch.json", "attempt.json"]) {
    const base = makeSyntheticBase();
    base.files.delete(drop);
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected", `drop ${drop}`);
    assert.equal(res.reason, "selection_unverified", `drop ${drop}`);
    assert.equal(res.c1, null);
  }
});

test("negative: mismatched repository ID is rejected", () => {
  const base = makeSyntheticBase();
  const res = verifyB13Snapshot(
    base.toInput({
      query: {
        repository_id: "999",
        start: "2026-12-26T10:00:00Z",
        end: "2026-12-26T10:05:00Z",
      },
    }),
  );
  assert.equal(res.status, "rejected");
  assert.equal(res.reason, "selection_unverified");
});

test("negative: spoofed origin=native and provider=github-actions-native rejected", () => {
  const base = makeSyntheticBase();
  const nativeC0 = encJson({ ...base.c0Obj, origin: "native" });
  const r1 = verifyB13Snapshot({
    trusted: { c0: nativeC0, plan: base.planBytes, profile: base.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(base.files), files: base.files },
  });
  assert.equal(r1.status, "rejected");
  assert.equal(r1.reason, "invalid_input");

  const nativePlan = encJson({ ...base.planObj, provider: "github-actions-native" });
  const r2 = verifyB13Snapshot({
    trusted: { c0: base.c0Bytes, plan: nativePlan, profile: base.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(base.files), files: base.files },
  });
  assert.equal(r2.status, "rejected");
  assert.equal(r2.reason, "invalid_input");

  const r3 = verifyB13Snapshot(base.toInput({ origin: "native" }));
  assert.equal(r3.status, "rejected");
  assert.equal(r3.reason, "invalid_input");
});

test("negative: fake verified flag in c0 or receipt rejected", () => {
  const base = makeSyntheticBase();
  const fakeC0 = encJson({ ...base.c0Obj, verified: true });
  const r1 = verifyB13Snapshot({
    trusted: { c0: fakeC0, plan: base.planBytes, profile: base.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(base.files), files: base.files },
  });
  assert.equal(r1.status, "rejected");
  assert.equal(r1.reason, "invalid_input");

  const fakeReceipt = encJson({
    clock: "mock-clock",
    digest: sha256(base.planBytes),
    registered: "2026-12-26T09:59:59Z",
    mock: false,
  });
  base.files.set("receipt.json", fakeReceipt);
  const r2 = verifyB13Snapshot(base.toInput());
  assert.equal(r2.status, "rejected");
  assert.equal(r2.reason, "invalid_input");
});

test("positive: IDs outside Number.MAX_SAFE_INTEGER are preserved exactly", () => {
  const bigRepo = "900719925474099312345";
  const bigRun = "900719925474099354321";
  const bigJob = "900719925474099377777";
  const bigArt1 = "900719925474099388881";
  const bigArt2 = "900719925474099388882";

  const base = makeSyntheticBase();
  base.planObj.roles.product.repository_id = bigRepo;
  base.planObj.roles.workflow.repository_id = bigRepo;
  const planBytes = encJson(base.planObj);
  const planSha = sha256(planBytes);
  const c0Bytes = encJson({ ...base.c0Obj, plan_sha256: planSha });
  const title = `${base.planObj.request_id}/${base.planObj.mode}/${planSha}`;

  const runItem = { ...base.runItem, id: bigRun, repository_id: bigRepo, display_title: title };
  const attemptObj = { ...base.attemptObj, id: bigRun, repository_id: bigRepo, display_title: title };
  const dispatchObj = { ...base.dispatchObj, plan_sha256: planSha, response_id: bigRun };
  const jobsObj = [
    {
      page: 1,
      next: null,
      total_count: 1,
      items: [
        {
          id: bigJob,
          run_id: bigRun,
          run_attempt: "1",
          started_at: "2026-12-26T10:00:03Z",
          completed_at: "2026-12-26T10:05:30Z",
          phase: "finished",
          uploads: [
            { artifact_id: bigArt1, digest: `sha256:${sha256(base.zip801)}` },
            { artifact_id: bigArt2, digest: `sha256:${sha256(base.zip802)}` },
          ],
        },
      ],
    },
  ];
  const artifactsObj = [
    {
      page: 1,
      next: null,
      total_count: 2,
      items: [
        {
          id: bigArt1,
          name: "build",
          workflow_run_id: bigRun,
          expired: false,
          size_in_bytes: base.zip801.byteLength,
          digest: `sha256:${sha256(base.zip801)}`,
        },
        {
          id: bigArt2,
          name: "raw",
          workflow_run_id: bigRun,
          expired: false,
          size_in_bytes: base.zip802.byteLength,
          digest: `sha256:${sha256(base.zip802)}`,
        },
      ],
    },
  ];
  const files = new Map([
    ["workflow.txt", base.workflowBytes],
    ["dispatch.json", encJson(dispatchObj)],
    ["roles.json", encJson(base.planObj.roles)],
    ["runs.json", encJson([{ page: 1, next: null, total_count: 1, items: [runItem] }])],
    ["attempt.json", encJson(attemptObj)],
    ["jobs.json", encJson(jobsObj)],
    ["artifacts.json", encJson(artifactsObj)],
    [`${bigArt1}.zip`, base.zip801],
    [`${bigArt2}.zip`, base.zip802],
  ]);
  const res = verifyB13Snapshot({
    trusted: { c0: c0Bytes, plan: planBytes, profile: base.profileBytes },
    untrusted: {
      snapshot: buildSnapshotBytes(files, {
        query: {
          repository_id: bigRepo,
          start: "2026-12-26T10:00:00Z",
          end: "2026-12-26T10:05:00Z",
        },
      }),
      files,
    },
  });
  assert.equal(res.status, "selected");
  assert.equal(res.reason, "ok");
  assert.deepEqual(res.c1.key, ["github-actions-mock", bigRepo, bigRun, "1"]);
  assert.equal(res.c1.job_id, bigJob);
  assert.deepEqual(res.c1.artifact_ids, [bigArt1, bigArt2]);
});

test("priority §4: combined violations report the earliest violated step", () => {
  // 1) invalid_input beats digest_mismatch
  const b1 = makeSyntheticBase();
  const r1 = verifyB13Snapshot({
    trusted: {
      c0: encJson({ ...b1.c0Obj, plan_sha256: "0".repeat(64), extra: 1 }),
      plan: b1.planBytes,
      profile: b1.profileBytes,
    },
    untrusted: { snapshot: buildSnapshotBytes(b1.files), files: b1.files },
  });
  assert.equal(r1.reason, "invalid_input");

  // 2) digest_mismatch beats invalid_time (plan start >= end)
  const b2 = makeSyntheticBase();
  const badPlan = encJson({ ...b2.planObj, start: "2026-12-26T10:06:00Z" });
  const r2 = verifyB13Snapshot({
    trusted: { c0: b2.c0Bytes, plan: badPlan, profile: b2.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(b2.files), files: b2.files },
  });
  assert.equal(r2.reason, "digest_mismatch");

  // 3) invalid_time beats binding_conflict
  const b3 = makeSyntheticBase();
  const invPlan = encJson({ ...b3.planObj, start: "2026-12-26T10:06:00Z" });
  const invC0 = encJson({ ...b3.c0Obj, plan_sha256: sha256(invPlan) });
  b3.files.set(
    "receipt.json",
    encJson({
      clock: "wrong-clock",
      digest: "0".repeat(64),
      registered: "2026-12-26T10:05:00Z",
      mock: true,
    }),
  );
  const r3 = verifyB13Snapshot({
    trusted: { c0: invC0, plan: invPlan, profile: b3.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(b3.files), files: b3.files },
  });
  assert.equal(r3.reason, "invalid_time");

  // 4) binding_conflict beats deadline_exceeded
  const b4 = makeSyntheticBase();
  b4.files.set(
    "receipt.json",
    encJson({
      clock: "wrong-clock",
      digest: sha256(b4.planBytes),
      registered: "2026-12-26T09:59:59Z",
      mock: true,
    }),
  );
  const r4 = verifyB13Snapshot(b4.toInput({ captured_at: "2026-12-26T10:59:00Z" }));
  assert.equal(r4.reason, "binding_conflict");

  // 5) deadline_exceeded beats selection_unverified (stable: false)
  const b5 = makeSyntheticBase();
  const r5 = verifyB13Snapshot(
    b5.toInput({ captured_at: "2026-12-26T10:59:00Z", stable: false }),
  );
  assert.equal(r5.reason, "deadline_exceeded");

  // 6) artifact_digest beats artifact_bytes when upload.digest !== artifact.digest
  const b6 = makeSyntheticBase();
  b6.artifactsObj[0].items[1].digest = `sha256:${"0".repeat(64)}`;
  b6.files.set("artifacts.json", encJson(b6.artifactsObj));
  const r6 = verifyB13Snapshot(b6.toInput());
  assert.equal(r6.reason, "artifact_digest");

  // 7) artifact_absent beats artifact_extra
  const b7 = makeSyntheticBase();
  b7.artifactsObj[0].items = [
    b7.artifactsObj[0].items[0],
    { ...b7.artifactsObj[0].items[1], name: "unexpected" },
  ];
  b7.files.set("artifacts.json", encJson(b7.artifactsObj));
  const r7 = verifyB13Snapshot(b7.toInput());
  assert.equal(r7.reason, "artifact_absent");
});

test("artifact permutation updates snapshot_sha256 while preserving C1 role order", () => {
  const base = makeSyntheticBase();
  const r1 = verifyB13Snapshot(base.toInput());
  assert.equal(r1.status, "selected");
  assert.deepEqual(r1.c1.artifact_ids, ["801", "802"]);

  // Reverse artifacts items order in artifacts.json and rebuild snapshot index
  const permutedArtifacts = structuredClone(base.artifactsObj);
  permutedArtifacts[0].items.reverse();
  base.files.set("artifacts.json", encJson(permutedArtifacts));
  const r2 = verifyB13Snapshot(base.toInput());
  assert.equal(r2.status, "selected");
  assert.notEqual(r2.c1.snapshot_sha256, r1.c1.snapshot_sha256);
  assert.deepEqual(r2.c1.artifact_ids, ["801", "802"]);
});

test("B13.4-01 & M4: run correlation ambiguity, selector filtering, and response_id conflict", () => {
  // M1/M2: unknown display_title candidate with matching selector blocks C1 in both orders
  for (const unknownFirst of [false, true]) {
    const base = makeSyntheticBase();
    const dispatchNoId = { ...base.dispatchObj, response_id: null };
    const unknownRun = { ...base.runItem, id: "902", display_title: null };
    const items = unknownFirst ? [unknownRun, base.runItem] : [base.runItem, unknownRun];
    base.files.set("dispatch.json", encJson(dispatchNoId));
    base.files.set("runs.json", encJson([{ page: 1, next: null, total_count: 2, items }]));
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected", `unknownFirst=${unknownFirst}`);
    assert.equal(res.reason, "selection_unverified", `unknownFirst=${unknownFirst}`);
    assert.equal(res.c1, null);
  }

  // M3: unrelated actor with display_title=null does not block selection
  {
    const base = makeSyntheticBase();
    const dispatchNoId = { ...base.dispatchObj, response_id: null };
    const otherActor = { ...base.runItem, id: "902", actor_id: "99", display_title: null };
    base.files.set("dispatch.json", encJson(dispatchNoId));
    base.files.set(
      "runs.json",
      encJson([{ page: 1, next: null, total_count: 2, items: [base.runItem, otherActor] }]),
    );
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "selected");
    assert.equal(res.reason, "ok");
  }

  // M5: same display_title with different actor is excluded by selector before counting
  {
    const base = makeSyntheticBase();
    const dispatchNoId = { ...base.dispatchObj, response_id: null };
    const otherActorSameTitle = { ...base.runItem, id: "902", actor_id: "99" };
    base.files.set("dispatch.json", encJson(dispatchNoId));
    base.files.set(
      "runs.json",
      encJson([
        { page: 1, next: null, total_count: 2, items: [base.runItem, otherActorSameTitle] },
      ]),
    );
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "selected");
    assert.equal(res.reason, "ok");
  }

  // M4: response_id points to one of two exact matching runs -> ambiguous_run
  {
    const base = makeSyntheticBase();
    const dupRun = { ...base.runItem, id: "902" };
    base.files.set(
      "runs.json",
      encJson([{ page: 1, next: null, total_count: 2, items: [base.runItem, dupRun] }]),
    );
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected");
    assert.equal(res.reason, "ambiguous_run");
    assert.equal(res.c1, null);
  }
});

test("B13.4-02: mixed git-sha1/git-sha256 for same host+repository_id returns revision_mismatch", () => {
  const base = makeSyntheticBase();
  base.planObj.roles.product = {
    ...base.planObj.roles.product,
    format: "git-sha256",
    oid: "a".repeat(64),
  };
  const planBytes = encJson(base.planObj);
  const planSha = sha256(planBytes);
  const c0Bytes = encJson({ ...base.c0Obj, plan_sha256: planSha });
  const title = `${base.planObj.request_id}/${base.planObj.mode}/${planSha}`;
  base.files.set("dispatch.json", encJson({ ...base.dispatchObj, plan_sha256: planSha }));
  base.files.set("roles.json", encJson(base.planObj.roles));
  base.files.set(
    "runs.json",
    encJson([{ page: 1, next: null, total_count: 1, items: [{ ...base.runItem, display_title: title }] }]),
  );
  base.files.set("attempt.json", encJson({ ...base.attemptObj, display_title: title }));
  const res = verifyB13Snapshot({
    trusted: { c0: c0Bytes, plan: planBytes, profile: base.profileBytes },
    untrusted: { snapshot: buildSnapshotBytes(base.files), files: base.files },
  });
  assert.equal(res.status, "rejected");
  assert.equal(res.reason, "revision_mismatch");
  assert.equal(res.c1, null);
});

test("B13.4-03 & U1: job time beats roles, artifact priority across full set, reverse upload check", () => {
  // P1: job chronology violation beats role mismatch
  {
    const base = makeSyntheticBase();
    const badJobs = structuredClone(base.jobsObj);
    badJobs[0].items[0].completed_at = "2026-12-26T10:00:01Z";
    const badRoles = structuredClone(base.planObj.roles);
    badRoles.product.oid = "9".repeat(40);
    base.files.set("jobs.json", encJson(badJobs));
    base.files.set("roles.json", encJson(badRoles));
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected");
    assert.equal(res.reason, "invalid_time");
  }

  // P2: two build + zero raw -> artifact_absent beats artifact_two
  {
    const base = makeSyntheticBase();
    const arts = structuredClone(base.artifactsObj);
    arts[0].items[1].name = "build";
    base.files.set("artifacts.json", encJson(arts));
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected");
    assert.equal(res.reason, "artifact_absent");
  }

  // P3: corrupted build ZIP bytes + raw upload digest mismatch -> artifact_digest beats artifact_bytes
  {
    const base = makeSyntheticBase();
    base.files.set("801.zip", new Uint8Array(Buffer.from("CORRUPTED-BUI", "utf8")));
    const arts = structuredClone(base.artifactsObj);
    arts[0].items[1].digest = `sha256:${"0".repeat(64)}`;
    base.files.set("artifacts.json", encJson(arts));
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected");
    assert.equal(res.reason, "artifact_digest");
  }

  // U1: extra upload in job.uploads missing from complete artifacts.json -> selection_unverified
  {
    const base = makeSyntheticBase();
    const jobs = structuredClone(base.jobsObj);
    jobs[0].items[0].uploads.push({
      artifact_id: "899",
      digest: `sha256:${"1".repeat(64)}`,
    });
    base.files.set("jobs.json", encJson(jobs));
    const res = verifyB13Snapshot(base.toInput());
    assert.equal(res.status, "rejected");
    assert.equal(res.reason, "selection_unverified");
  }
});

test(
  "B13.2 reference package rc.2: 87 cases (pass 1 + pass 2 renamed/reordered), history, and replay",
  { skip: !HAS_REF },
  () => {
    const index = JSON.parse(readFileSync(resolve(REF_DIR, "index.json"), "utf8"));
    assert.equal(index.length, 87);

    const workRoot = mkdtempSync(join(tmpdir(), "sqf-b13-cases-"));
    try {
      const counts = { selected: 0, stopped: 0, rejected: 0 };
      const invalidInputs = [];
      const pass1 = new Map();

      // Pass 1: original order, isolated dirs without expected.json
      for (const entry of index) {
        const caseDir = resolve(REF_DIR, "cases", entry.case);
        const expected = JSON.parse(readFileSync(resolve(caseDir, "expected.json"), "utf8"));
        const input = loadIsolatedCaseFromDir(caseDir, workRoot);
        const actual = verifyB13Snapshot(input);
        pass1.set(entry.case, actual);
        counts[actual.status] += 1;
        if (actual.reason === "invalid_input") {
          invalidInputs.push(entry.case);
        }
        assert.deepStrictEqual(actual, expected, `Pass 1 mismatch on ${entry.case}`);
      }

      assert.equal(counts.selected, 19);
      assert.equal(counts.stopped, 1);
      assert.equal(counts.rejected, 67);
      assert.equal(invalidInputs.length, 7);

      // Pass 2: reversed order, renamed temp directories, no expected.json
      for (const entry of [...index].reverse()) {
        const caseDir = resolve(REF_DIR, "cases", entry.case);
        const renamedDir = mkdtempSync(join(workRoot, "renamed-case-"));
        cpSync(caseDir, renamedDir, { recursive: true });
        rmSync(resolve(renamedDir, "expected.json"));
        const input = loadIsolatedCaseFromDir(renamedDir, workRoot);
        const actual = verifyB13Snapshot(input);
        assert.deepStrictEqual(
          actual,
          pass1.get(entry.case),
          `Pass 2 mismatch on ${entry.case}`,
        );
      }

      // History B10.7: 5 originals cannot yield fixture C1 without C0
      const histDir = resolve(REF_DIR, "history", "B10.7");
      const histExpected = JSON.parse(readFileSync(resolve(histDir, "expected.json"), "utf8"));
      assert.equal(histExpected.version, "b13-history/1");
      assert.equal(histExpected.c1, null);
      assert.ok(histExpected.gaps.includes("no_c0"));
      const histFiles = [
        "runs_window_pages.json",
        "run_attempt_1.json",
        "dispatch_request.json",
        "artifacts_metadata_sanitized.json",
        "field_provenance.json",
      ];
      for (const f of histFiles) {
        assert.ok(existsSync(resolve(histDir, f)), `missing historical file ${f}`);
      }
      const histAttempt = verifyB13Snapshot({
        trusted: {
          c0: new Uint8Array(),
          plan: new Uint8Array(),
          profile: new Uint8Array(),
        },
        untrusted: {
          snapshot: new Uint8Array(),
          files: new Map(),
        },
      });
      assert.equal(histAttempt.status, "rejected");
      assert.equal(histAttempt.reason, "invalid_input");
      assert.equal(histAttempt.c1, null);

      // Replay: 3 byte-level comparisons from replay/cases.json
      const replayDir = resolve(REF_DIR, "replay");
      const replaySpec = JSON.parse(readFileSync(resolve(replayDir, "cases.json"), "utf8"));
      assert.equal(replaySpec.cases.length, 3);
      for (const rc of replaySpec.cases) {
        const bytes = new Uint8Array(readFileSync(resolve(replayDir, rc.file)));
        assert.equal(sha256(bytes), rc.sha256);
        const out = classifyB13Replay(replaySpec.prior, {
          key: replaySpec.prior.key,
          processing_id: rc.processing_id,
          bytes,
        });
        assert.equal(out.outcome, rc.expected);
        assert.equal(out.new_measurements, 0);
      }
    } finally {
      rmSync(workRoot, { recursive: true, force: true });
    }
  },
);

test(
  "B13.4 regression package: all 10 cases match expected full objects in both orders",
  { skip: !HAS_REG },
  () => {
    const casesDir = resolve(REG_DIR, "cases");
    const expectedDir = resolve(REG_DIR, "expected");
    const names = readdirSync(casesDir).sort();
    assert.equal(names.length, 10);

    const workRoot = mkdtempSync(join(tmpdir(), "sqf-b13-reg-"));
    try {
      const pass1 = new Map();
      for (const name of names) {
        const expected = JSON.parse(readFileSync(resolve(expectedDir, `${name}.json`), "utf8"));
        const input = loadIsolatedCaseFromDir(resolve(casesDir, name), workRoot);
        const actual = verifyB13Snapshot(input);
        pass1.set(name, actual);
        assert.deepStrictEqual(actual, expected, `B13.4 pass 1 mismatch on ${name}`);
      }
      for (const name of [...names].reverse()) {
        const renamed = mkdtempSync(join(workRoot, "reg-renamed-"));
        cpSync(resolve(casesDir, name), renamed, { recursive: true });
        const input = loadIsolatedCaseFromDir(renamed, workRoot);
        const actual2 = verifyB13Snapshot(input);
        assert.deepStrictEqual(actual2, pass1.get(name), `B13.4 pass 2 mismatch on ${name}`);
      }
    } finally {
      rmSync(workRoot, { recursive: true, force: true });
    }
  },
);
