import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { crc32, deflateRawSync } from "node:zlib";

const CLI = resolve(process.cwd(), "dist/cli.js");

const RUN_ID_STR = "9007199254740993";
const ADJACENT_RUN_ID_STR = "9007199254740992";
const REQUEST_ID = "12345678-1234-4234-8234-123456789abc";
const HEAD_SHA = "a".repeat(64);
const OTHER_SHA = "b".repeat(64);

const BUILD_BYTES = Buffer.from(
  '{\n  "schema": "sqf-probe-build/1",\n  "head": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"\n}\n',
  "utf8",
);
const RAW_BYTES = Buffer.from("row-1,10\nrow-2,20\n", "utf8");

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function runReplayCi(args) {
  return spawnSync(process.execPath, [CLI, "replay-ci", ...args], {
    encoding: "utf8",
  });
}

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-replay-ci-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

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
    const unixMode = entry.unixMode ?? (entry.name.endsWith("/") ? 0o040755 : 0o100644);
    const extAttrs = (unixMode << 16) >>> 0;
    const hostOs = entry.hostOs ?? 3;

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
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((hostOs << 8) | 20, 4);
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

function writeRaw(dir, rel, content) {
  const full = join(dir, rel);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, content);
}

/**
 * Serializes a fixture object while allowing exact unquoted int64 tokens via placeholder strings.
 */
function rawJson(obj) {
  return `${JSON.stringify(obj, null, 2)}\n`
    .replaceAll(`"__INT64_${RUN_ID_STR}__"`, RUN_ID_STR)
    .replaceAll(`"__INT64_${ADJACENT_RUN_ID_STR}__"`, ADJACENT_RUN_ID_STR);
}

function int64Tok(str) {
  return `__INT64_${str}__`;
}

function createSamplePackage(dir, opts = {}) {
  const zip101 = opts.zip101 ?? buildZip([{ name: "build.json", data: BUILD_BYTES }]);
  const zip102 = opts.zip102 ?? buildZip([{ name: "rows.txt", data: RAW_BYTES }]);

  const plan = {
    schema: "sqf-ci-plan/1",
    profile: "ci-synthetic",
    repository: "example/offline",
    repository_id: 123,
    workflow_id: 456,
    path: ".github/workflows/ci-probe.yml",
    ref: "main",
    head_sha: HEAD_SHA,
    actor_id: 789,
    request_id: REQUEST_ID,
    expected: [
      { role: "build", path: "build.json", size: BUILD_BYTES.length, sha256: sha256(BUILD_BYTES) },
      { role: "raw", path: "rows.txt", size: RAW_BYTES.length, sha256: sha256(RAW_BYTES) },
    ],
  };
  if (opts.mutatePlan) opts.mutatePlan(plan);
  const planText = opts.planText ?? rawJson(plan);
  const planSha = sha256(Buffer.from(planText, "utf8"));

  const dispatch = {
    status: 200,
    workflow_run_id: int64Tok(RUN_ID_STR),
    request_id: REQUEST_ID,
    plan_sha256: opts.dispatchPlanSha ?? planSha,
  };
  if (opts.mutateDispatch) opts.mutateDispatch(dispatch, planSha);

  const run = {
    repository: "example/offline",
    repository_id: 123,
    workflow_id: 456,
    path: ".github/workflows/ci-probe.yml",
    head_sha: HEAD_SHA,
    actor_id: 789,
    id: int64Tok(RUN_ID_STR),
    head_branch: "main",
    event: "workflow_dispatch",
    display_title: `sqf-probe ${REQUEST_ID} ${planSha}`,
    run_attempt: 1,
    status: "completed",
    conclusion: "success",
  };
  const finalRun = { ...run };

  const capture = {
    schema: "sqf-ci-capture/1",
    origin: "fixture",
    run,
    jobs: [
      {
        id: 201,
        run_id: int64Tok(RUN_ID_STR),
        run_attempt: 1,
        name: "measure",
        status: "completed",
        conclusion: "success",
      },
    ],
    artifacts: [
      {
        id: 101,
        run_id: int64Tok(RUN_ID_STR),
        name: `sqf-build-${RUN_ID_STR}-1`,
        expired: false,
        digest: `sha256:${sha256(zip101)}`,
      },
      {
        id: 102,
        run_id: int64Tok(RUN_ID_STR),
        name: `sqf-raw-${RUN_ID_STR}-1`,
        expired: false,
        digest: `sha256:${sha256(zip102)}`,
      },
    ],
    jobs_total: 1,
    artifacts_total: 2,
    complete: true,
  };
  if (opts.mutateCapture) opts.mutateCapture(capture, { zip101, zip102, planSha });
  if (opts.mutateFinalRun) opts.mutateFinalRun(finalRun, { run, planSha });

  writeRaw(dir, "plan.json", planText);
  writeRaw(dir, "dispatch.json", opts.dispatchText ?? rawJson(dispatch));
  writeRaw(dir, "capture.json", opts.captureText ?? rawJson(capture));
  if (!opts.omitFinalRun) {
    writeRaw(dir, "final-run.json", opts.finalRunText ?? rawJson(finalRun));
  }
  if (!opts.omitZip101) writeRaw(dir, "archives/101.zip", zip101);
  if (!opts.omitZip102) writeRaw(dir, "archives/102.zip", zip102);

  return { plan, dispatch, capture, finalRun, planSha, zip101, zip102 };
}

function assertReportShape(res, expectedStatus, expectedCode, expectedDir) {
  assert.equal(res.status, expectedCode, `expected exit ${expectedCode}, got ${res.status}; stderr=${res.stderr}; stdout=${res.stdout}`);
  assert.equal(res.stderr, "");
  assert.ok(res.stdout.endsWith("\n"));
  assert.equal(res.stdout.trimEnd().includes("\n"), false);
  assert.equal(res.stdout.includes(expectedDir), false, "report must not leak absolute package path");
  const report = JSON.parse(res.stdout);
  assert.equal(report.schema, "sqf-ci-replay/1");
  assert.equal(report.result, expectedStatus);
  assert.equal(report.scope, "fixture");
  assert.equal(report.origin, "fixture");
  assert.equal(report.method, "offline_replay");
  assert.equal(report.purpose, "synthetic_ci_consistency");
  assert.equal(report.history, "visible_only");
  assert.equal(report.independent_witness, false);
  assert.equal(report.trusted_time, false);
  assert.equal(report.job_upload_binding, "unverified");
  assert.equal(report.native_c1, null);
  assert.equal(report.delivery, null);
  assert.equal(report.decision, null);
  assert.deepEqual(report.executed_actions, []);
  assert.ok(Array.isArray(report.checks));
  return report;
}

function findCheck(report, id) {
  const c = report.checks.find((x) => x.id === id);
  assert.ok(c, `missing check ${id}`);
  return c;
}

test("replay-ci CLI usage errors return stderr usage and exit 3", () => {
  for (const badArgs of [[], [""], ["a", "b"]]) {
    const res = runReplayCi(badArgs);
    assert.equal(res.status, 3);
    assert.equal(res.stdout, "");
    assert.ok(res.stderr.includes("usage: sqf replay-ci DIR"));
  }
});

test("case 01: unchanged sample is consistent and byte-deterministic with no input writes", () => {
  withTempDir((dir) => {
    createSamplePackage(dir);
    const beforeFiles = readdirSync(dir).sort();
    const r1 = runReplayCi([dir]);
    const r2 = runReplayCi([dir]);
    const report = assertReportShape(r1, "consistent", 0, dir);
    assert.equal(r1.stdout, r2.stdout);
    assert.equal(report.run_id, RUN_ID_STR);
    assert.deepEqual(readdirSync(dir).sort(), beforeFiles);
    for (const c of report.checks) {
      assert.equal(c.status, "consistent");
    }
  });
});

test("case 02: reversed artifacts and shuffled final-run keys remain consistent", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(capture) {
        capture.artifacts.reverse();
      },
      mutateFinalRun(finalRun, { run }) {
        for (const k of Object.keys(finalRun)) delete finalRun[k];
        for (const k of Object.keys(run).reverse()) finalRun[k] = run[k];
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "consistent", 0, dir);
    assert.equal(findCheck(report, "capture_artifacts").status, "consistent");
    assert.equal(findCheck(report, "final_run").status, "consistent");
  });
});

test("case 03: changed plan bytes without updating dispatch digest -> mismatch", () => {
  withTempDir((dir) => {
    const sample = createSamplePackage(dir);
    const modifiedPlan = readFileSync(join(dir, "plan.json"), "utf8") + "\n";
    writeRaw(dir, "plan.json", modifiedPlan);
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "dispatch_binding").status, "mismatch");
    assert.equal(findCheck(report, "dispatch_binding").reason, "dispatch_plan_sha256_mismatch");
    assert.ok(sample.planSha.length === 64);
  });
});

test("case 04: dispatch status 204 and null run ID -> incomplete", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateDispatch(d) {
        d.status = 204;
        d.workflow_run_id = null;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(report.run_id, null);
    assert.equal(findCheck(report, "dispatch_binding").status, "incomplete");
    assert.equal(findCheck(report, "capture_run").status, "skipped");
  });
});

test("case 05: dispatch status null and null run ID -> incomplete", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateDispatch(d) {
        d.status = null;
        d.workflow_run_id = null;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(report.run_id, null);
    assert.equal(findCheck(report, "dispatch_binding").status, "incomplete");
  });
});

test("case 06: adjacent run ID above JS precision boundary -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.run.id = int64Tok(ADJACENT_RUN_ID_STR);
      },
      mutateFinalRun(fr) {
        fr.id = int64Tok(ADJACENT_RUN_ID_STR);
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(report.run_id, RUN_ID_STR);
    assert.equal(findCheck(report, "capture_run").status, "mismatch");
    assert.equal(findCheck(report, "capture_run").reason, "run_id_mismatch");
  });
});

test("case 07: wrong repository_id, workflow_id, actor_id, head_sha, or path separately -> mismatch", () => {
  const mutations = [
    ["repository_id", 999, "repository_id_mismatch"],
    ["workflow_id", 999, "workflow_id_mismatch"],
    ["actor_id", 999, "actor_id_mismatch"],
    ["head_sha", OTHER_SHA, "head_sha_mismatch"],
    ["path", ".github/workflows/other.yml", "workflow_path_mismatch"],
  ];
  for (const [field, value, reason] of mutations) {
    withTempDir((dir) => {
      createSamplePackage(dir, {
        mutateCapture(c) {
          c.run[field] = value;
        },
        mutateFinalRun(fr) {
          fr[field] = value;
        },
      });
      const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
      assert.equal(findCheck(report, "capture_run").status, "mismatch", field);
      assert.equal(findCheck(report, "capture_run").reason, reason, field);
    });
  }
});

test("case 08: changed display_title or event -> mismatch", () => {
  for (const [field, value, reason] of [
    ["display_title", "wrong-title", "display_title_mismatch"],
    ["event", "push", "event_mismatch"],
  ]) {
    withTempDir((dir) => {
      createSamplePackage(dir, {
        mutateCapture(c) {
          c.run[field] = value;
        },
        mutateFinalRun(fr) {
          fr[field] = value;
        },
      });
      const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
      assert.equal(findCheck(report, "capture_run").reason, reason);
    });
  }
});

test("case 09: attempt 2 or changed final-run -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.run.run_attempt = 2;
      },
      mutateFinalRun(fr) {
        fr.run_attempt = 2;
      },
    });
    const r1 = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(r1, "capture_run").reason, "run_attempt_mismatch");
  });

  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateFinalRun(fr) {
        fr.conclusion = "failure";
      },
    });
    const r2 = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(r2, "final_run").reason, "final_run_changed");
  });
});

test("case 10: second job with jobs_total=2 -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.jobs.push({
          id: 202,
          run_id: int64Tok(RUN_ID_STR),
          run_attempt: 1,
          name: "extra",
          status: "completed",
          conclusion: "success",
        });
        c.jobs_total = 2;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_jobs").reason, "unexpected_job_count");
  });
});

test("case 11: complete=false with one artifact missing -> incomplete", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.complete = false;
        c.artifacts = [c.artifacts[0]];
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(findCheck(report, "capture_artifacts").status, "incomplete");
    assert.equal(findCheck(report, "archive_digests").status, "incomplete");
  });
});

test("case 12: extra artifact in complete list -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts.push({
          id: 103,
          run_id: int64Tok(RUN_ID_STR),
          name: "extra",
          expired: false,
          digest: `sha256:${"d".repeat(64)}`,
        });
        c.artifacts_total = 3;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_artifacts").reason, "unexpected_artifact_count");
  });
});

test("case 13: duplicate artifact ID or role -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts[1].id = 101;
      },
    });
    const r1 = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(r1, "capture_artifacts").reason, "duplicate_artifact_id");
  });

  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts[1].name = c.artifacts[0].name;
      },
    });
    const r2 = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(r2, "capture_artifacts").reason, "duplicate_artifact_role");
  });
});

test("case 14: foreign artifact run_id -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts[0].run_id = 42;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_artifacts").reason, "artifact_run_id_mismatch");
  });
});

test("case 15: expired artifact -> incomplete", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts[0].expired = true;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(findCheck(report, "capture_artifacts").reason, "artifact_expired");
  });
});

test("case 16: null digest -> incomplete and archive_contents skipped", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts[1].digest = null;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(findCheck(report, "archive_digests").reason, "artifact_digest_missing");
    assert.equal(findCheck(report, "archive_contents").status, "skipped");
  });
});

test("case 17: missing local ZIP -> incomplete", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, { omitZip102: true });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(findCheck(report, "archive_digests").reason, "archive_missing");
    assert.equal(findCheck(report, "archive_contents").status, "skipped");
  });
});

test("case 18: changed ZIP without updating digest -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir);
    writeRaw(dir, "archives/102.zip", buildZip([{ name: "rows.txt", data: Buffer.from("tampered\n") }]));
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "archive_digests").reason, "archive_digest_mismatch");
    assert.equal(findCheck(report, "archive_contents").status, "skipped");
  });
});

test("case 19: changed rows.txt with updated ZIP digest -> mismatch", () => {
  withTempDir((dir) => {
    const newZip = buildZip([{ name: "rows.txt", data: Buffer.from("row-1,99\nrow-2,20\n") }]);
    createSamplePackage(dir, { zip102: newZip });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "archive_digests").status, "consistent");
    assert.equal(findCheck(report, "archive_contents").status, "mismatch");
  });
});

test("case 20: parent traversal ZIP with updated digest -> invalid", () => {
  withTempDir((dir) => {
    const badZip = buildZip([{ name: "../rows.txt", data: RAW_BYTES }]);
    createSamplePackage(dir, { zip102: badZip });
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "archive_digests").status, "consistent");
    assert.equal(findCheck(report, "archive_contents").status, "invalid");
    assert.equal(findCheck(report, "archive_contents").reason, "unsafe_zip_path");
  });
});

test("case 21: extra entry ZIP with updated digest -> invalid", () => {
  withTempDir((dir) => {
    const badZip = buildZip([
      { name: "rows.txt", data: RAW_BYTES },
      { name: "extra.txt", data: Buffer.from("x") },
    ]);
    createSamplePackage(dir, { zip102: badZip });
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "archive_contents").status, "invalid");
    assert.equal(findCheck(report, "archive_contents").reason, "zip_size_limit_exceeded");
  });
});

test("case 22: oversized entry (>1024 bytes) ZIP with updated digest -> invalid", () => {
  withTempDir((dir) => {
    const badZip = buildZip([{ name: "rows.txt", data: Buffer.alloc(1025, 0x41) }]);
    createSamplePackage(dir, { zip102: badZip });
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "archive_contents").status, "invalid");
    assert.equal(findCheck(report, "archive_contents").reason, "zip_size_limit_exceeded");
  });
});

test("case 23: symlink in archive path -> invalid", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, { omitZip102: true });
    const outside = join(dir, "outside.zip");
    writeFileSync(outside, buildZip([{ name: "rows.txt", data: RAW_BYTES }]));
    symlinkSync(outside, join(dir, "archives/102.zip"));
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "archive_digests").reason, "archive_symlink");
  });
});

test("case 24: duplicate JSON key or unsafe input type -> invalid", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      dispatchText: '{"status":200,"status":200,"workflow_run_id":1,"request_id":"x","plan_sha256":"' + "0".repeat(64) + '"}',
    });
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "dispatch_file").status, "invalid");
  });

  withTempDir((dir) => {
    createSamplePackage(dir, {
      dispatchText: '{"status":200,"workflow_run_id":-5,"request_id":"x","plan_sha256":"' + "0".repeat(64) + '"}',
    });
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "dispatch_file").status, "invalid");
  });
});

test("case 25: origin changed from fixture to live -> invalid", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.origin = "live";
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "capture_file").status, "invalid");
  });
});

test("case 26: known wrong revision plus missing ZIP -> mismatch (priority over incomplete)", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      omitZip102: true,
      mutateCapture(c) {
        c.run.head_sha = OTHER_SHA;
      },
      mutateFinalRun(fr) {
        fr.head_sha = OTHER_SHA;
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_run").status, "mismatch");
    assert.equal(findCheck(report, "archive_digests").status, "incomplete");
  });
});

test("case 27: unknown field or schema -> invalid", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutatePlan(p) {
        p.extra = true;
      },
    });
    const r1 = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(r1, "plan_file").status, "invalid");
  });

  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutatePlan(p) {
        p.schema = "sqf-ci-plan/99";
      },
    });
    const r2 = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(r2, "plan_file").status, "invalid");
  });
});

test("case 28: oversize ZIP (>64 KiB) or JSON (>1 MiB) -> invalid", () => {
  withTempDir((dir) => {
    const bigZip = Buffer.alloc(64 * 1024 + 1, 0);
    createSamplePackage(dir, { zip102: bigZip });
    const r1 = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(r1, "archive_digests").reason, "archive_size_exceeded");
  });

  withTempDir((dir) => {
    createSamplePackage(dir, {
      planText: " ".repeat(1024 * 1024 + 1) + "{}",
    });
    const r2 = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(r2, "plan_file").reason, "plan_size_exceeded");
  });
});

test("case 29: job conclusion failure -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.jobs[0].conclusion = "failure";
      },
    });
    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_jobs").reason, "job_not_succeeded");
  });
});

test("case 30: missing final-run.json -> incomplete", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, { omitFinalRun: true });
    const report = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
    assert.equal(findCheck(report, "final_run_file").status, "incomplete");
    assert.equal(findCheck(report, "final_run").status, "skipped");
  });
});

test("B13.67-1: symlink package root rejected for link, link/, and link/., ordinary dir with trailing slash allowed", () => {
  withTempDir((base) => {
    const real = join(base, "input");
    mkdirSync(real);
    createSamplePackage(real);
    const link = join(base, "link");
    symlinkSync(real, link, "dir");

    for (const suffix of ["", "/", "/."]) {
      const report = assertReportShape(runReplayCi([`${link}${suffix}`]), "invalid", 3, real);
      assert.equal(findCheck(report, "package_root").status, "invalid", `suffix='${suffix}'`);
      assert.equal(findCheck(report, "package_root").reason, "package_root_symlink", `suffix='${suffix}'`);
    }

    const okSlash = assertReportShape(runReplayCi([`${real}/`]), "consistent", 0, real);
    assert.equal(findCheck(okSlash, "package_root").status, "consistent");
  });
});

test("B13.67-2: mismatched local vs central header filename in ZIP -> invalid", () => {
  withTempDir((dir) => {
    const orig = buildZip([{ name: "rows.txt", data: RAW_BYTES }]);
    const idx = orig.indexOf(Buffer.from("rows.txt"));
    assert.ok(idx > 0);
    const tampered = Buffer.from(orig);
    Buffer.from("file.txt").copy(tampered, idx);
    createSamplePackage(dir, { zip102: tampered });

    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "archive_digests").status, "consistent");
    assert.equal(findCheck(report, "archive_contents").status, "invalid");
    assert.equal(findCheck(report, "archive_contents").reason, "zip_corrupt");
  });
});

test("B13.67-3a: missing digest on raw + mismatched digest on build -> mismatch", () => {
  withTempDir((dir) => {
    const sample = createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts[1].digest = null;
      },
    });
    writeRaw(dir, "archives/101.zip", Buffer.concat([sample.zip101, Buffer.from("!")]));

    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "archive_digests").status, "mismatch");
    assert.equal(findCheck(report, "archive_digests").reason, "archive_digest_mismatch");
    assert.equal(findCheck(report, "archive_contents").status, "skipped");
  });
});

test("B13.67-3b: incomplete capture with failed completed measure job -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.complete = false;
        c.jobs[0].conclusion = "failure";
      },
    });

    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_jobs").status, "mismatch");
    assert.equal(findCheck(report, "capture_jobs").reason, "job_not_succeeded");
  });
});

test("B13.67-3c: incomplete artifact list with foreign run_id on present artifact -> mismatch", () => {
  withTempDir((dir) => {
    createSamplePackage(dir, {
      mutateCapture(c) {
        c.artifacts_total = 3;
        c.artifacts[1].run_id = 100;
      },
    });

    const report = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
    assert.equal(findCheck(report, "capture_artifacts").status, "mismatch");
    assert.equal(findCheck(report, "capture_artifacts").reason, "artifact_run_id_mismatch");
  });
});

test("B13.67-3d: build wrong size (mismatch) + raw corrupt ZIP (invalid) -> invalid", () => {
  withTempDir((dir) => {
    const badBuildZip = buildZip([{ name: "build.json", data: Buffer.from("wrong") }]);
    const corruptRawZip = Buffer.from("not zip");
    createSamplePackage(dir, { zip101: badBuildZip, zip102: corruptRawZip });

    const report = assertReportShape(runReplayCi([dir]), "invalid", 3, dir);
    assert.equal(findCheck(report, "archive_digests").status, "consistent");
    assert.equal(findCheck(report, "archive_contents").status, "invalid");
    assert.equal(findCheck(report, "archive_contents").reason, "zip_corrupt");
  });
});

test("B13.68: paired unchanged/changed build ZIP with partial capture, expired raw, and null raw digest", () => {
  const variants = [
    {
      name: "partial",
      mutate(c) {
        c.complete = false;
      },
      origReason: "ok",
    },
    {
      name: "expired_raw",
      mutate(c) {
        c.artifacts[1].expired = true;
      },
      origReason: "ok",
    },
    {
      name: "null_raw",
      mutate(c) {
        c.artifacts[1].digest = null;
      },
      origReason: "artifact_digest_missing",
    },
  ];

  for (const v of variants) {
    withTempDir((dir) => {
      createSamplePackage(dir, { mutateCapture: v.mutate });
      const r = assertReportShape(runReplayCi([dir]), "incomplete", 2, dir);
      assert.equal(findCheck(r, "archive_digests").reason, v.origReason, `${v.name}:original`);
      assert.equal(findCheck(r, "archive_contents").status, "skipped", `${v.name}:original`);
    });

    withTempDir((dir) => {
      const sample = createSamplePackage(dir, { mutateCapture: v.mutate });
      writeRaw(dir, "archives/101.zip", Buffer.concat([sample.zip101, Buffer.from("!")]));
      const r = assertReportShape(runReplayCi([dir]), "mismatch", 1, dir);
      const digestCheck = findCheck(r, "archive_digests");
      assert.equal(digestCheck.status, "mismatch", `${v.name}:changed`);
      assert.equal(digestCheck.reason, "archive_digest_mismatch", `${v.name}:changed`);
      assert.ok(digestCheck.sources.some((s) => s.file === "archives/101.zip"), `${v.name}:changed source`);
      assert.equal(findCheck(r, "archive_contents").status, "skipped", `${v.name}:changed`);
    });
  }
});

test("B13.69: check the available ZIP even when its peer record is missing", () => {
  for (const id of [101, 102]) {
    for (const changed of [false, true]) {
      withTempDir((dir) => {
        const sample = createSamplePackage(dir, {
          omitZip101: id !== 101,
          omitZip102: id !== 102,
          mutateCapture(c) {
            c.complete = false;
            c.artifacts = [c.artifacts[id - 101]];
          },
        });
        const path = 'archives/' + id + '.zip';
        const zip = id === 101 ? sample.zip101 : sample.zip102;
        if (changed) writeRaw(dir, path, Buffer.concat([zip, Buffer.from("!")]));
        const report = assertReportShape(runReplayCi([dir]), changed ? "mismatch" : "incomplete", changed ? 1 : 2, dir);
        assert.equal(findCheck(report, "capture_artifacts").status, "incomplete");
        const check = findCheck(report, "archive_digests");
        assert.equal(check.reason, changed ? "archive_digest_mismatch" : "artifact_record_missing");
        if (changed) assert.ok(check.sources.some(s => s.file === path));
        assert.equal(findCheck(report, "archive_contents").status, "skipped");
      });
    }
  }
});
