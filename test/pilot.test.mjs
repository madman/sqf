import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { inspectTarball } from "../ci/pilot/build-check.mjs";
import { classifyCliExecution } from "../ci/pilot/execute.mjs";
import { parseExactJsonBytes, serializeExactJson, sha256Bytes, sha256File } from "../ci/pilot/json.mjs";
import { validateReconcileReportStrict } from "../ci/pilot/verify.mjs";

const ROOT = process.cwd();
const BUILD_SCRIPT = resolve(ROOT, "ci/pilot/build-check.mjs");
const EXEC_SCRIPT = resolve(ROOT, "ci/pilot/execute.mjs");
const VERIFY_SCRIPT = resolve(ROOT, "ci/pilot/verify.mjs");
const EXPECTATIONS = resolve(ROOT, "ci/pilot/expectations.json");
const INPUTS_ONLY = resolve(ROOT, "ci/pilot/inputs.json");
const WORKFLOW_FILE = resolve(ROOT, ".github/workflows/sqf-pilot.yml");

function packRealTarball(outDir) {
  const res = spawnSync("npm", ["pack", "--ignore-scripts", "--pack-destination", outDir], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(res.status, 0, res.stderr);
  const tgz = readdirSync(outDir).find((f) => f.endsWith(".tgz"));
  assert.ok(tgz, "Expected npm pack to produce a .tgz");
  return join(outDir, tgz);
}

function getHeadSha() {
  const res = spawnSync("git", ["rev-parse", "HEAD"], { cwd: ROOT, encoding: "utf8" });
  assert.equal(res.status, 0, res.stderr);
  return res.stdout.trim();
}

function writeBuildManifest(outDir, { sha, tgzPath, tgzSha, mode = "standard", runId = "1001", attempt = "1", selfCheck = "passed" }) {
  mkdirSync(outDir, { recursive: true });
  const manifest = {
    schema_version: 1,
    repository: "madman/sqf",
    mode,
    requested_candidate_sha: sha,
    actual_candidate_sha: sha,
    workflow_sha: sha,
    baseline_sha: sha,
    verifier_sha: sha,
    run_id: runId,
    attempt,
    build_status: "succeeded",
    self_check_status: selfCheck,
    package: tgzPath ? { filename: "sqf-0.1.0.tgz", path: tgzPath, sha256: tgzSha } : null,
  };
  const p = join(outDir, "build-manifest.json");
  writeFileSync(p, serializeExactJson(manifest) + "\n", "utf8");
  return p;
}

test("Workflow static policy: reporting-only pull_request + workflow_dispatch, pinned 40-char SHAs, no secrets/write perms", () => {
  const yml = readFileSync(WORKFLOW_FILE, "utf8");
  assert.match(yml, /workflow_dispatch:/);
  assert.match(yml, /^\s+pull_request:/m);
  assert.doesNotMatch(yml, /^\s+push:/m);
  assert.doesNotMatch(yml, /^\s+pull_request_target:/m);
  assert.doesNotMatch(yml, /^\s+if:.*\benv\./m);
  assert.match(yml, /CONTROL_REF:.*github\.event\.pull_request\.base\.sha/);
  assert.match(yml, /CANDIDATE_REF:.*github\.event\.pull_request\.head\.sha/);
  assert.match(yml, /refs\/heads\/main/);
  assert.match(yml, /sparse-checkout:/);
  assert.match(yml, /test ! -e control\/ci\/pilot\/expectations\.json/);
  assert.match(yml, /--inputs control\/ci\/pilot\/inputs\.json/);
  assert.match(yml, /GITHUB_WORKFLOW_SHA:\s*\$\{\{\s*github\.workflow_sha\s*\}\}/);
  assert.match(yml, /GITHUB_SHA:\s*\$\{\{\s*github\.sha\s*\}\}/);
  assert.match(yml, /CONTROL_SHA:/);
  assert.doesNotMatch(yml, /\bsecrets\./);

  const inputsRaw = readFileSync(INPUTS_ONLY, "utf8");
  for (const forbidden of ["expected_scope", "expected_list_completeness", "expected_summary", "explanation_terms", '"expected":']) {
    assert.equal(inputsRaw.includes(forbidden), false, `inputs.json must not contain ${forbidden}`);
  }
  assert.doesNotMatch(yml, /packages:\s*write/);
  assert.doesNotMatch(yml, /pull-requests:\s*write/);
  assert.match(yml, /persist-credentials:\s*false/);
  assert.match(yml, /retention-days:\s*14/);
  assert.match(yml, /sqf-pilot-build-\$\{\{ github\.run_id \}\}-\$\{\{ github\.run_attempt \}\}/);
  assert.match(yml, /sqf-pilot-observations-\$\{\{ github\.run_id \}\}-\$\{\{ github\.run_attempt \}\}/);
  assert.match(yml, /sqf-pilot-report-\$\{\{ github\.run_id \}\}-\$\{\{ github\.run_attempt \}\}/);

  const usesMatches = [...yml.matchAll(/uses:\s*([^\s#]+)/g)];
  assert.ok(usesMatches.length >= 4, "Expected pinned actions");
  for (const m of usesMatches) {
    assert.match(m[1], /^[^@]+@[0-9a-f]{40}$/, `Action not pinned to full SHA: ${m[1]}`);
  }
});

test("B6.2-01: build-check rejects invalid SHA and HEAD mismatch", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-pilot-sha-"));
  try {
    const outInvalid = join(tmp, "invalid");
    const r1 = spawnSync(process.execPath, [
      BUILD_SCRIPT,
      "--repo-dir", ROOT,
      "--out-dir", outInvalid,
      "--requested-sha", "main",
    ], { encoding: "utf8" });
    assert.equal(r1.status, 1);
    const m1 = JSON.parse(readFileSync(join(outInvalid, "build-manifest.json"), "utf8"));
    assert.equal(m1.failure_reason, "invalid_requested_sha");
    assert.equal(m1.package, null);

    const outMismatch = join(tmp, "mismatch");
    const r2 = spawnSync(process.execPath, [
      BUILD_SCRIPT,
      "--repo-dir", ROOT,
      "--out-dir", outMismatch,
      "--requested-sha", "0".repeat(64),
    ], { encoding: "utf8" });
    assert.equal(r2.status, 1);
    const m2 = JSON.parse(readFileSync(join(outMismatch, "build-manifest.json"), "utf8"));
    assert.equal(m2.failure_reason, "head_sha_mismatch");
    assert.equal(m2.package, null);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("B6.2-01: classifyCliExecution preserves B03 exit 0 + Fail and distinguishes error classes", () => {
  const b03 = classifyCliExecution({
    status: 0,
    signal: null,
    stdout: '{"mode":"demo","outcome":"Fail","reason":"above_limit","decision":null}\n',
    stderr: "",
  });
  assert.equal(b03.technical_status, "ok");
  assert.equal(b03.incomplete_data, false);

  assert.equal(
    classifyCliExecution({ status: 0, signal: null, stdout: "", stderr: "" }).technical_status,
    "missing_stdout",
  );
  assert.equal(
    classifyCliExecution({ status: 0, signal: null, stdout: "{bad", stderr: "" }).technical_status,
    "invalid_json",
  );
  assert.equal(
    classifyCliExecution({ status: null, signal: null, error: Object.assign(new Error("timed out"), { code: "ETIMEDOUT" }), stdout: "", stderr: "" }).technical_status,
    "timeout",
  );
  assert.equal(
    classifyCliExecution({ status: null, signal: null, error: Object.assign(new Error("ENOENT"), { code: "ENOENT" }), stdout: "", stderr: "" }).technical_status,
    "spawn_error",
  );
  assert.equal(
    classifyCliExecution({ status: 0, signal: null, stdout: `"${"x".repeat(200)}"`, stderr: "" }, 64).technical_status,
    "truncated_output",
  );
  assert.equal(
    classifyCliExecution({ status: 2, signal: null, stdout: "", stderr: "invalid input" }).technical_status,
    "nonzero_exit",
  );
});

test("B6.2-01 & B6.2-02: end-to-end CI-01, CI-04, CI-05, CI-06, CI-07, CI-08 on real packed tarball", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-pilot-e2e-"));
  try {
    const sha = getHeadSha();
    const packDir = join(tmp, "pack");
    mkdirSync(packDir, { recursive: true });
    const tgzPath = packRealTarball(packDir);
    const tgzInfo = inspectTarball(tgzPath);
    assert.equal(tgzInfo.ok, true, tgzInfo.reason);

    const buildDir = join(tmp, "build");
    mkdirSync(buildDir, { recursive: true });
    const buildManifestPath = writeBuildManifest(buildDir, {
      sha,
      tgzPath,
      tgzSha: tgzInfo.sha256,
      mode: "standard",
      runId: "2001",
      attempt: "1",
    });

    // CI-01: standard run
    const execDir1 = join(tmp, "exec-1");
    const execRes1 = spawnSync(process.execPath, [
      EXEC_SCRIPT,
      "--build-manifest", buildManifestPath,
      "--tgz", tgzPath,
      "--expectations", EXPECTATIONS,
      "--out-dir", execDir1,
      "--mode", "standard",
      "--run-id", "2001",
      "--attempt", "1",
      "--expected-tgz-sha256", tgzInfo.sha256,
    ], { encoding: "utf8" });
    assert.equal(execRes1.status, 0, execRes1.stderr);

    const verifyDir1 = join(tmp, "verify-1");
    const verifyRes1 = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execDir1,
      "--out-dir", verifyDir1,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "standard",
    ], { encoding: "utf8" });
    assert.equal(verifyRes1.status, 0, verifyRes1.stderr);
    const rep1 = JSON.parse(readFileSync(join(verifyDir1, "report.json"), "utf8"));
    assert.equal(rep1.candidate_behavior, "matches_expected");
    assert.equal(rep1.experiment_status, "passed");
    assert.equal(rep1.repeat_check.status, "ok");
    assert.equal(rep1.evidence_usable, true);
    assert.equal(rep1.decision, null);
    assert.ok(existsSync(join(verifyDir1, "summary.md")));

    // CI-04: Article omitted from plan & results while preserved in independent expected scope
    const ci04 = rep1.acceptance_results.find((r) => r.id === "ACC-CI04-OMIT-ARTICLE");
    assert.ok(ci04);
    assert.equal(ci04.reconcile_list_completeness, "Complete");
    assert.equal(ci04.scope_status, "gap_detected");
    assert.equal(ci04.scope_reason, "missing_from_plan_and_results");

    // CI-05: Stale R156 result separated without replacing R157
    const ci05 = rep1.acceptance_results.find((r) => r.id === "ACC-CI05-STALE-R156");
    assert.ok(ci05);
    assert.equal(ci05.stale_results_count, 1);
    assert.deepEqual(ci05.stale_revisions, ["R156"]);

    // CI-05: Wrong/foreign tarball digest rejected
    const execTampered = join(tmp, "exec-tampered");
    const tamperRes = spawnSync(process.execPath, [
      EXEC_SCRIPT,
      "--build-manifest", buildManifestPath,
      "--tgz", tgzPath,
      "--expectations", EXPECTATIONS,
      "--out-dir", execTampered,
      "--mode", "ci05_stale_and_foreign",
      "--run-id", "2001",
      "--attempt", "2",
      "--expected-tgz-sha256", "f".repeat(64),
    ], { encoding: "utf8" });
    assert.equal(tamperRes.status, 1);
    const tamperManifest = JSON.parse(readFileSync(join(execTampered, "manifest.json"), "utf8"));
    assert.equal(tamperManifest.execution_status, "digest_mismatch");

    // CI-06 (clean B01-B03, B04-B09 not_executed): candidate_behavior MUST be "incomplete", NOT "mismatch_detected"
    const execCi06 = join(tmp, "exec-ci06");
    const execRes06 = spawnSync(process.execPath, [
      EXEC_SCRIPT,
      "--build-manifest", buildManifestPath,
      "--tgz", tgzPath,
      "--inputs", INPUTS_ONLY,
      "--out-dir", execCi06,
      "--mode", "ci06_stop_after_b03",
      "--run-id", "2001",
      "--attempt", "1",
      "--expected-tgz-sha256", tgzInfo.sha256,
    ], { encoding: "utf8" });
    assert.equal(execRes06.status, 0, execRes06.stderr);
    const bmCi06 = writeBuildManifest(join(tmp, "bm-ci06"), { sha, tgzPath, tgzSha: tgzInfo.sha256, mode: "ci06_stop_after_b03", runId: "2001", attempt: "1" });
    const verifyCi06 = join(tmp, "verify-ci06");
    const verifyRes06 = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", bmCi06,
      "--exec-dir", execCi06,
      "--out-dir", verifyCi06,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "ci06_stop_after_b03",
    ], { encoding: "utf8" });
    assert.equal(verifyRes06.status, 0, verifyRes06.stderr);
    const rep06 = JSON.parse(readFileSync(join(verifyCi06, "report.json"), "utf8"));
    assert.equal(rep06.experiment_status, "passed");
    assert.equal(rep06.candidate_behavior, "incomplete");
    assert.equal(rep06.demo_results.find((r) => r.id === "B03").outcome, "Fail");
    assert.equal(rep06.demo_results.find((r) => r.id === "B04").status, "not_executed");
    assert.equal(rep06.demo_results.find((r) => r.id === "B09").status, "not_executed");

    // CI-06 with real B02 mismatch + B04-B09 not_executed: candidate_behavior MUST be "mismatch_detected"
    const execCi06Bad = join(tmp, "exec-ci06-bad");
    cpSync(execCi06, execCi06Bad, { recursive: true });
    const badB02Path = join(execCi06Bad, "observations", "B02.json");
    const badB02 = JSON.parse(readFileSync(badB02Path, "utf8"));
    badB02.stdout = badB02.stdout.replace('"outcome":"Pass"', '"outcome":"Fail"').replace('"within_limit"', '"above_limit"');
    writeFileSync(badB02Path, JSON.stringify(badB02, null, 2) + "\n", "utf8");
    const verifyCi06Bad = join(tmp, "verify-ci06-bad");
    const vRes06Bad = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", bmCi06,
      "--exec-dir", execCi06Bad,
      "--out-dir", verifyCi06Bad,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "ci06_stop_after_b03",
    ], { encoding: "utf8" });
    assert.equal(vRes06Bad.status, 1);
    const rep06Bad = JSON.parse(readFileSync(join(verifyCi06Bad, "report.json"), "utf8"));
    assert.equal(rep06Bad.candidate_behavior, "mismatch_detected");
    assert.equal(rep06Bad.experiment_status, "failed");

    // B6.3 review #1: tampering repeat provenance (run_id + input_sha256) MUST fail verification
    const execBadRepeat = join(tmp, "exec-bad-repeat");
    cpSync(execDir1, execBadRepeat, { recursive: true });
    const repB02Path = join(execBadRepeat, "observations-repeat", "B02.json");
    const repB02 = JSON.parse(readFileSync(repB02Path, "utf8"));
    repB02.run_id = "123";
    repB02.input_sha256 = "0".repeat(64);
    writeFileSync(repB02Path, JSON.stringify(repB02, null, 2) + "\n", "utf8");
    const verifyBadRepeat = join(tmp, "verify-bad-repeat");
    const vBadRepeat = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execBadRepeat,
      "--out-dir", verifyBadRepeat,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "standard",
    ], { encoding: "utf8" });
    assert.equal(vBadRepeat.status, 1);
    const repBadRepeat = JSON.parse(readFileSync(join(verifyBadRepeat, "report.json"), "utf8"));
    assert.equal(repBadRepeat.experiment_status, "failed");
    assert.equal(repBadRepeat.evidence_usable, false);
    assert.equal(repBadRepeat.repeat_check.status, "invalid_provenance");

    // B6.3 review #1: duplicate ID in observations-repeat/ MUST fail provenance
    const execDupRepeat = join(tmp, "exec-dup-repeat");
    cpSync(execDir1, execDupRepeat, { recursive: true });
    cpSync(join(execDupRepeat, "observations-repeat", "B02.json"), join(execDupRepeat, "observations-repeat", "B02.dup.json"));
    const verifyDupRepeat = join(tmp, "verify-dup-repeat");
    const vDupRepeat = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execDupRepeat,
      "--out-dir", verifyDupRepeat,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "standard",
    ], { encoding: "utf8" });
    assert.equal(vDupRepeat.status, 1);
    const repDupRepeat = JSON.parse(readFileSync(join(verifyDupRepeat, "report.json"), "utf8"));
    assert.equal(repDupRepeat.repeat_check.status, "invalid_provenance");
    assert.deepEqual(repDupRepeat.repeat_check.duplicate_ids, ["B02"]);

    // B6.3 review #2: wrong candidate_sha MUST NEVER pass CI-04, CI-05, CI-06, or CI-08
    for (const m of ["ci04_scope_gap", "ci05_stale_and_foreign", "ci06_stop_after_b03"]) {
      const vDir = join(tmp, `verify-wrong-sha-${m}`);
      const vr = spawnSync(process.execPath, [
        VERIFY_SCRIPT,
        "--expectations", EXPECTATIONS,
        "--build-manifest", buildManifestPath,
        "--exec-dir", execDir1,
        "--out-dir", vDir,
        "--expected-candidate-sha", "0".repeat(64),
        "--expected-tgz-sha256", tgzInfo.sha256,
        "--expected-run-id", "2001",
        "--expected-attempt", "1",
        "--mode", m,
      ], { encoding: "utf8" });
      assert.equal(vr.status, 1, `Expected exit 1 for ${m} with wrong SHA`);
      const rr = JSON.parse(readFileSync(join(vDir, "report.json"), "utf8"));
      assert.equal(rr.experiment_status, "failed", m);
      assert.equal(rr.evidence_usable, false, m);
    }

    // B6.3 review #2: standard CI-01 data with valid SHA MUST NOT pass ci05_stale_and_foreign
    const verifyCi05OnStd = join(tmp, "verify-ci05-on-std");
    const vCi05Std = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execDir1,
      "--out-dir", verifyCi05OnStd,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "ci05_stale_and_foreign",
    ], { encoding: "utf8" });
    assert.equal(vCi05Std.status, 1);
    assert.equal(JSON.parse(readFileSync(join(verifyCi05OnStd, "report.json"), "utf8")).experiment_status, "failed");

    // B6.3 review #2: real CI-05 run records foreign_tgz_check.rejected=true AND stale R156 -> passed
    const bmCi05 = writeBuildManifest(join(tmp, "bm-ci05"), { sha, tgzPath, tgzSha: tgzInfo.sha256, mode: "ci05_stale_and_foreign", runId: "2001", attempt: "1" });
    const execCi05Real = join(tmp, "exec-ci05-real");
    const execRes05Real = spawnSync(process.execPath, [
      EXEC_SCRIPT,
      "--build-manifest", bmCi05,
      "--tgz", tgzPath,
      "--inputs", INPUTS_ONLY,
      "--out-dir", execCi05Real,
      "--mode", "ci05_stale_and_foreign",
      "--run-id", "2001",
      "--attempt", "1",
      "--expected-tgz-sha256", tgzInfo.sha256,
    ], { encoding: "utf8" });
    assert.equal(execRes05Real.status, 0, execRes05Real.stderr);
    const verifyCi05Real = join(tmp, "verify-ci05-real");
    const vCi05Real = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", bmCi05,
      "--exec-dir", execCi05Real,
      "--out-dir", verifyCi05Real,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "ci05_stale_and_foreign",
    ], { encoding: "utf8" });
    assert.equal(vCi05Real.status, 0, vCi05Real.stderr);
    const repCi05Real = JSON.parse(readFileSync(join(verifyCi05Real, "report.json"), "utf8"));
    assert.equal(repCi05Real.experiment_status, "passed");
    assert.equal(repCi05Real.foreign_tgz_check.rejected, true);
    assert.equal(repCi05Real.foreign_tgz_check.reason, "tgz_sha256_mismatch");

    // B6.4 #3: equal foreign_sha256 === expected_sha256 MUST fail CI-05
    const execCi05Equal = join(tmp, "exec-ci05-equal");
    cpSync(execCi05Real, execCi05Equal, { recursive: true });
    const m05Path = join(execCi05Equal, "manifest.json");
    const m05 = JSON.parse(readFileSync(m05Path, "utf8"));
    m05.foreign_tgz_check.foreign_sha256 = m05.foreign_tgz_check.expected_sha256;
    writeFileSync(m05Path, JSON.stringify(m05, null, 2) + "\n", "utf8");
    const verifyCi05Equal = join(tmp, "verify-ci05-equal");
    const vCi05Equal = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", bmCi05,
      "--exec-dir", execCi05Equal,
      "--out-dir", verifyCi05Equal,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "ci05_stale_and_foreign",
    ], { encoding: "utf8" });
    assert.equal(vCi05Equal.status, 1);
    assert.equal(JSON.parse(readFileSync(join(verifyCi05Equal, "report.json"), "utf8")).experiment_status, "failed");

    // B6.4 #2: copying observations/B01..B09 into observations-repeat/ with only scenario renamed MUST be rejected
    const execCopiedRepeat = join(tmp, "exec-copied-repeat");
    cpSync(execDir1, execCopiedRepeat, { recursive: true });
    for (let i = 1; i <= 9; i += 1) {
      const id = `B0${i}`;
      const src = JSON.parse(readFileSync(join(execCopiedRepeat, "observations", `${id}.json`), "utf8"));
      src.scenario = "demo_repeat";
      writeFileSync(join(execCopiedRepeat, "observations-repeat", `${id}.json`), JSON.stringify(src, null, 2) + "\n", "utf8");
    }
    const verifyCopiedRepeat = join(tmp, "verify-copied-repeat");
    const vCopiedRepeat = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execCopiedRepeat,
      "--out-dir", verifyCopiedRepeat,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "standard",
    ], { encoding: "utf8" });
    assert.equal(vCopiedRepeat.status, 1);
    const repCopiedRepeat = JSON.parse(readFileSync(join(verifyCopiedRepeat, "report.json"), "utf8"));
    assert.equal(repCopiedRepeat.repeat_check.status, "invalid_provenance");
    assert.equal(repCopiedRepeat.evidence_usable, false);
    assert.equal(repCopiedRepeat.experiment_status, "failed");

    // B6.4 #1: tampered build-manifest run_id/attempt MUST fail BOTH standard AND ci08_skip_execution
    const badBmPath = join(tmp, "build-manifest-bad.json");
    const badBm = JSON.parse(readFileSync(buildManifestPath, "utf8"));
    badBm.run_id = "123";
    badBm.attempt = "77";
    writeFileSync(badBmPath, JSON.stringify(badBm, null, 2) + "\n", "utf8");
    for (const [m, skipped] of [["standard", "false"], ["ci08_skip_execution", "true"]]) {
      const vDir = join(tmp, `verify-bad-bm-${m}`);
      const vr = spawnSync(process.execPath, [
        VERIFY_SCRIPT,
        "--expectations", EXPECTATIONS,
        "--build-manifest", badBmPath,
        ...(skipped === "false" ? ["--exec-dir", execDir1] : []),
        "--out-dir", vDir,
        "--expected-candidate-sha", sha,
        "--expected-tgz-sha256", tgzInfo.sha256,
        "--expected-run-id", "2001",
        "--expected-attempt", "1",
        "--mode", m,
        "--execution-skipped", skipped,
      ], { encoding: "utf8" });
      assert.equal(vr.status, 1, `Expected exit 1 for tampered build-manifest in ${m}`);
      const rr = JSON.parse(readFileSync(join(vDir, "report.json"), "utf8"));
      assert.equal(rr.experiment_status, "failed", m);
      assert.equal(rr.evidence_usable, false, m);
    }

    // B6.5-01: missing build, corrupt "{", missing build.mode, missing build.package, missing exec.mode
    const bmCi08 = writeBuildManifest(join(tmp, "bm-ci08"), { sha, tgzPath, tgzSha: tgzInfo.sha256, mode: "ci08_skip_execution", runId: "2001", attempt: "1" });
    for (const [m, skipped] of [["standard", "false"], ["ci08_skip_execution", "true"]]) {
      const missingBmDir = join(tmp, `verify-b65-missing-bm-${m}`);
      const rMissing = spawnSync(process.execPath, [
        VERIFY_SCRIPT,
        "--expectations", EXPECTATIONS,
        "--build-manifest", join(tmp, "does-not-exist-build.json"),
        ...(skipped === "false" ? ["--exec-dir", execDir1] : []),
        "--out-dir", missingBmDir,
        "--expected-candidate-sha", sha,
        "--expected-tgz-sha256", tgzInfo.sha256,
        "--expected-run-id", "2001",
        "--expected-attempt", "1",
        "--mode", m,
        "--execution-skipped", skipped,
      ], { encoding: "utf8" });
      assert.equal(rMissing.status, 1, `missing build in ${m}`);
      const repMissing = JSON.parse(readFileSync(join(missingBmDir, "report.json"), "utf8"));
      assert.equal(repMissing.experiment_status, "failed");
      assert.equal(repMissing.evidence_usable, false);

      const corruptBmPath = join(tmp, `corrupt-bm-${m}.json`);
      writeFileSync(corruptBmPath, "{", "utf8");
      const corruptBmDir = join(tmp, `verify-b65-corrupt-bm-${m}`);
      const rCorrupt = spawnSync(process.execPath, [
        VERIFY_SCRIPT,
        "--expectations", EXPECTATIONS,
        "--build-manifest", corruptBmPath,
        ...(skipped === "false" ? ["--exec-dir", execDir1] : []),
        "--out-dir", corruptBmDir,
        "--expected-candidate-sha", sha,
        "--expected-tgz-sha256", tgzInfo.sha256,
        "--expected-run-id", "2001",
        "--expected-attempt", "1",
        "--mode", m,
        "--execution-skipped", skipped,
      ], { encoding: "utf8" });
      assert.equal(rCorrupt.status, 1, `corrupt build in ${m}`);
      assert.equal(JSON.parse(readFileSync(join(corruptBmDir, "report.json"), "utf8")).evidence_usable, false);

      const noModeBmPath = join(tmp, `nomode-bm-${m}.json`);
      const noModeBm = JSON.parse(readFileSync(m === "standard" ? buildManifestPath : bmCi08, "utf8"));
      delete noModeBm.mode;
      writeFileSync(noModeBmPath, JSON.stringify(noModeBm, null, 2) + "\n", "utf8");
      const noModeDir = join(tmp, `verify-b65-nomode-bm-${m}`);
      const rNoMode = spawnSync(process.execPath, [
        VERIFY_SCRIPT,
        "--expectations", EXPECTATIONS,
        "--build-manifest", noModeBmPath,
        ...(skipped === "false" ? ["--exec-dir", execDir1] : []),
        "--out-dir", noModeDir,
        "--expected-candidate-sha", sha,
        "--expected-tgz-sha256", tgzInfo.sha256,
        "--expected-run-id", "2001",
        "--expected-attempt", "1",
        "--mode", m,
        "--execution-skipped", skipped,
      ], { encoding: "utf8" });
      assert.equal(rNoMode.status, 1, `missing build.mode in ${m}`);
      assert.equal(JSON.parse(readFileSync(join(noModeDir, "report.json"), "utf8")).evidence_usable, false);

      const noPkgBmPath = join(tmp, `nopkg-bm-${m}.json`);
      const noPkgBm = JSON.parse(readFileSync(m === "standard" ? buildManifestPath : bmCi08, "utf8"));
      delete noPkgBm.package;
      writeFileSync(noPkgBmPath, JSON.stringify(noPkgBm, null, 2) + "\n", "utf8");
      const noPkgDir = join(tmp, `verify-b65-nopkg-bm-${m}`);
      const rNoPkg = spawnSync(process.execPath, [
        VERIFY_SCRIPT,
        "--expectations", EXPECTATIONS,
        "--build-manifest", noPkgBmPath,
        ...(skipped === "false" ? ["--exec-dir", execDir1] : []),
        "--out-dir", noPkgDir,
        "--expected-candidate-sha", sha,
        "--expected-tgz-sha256", tgzInfo.sha256,
        "--expected-run-id", "2001",
        "--expected-attempt", "1",
        "--mode", m,
        "--execution-skipped", skipped,
      ], { encoding: "utf8" });
      assert.equal(rNoPkg.status, 1, `missing build.package in ${m}`);
      assert.equal(JSON.parse(readFileSync(join(noPkgDir, "report.json"), "utf8")).evidence_usable, false);
    }

    // Missing exec.mode in standard
    const execNoMode = join(tmp, "exec-no-mode");
    cpSync(execDir1, execNoMode, { recursive: true });
    const enmPath = join(execNoMode, "manifest.json");
    const enm = JSON.parse(readFileSync(enmPath, "utf8"));
    delete enm.mode;
    writeFileSync(enmPath, JSON.stringify(enm, null, 2) + "\n", "utf8");
    const verifyNoExecMode = join(tmp, "verify-b65-no-exec-mode");
    const rNoExecMode = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execNoMode,
      "--out-dir", verifyNoExecMode,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "standard",
    ], { encoding: "utf8" });
    assert.equal(rNoExecMode.status, 1);
    assert.equal(JSON.parse(readFileSync(join(verifyNoExecMode, "report.json"), "utf8")).evidence_usable, false);

    // CI-07: Tampering one captured response in attempt 2 exposes mismatch while attempt 1 stays intact
    const execAttempt2 = join(tmp, "exec-2");
    cpSync(execDir1, execAttempt2, { recursive: true });
    const b02Path = join(execAttempt2, "observations", "B02.json");
    const b02Obs = JSON.parse(readFileSync(b02Path, "utf8"));
    b02Obs.stdout = b02Obs.stdout.replace('"outcome":"Pass"', '"outcome":"Fail"').replace('"within_limit"', '"above_limit"');
    writeFileSync(b02Path, JSON.stringify(b02Obs, null, 2) + "\n", "utf8");
    const verifyAttempt2 = join(tmp, "verify-2");
    const vRes2 = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execAttempt2,
      "--out-dir", verifyAttempt2,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "standard",
    ], { encoding: "utf8" });
    assert.equal(vRes2.status, 1);
    const rep2 = JSON.parse(readFileSync(join(verifyAttempt2, "report.json"), "utf8"));
    assert.equal(rep2.candidate_behavior, "mismatch_detected");
    assert.equal(rep2.repeat_check.status, "mismatch");
    assert.deepEqual(rep2.repeat_check.mismatches, ["B02"]);
    // Original attempt 1 report untouched
    assert.equal(JSON.parse(readFileSync(join(verifyDir1, "report.json"), "utf8")).candidate_behavior, "matches_expected");

    // CI-08: Execution skipped
    const verifyCi08 = join(tmp, "verify-ci08");
    const vRes08 = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", bmCi08,
      "--out-dir", verifyCi08,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzInfo.sha256,
      "--expected-run-id", "2001",
      "--expected-attempt", "1",
      "--mode", "ci08_skip_execution",
      "--execution-skipped", "true",
    ], { encoding: "utf8" });
    assert.equal(vRes08.status, 0, vRes08.stderr);
    const rep08 = JSON.parse(readFileSync(join(verifyCi08, "report.json"), "utf8"));
    assert.equal(rep08.infrastructure_status, "skipped");
    assert.equal(rep08.experiment_status, "passed");
    assert.equal(rep08.evidence_usable, false);
    assert.equal(rep08.missing_ids.length, rep08.expected_ids.length);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("CI-02 & CI-03: mutated <= to < is detected even when self_check failed or expectations changed", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-pilot-ci02-"));
  try {
    const sha = getHeadSha();
    const packDir = join(tmp, "pack");
    mkdirSync(packDir, { recursive: true });
    const tgzPath = packRealTarball(packDir);
    const tgzSha = sha256File(tgzPath);
    const buildDir = join(tmp, "build");
    mkdirSync(buildDir, { recursive: true });
    const buildManifestPath = writeBuildManifest(buildDir, {
      sha,
      tgzPath,
      tgzSha,
      mode: "ci02_boundary",
      runId: "3001",
      attempt: "1",
      selfCheck: "failed",
    });

    const execDir = join(tmp, "exec");
    const execRes = spawnSync(process.execPath, [
      EXEC_SCRIPT,
      "--build-manifest", buildManifestPath,
      "--tgz", tgzPath,
      "--expectations", EXPECTATIONS,
      "--out-dir", execDir,
      "--mode", "ci02_boundary",
      "--run-id", "3001",
      "--attempt", "1",
      "--expected-tgz-sha256", tgzSha,
    ], { encoding: "utf8" });
    assert.equal(execRes.status, 0, execRes.stderr);

    // Simulate mutated candidate B02 output (strict < instead of <=) in both primary and repeat
    for (const dirName of ["observations", "observations-repeat"]) {
      const b02Path = join(execDir, dirName, "B02.json");
      const b02Obs = JSON.parse(readFileSync(b02Path, "utf8"));
      b02Obs.stdout = b02Obs.stdout
        .replace('"outcome":"Pass"', '"outcome":"Fail"')
        .replace('"reason":"within_limit"', '"reason":"above_limit"');
      writeFileSync(b02Path, JSON.stringify(b02Obs, null, 2) + "\n", "utf8");
    }

    const verifyDir = join(tmp, "verify");
    const vRes = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", EXPECTATIONS,
      "--build-manifest", buildManifestPath,
      "--exec-dir", execDir,
      "--out-dir", verifyDir,
      "--expected-candidate-sha", sha,
      "--expected-tgz-sha256", tgzSha,
      "--expected-run-id", "3001",
      "--expected-attempt", "1",
      "--mode", "ci02_boundary",
    ], { encoding: "utf8" });
    assert.equal(vRes.status, 0, vRes.stderr);
    const rep = JSON.parse(readFileSync(join(verifyDir, "report.json"), "utf8"));
    assert.equal(rep.experiment_status, "passed");
    assert.equal(rep.candidate_behavior, "mismatch_detected");
    assert.equal(rep.self_check_status, "failed");
    assert.equal(rep.decision, null);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("B5 regressions & exact int64: validateReconcileReportStrict rejects all four forged reports", () => {
  const ob = {
    obligation_id: "ob-search-p95",
    subject: "demo-backend",
    revision: "R157",
    target: "Search API",
    rule: "demo.p95",
    rule_revision: "1",
    rps: 100n,
    limit_ms: 9007199254740993n,
  };
  const pass = { ...ob, outcome: "Pass", reason: "within_limit" };
  const fail = { ...ob, outcome: "Fail", reason: "above_limit" };

  const validSingle = parseExactJsonBytes(Buffer.from(serializeExactJson({
    mode: "reconcile",
    scope: "listed_obligations_only",
    list_completeness: "Complete",
    product_completeness: "not_established",
    summary: {
      total_obligations: 1n,
      matched: 1n,
      missing: 0n,
      conflict: 0n,
      duplicate_entries: 0n,
      unmatched_results: 0n,
    },
    obligations: [{ obligation: ob, status: "matched", has_duplicates: false, matches: [pass] }],
    duplicates: [],
    unmatched_results: [],
    decision: null,
  }, 0), "utf8"));

  assert.equal(validateReconcileReportStrict(validSingle, [ob], [pass]).ok, true);

  // 1. hidden conflict
  assert.equal(validateReconcileReportStrict(validSingle, [ob], [pass, fail]).ok, false);

  // 2. empty matches
  const emptyMatches = structuredClone(validSingle);
  emptyMatches.obligations[0].matches = [];
  assert.equal(validateReconcileReportStrict(emptyMatches, [ob], [pass]).ok, false);

  // 3. changed limit_ms by 1 (adjacent large int64: 2^53+1 vs 2^53)
  const changedLimit = structuredClone(validSingle);
  changedLimit.obligations[0].obligation.limit_ms = 9007199254740992n;
  assert.equal(validateReconcileReportStrict(changedLimit, [ob], [pass]).ok, false);

  // 4. bad counter
  const badCount = structuredClone(validSingle);
  badCount.summary.matched = 2n;
  assert.equal(validateReconcileReportStrict(badCount, [ob], [pass]).ok, false);
});

test("B7.3: standard self_test_failed surfaces build root cause and separates executed demo count from records", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-b73-"));
  try {
    const sha = "f".repeat(40);
    const baseSha = "b".repeat(40);
    const buildDir = join(tmp, "build");
    const execDir = join(tmp, "exec");
    const obsDir = join(execDir, "observations");
    const verifyDir = join(tmp, "verify");
    mkdirSync(buildDir, { recursive: true });
    mkdirSync(obsDir, { recursive: true });

    writeFileSync(
      join(buildDir, "build-manifest.json"),
      JSON.stringify({
        schema_version: 1,
        repository: "madman/sqf",
        mode: "standard",
        requested_candidate_sha: sha,
        actual_candidate_sha: sha,
        github_workflow_sha: baseSha,
        github_sha: baseSha,
        control_sha: baseSha,
        baseline_sha: baseSha,
        verifier_sha: baseSha,
        run_id: "51837518893",
        attempt: "1",
        build_status: "failed",
        self_check_status: "failed",
        diagnostic_package_allowed: false,
        failure_reason: "self_test_failed",
        workflow_sha: baseSha,
        package: null,
      }, null, 2),
      "utf8",
    );

    const exp = JSON.parse(readFileSync(join(ROOT, "ci/pilot/expectations.json"), "utf8"));
    writeFileSync(
      join(execDir, "manifest.json"),
      JSON.stringify({
        schema_version: 1,
        mode: "standard",
        run_id: "51837518893",
        attempt: "1",
        primary_cli_run_id: "0b8b48d0-a5ae-4d4d-97de-21402084324b",
        repeat_cli_run_id: null,
        input_set_version: exp.input_set_version,
        repository: "madman/sqf",
        requested_candidate_sha: sha,
        actual_candidate_sha: sha,
        github_workflow_sha: baseSha,
        github_sha: baseSha,
        workflow_sha: baseSha,
        control_sha: baseSha,
        baseline_sha: baseSha,
        verifier_sha: baseSha,
        build_status: "failed",
        self_check_status: "failed",
        execution_status: "missing_artifact",
        execution_reason: "tgz_missing",
        expected_tgz_sha256: null,
        actual_tgz_sha256: null,
        expectations_visible_to_execution: false,
      }, null, 2),
      "utf8",
    );

    for (const tc of exp.demo_cases) {
      const inputObj = { ...exp.demo_defaults, ...tc.override };
      const inputSha = sha256Bytes(Buffer.from(serializeExactJson(inputObj, 0) + "\n", "utf8"));
      writeFileSync(
        join(obsDir, `${tc.id}.json`),
        JSON.stringify({
          schema_version: 1,
          candidate_sha: sha,
          tgz_sha256: null,
          input_set_version: exp.input_set_version,
          scenario: "demo",
          case_id: tc.id,
          run_id: "51837518893",
          attempt: "1",
          cli_run_id: "0b8b48d0-a5ae-4d4d-97de-21402084324b",
          action: "demo",
          input_sha256: inputSha,
          technical_status: "missing_artifact",
          exit_code: null,
          signal: null,
          stdout: "",
          stdout_truncated: false,
          stderr_safe: "tgz_missing",
          stderr_truncated: false,
          incomplete_data: true,
        }, null, 2),
        "utf8",
      );
    }

    const vRes = spawnSync(process.execPath, [
      VERIFY_SCRIPT,
      "--expectations", join(ROOT, "ci/pilot/expectations.json"),
      "--build-manifest", join(buildDir, "build-manifest.json"),
      "--exec-dir", execDir,
      "--out-dir", verifyDir,
      "--expected-candidate-sha", sha,
      "--expected-run-id", "51837518893",
      "--expected-attempt", "1",
      "--mode", "standard",
      "--execution-skipped", "false",
    ], { encoding: "utf8" });

    assert.equal(vRes.status, 1);
    const rep = JSON.parse(readFileSync(join(verifyDir, "report.json"), "utf8"));
    const summary = readFileSync(join(verifyDir, "summary.md"), "utf8");

    assert.equal(rep.first_root_cause, "self_test_failed");
    assert.equal(rep.candidate_behavior, "not_observed");
    assert.equal(rep.infrastructure_status, "missing_artifact");
    assert.equal(rep.evidence_usable, false);
    assert.equal(rep.decision, null);
    assert.match(summary, /Observation records expected: 14 \(9 demo, 3 reconcile, 2 acceptance\), received: 9, missing: 5, duplicates: 0, extra: 0/);
    assert.match(summary, /Demo CLI checks executed: 0 \/ 9/);
    assert.match(summary, /## First Root Cause\n- `self_test_failed`/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
