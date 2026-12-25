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

const CLI = resolve(process.cwd(), "dist/cli.js");

function sha256(content) {
  return createHash("sha256").update(content).digest("hex");
}

function runImportCi(args, cwd) {
  return spawnSync(process.execPath, [CLI, "import-ci", ...args], {
    cwd,
    encoding: "utf8",
  });
}

function writeJson(root, relPath, obj) {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  const text = typeof obj === "string" ? obj : `${JSON.stringify(obj, null, 2)}\n`;
  writeFileSync(full, text, "utf8");
  return sha256(Buffer.from(text, "utf8"));
}

function writeRaw(root, relPath, bytes) {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  writeFileSync(full, bytes);
  return sha256(bytes);
}

function withTempWorkspace(fn) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-import-ci-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function buildSyntheticH3Bundle(root, relDir, runId = "run-2", opts = {}) {
  const repo = "madman/sqf";
  const mode = "standard";
  const inputSetVersion = "b1.2-pilot-v1";
  const candidateSha = opts.candidateSha ?? "a".repeat(64);
  const controlSha = "c".repeat(64);
  const workflowSha = "w".repeat(64);
  const attempt = opts.attempt ?? "1";
  const primaryCliRunId = opts.primaryCliRunId ?? "cli-primary-1";
  const repeatCliRunId = opts.repeatCliRunId ?? "cli-repeat-1";
  const tgzBytes = opts.tgzBytes ?? Buffer.from("fake-tgz-bytes-do-not-extract", "utf8");
  const tgzSha = sha256(tgzBytes);
  const base = join(root, relDir);
  const files = {};

  files["build/sqf-0.1.0.tgz"] = writeRaw(base, "build/sqf-0.1.0.tgz", tgzBytes);
  files["build/build-manifest.json"] = writeJson(base, "build/build-manifest.json", {
    schema_version: 1,
    repository: repo,
    mode,
    requested_candidate_sha: candidateSha,
    actual_candidate_sha: candidateSha,
    workflow_sha: workflowSha,
    github_workflow_sha: workflowSha,
    github_sha: workflowSha,
    control_sha: controlSha,
    baseline_sha: controlSha,
    verifier_sha: controlSha,
    run_id: runId,
    attempt,
    build_status: "succeeded",
    self_check_status: "passed",
    diagnostic_package_allowed: false,
    failure_reason: null,
    package: {
      filename: "sqf-0.1.0.tgz",
      sha256: tgzSha,
      size_bytes: tgzBytes.length,
    },
  });
  files["observations/manifest.json"] = writeJson(base, "observations/manifest.json", {
    schema_version: 1,
    mode,
    run_id: runId,
    attempt,
    primary_cli_run_id: primaryCliRunId,
    repeat_cli_run_id: repeatCliRunId,
    input_set_version: inputSetVersion,
    repository: repo,
    requested_candidate_sha: candidateSha,
    actual_candidate_sha: candidateSha,
    github_workflow_sha: workflowSha,
    github_sha: workflowSha,
    workflow_sha: workflowSha,
    control_sha: controlSha,
    baseline_sha: controlSha,
    verifier_sha: controlSha,
    build_status: "succeeded",
    self_check_status: "passed",
    execution_status: "ok",
    execution_reason: "completed",
    expected_tgz_sha256: tgzSha,
    actual_tgz_sha256: tgzSha,
  });

  const demoRecord = {
    schema_version: 1,
    candidate_sha: candidateSha,
    tgz_sha256: tgzSha,
    input_set_version: inputSetVersion,
    scenario: "demo",
    case_id: "B01",
    run_id: runId,
    attempt,
    cli_run_id: primaryCliRunId,
    action: "demo",
    input_sha256: "1".repeat(64),
    technical_status: "ok",
    exit_code: 0,
    signal: null,
    stdout: '{"outcome":"Pass"}\n',
    stdout_truncated: false,
    stderr_safe: "",
    stderr_truncated: false,
    incomplete_data: false,
  };
  files["observations/observations/B01.json"] = writeJson(
    base,
    "observations/observations/B01.json",
    demoRecord,
  );
  files["observations/observations-repeat/B01.json"] = writeJson(
    base,
    "observations/observations-repeat/B01.json",
    {
      ...demoRecord,
      scenario: "demo_repeat",
      cli_run_id: repeatCliRunId,
    },
  );
  files["report/report.json"] = writeJson(base, "report/report.json", {
    schema_version: 1,
    mode,
    binding: {
      requested_candidate_sha: candidateSha,
      actual_candidate_sha: candidateSha,
      github_workflow_sha: workflowSha,
      github_sha: workflowSha,
      workflow_sha: workflowSha,
      control_sha: controlSha,
      primary_cli_run_id: primaryCliRunId,
      repeat_cli_run_id: repeatCliRunId,
      baseline_sha: controlSha,
      verifier_sha: controlSha,
      expected_tgz_sha256: tgzSha,
      actual_tgz_sha256: tgzSha,
      input_set_version: inputSetVersion,
      run_id: runId,
      attempt,
    },
    evidence_usable: true,
    candidate_behavior: "matches_expected",
    received_ids: ["B01"],
    missing_ids: [],
  });

  return {
    candidate_sha: candidateSha,
    attempt,
    control_sha: controlSha,
    archives: {
      build: { id: "100", sha256: "b".repeat(64) },
    },
    files,
  };
}

function makeControl(runMap, runOrder, primaryIds = ["B01"]) {
  return {
    version: "b9.2-v1",
    repository: "madman/sqf",
    mode: "standard",
    input_set_version: "b1.2-pilot-v1",
    primary_ids: primaryIds,
    runs: runMap,
    run_order: runOrder,
  };
}

test("import-ci pure modules have zero forbidden imports or runtime side effects", () => {
  const forbidden = ["node:", "process.", "Date.", "Math.random", "review/", "expected/"];
  const pureFiles = ["types.ts", "decode.ts", "evaluate.ts", "report.ts"];
  for (const name of pureFiles) {
    const source = readFileSync(resolve(process.cwd(), "src/import-ci", name), "utf8");
    for (const token of forbidden) {
      assert.equal(source.includes(token), false, `src/import-ci/${name} must not contain '${token}'`);
    }
  }
  const dirFiles = readdirSync(resolve(process.cwd(), "src/import-ci")).sort();
  assert.deepEqual(dirFiles, ["adapter.ts", "decode.ts", "evaluate.ts", "report.ts", "types.ts"]);
});

test("import-ci re-evaluates same run_id+attempt when bytes change (not skipped as duplicate)", () => {
  withTempWorkspace((dir) => {
    const runMeta = buildSyntheticH3Bundle(dir, "bundle-clean", "run-2");
    buildSyntheticH3Bundle(dir, "bundle-tampered", "run-2", {
      tgzBytes: Buffer.from("tampered-tgz-bytes", "utf8"),
    });
    writeJson(dir, "control.json", makeControl({ "run-2": runMeta }, ["run-2"]));
    writeJson(dir, "case.json", {
      version: "b9.2-v1",
      task_id: "T-RECHECK",
      deliveries: [
        { delivery_id: "D-FIRST", run_id: "run-2", attempt: "1", directory: "bundle-clean" },
        { delivery_id: "D-CHANGED", run_id: "run-2", attempt: "1", directory: "bundle-tampered" },
      ],
    });

    const res = runImportCi(["--control", "control.json", "--case", "case.json"], dir);
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout);
    assert.equal(out.steps.length, 2);
    assert.equal(out.steps[0].record, "current");
    assert.equal(out.steps[0].integrity, "verified");
    assert.equal(out.steps[0].usable_for_cli, true);
    assert.equal(out.steps[1].record, "current");
    assert.equal(out.steps[1].integrity, "invalid");
    assert.equal(out.steps[1].cause, "tgz_digest_mismatch");
    assert.equal(out.steps[1].usable_for_cli, false);
    assert.equal(out.steps[1].active_behavior, "unconfirmed");
  });
});

test("import-ci preserves semantics across renamed delivery_id and directory paths", () => {
  withTempWorkspace((dir) => {
    const runMeta = buildSyntheticH3Bundle(dir, "custom/nested/dir", "run-2");
    writeJson(dir, "control.json", makeControl({ "run-2": runMeta }, ["run-2"]));
    writeJson(dir, "case.json", {
      version: "b9.2-v1",
      task_id: "T-RENAME",
      deliveries: [
        {
          delivery_id: "ALT-DELIVERY-99",
          run_id: "run-2",
          attempt: "1",
          directory: "custom/nested/dir",
        },
      ],
    });

    const res = runImportCi(["--control", "control.json", "--case", "case.json"], dir);
    assert.equal(res.status, 0, res.stderr);
    const out = JSON.parse(res.stdout);
    assert.equal(out.steps[0].delivery_id, "ALT-DELIVERY-99");
    assert.equal(out.steps[0].integrity, "verified");
    assert.equal(out.steps[0].usable_for_cli, true);
    assert.deepEqual(out.steps[0].issues, []);
  });
});

test("import-ci flags corrupt JSON artifact, foreign attempt, extra record, and missing repeat", () => {
  withTempWorkspace((dir) => {
    const runMeta = buildSyntheticH3Bundle(dir, "b-corrupt", "run-2");
    writeRaw(join(dir, "b-corrupt"), "build/build-manifest.json", Buffer.from("{bad json", "utf8"));

    buildSyntheticH3Bundle(dir, "b-attempt", "run-2");
    writeJson(join(dir, "b-attempt"), "observations/observations/B01.json", {
      schema_version: 1,
      candidate_sha: runMeta.candidate_sha,
      tgz_sha256: sha256(Buffer.from("fake-tgz-bytes-do-not-extract", "utf8")),
      input_set_version: "b1.2-pilot-v1",
      scenario: "demo",
      case_id: "B01",
      run_id: "run-2",
      attempt: "99",
      cli_run_id: "cli-primary-1",
      action: "demo",
      input_sha256: "1".repeat(64),
      technical_status: "ok",
      exit_code: 0,
      signal: null,
      stdout: '{"outcome":"Pass"}\n',
      stdout_truncated: false,
      stderr_safe: "",
      stderr_truncated: false,
      incomplete_data: false,
    });

    buildSyntheticH3Bundle(dir, "b-extra", "run-2");
    writeJson(join(dir, "b-extra"), "observations/observations/EXTRA.json", {
      schema_version: 1,
      candidate_sha: runMeta.candidate_sha,
      tgz_sha256: sha256(Buffer.from("fake-tgz-bytes-do-not-extract", "utf8")),
      input_set_version: "b1.2-pilot-v1",
      scenario: "demo",
      case_id: "EXTRA",
      run_id: "run-2",
      attempt: "1",
      cli_run_id: "cli-primary-1",
      action: "demo",
      input_sha256: "2".repeat(64),
      technical_status: "ok",
      exit_code: 0,
      signal: null,
      stdout: '{"outcome":"Pass"}\n',
      stdout_truncated: false,
      stderr_safe: "",
      stderr_truncated: false,
      incomplete_data: false,
    });

    buildSyntheticH3Bundle(dir, "b-no-repeat", "run-2");
    rmSync(join(dir, "b-no-repeat", "observations/observations-repeat/B01.json"));

    writeJson(dir, "control.json", makeControl({ "run-2": runMeta }, ["run-2"]));

    const runOne = (deliveryDir) => {
      writeJson(dir, "case.json", {
        version: "b9.2-v1",
        task_id: `T-${deliveryDir}`,
        deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: deliveryDir }],
      });
      const res = runImportCi(["--control", "control.json", "--case", "case.json"], dir);
      assert.equal(res.status, 0, res.stderr);
      return JSON.parse(res.stdout).steps[0];
    };

    const sCorrupt = runOne("b-corrupt");
    assert.equal(sCorrupt.integrity, "invalid");
    assert.equal(sCorrupt.diagnostics.includes("json_invalid"), true);
    assert.equal(sCorrupt.diagnostics.includes("digest_mismatch"), true);
    assert.equal(sCorrupt.usable_for_cli, false);

    const sAttempt = runOne("b-attempt");
    assert.equal(sAttempt.integrity, "invalid");
    assert.equal(sAttempt.diagnostics.includes("attempt_mismatch"), true);
    assert.equal(sAttempt.usable_for_cli, false);

    const sExtra = runOne("b-extra");
    assert.equal(sExtra.integrity, "invalid");
    assert.equal(sExtra.diagnostics.includes("extra_id"), true);
    assert.equal(sExtra.diagnostics.includes("unexpected_file"), true);
    assert.equal(sExtra.usable_for_cli, false);

    const sNoRepeat = runOne("b-no-repeat");
    assert.equal(sNoRepeat.integrity, "incomplete");
    assert.equal(sNoRepeat.cause, "repeat_missing:B01");
    assert.equal(sNoRepeat.diagnostics.includes("repeat_missing:B01"), true);
    assert.equal(sNoRepeat.usable_for_cli, false);
  });
});

test("import-ci rejects invalid arguments, unreadable files, duplicate delivery_id, unknown run_id, duplicate JSON keys, traversal, and symlinks", () => {
  withTempWorkspace((dir) => {
    const runMeta = buildSyntheticH3Bundle(dir, "bundle", "run-2");
    writeJson(dir, "control.json", makeControl({ "run-2": runMeta }, ["run-2"]));

    // Arg errors -> exit 2, empty stdout
    for (const badArgs of [[], ["--control", "control.json"], ["--case", "case.json", "--extra", "x"]]) {
      const res = runImportCi(badArgs, dir);
      assert.equal(res.status, 2);
      assert.equal(res.stdout, "");
      assert.notEqual(res.stderr.trim(), "");
    }

    // Missing control or case -> exit 1, empty stdout
    writeJson(dir, "case.json", {
      version: "b9.2-v1",
      task_id: "T-OK",
      deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: "bundle" }],
    });
    const missCtrl = runImportCi(["--control", "nope.json", "--case", "case.json"], dir);
    assert.equal(missCtrl.status, 1);
    assert.equal(missCtrl.stdout, "");
    const missCase = runImportCi(["--control", "control.json", "--case", "nope.json"], dir);
    assert.equal(missCase.status, 1);
    assert.equal(missCase.stdout, "");

    // Duplicate delivery_id -> exit 2
    writeJson(dir, "dup-id.json", {
      version: "b9.2-v1",
      task_id: "T-DUP",
      deliveries: [
        { delivery_id: "D1", run_id: "run-2", attempt: "1", directory: "bundle" },
        { delivery_id: "D1", run_id: "run-2", attempt: "1", directory: "bundle" },
      ],
    });
    const resDup = runImportCi(["--control", "control.json", "--case", "dup-id.json"], dir);
    assert.equal(resDup.status, 2);
    assert.equal(resDup.stdout, "");

    // Unknown run_id -> exit 2
    writeJson(dir, "unk-run.json", {
      version: "b9.2-v1",
      task_id: "T-UNK",
      deliveries: [{ delivery_id: "D1", run_id: "unknown-run", attempt: "1", directory: "bundle" }],
    });
    const resUnk = runImportCi(["--control", "control.json", "--case", "unk-run.json"], dir);
    assert.equal(resUnk.status, 2);
    assert.equal(resUnk.stdout, "");

    // Path traversal -> exit 2
    writeJson(dir, "traversal.json", {
      version: "b9.2-v1",
      task_id: "T-TRAV",
      deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: "../outside" }],
    });
    const resTrav = runImportCi(["--control", "control.json", "--case", "traversal.json"], dir);
    assert.equal(resTrav.status, 2);
    assert.equal(resTrav.stdout, "");

    // Absolute path -> exit 2
    writeJson(dir, "abs.json", {
      version: "b9.2-v1",
      task_id: "T-ABS",
      deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: "/etc" }],
    });
    const resAbs = runImportCi(["--control", "control.json", "--case", "abs.json"], dir);
    assert.equal(resAbs.status, 2);
    assert.equal(resAbs.stdout, "");

    // Duplicate JSON key in case -> exit 2
    writeJson(
      dir,
      "dup-key.json",
      '{"version":"b9.2-v1","task_id":"T1","task_id":"T2","deliveries":[]}\n',
    );
    const resDupKey = runImportCi(["--control", "control.json", "--case", "dup-key.json"], dir);
    assert.equal(resDupKey.status, 2);
    assert.equal(resDupKey.stdout, "");

    // Unknown field in control -> exit 2
    writeJson(dir, "extra-ctrl.json", {
      ...makeControl({ "run-2": runMeta }, ["run-2"]),
      unexpected: true,
    });
    const resExtraCtrl = runImportCi(["--control", "extra-ctrl.json", "--case", "case.json"], dir);
    assert.equal(resExtraCtrl.status, 2);
    assert.equal(resExtraCtrl.stdout, "");

    // Symlink delivery directory -> exit 2
    symlinkSync(join(dir, "bundle"), join(dir, "bundle-link"));
    writeJson(dir, "sym.json", {
      version: "b9.2-v1",
      task_id: "T-SYM",
      deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: "bundle-link" }],
    });
    const resSym = runImportCi(["--control", "control.json", "--case", "sym.json"], dir);
    assert.equal(resSym.status, 2);
    assert.equal(resSym.stdout, "");
  });
});

test("import-ci B9.3 regressions: report contradictions, duplicates, not_run, no_repeat, and cross-doc workflow SHA mismatch", () => {
  withTempWorkspace((dir) => {
    const runWithSelfConsistentControl = (name, mutate) => {
      const bundleDir = join(dir, name);
      const runMeta = buildSyntheticH3Bundle(dir, name, "run-2");
      mutate(bundleDir, runMeta);
      writeJson(dir, `${name}-control.json`, makeControl({ "run-2": runMeta }, ["run-2"]));
      writeJson(dir, `${name}-case.json`, {
        version: "b9.2-v1",
        task_id: `T-${name}`,
        deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: name }],
      });
      const res = runImportCi(
        ["--control", `${name}-control.json`, "--case", `${name}-case.json`],
        dir,
      );
      assert.equal(res.status, 0, res.stderr);
      return JSON.parse(res.stdout).steps[0];
    };

    // P1-01a: contradiction (B01 in both received_ids and missing_ids)
    const sContra = runWithSelfConsistentControl("contradiction", (bDir, runMeta) => {
      const repPath = join(bDir, "report/report.json");
      const rep = JSON.parse(readFileSync(repPath, "utf8"));
      rep.missing_ids = ["B01"];
      runMeta.files["report/report.json"] = writeJson(bDir, "report/report.json", rep);
    });
    assert.equal(sContra.integrity, "invalid");
    assert.equal(sContra.usable_for_cli, false);
    assert.equal(sContra.active_behavior, "unconfirmed");
    assert.equal(sContra.diagnostics.includes("report_disagrees"), true);
    assert.equal(sContra.issues.length > 0, true);

    // P1-01b: repeated_id (duplicate B01 in received_ids)
    const sRepId = runWithSelfConsistentControl("repeated-id", (bDir, runMeta) => {
      const repPath = join(bDir, "report/report.json");
      const rep = JSON.parse(readFileSync(repPath, "utf8"));
      rep.received_ids = ["B01", "B01"];
      runMeta.files["report/report.json"] = writeJson(bDir, "report/report.json", rep);
    });
    assert.equal(sRepId.integrity, "invalid");
    assert.equal(sRepId.usable_for_cli, false);
    assert.equal(sRepId.active_behavior, "unconfirmed");
    assert.equal(sRepId.diagnostics.includes("report_disagrees"), true);

    // P1-02a: not_run (primary demo record not executed)
    const sNotRun = runWithSelfConsistentControl("not-run", (bDir, runMeta) => {
      const obsPath = join(bDir, "observations/observations/B01.json");
      const obs = JSON.parse(readFileSync(obsPath, "utf8"));
      obs.technical_status = "missing_artifact";
      obs.exit_code = null;
      obs.stdout = "";
      runMeta.files["observations/observations/B01.json"] = writeJson(
        bDir,
        "observations/observations/B01.json",
        obs,
      );
    });
    assert.equal(sNotRun.integrity, "invalid");
    assert.equal(sNotRun.usable_for_cli, false);
    assert.equal(sNotRun.active_behavior, "unconfirmed");
    assert.equal(sNotRun.diagnostics.includes("demo_not_executed:B01"), true);

    // P1-02b: no_repeat (repeat B01 absent from both disk and synthetic control.files)
    const sNoRep = runWithSelfConsistentControl("no-repeat", (bDir, runMeta) => {
      rmSync(join(bDir, "observations/observations-repeat/B01.json"));
      delete runMeta.files["observations/observations-repeat/B01.json"];
    });
    assert.equal(sNoRep.integrity, "incomplete");
    assert.equal(sNoRep.usable_for_cli, false);
    assert.equal(sNoRep.active_behavior, "unconfirmed");
    assert.equal(sNoRep.diagnostics.includes("repeat_missing:B01"), true);

    // P2: different_sha (github_workflow_sha diverges across documents)
    const sDiffSha = runWithSelfConsistentControl("different-sha", (bDir, runMeta) => {
      const mPath = join(bDir, "observations/manifest.json");
      const m = JSON.parse(readFileSync(mPath, "utf8"));
      m.github_workflow_sha = "f".repeat(64);
      runMeta.files["observations/manifest.json"] = writeJson(bDir, "observations/manifest.json", m);
    });
    assert.equal(sDiffSha.integrity, "invalid");
    assert.equal(sDiffSha.usable_for_cli, false);
    assert.equal(sDiffSha.diagnostics.includes("workflow_sha_mismatch"), true);
  });
});

test("import-ci B9.4 regressions: changed_repeat, incomplete_record, no_exec, no_reconcile, missing_list, wrong_list_type", () => {
  withTempWorkspace((dir) => {
    const runWithSelfConsistentControl = (name, mutate, primaryIds = ["B01"]) => {
      const bundleDir = join(dir, name);
      const runMeta = buildSyntheticH3Bundle(dir, name, "run-2");
      mutate(bundleDir, runMeta);
      writeJson(dir, `${name}-control.json`, makeControl({ "run-2": runMeta }, ["run-2"], primaryIds));
      writeJson(dir, `${name}-case.json`, {
        version: "b9.2-v1",
        task_id: `T-${name}`,
        deliveries: [{ delivery_id: "D1", run_id: "run-2", attempt: "1", directory: name }],
      });
      const res = runImportCi(
        ["--control", `${name}-control.json`, "--case", `${name}-case.json`],
        dir,
      );
      assert.equal(res.status, 0, res.stderr);
      return JSON.parse(res.stdout).steps[0];
    };

    // P1-01: changed_repeat (repeat stdout differs from primary stdout)
    const sChangedRep = runWithSelfConsistentControl("changed-repeat", (bDir, runMeta) => {
      const p = join(bDir, "observations/observations-repeat/B01.json");
      const rec = JSON.parse(readFileSync(p, "utf8"));
      rec.stdout = '{"outcome":"Fail"}\n';
      runMeta.files["observations/observations-repeat/B01.json"] = writeJson(
        bDir,
        "observations/observations-repeat/B01.json",
        rec,
      );
    });
    assert.equal(sChangedRep.integrity, "invalid");
    assert.equal(sChangedRep.usable_for_cli, false);
    assert.equal(sChangedRep.active_behavior, "unconfirmed");
    assert.equal(sChangedRep.diagnostics.includes("repeat_mismatch"), true);

    // P1-01: incomplete_record (primary B01 has incomplete_data=true)
    const sIncomplete = runWithSelfConsistentControl("incomplete-record", (bDir, runMeta) => {
      const p = join(bDir, "observations/observations/B01.json");
      const rec = JSON.parse(readFileSync(p, "utf8"));
      rec.incomplete_data = true;
      runMeta.files["observations/observations/B01.json"] = writeJson(
        bDir,
        "observations/observations/B01.json",
        rec,
      );
    });
    assert.equal(sIncomplete.integrity, "invalid");
    assert.equal(sIncomplete.usable_for_cli, false);
    assert.equal(sIncomplete.active_behavior, "unconfirmed");
    assert.equal(sIncomplete.counts.demo_executed, 0);
    assert.equal(sIncomplete.diagnostics.includes("demo_not_executed:B01"), true);

    // P1-01: no_exec (execution_status='partial' in observations/manifest.json)
    const sNoExec = runWithSelfConsistentControl("no-exec", (bDir, runMeta) => {
      const p = join(bDir, "observations/manifest.json");
      const m = JSON.parse(readFileSync(p, "utf8"));
      m.execution_status = "partial";
      runMeta.files["observations/manifest.json"] = writeJson(bDir, "observations/manifest.json", m);
    });
    assert.equal(sNoExec.integrity, "invalid");
    assert.equal(sNoExec.usable_for_cli, false);
    assert.equal(sNoExec.active_behavior, "unconfirmed");
    assert.equal(sNoExec.diagnostics.includes("execution_not_ok"), true);

    // P1-01: no_reconcile (reconcile record REC-BASE is missing_artifact)
    const sNoRec = runWithSelfConsistentControl(
      "no-reconcile",
      (bDir, runMeta) => {
        const recPath = "observations/observations/REC-BASE.json";
        const b01 = JSON.parse(readFileSync(join(bDir, "observations/observations/B01.json"), "utf8"));
        runMeta.files[recPath] = writeJson(bDir, recPath, {
          ...b01,
          scenario: "reconcile",
          case_id: "REC-BASE",
          action: "reconcile",
          technical_status: "missing_artifact",
          exit_code: null,
          stdout: "",
        });
        const rep = JSON.parse(readFileSync(join(bDir, "report/report.json"), "utf8"));
        rep.received_ids = ["B01", "REC-BASE"];
        runMeta.files["report/report.json"] = writeJson(bDir, "report/report.json", rep);
      },
      ["B01", "REC-BASE"],
    );
    assert.equal(sNoRec.integrity, "invalid");
    assert.equal(sNoRec.usable_for_cli, false);
    assert.equal(sNoRec.active_behavior, "unconfirmed");
    assert.equal(sNoRec.diagnostics.includes("record_not_executed:REC-BASE"), true);

    // P1-02: missing_list (received_ids deleted from report.json)
    const sMissList = runWithSelfConsistentControl("missing-list", (bDir, runMeta) => {
      const rep = JSON.parse(readFileSync(join(bDir, "report/report.json"), "utf8"));
      delete rep.received_ids;
      runMeta.files["report/report.json"] = writeJson(bDir, "report/report.json", rep);
    });
    assert.equal(sMissList.integrity, "invalid");
    assert.equal(sMissList.usable_for_cli, false);
    assert.equal(sMissList.active_behavior, "unconfirmed");
    assert.equal(sMissList.diagnostics.includes("schema_invalid"), true);

    // P1-02: wrong_list_type (missing_ids is a string instead of array)
    const sWrongType = runWithSelfConsistentControl("wrong-list-type", (bDir, runMeta) => {
      const rep = JSON.parse(readFileSync(join(bDir, "report/report.json"), "utf8"));
      rep.missing_ids = "B01";
      runMeta.files["report/report.json"] = writeJson(bDir, "report/report.json", rep);
    });
    assert.equal(sWrongType.integrity, "invalid");
    assert.equal(sWrongType.usable_for_cli, false);
    assert.equal(sWrongType.active_behavior, "unconfirmed");
    assert.equal(sWrongType.diagnostics.includes("schema_invalid"), true);
  });
});
