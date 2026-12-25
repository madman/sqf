#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { basename, join, resolve } from "node:path";
import { inspectTarball } from "./build-check.mjs";
import {
  parseExactJsonBytes,
  serializeExactJson,
  sha256Bytes,
  sha256File,
  truncateUtf8Safe,
} from "./json.mjs";

const MAX_STDOUT_BYTES = 128 * 1024;
const MAX_STDERR_BYTES = 16 * 1024;
const DEFAULT_TIMEOUT_MS = 10_000;

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (
      token === "--build-manifest" ||
      token === "--tgz" ||
      token === "--expectations" ||
      token === "--out-dir" ||
      token === "--mode" ||
      token === "--run-id" ||
      token === "--attempt" ||
      token === "--timeout-ms" ||
      token === "--expected-tgz-sha256"
    ) {
      const value = argv[i + 1];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`Missing value for ${token}`);
      }
      args[token.slice(2)] = value;
      i += 1;
    } else {
      throw new Error(`Unknown argument: ${token}`);
    }
  }
  return args;
}

function getNpmVersion() {
  const res = spawnSync("npm", ["--version"], { encoding: "utf8" });
  return res.status === 0 ? res.stdout.trim() : "unknown";
}

function installTarballIsolated(tgzPath, workDir) {
  const prefixDir = join(workDir, "prefix");
  const cacheDir = join(workDir, "npm-cache");
  mkdirSync(prefixDir, { recursive: true });
  mkdirSync(cacheDir, { recursive: true });

  const installRes = spawnSync(
    "npm",
    ["install", "--offline", "--ignore-scripts", "--no-audit", "--no-fund", "--prefix", prefixDir, tgzPath],
    {
      cwd: workDir,
      env: { ...process.env, npm_config_cache: cacheDir },
      encoding: "utf8",
      timeout: 60_000,
    },
  );
  if (installRes.status !== 0) {
    return {
      ok: false,
      reason: "npm_install_failed",
      stderr: truncateUtf8Safe(installRes.stderr, MAX_STDERR_BYTES).text,
      cliPath: null,
    };
  }
  const cliPath = join(prefixDir, "node_modules", "sqf", "dist", "cli.js");
  if (!existsSync(cliPath)) {
    return {
      ok: false,
      reason: "installed_cli_missing",
      stderr: `Expected ${cliPath}`,
      cliPath: null,
    };
  }
  return { ok: true, reason: "ok", stderr: "", cliPath };
}

export function classifyCliExecution(res, maxStdoutBytes = MAX_STDOUT_BYTES, maxStderrBytes = MAX_STDERR_BYTES) {
  const stdoutRaw = typeof res.stdout === "string" ? res.stdout : "";
  const stderrRaw = typeof res.stderr === "string" ? res.stderr : "";
  const stdoutTrunc = truncateUtf8Safe(stdoutRaw, maxStdoutBytes);
  const stderrTrunc = truncateUtf8Safe(stderrRaw, maxStderrBytes);

  if (res.error) {
    const isTimeout = res.error.code === "ETIMEDOUT";
    return {
      technical_status: isTimeout ? "timeout" : "spawn_error",
      exit_code: res.status ?? null,
      signal: res.signal ?? null,
      stdout: stdoutTrunc.text,
      stdout_truncated: stdoutTrunc.truncated,
      stderr_safe: truncateUtf8Safe(stderrTrunc.text || res.error.message, maxStderrBytes).text,
      stderr_truncated: stderrTrunc.truncated,
      incomplete_data: true,
    };
  }
  if (res.signal) {
    return {
      technical_status: "timeout",
      exit_code: res.status ?? null,
      signal: res.signal,
      stdout: stdoutTrunc.text,
      stdout_truncated: stdoutTrunc.truncated,
      stderr_safe: stderrTrunc.text,
      stderr_truncated: stderrTrunc.truncated,
      incomplete_data: true,
    };
  }
  if (res.status !== 0) {
    return {
      technical_status: "nonzero_exit",
      exit_code: res.status,
      signal: null,
      stdout: stdoutTrunc.text,
      stdout_truncated: stdoutTrunc.truncated,
      stderr_safe: stderrTrunc.text,
      stderr_truncated: stderrTrunc.truncated,
      incomplete_data: stdoutTrunc.truncated || stderrTrunc.truncated,
    };
  }
  if (stdoutTrunc.byteLength === 0 || stdoutRaw.trim().length === 0) {
    return {
      technical_status: "missing_stdout",
      exit_code: 0,
      signal: null,
      stdout: "",
      stdout_truncated: false,
      stderr_safe: stderrTrunc.text,
      stderr_truncated: stderrTrunc.truncated,
      incomplete_data: true,
    };
  }
  if (stdoutTrunc.truncated) {
    return {
      technical_status: "truncated_output",
      exit_code: 0,
      signal: null,
      stdout: stdoutTrunc.text,
      stdout_truncated: true,
      stderr_safe: stderrTrunc.text,
      stderr_truncated: stderrTrunc.truncated,
      incomplete_data: true,
    };
  }
  try {
    parseExactJsonBytes(Buffer.from(stdoutRaw, "utf8"));
  } catch {
    return {
      technical_status: "invalid_json",
      exit_code: 0,
      signal: null,
      stdout: stdoutTrunc.text,
      stdout_truncated: false,
      stderr_safe: stderrTrunc.text,
      stderr_truncated: stderrTrunc.truncated,
      incomplete_data: true,
    };
  }
  return {
    technical_status: "ok",
    exit_code: 0,
    signal: null,
    stdout: stdoutTrunc.text,
    stdout_truncated: false,
    stderr_safe: stderrTrunc.text,
    stderr_truncated: stderrTrunc.truncated,
    incomplete_data: false,
  };
}

function makeObservationBase({
  candidateSha,
  tgzSha256,
  inputSetVersion,
  scenario,
  caseId,
  runId,
  attempt,
  action,
  inputSha256,
}) {
  return {
    schema_version: 1,
    candidate_sha: candidateSha,
    tgz_sha256: tgzSha256,
    input_set_version: inputSetVersion,
    scenario,
    case_id: caseId,
    run_id: runId,
    attempt,
    action,
    input_sha256: inputSha256,
  };
}

function runCliCase({
  cliPath,
  inputDir,
  fileName,
  payloadBytes,
  meta,
  timeoutMs,
}) {
  const inputPath = join(inputDir, fileName);
  writeFileSync(inputPath, payloadBytes);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const res = spawnSync(process.execPath, [cliPath, meta.action === "demo" ? "demo" : "reconcile", inputPath], {
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 4 * 1024 * 1024,
  });
  const finishedAt = new Date().toISOString();
  const classified = classifyCliExecution(res);
  return {
    ...meta,
    ...classified,
    started_at: startedAt,
    finished_at: finishedAt,
    duration_ms: Date.now() - t0,
  };
}

function writeObservation(obsDir, obs, suffix = "") {
  const filename = suffix ? `${obs.case_id}.${suffix}.json` : `${obs.case_id}.json`;
  writeFileSync(join(obsDir, filename), serializeExactJson(obs) + "\n", "utf8");
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`pilot-execute: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  const outDir = resolve(args["out-dir"] ?? join(process.cwd(), "pilot-exec-out"));
  const obsDir = join(outDir, "observations");
  const repeatDir = join(outDir, "observations-repeat");
  mkdirSync(obsDir, { recursive: true });
  mkdirSync(repeatDir, { recursive: true });

  const expectationsPath = resolve(args.expectations ?? join(process.cwd(), "ci/pilot/expectations.json"));
  const expectations = parseExactJsonBytes(readFileSync(expectationsPath));
  const inputSetVersion = expectations.input_set_version;

  let buildManifest = null;
  if (args["build-manifest"] && existsSync(args["build-manifest"])) {
    buildManifest = parseExactJsonBytes(readFileSync(args["build-manifest"]));
  }

  const mode = args.mode ?? buildManifest?.mode ?? "standard";
  const runId = args["run-id"] ?? buildManifest?.run_id ?? "local";
  const attempt = args.attempt ?? buildManifest?.attempt ?? "1";
  const candidateSha = buildManifest?.actual_candidate_sha ?? null;
  const timeoutMs = args["timeout-ms"] ? Number.parseInt(args["timeout-ms"], 10) : DEFAULT_TIMEOUT_MS;
  const expectedTgzSha = args["expected-tgz-sha256"] ?? buildManifest?.package?.sha256 ?? null;
  const tgzPath = args.tgz ? resolve(args.tgz) : buildManifest?.package?.path ?? null;

  const startedAt = new Date().toISOString();
  const commands = [];
  let tgzInspection = null;
  let actualTgzSha = null;
  let execStatus = "ok";
  let execReason = "completed";

  // Verify tarball presence, digest, size, and allowed contents BEFORE installing.
  if (!tgzPath || !existsSync(tgzPath)) {
    execStatus = "missing_artifact";
    execReason = "tgz_missing";
  } else {
    tgzInspection = inspectTarball(tgzPath);
    actualTgzSha = tgzInspection.sha256;
    if (!tgzInspection.ok) {
      execStatus = "invalid_artifact";
      execReason = `tarball_${tgzInspection.reason}`;
    } else if (expectedTgzSha && actualTgzSha !== expectedTgzSha) {
      execStatus = "digest_mismatch";
      execReason = "tgz_sha256_mismatch";
    }
  }

  if (execStatus !== "ok") {
    // Emit explicit missing_artifact / not_executed records so Verification never guesses.
    for (const tc of expectations.demo_cases) {
      const payloadBytes = Buffer.from(
        serializeExactJson({ ...expectations.demo_defaults, ...tc.override }, 0) + "\n",
        "utf8",
      );
      writeObservation(obsDir, {
        ...makeObservationBase({
          candidateSha,
          tgzSha256: actualTgzSha,
          inputSetVersion,
          scenario: "demo",
          caseId: tc.id,
          runId,
          attempt,
          action: "demo",
          inputSha256: sha256Bytes(payloadBytes),
        }),
        technical_status: "missing_artifact",
        exit_code: null,
        signal: null,
        stdout: "",
        stdout_truncated: false,
        stderr_safe: execReason,
        stderr_truncated: false,
        incomplete_data: true,
        started_at: startedAt,
        finished_at: new Date().toISOString(),
        duration_ms: 0,
      });
    }
    const manifest = {
      schema_version: 1,
      mode,
      run_id: runId,
      attempt,
      input_set_version: inputSetVersion,
      repository: buildManifest?.repository ?? "madman/sqf",
      requested_candidate_sha: buildManifest?.requested_candidate_sha ?? null,
      actual_candidate_sha: candidateSha,
      workflow_sha: buildManifest?.workflow_sha ?? null,
      baseline_sha: buildManifest?.baseline_sha ?? null,
      verifier_sha: buildManifest?.verifier_sha ?? null,
      build_status: buildManifest?.build_status ?? "unknown",
      self_check_status: buildManifest?.self_check_status ?? "unknown",
      execution_status: execStatus,
      execution_reason: execReason,
      expected_tgz_sha256: expectedTgzSha,
      actual_tgz_sha256: actualTgzSha,
      tgz_filename: tgzPath ? basename(tgzPath) : null,
      tgz_size_bytes: tgzInspection?.size_bytes ?? null,
      runtime: {
        node: process.version,
        npm: getNpmVersion(),
        platform: os.platform(),
        arch: os.arch(),
        cpus: os.cpus().length,
      },
      commands,
      started_at: startedAt,
      finished_at: new Date().toISOString(),
    };
    writeFileSync(join(outDir, "manifest.json"), serializeExactJson(manifest) + "\n", "utf8");
    return 1;
  }

  const workDir = mkdtempSync(join(os.tmpdir(), "sqf-pilot-exec-"));
  try {
    const install = installTarballIsolated(tgzPath, workDir);
    if (!install.ok) {
      execStatus = "install_failed";
      execReason = install.reason;
      const manifest = {
        schema_version: 1,
        mode,
        run_id: runId,
        attempt,
        input_set_version: inputSetVersion,
        repository: buildManifest?.repository ?? "madman/sqf",
        requested_candidate_sha: buildManifest?.requested_candidate_sha ?? null,
        actual_candidate_sha: candidateSha,
        workflow_sha: buildManifest?.workflow_sha ?? null,
        baseline_sha: buildManifest?.baseline_sha ?? null,
        verifier_sha: buildManifest?.verifier_sha ?? null,
        build_status: buildManifest?.build_status ?? "unknown",
        self_check_status: buildManifest?.self_check_status ?? "unknown",
        execution_status: execStatus,
        execution_reason: execReason,
        expected_tgz_sha256: expectedTgzSha,
        actual_tgz_sha256: actualTgzSha,
        tgz_filename: basename(tgzPath),
        tgz_size_bytes: tgzInspection.size_bytes,
        install_stderr: install.stderr,
        runtime: {
          node: process.version,
          npm: getNpmVersion(),
          platform: os.platform(),
          arch: os.arch(),
          cpus: os.cpus().length,
        },
        commands,
        started_at: startedAt,
        finished_at: new Date().toISOString(),
      };
      writeFileSync(join(outDir, "manifest.json"), serializeExactJson(manifest) + "\n", "utf8");
      return 1;
    }

    const inputDir = join(workDir, "inputs");
    mkdirSync(inputDir, { recursive: true });
    commands.push("sqf demo <input.json> (B01-B09 + repeat)");
    commands.push("sqf reconcile <input.json> (REC-BASE, REC-CONFLICT, REC-INT64, ACC-*)");

    // 1. Demo cases B01-B09 (inputs only — NO expected answers passed to CLI)
    const stopAfterB03 = mode === "ci06_stop_after_b03";
    let stopped = false;
    for (const tc of expectations.demo_cases) {
      const payloadBytes = Buffer.from(
        serializeExactJson({ ...expectations.demo_defaults, ...tc.override }, 0) + "\n",
        "utf8",
      );
      const inputSha = sha256Bytes(payloadBytes);
      const meta = makeObservationBase({
        candidateSha,
        tgzSha256: actualTgzSha,
        inputSetVersion,
        scenario: "demo",
        caseId: tc.id,
        runId,
        attempt,
        action: "demo",
        inputSha256: inputSha,
      });

      if (stopped) {
        writeObservation(obsDir, {
          ...meta,
          technical_status: "not_executed",
          exit_code: null,
          signal: null,
          stdout: "",
          stdout_truncated: false,
          stderr_safe: "execution_stopped_after_B03",
          stderr_truncated: false,
          incomplete_data: true,
          started_at: null,
          finished_at: null,
          duration_ms: 0,
        });
        continue;
      }

      const obs = runCliCase({
        cliPath: install.cliPath,
        inputDir,
        fileName: `${tc.id}.json`,
        payloadBytes,
        meta,
        timeoutMs,
      });
      writeObservation(obsDir, obs);

      if (stopAfterB03 && tc.id === "B03") {
        stopped = true;
      }
    }

    // 2. Byte-identical repeat run of B01-B09 under identical conditions (unless stopped)
    if (!stopped) {
      for (const tc of expectations.demo_cases) {
        const payloadBytes = Buffer.from(
          serializeExactJson({ ...expectations.demo_defaults, ...tc.override }, 0) + "\n",
          "utf8",
        );
        const inputSha = sha256Bytes(payloadBytes);
        const meta = makeObservationBase({
          candidateSha,
          tgzSha256: actualTgzSha,
          inputSetVersion,
          scenario: "demo_repeat",
          caseId: tc.id,
          runId,
          attempt,
          action: "demo",
          inputSha256: inputSha,
        });
        const obs = runCliCase({
          cliPath: install.cliPath,
          inputDir,
          fileName: `${tc.id}.repeat.json`,
          payloadBytes,
          meta,
          timeoutMs,
        });
        writeObservation(repeatDir, obs);
      }
    }

    // 3. Controlled reconcile cases
    for (const rc of expectations.reconcile_cases) {
      const payloadBytes = Buffer.from(serializeExactJson(rc.input, 0) + "\n", "utf8");
      const meta = makeObservationBase({
        candidateSha,
        tgzSha256: actualTgzSha,
        inputSetVersion,
        scenario: "reconcile",
        caseId: rc.id,
        runId,
        attempt,
        action: "reconcile",
        inputSha256: sha256Bytes(payloadBytes),
      });
      if (stopped) {
        writeObservation(obsDir, {
          ...meta,
          technical_status: "not_executed",
          exit_code: null,
          signal: null,
          stdout: "",
          stdout_truncated: false,
          stderr_safe: "execution_stopped_after_B03",
          stderr_truncated: false,
          incomplete_data: true,
          started_at: null,
          finished_at: null,
          duration_ms: 0,
        });
        continue;
      }
      const obs = runCliCase({
        cliPath: install.cliPath,
        inputDir,
        fileName: `${rc.id}.json`,
        payloadBytes,
        meta,
        timeoutMs,
      });
      writeObservation(obsDir, obs);
    }

    // 4. Controlled acceptance reconcile inputs (for replay verifier without running candidate)
    for (const ac of expectations.acceptance_cases) {
      const allResults = ac.late_stale_result
        ? [...ac.results, ac.late_stale_result]
        : ac.results;
      const payloadBytes = Buffer.from(
        serializeExactJson({ obligations: ac.plan_obligations, results: allResults }, 0) + "\n",
        "utf8",
      );
      const meta = makeObservationBase({
        candidateSha,
        tgzSha256: actualTgzSha,
        inputSetVersion,
        scenario: "acceptance",
        caseId: ac.id,
        runId,
        attempt,
        action: "acceptance-reconcile",
        inputSha256: sha256Bytes(payloadBytes),
      });
      if (stopped) {
        writeObservation(obsDir, {
          ...meta,
          technical_status: "not_executed",
          exit_code: null,
          signal: null,
          stdout: "",
          stdout_truncated: false,
          stderr_safe: "execution_stopped_after_B03",
          stderr_truncated: false,
          incomplete_data: true,
          started_at: null,
          finished_at: null,
          duration_ms: 0,
        });
        continue;
      }
      const obs = runCliCase({
        cliPath: install.cliPath,
        inputDir,
        fileName: `${ac.id}.json`,
        payloadBytes,
        meta,
        timeoutMs,
      });
      writeObservation(obsDir, obs);
    }

    if (stopped) {
      execStatus = "partial";
      execReason = "controlled_stop_after_b03";
    }
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }

  const manifest = {
    schema_version: 1,
    mode,
    run_id: runId,
    attempt,
    input_set_version: inputSetVersion,
    repository: buildManifest?.repository ?? "madman/sqf",
    requested_candidate_sha: buildManifest?.requested_candidate_sha ?? null,
    actual_candidate_sha: candidateSha,
    workflow_sha: buildManifest?.workflow_sha ?? null,
    baseline_sha: buildManifest?.baseline_sha ?? null,
    verifier_sha: buildManifest?.verifier_sha ?? null,
    build_status: buildManifest?.build_status ?? "unknown",
    self_check_status: buildManifest?.self_check_status ?? "unknown",
    execution_status: execStatus,
    execution_reason: execReason,
    expected_tgz_sha256: expectedTgzSha,
    actual_tgz_sha256: actualTgzSha,
    tgz_filename: basename(tgzPath),
    tgz_size_bytes: tgzInspection.size_bytes,
    runtime: {
      node: process.version,
      npm: getNpmVersion(),
      platform: os.platform(),
      arch: os.arch(),
      cpus: os.cpus().length,
    },
    commands,
    started_at: startedAt,
    finished_at: new Date().toISOString(),
  };
  writeFileSync(join(outDir, "manifest.json"), serializeExactJson(manifest) + "\n", "utf8");
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = main();
}
