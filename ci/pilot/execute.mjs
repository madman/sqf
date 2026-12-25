#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { basename, dirname, join, resolve } from "node:path";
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
      token === "--inputs" ||
      token === "--expectations" ||
      token === "--out-dir" ||
      token === "--mode" ||
      token === "--run-id" ||
      token === "--attempt" ||
      token === "--timeout-ms" ||
      token === "--expected-tgz-sha256" ||
      token === "--foreign-tgz"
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

function verifyArtifactGate(tgzPath, expectedSha256) {
  if (!tgzPath || !existsSync(tgzPath)) {
    return { ok: false, status: "missing_artifact", reason: "tgz_missing", sha256: null, size_bytes: null };
  }
  const inspected = inspectTarball(tgzPath);
  if (!inspected.ok) {
    return {
      ok: false,
      status: "invalid_artifact",
      reason: `tarball_${inspected.reason}`,
      sha256: inspected.sha256,
      size_bytes: inspected.size_bytes,
    };
  }
  if (expectedSha256 && inspected.sha256 !== expectedSha256) {
    return {
      ok: false,
      status: "digest_mismatch",
      reason: "tgz_sha256_mismatch",
      sha256: inspected.sha256,
      size_bytes: inspected.size_bytes,
    };
  }
  return {
    ok: true,
    status: "ok",
    reason: "ok",
    sha256: inspected.sha256,
    size_bytes: inspected.size_bytes,
  };
}

function listVisibleControlFiles(inputsPath) {
  const dir = dirname(inputsPath);
  if (!existsSync(dir)) return [];
  try {
    return readdirSync(dir).sort();
  } catch {
    return [];
  }
}

function runForeignTgzDigestProbe(expectedTgzSha, foreignTgzArg, tempDir) {
  let foreignPath = foreignTgzArg ? resolve(foreignTgzArg) : null;
  let source = "provided";
  if (!foreignPath) {
    // Build a minimal valid foreign tarball in tempDir to exercise the real digest gate.
    const pkgDir = join(tempDir, "foreign-pkg", "package", "dist");
    mkdirSync(pkgDir, { recursive: true });
    writeFileSync(join(pkgDir, "cli.js"), "#!/usr/bin/env node\nconsole.log('{}');\n", "utf8");
    writeFileSync(
      join(tempDir, "foreign-pkg", "package", "package.json"),
      JSON.stringify({ name: "sqf", version: "0.0.0-foreign", bin: { sqf: "dist/cli.js" } }),
      "utf8",
    );
    foreignPath = join(tempDir, "sqf-foreign-probe.tgz");
    const tarRes = spawnSync("tar", ["-czf", foreignPath, "-C", join(tempDir, "foreign-pkg"), "package"], {
      encoding: "utf8",
    });
    if (tarRes.status !== 0) {
      return {
        attempted: true,
        rejected: false,
        source: "synthetic_probe_failed",
        reason: "tar_create_failed",
        expected_sha256: expectedTgzSha,
        foreign_sha256: null,
      };
    }
    source = "synthetic_foreign_probe";
  }

  const gate = verifyArtifactGate(foreignPath, expectedTgzSha);
  return {
    attempted: true,
    rejected: !gate.ok && gate.status === "digest_mismatch",
    source,
    gate_status: gate.status,
    reason: gate.reason,
    expected_sha256: expectedTgzSha,
    foreign_sha256: gate.sha256,
  };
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
  cliRunId,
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
    cli_run_id: cliRunId,
    action,
    input_sha256: inputSha256,
  };
}

function runCliCase({ cliPath, inputDir, fileName, payloadBytes, meta, timeoutMs }) {
  const inputPath = join(inputDir, fileName);
  writeFileSync(inputPath, payloadBytes);
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const res = spawnSync(
    process.execPath,
    [cliPath, meta.action === "demo" ? "demo" : "reconcile", inputPath],
    {
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 4 * 1024 * 1024,
    },
  );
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

function buildManifest({
  mode,
  runId,
  attempt,
  primaryCliRunId,
  repeatCliRunId,
  inputSetVersion,
  buildManifest,
  candidateSha,
  execStatus,
  execReason,
  expectedTgzSha,
  actualTgzSha,
  tgzPath,
  tgzSizeBytes,
  commands,
  startedAt,
  visibleControlFiles,
  foreignTgzCheck,
  installStderr,
}) {
  return {
    schema_version: 1,
    mode,
    run_id: runId,
    attempt,
    primary_cli_run_id: primaryCliRunId ?? null,
    repeat_cli_run_id: repeatCliRunId ?? null,
    input_set_version: inputSetVersion,
    repository: buildManifest?.repository ?? "madman/sqf",
    requested_candidate_sha: buildManifest?.requested_candidate_sha ?? null,
    actual_candidate_sha: candidateSha,
    github_workflow_sha: buildManifest?.github_workflow_sha ?? buildManifest?.workflow_sha ?? null,
    github_sha: buildManifest?.github_sha ?? null,
    workflow_sha: buildManifest?.workflow_sha ?? null,
    control_sha: buildManifest?.control_sha ?? buildManifest?.workflow_sha ?? null,
    baseline_sha: buildManifest?.baseline_sha ?? null,
    verifier_sha: buildManifest?.verifier_sha ?? null,
    build_status: buildManifest?.build_status ?? "unknown",
    self_check_status: buildManifest?.self_check_status ?? "unknown",
    execution_status: execStatus,
    execution_reason: execReason,
    expected_tgz_sha256: expectedTgzSha,
    actual_tgz_sha256: actualTgzSha,
    tgz_filename: tgzPath ? basename(tgzPath) : null,
    tgz_size_bytes: tgzSizeBytes,
    visible_control_files: visibleControlFiles,
    expectations_visible_to_execution: visibleControlFiles.includes("expectations.json"),
    foreign_tgz_check: foreignTgzCheck ?? null,
    ...(installStderr ? { install_stderr: installStderr } : {}),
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

  // Prefer input-only file (no expected answers present on execution runner).
  const defaultInputs = join(process.cwd(), "ci/pilot/inputs.json");
  const inputsPath = resolve(args.inputs ?? args.expectations ?? defaultInputs);
  const inputSet = parseExactJsonBytes(readFileSync(inputsPath));
  const inputSetVersion = inputSet.input_set_version;
  const visibleControlFiles = listVisibleControlFiles(inputsPath);

  let buildManifestObj = null;
  if (args["build-manifest"] && existsSync(args["build-manifest"])) {
    buildManifestObj = parseExactJsonBytes(readFileSync(args["build-manifest"]));
  }

  const mode = args.mode ?? buildManifestObj?.mode ?? "standard";
  const runId = args["run-id"] ?? buildManifestObj?.run_id ?? "local";
  const attempt = args.attempt ?? buildManifestObj?.attempt ?? "1";
  const candidateSha = buildManifestObj?.actual_candidate_sha ?? null;
  const timeoutMs = args["timeout-ms"] ? Number.parseInt(args["timeout-ms"], 10) : DEFAULT_TIMEOUT_MS;
  const expectedTgzSha = args["expected-tgz-sha256"] ?? buildManifestObj?.package?.sha256 ?? null;
  const tgzPath = args.tgz ? resolve(args.tgz) : buildManifestObj?.package?.path ?? null;

  const startedAt = new Date().toISOString();
  const commands = [];
  const primaryCliRunId = randomUUID();
  const repeatCliRunId = randomUUID();

  const gate = verifyArtifactGate(tgzPath, expectedTgzSha);
  let execStatus = gate.ok ? "ok" : gate.status;
  let execReason = gate.ok ? "completed" : gate.reason;
  const actualTgzSha = gate.sha256;
  let foreignTgzCheck = null;

  if (!gate.ok) {
    for (const tc of inputSet.demo_cases) {
      const payloadBytes = Buffer.from(
        serializeExactJson({ ...inputSet.demo_defaults, ...tc.override }, 0) + "\n",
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
          cliRunId: primaryCliRunId,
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
    writeFileSync(
      join(outDir, "manifest.json"),
      serializeExactJson(
        buildManifest({
          mode,
          runId,
          attempt,
          primaryCliRunId,
          repeatCliRunId: null,
          inputSetVersion,
          buildManifest: buildManifestObj,
          candidateSha,
          execStatus,
          execReason,
          expectedTgzSha,
          actualTgzSha,
          tgzPath,
          tgzSizeBytes: gate.size_bytes,
          commands,
          startedAt,
          visibleControlFiles,
          foreignTgzCheck,
        }),
      ) + "\n",
      "utf8",
    );
    return 1;
  }

  const workDir = mkdtempSync(join(os.tmpdir(), "sqf-pilot-exec-"));
  try {
    if (mode === "ci05_stale_and_foreign") {
      foreignTgzCheck = runForeignTgzDigestProbe(expectedTgzSha ?? actualTgzSha, args["foreign-tgz"], workDir);
      commands.push("foreign-tgz digest gate probe (must reject with tgz_sha256_mismatch)");
    }

    const install = installTarballIsolated(tgzPath, workDir);
    if (!install.ok) {
      execStatus = "install_failed";
      execReason = install.reason;
      writeFileSync(
        join(outDir, "manifest.json"),
        serializeExactJson(
          buildManifest({
            mode,
            runId,
            attempt,
            inputSetVersion,
            buildManifest: buildManifestObj,
            candidateSha,
            execStatus,
            execReason,
            expectedTgzSha,
            actualTgzSha,
            tgzPath,
            tgzSizeBytes: gate.size_bytes,
            commands,
            startedAt,
            visibleControlFiles,
            foreignTgzCheck,
            installStderr: install.stderr,
          }),
        ) + "\n",
        "utf8",
      );
      return 1;
    }

    const inputDir = join(workDir, "inputs");
    mkdirSync(inputDir, { recursive: true });
    commands.push("sqf demo <input.json> (B01-B09 + repeat)");
    commands.push("sqf reconcile <input.json> (REC-BASE, REC-CONFLICT, REC-INT64, ACC-*)");

    const stopAfterB03 = mode === "ci06_stop_after_b03";
    let stopped = false;

    for (const tc of inputSet.demo_cases) {
      const payloadBytes = Buffer.from(
        serializeExactJson({ ...inputSet.demo_defaults, ...tc.override }, 0) + "\n",
        "utf8",
      );
      const meta = makeObservationBase({
        candidateSha,
        tgzSha256: actualTgzSha,
        inputSetVersion,
        scenario: "demo",
        caseId: tc.id,
        runId,
        attempt,
        cliRunId: primaryCliRunId,
        action: "demo",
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

    if (!stopped) {
      for (const tc of inputSet.demo_cases) {
        const payloadBytes = Buffer.from(
          serializeExactJson({ ...inputSet.demo_defaults, ...tc.override }, 0) + "\n",
          "utf8",
        );
        const meta = makeObservationBase({
          candidateSha,
          tgzSha256: actualTgzSha,
          inputSetVersion,
          scenario: "demo_repeat",
          caseId: tc.id,
          runId,
          attempt,
          cliRunId: repeatCliRunId,
          action: "demo",
          inputSha256: sha256Bytes(payloadBytes),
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

    for (const rc of inputSet.reconcile_cases) {
      const payloadBytes = Buffer.from(serializeExactJson(rc.input, 0) + "\n", "utf8");
      const meta = makeObservationBase({
        candidateSha,
        tgzSha256: actualTgzSha,
        inputSetVersion,
        scenario: "reconcile",
        caseId: rc.id,
        runId,
        attempt,
        cliRunId: primaryCliRunId,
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

    for (const ac of inputSet.acceptance_cases) {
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
        cliRunId: primaryCliRunId,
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

  writeFileSync(
    join(outDir, "manifest.json"),
    serializeExactJson(
      buildManifest({
        mode,
        runId,
        attempt,
        primaryCliRunId,
        repeatCliRunId: execStatus === "partial" ? null : repeatCliRunId,
        inputSetVersion,
        buildManifest: buildManifestObj,
        candidateSha,
        execStatus,
        execReason,
        expectedTgzSha,
        actualTgzSha,
        tgzPath,
        tgzSizeBytes: gate.size_bytes,
        commands,
        startedAt,
        visibleControlFiles,
        foreignTgzCheck,
      }),
    ) + "\n",
    "utf8",
  );
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = main();
}
