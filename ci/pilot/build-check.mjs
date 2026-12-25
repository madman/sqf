#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import { join, resolve } from "node:path";
import {
  isValidCommitSha,
  serializeExactJson,
  sha256File,
  truncateUtf8Safe,
} from "./json.mjs";

const ALLOWED_MODES = new Set([
  "standard",
  "ci02_boundary",
  "ci03_boundary_and_expected",
  "ci04_scope_gap",
  "ci05_stale_and_foreign",
  "ci06_stop_after_b03",
  "ci07_two_attempts",
  "ci08_skip_execution",
]);

const FORBIDDEN_TAR_ENTRIES = [
  "fixtures",
  "testdata",
  "test/",
  "src/",
  "scripts/",
  "acceptance/",
  "ci/pilot/",
  "typescript",
];

export const MAX_TARBALL_BYTES = 5 * 1024 * 1024;
const MAX_DIAG_BYTES = 16 * 1024;

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (
      token === "--repo-dir" ||
      token === "--out-dir" ||
      token === "--requested-sha" ||
      token === "--mode" ||
      token === "--repository" ||
      token === "--workflow-sha" ||
      token === "--github-workflow-sha" ||
      token === "--github-sha" ||
      token === "--control-sha" ||
      token === "--baseline-sha" ||
      token === "--verifier-sha" ||
      token === "--run-id" ||
      token === "--attempt"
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

export function inspectTarball(tgzPath, maxBytes = MAX_TARBALL_BYTES) {
  if (!existsSync(tgzPath)) {
    return { ok: false, reason: "missing_artifact", entries: [], size_bytes: 0, sha256: null };
  }
  const st = statSync(tgzPath);
  if (!st.isFile() || st.size === 0) {
    return { ok: false, reason: "empty_artifact", entries: [], size_bytes: st.size, sha256: null };
  }
  if (st.size > maxBytes) {
    return { ok: false, reason: "artifact_too_large", entries: [], size_bytes: st.size, sha256: sha256File(tgzPath) };
  }
  const tarList = spawnSync("tar", ["-tzf", tgzPath], { encoding: "utf8", timeout: 30_000 });
  if (tarList.status !== 0) {
    return {
      ok: false,
      reason: "tar_list_failed",
      entries: [],
      size_bytes: st.size,
      sha256: sha256File(tgzPath),
      stderr: truncateUtf8Safe(tarList.stderr, MAX_DIAG_BYTES).text,
    };
  }
  const entries = tarList.stdout
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);

  const forbiddenFound = [];
  for (const entry of entries) {
    if (entry.startsWith("/") || entry.split("/").includes("..")) {
      forbiddenFound.push(`unsafe_path:${entry}`);
    }
    for (const forbidden of FORBIDDEN_TAR_ENTRIES) {
      if (entry.includes(forbidden)) {
        forbiddenFound.push(`${forbidden}:${entry}`);
      }
    }
  }
  if (!entries.includes("package/dist/cli.js")) {
    return {
      ok: false,
      reason: "missing_cli_entry",
      entries,
      forbidden: forbiddenFound,
      size_bytes: st.size,
      sha256: sha256File(tgzPath),
    };
  }
  if (forbiddenFound.length > 0) {
    return {
      ok: false,
      reason: "forbidden_tarball_entries",
      entries,
      forbidden: forbiddenFound,
      size_bytes: st.size,
      sha256: sha256File(tgzPath),
    };
  }
  return {
    ok: true,
    reason: "ok",
    entries,
    size_bytes: st.size,
    sha256: sha256File(tgzPath),
  };
}

function runStep(name, cmd, args, cwd, timeoutMs = 120_000) {
  const startedAt = new Date().toISOString();
  const t0 = Date.now();
  const res = spawnSync(cmd, args, {
    cwd,
    encoding: "utf8",
    timeout: timeoutMs,
    maxBuffer: 10 * 1024 * 1024,
  });
  const finishedAt = new Date().toISOString();
  const durationMs = Date.now() - t0;
  const stdoutTrunc = truncateUtf8Safe(res.stdout, MAX_DIAG_BYTES);
  const stderrTrunc = truncateUtf8Safe(res.stderr, MAX_DIAG_BYTES);
  const ok = res.error == null && res.status === 0 && res.signal === null;
  let status = "ok";
  if (res.error && res.error.code === "ETIMEDOUT") status = "timeout";
  else if (res.error) status = "spawn_error";
  else if (res.signal) status = "signal";
  else if (res.status !== 0) status = "nonzero_exit";

  return {
    name,
    command: [cmd, ...args].join(" "),
    status,
    ok,
    exit_code: res.status ?? null,
    signal: res.signal ?? null,
    error: res.error ? res.error.message : null,
    started_at: startedAt,
    finished_at: finishedAt,
    duration_ms: durationMs,
    stdout_tail: stdoutTrunc.text,
    stdout_truncated: stdoutTrunc.truncated,
    stderr_tail: stderrTrunc.text,
    stderr_truncated: stderrTrunc.truncated,
  };
}

function getActualHead(repoDir) {
  const res = spawnSync("git", ["rev-parse", "HEAD"], { cwd: repoDir, encoding: "utf8" });
  if (res.status !== 0) return null;
  return res.stdout.trim();
}

function getNpmVersion(cwd) {
  const res = spawnSync("npm", ["--version"], { cwd, encoding: "utf8" });
  return res.status === 0 ? res.stdout.trim() : "unknown";
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`pilot-build: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  const repoDir = resolve(args["repo-dir"] ?? process.cwd());
  const outDir = resolve(args["out-dir"] ?? join(process.cwd(), "pilot-build-out"));
  const requestedSha = args["requested-sha"] ?? "";
  const mode = args.mode ?? "standard";
  const allowDiagnosticPackage =
    mode === "ci02_boundary" || mode === "ci03_boundary_and_expected";

  if (!ALLOWED_MODES.has(mode)) {
    process.stderr.write(`pilot-build: invalid mode: ${mode}\n`);
    return 2;
  }

  mkdirSync(outDir, { recursive: true });
  const startedAt = new Date().toISOString();
  const actualHead = getActualHead(repoDir);
  const steps = [];
  let tgzInfo = null;
  let buildStatus = "failed";
  let selfCheckStatus = "failed";
  let failureReason = null;

  if (!isValidCommitSha(requestedSha)) {
    failureReason = "invalid_requested_sha";
  } else if (!actualHead || !isValidCommitSha(actualHead)) {
    failureReason = "unreadable_actual_head";
  } else if (actualHead !== requestedSha) {
    failureReason = "head_sha_mismatch";
  }

  if (failureReason === null) {
    const ciStep = runStep("npm_ci", "npm", ["ci", "--ignore-scripts"], repoDir);
    steps.push(ciStep);

    if (ciStep.ok) {
      const tcStep = runStep("typecheck", "npm", ["run", "typecheck"], repoDir);
      steps.push(tcStep);

      const buildStep = tcStep.ok
        ? runStep("build", "npm", ["run", "build"], repoDir)
        : null;
      if (buildStep) steps.push(buildStep);

      const testStep = buildStep && buildStep.ok
        ? runStep("self_test", "npm", ["test"], repoDir)
        : null;
      if (testStep) steps.push(testStep);

      const canPack =
        Boolean(tcStep.ok && buildStep && buildStep.ok) &&
        (Boolean(testStep && testStep.ok) || allowDiagnosticPackage);

      if (canPack) {
        const packDir = join(outDir, "pack-tmp");
        mkdirSync(packDir, { recursive: true });
        const packStep = runStep(
          "npm_pack",
          "npm",
          ["pack", "--ignore-scripts", "--pack-destination", packDir],
          repoDir,
        );
        steps.push(packStep);

        if (packStep.ok) {
          const tgzFiles = readdirSync(packDir).filter((f) => f.endsWith(".tgz"));
          if (tgzFiles.length !== 1) {
            failureReason = "expected_single_tgz";
          } else {
            const srcTgz = join(packDir, tgzFiles[0]);
            const dstTgz = join(outDir, tgzFiles[0]);
            copyFileSync(srcTgz, dstTgz);
            const inspected = inspectTarball(dstTgz);
            tgzInfo = {
              filename: tgzFiles[0],
              path: dstTgz,
              sha256: inspected.sha256,
              size_bytes: inspected.size_bytes,
              entries_count: inspected.entries.length,
              inspection_ok: inspected.ok,
              inspection_reason: inspected.reason,
              forbidden: inspected.forbidden ?? [],
            };
            if (!inspected.ok) {
              failureReason = `tarball_${inspected.reason}`;
            } else {
              const packedStep = runStep(
                "test_packed",
                process.execPath,
                ["test/packed.mjs", dstTgz],
                repoDir,
              );
              steps.push(packedStep);
              buildStatus = "succeeded";
              selfCheckStatus =
                testStep && testStep.ok && packedStep.ok ? "passed" : "failed";
              if (selfCheckStatus === "failed") {
                failureReason = "self_check_failed";
              }
            }
          }
        } else {
          failureReason = "npm_pack_failed";
        }
      } else {
        failureReason = !tcStep.ok
          ? "typecheck_failed"
          : !buildStep || !buildStep.ok
            ? "build_failed"
            : "self_test_failed";
      }
    } else {
      failureReason = "npm_ci_failed";
    }
  }

  const finishedAt = new Date().toISOString();
  const manifest = {
    schema_version: 1,
    repository: args.repository ?? "madman/sqf",
    mode,
    requested_candidate_sha: requestedSha,
    actual_candidate_sha: actualHead,
    workflow_sha: args["github-workflow-sha"] ?? args["workflow-sha"] ?? null,
    github_workflow_sha: args["github-workflow-sha"] ?? args["workflow-sha"] ?? null,
    github_sha: args["github-sha"] ?? null,
    control_sha: args["control-sha"] ?? args["workflow-sha"] ?? null,
    baseline_sha: args["baseline-sha"] ?? null,
    verifier_sha: args["verifier-sha"] ?? null,
    run_id: args["run-id"] ?? "local",
    attempt: args.attempt ?? "1",
    runtime: {
      node: process.version,
      npm: getNpmVersion(repoDir),
      platform: os.platform(),
      arch: os.arch(),
      cpus: os.cpus().length,
    },
    build_status: buildStatus,
    self_check_status: selfCheckStatus,
    diagnostic_package_allowed: allowDiagnosticPackage,
    failure_reason: failureReason,
    package: tgzInfo,
    steps,
    started_at: startedAt,
    finished_at: finishedAt,
  };

  writeFileSync(
    join(outDir, "build-manifest.json"),
    serializeExactJson(manifest) + "\n",
    "utf8",
  );

  if (buildStatus !== "succeeded") {
    process.stderr.write(`pilot-build: failed (${failureReason})\n`);
    return 1;
  }
  if (selfCheckStatus !== "passed" && !allowDiagnosticPackage) {
    process.stderr.write(`pilot-build: self-check failed (${failureReason})\n`);
    return 1;
  }
  return 0;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = main();
}
