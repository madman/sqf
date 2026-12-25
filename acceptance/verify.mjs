#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { join, resolve } from "node:path";

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (
      token === "--expected" ||
      token === "--plan" ||
      token === "--results" ||
      token === "--out" ||
      token === "--cli"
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
  for (const required of ["expected", "plan", "results", "out"]) {
    if (!args[required]) {
      throw new Error(`Missing required flag --${required}`);
    }
  }
  return args;
}

function readJsonIfExists(filePath) {
  if (!existsSync(filePath)) {
    return { exists: false, data: null, error: null };
  }
  try {
    const raw = readFileSync(filePath, "utf8");
    return { exists: true, data: JSON.parse(raw), error: null };
  } catch (err) {
    return { exists: true, data: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function paramDiff(expected, actual) {
  const fields = ["subject", "revision", "target", "rule", "rule_revision", "rps", "limit_ms"];
  const diff = [];
  for (const field of fields) {
    if (expected[field] !== actual[field]) {
      diff.push(field);
    }
  }
  return diff;
}

function indexById(items) {
  const map = new Map();
  for (const item of items) {
    map.set(item.obligation_id, item);
  }
  return map;
}

function sortById(items) {
  return [...items].sort((a, b) =>
    a.obligation_id < b.obligation_id ? -1 : a.obligation_id > b.obligation_id ? 1 : 0,
  );
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`acceptance: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  const outDir = resolve(args.out);
  // A05: refuse to overwrite an existing non-empty directory
  if (existsSync(outDir)) {
    const existing = readdirSync(outDir);
    if (existing.length > 0) {
      process.stderr.write(
        `acceptance: refusing to overwrite non-empty output directory: ${outDir}\n`,
      );
      return 2;
    }
  } else {
    mkdirSync(outDir, { recursive: true });
  }

  const inputsDir = join(outDir, "inputs");
  mkdirSync(inputsDir, { recursive: true });

  const expectedPath = resolve(args.expected);
  const planPath = resolve(args.plan);
  const resultsPath = resolve(args.results);
  const cliPath = resolve(args.cli ?? join(process.cwd(), "dist", "cli.js"));

  const pkgJsonPath = resolve(process.cwd(), "package.json");
  const cliVersion = existsSync(pkgJsonPath)
    ? JSON.parse(readFileSync(pkgJsonPath, "utf8")).version ?? "unknown"
    : "unknown";

  if (existsSync(expectedPath)) copyFileSync(expectedPath, join(inputsDir, "expected.json"));
  if (existsSync(planPath)) copyFileSync(planPath, join(inputsDir, "plan.json"));
  if (existsSync(resultsPath)) copyFileSync(resultsPath, join(inputsDir, "results.json"));

  const expectedRead = readJsonIfExists(expectedPath);
  const planRead = readJsonIfExists(planPath);
  const resultsRead = readJsonIfExists(resultsPath);

  const planObs = planRead.data?.obligations ?? [];
  const planRevision = planRead.data?.revision ?? planObs[0]?.revision ?? null;
  const resultEntries = resultsRead.data?.results ?? [];

  const sourceMeta = {
    expected_scope: {
      origin: expectedRead.data?.origin ?? "independent-expected-scope",
      revision: expectedRead.data?.revision ?? null,
      limitations: expectedRead.data?.limitations ?? [],
      present: expectedRead.exists,
    },
    plan: {
      origin: planRead.data?.origin ?? "candidate-plan",
      revision: planRevision,
      limitations: planRead.data?.limitations ?? [],
      present: planRead.exists,
    },
    results: {
      origin: resultsRead.data?.origin ?? "candidate-results",
      revision: resultsRead.data?.revision ?? null,
      limitations: resultsRead.data?.limitations ?? [],
      present: resultsRead.exists,
    },
  };

  // A02: validate independent expected scope first
  let scopeStatus = "confirmed";
  let scopeReason = "scope_matches_expected";
  if (!expectedRead.exists) {
    scopeStatus = "unconfirmed";
    scopeReason = "expected_scope_missing";
  } else if (expectedRead.error !== null) {
    scopeStatus = "unconfirmed";
    scopeReason = "expected_scope_invalid_json";
  } else if (!Array.isArray(expectedRead.data?.obligations)) {
    scopeStatus = "unconfirmed";
    scopeReason = "expected_scope_invalid_shape";
  } else if (
    expectedRead.data.obligations.length === 0 &&
    (typeof expectedRead.data.empty_justification !== "string" ||
      expectedRead.data.empty_justification.trim().length === 0)
  ) {
    scopeStatus = "unconfirmed";
    scopeReason = "expected_scope_empty_unjustified";
  } else if (
    typeof expectedRead.data.revision !== "string" ||
    expectedRead.data.revision.length === 0
  ) {
    scopeStatus = "unconfirmed";
    scopeReason = "expected_scope_missing_revision";
  } else if (planRevision !== null && expectedRead.data.revision !== planRevision) {
    scopeStatus = "unconfirmed";
    scopeReason = "expected_scope_revision_mismatch";
  }

  // Prepare reconcile input file combining plan obligations + results
  const reconcileInputPath = join(outDir, "reconcile.input.json");
  writeFileSync(
    reconcileInputPath,
    JSON.stringify({ obligations: planObs, results: resultEntries }, null, 2) + "\n",
    "utf8",
  );

  const command = [process.execPath, cliPath, "reconcile", reconcileInputPath];
  const cliRes = spawnSync(command[0], command.slice(1), { encoding: "utf8" });
  writeFileSync(join(outDir, "reconcile.stdout.json"), cliRes.stdout ?? "", "utf8");
  if (cliRes.stderr) {
    writeFileSync(join(outDir, "reconcile.stderr.txt"), cliRes.stderr, "utf8");
  }
  const reconcileReport = cliRes.status === 0 && cliRes.stdout ? JSON.parse(cliRes.stdout) : null;

  // Bidirectional comparisons against independent expected scope
  const expectedObs = Array.isArray(expectedRead.data?.obligations)
    ? expectedRead.data.obligations
    : [];
  const targetRevision = expectedRead.data?.revision ?? planRevision;

  const expectedById = indexById(expectedObs);
  const planById = indexById(planObs);

  const missingFromPlan = [];
  const extraInPlan = [];
  const planParameterMismatches = [];

  for (const exp of sortById(expectedObs)) {
    const planned = planById.get(exp.obligation_id);
    if (!planned) {
      missingFromPlan.push(exp);
    } else {
      const diff = paramDiff(exp, planned);
      if (diff.length > 0) {
        planParameterMismatches.push({
          obligation_id: exp.obligation_id,
          fields: diff,
          expected: exp,
          actual: planned,
        });
      }
    }
  }
  for (const planned of sortById(planObs)) {
    if (!expectedById.has(planned.obligation_id)) {
      extraInPlan.push(planned);
    }
  }

  // A04: separate stale results from older revisions without replacing current ones
  const currentResults = [];
  const staleResults = [];
  for (const res of resultEntries) {
    if (targetRevision !== null && res.revision !== targetRevision) {
      staleResults.push(res);
    } else {
      currentResults.push(res);
    }
  }

  const missingFromResults = [];
  const extraInResults = [];
  for (const exp of sortById(expectedObs)) {
    const matching = currentResults.filter(
      (r) => r.obligation_id === exp.obligation_id && paramDiff(exp, r).length === 0,
    );
    if (matching.length === 0) {
      missingFromResults.push(exp);
    }
  }
  for (const res of currentResults) {
    if (!expectedById.has(res.obligation_id)) {
      extraInResults.push(res);
    }
  }

  if (scopeStatus === "confirmed") {
    if (missingFromPlan.length > 0 || missingFromResults.length > 0 || planParameterMismatches.length > 0) {
      scopeStatus = "gap_detected";
      scopeReason =
        missingFromPlan.length > 0 && missingFromResults.length > 0
          ? "missing_from_plan_and_results"
          : missingFromPlan.length > 0
            ? "missing_from_plan"
            : missingFromResults.length > 0
              ? "missing_from_results"
              : "plan_parameter_mismatch";
    }
  }

  const limitations = [
    "Scope verdict is limited strictly to the provided independent expected scope.",
    "Full Discovery pipeline and action authorization are out of scope for PR-003.",
    ...(expectedRead.data?.limitations ?? []),
    ...(planRead.data?.limitations ?? []),
    ...(resultsRead.data?.limitations ?? []),
  ];

  const report = {
    mode: "acceptance",
    cli_version: cliVersion,
    command: command.join(" "),
    reconcile_exit_code: cliRes.status,
    reconcile_list_completeness: reconcileReport?.list_completeness ?? null,
    scope_status: scopeStatus,
    scope_reason: scopeReason,
    sources: sourceMeta,
    bidirectional_diff: {
      missing_from_plan: missingFromPlan,
      extra_in_plan: extraInPlan,
      plan_parameter_mismatches: planParameterMismatches,
      missing_from_results: missingFromResults,
      extra_in_results: extraInResults,
    },
    current_results: currentResults,
    stale_results: staleResults,
    limitations,
    decision: null,
  };

  writeFileSync(join(outDir, "report.json"), JSON.stringify(report, null, 2) + "\n", "utf8");
  writeFileSync(
    join(outDir, "status.txt"),
    `scope_status=${scopeStatus}\nscope_reason=${scopeReason}\nreconcile_list_completeness=${report.reconcile_list_completeness ?? "none"}\n`,
    "utf8",
  );
  return 0;
}

process.exitCode = main();
