#!/usr/bin/env node
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import {
  hasKey,
  INT64_MAX,
  isInt64InRange,
  isNonEmptyString,
  isPlainObject,
  parseExactJsonBytes,
  serializeExactJson,
  SHA256_RE,
  sha256Bytes,
} from "./json.mjs";

function parseArgs(argv) {
  const args = {};
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (
      token === "--expectations" ||
      token === "--build-manifest" ||
      token === "--exec-dir" ||
      token === "--out-dir" ||
      token === "--expected-candidate-sha" ||
      token === "--expected-tgz-sha256" ||
      token === "--expected-run-id" ||
      token === "--expected-attempt" ||
      token === "--mode" ||
      token === "--execution-skipped"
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

function readJsonSafe(filePath) {
  if (!existsSync(filePath)) return { ok: false, reason: "missing_file", data: null };
  try {
    return { ok: true, reason: "ok", data: parseExactJsonBytes(readFileSync(filePath)) };
  } catch (err) {
    return {
      ok: false,
      reason: "invalid_json",
      error: err instanceof Error ? err.message : String(err),
      data: null,
    };
  }
}

function deepEqualExact(a, b) {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a === null || b === null) return false;
  if (Array.isArray(a) || Array.isArray(b)) {
    if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
    return a.every((item, idx) => deepEqualExact(item, b[idx]));
  }
  if (typeof a === "object") {
    const aKeys = Object.keys(a).sort();
    const bKeys = Object.keys(b).sort();
    if (aKeys.length !== bKeys.length) return false;
    for (let i = 0; i < aKeys.length; i += 1) {
      if (aKeys[i] !== bKeys[i]) return false;
      if (!deepEqualExact(a[aKeys[i]], b[bKeys[i]])) return false;
    }
    return true;
  }
  return false;
}

function normalizeForSemanticCheck(text) {
  // Collapse whitespace and ignore punctuation differences while keeping numbers, @, =, words intact.
  return String(text ?? "")
    .toLowerCase()
    .replace(/[\u2018\u2019'`,.;:()[\]{}"«»!?—–-]+/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function checkExplanationTerms(explanation, terms) {
  if (typeof explanation !== "string" || explanation.trim().length === 0) {
    return { ok: false, missing: terms };
  }
  const normalized = normalizeForSemanticCheck(explanation);
  const missing = [];
  for (const term of terms) {
    const needle = normalizeForSemanticCheck(term);
    if (!normalized.includes(needle)) {
      missing.push(term);
    }
  }
  return { ok: missing.length === 0, missing };
}

function isValidObligation(item) {
  if (!isPlainObject(item)) return false;
  if (
    !isNonEmptyString(item.obligation_id) ||
    !isNonEmptyString(item.subject) ||
    !isNonEmptyString(item.revision) ||
    !isNonEmptyString(item.target) ||
    !isNonEmptyString(item.rule) ||
    !isNonEmptyString(item.rule_revision)
  ) {
    return false;
  }
  if (!isInt64InRange(item.rps, 1n, INT64_MAX)) return false;
  if (item.limit_ms !== null && !isInt64InRange(item.limit_ms, 0n, INT64_MAX)) return false;
  return true;
}

function isValidResult(item) {
  if (!isValidObligation(item)) return false;
  const validOutcome =
    item.outcome === null ||
    item.outcome === "Pass" ||
    item.outcome === "Fail" ||
    item.outcome === "Inconclusive";
  return validOutcome && isNonEmptyString(item.reason);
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

function canonicalResultKey(r) {
  return serializeExactJson(
    {
      obligation_id: r.obligation_id,
      subject: r.subject,
      revision: r.revision,
      target: r.target,
      rule: r.rule,
      rule_revision: r.rule_revision,
      rps: r.rps,
      limit_ms: r.limit_ms,
      outcome: r.outcome,
      reason: r.reason,
    },
    0,
  );
}

function addCount(map, key) {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function mapsEqual(a, b) {
  if (a.size !== b.size) return false;
  for (const [k, v] of a) {
    if (b.get(k) !== v) return false;
  }
  return true;
}

function indexById(items) {
  const map = new Map();
  for (const item of items) {
    map.set(item.obligation_id, item);
  }
  return map;
}

export function validateReconcileReportStrict(report, planObs, inputResults) {
  const errors = [];
  if (!isPlainObject(report)) return { ok: false, errors: ["report_not_object"] };
  const requiredKeys = [
    "mode",
    "scope",
    "list_completeness",
    "product_completeness",
    "summary",
    "obligations",
    "duplicates",
    "unmatched_results",
    "decision",
  ];
  for (const key of requiredKeys) {
    if (!hasKey(report, key)) errors.push(`missing_key:${key}`);
  }
  if (errors.length > 0) return { ok: false, errors };

  if (report.mode !== "reconcile") errors.push("invalid_mode");
  if (report.scope !== "listed_obligations_only") errors.push("invalid_scope");
  if (report.product_completeness !== "not_established") errors.push("invalid_product_completeness");
  if (report.decision !== null) errors.push("decision_must_be_null");
  if (report.list_completeness !== "Complete" && report.list_completeness !== "Incomplete") {
    errors.push("invalid_list_completeness");
  }
  if (
    !isPlainObject(report.summary) ||
    !Array.isArray(report.obligations) ||
    !Array.isArray(report.duplicates) ||
    !Array.isArray(report.unmatched_results)
  ) {
    errors.push("invalid_collection_shapes");
    return { ok: false, errors };
  }

  const s = report.summary;
  const summaryKeys = [
    "total_obligations",
    "matched",
    "missing",
    "conflict",
    "duplicate_entries",
    "unmatched_results",
  ];
  for (const key of summaryKeys) {
    if (!hasKey(s, key) || typeof s[key] !== "bigint" || s[key] < 0n) {
      errors.push(`invalid_summary_field:${key}`);
    }
  }
  if (errors.length > 0) return { ok: false, errors };

  const planById = indexById(planObs);
  const reportIds = new Set();
  const actualResultsMultiset = new Map();
  const expectedDupCountById = new Map();
  const matchKeyCountsById = new Map();
  let expectedTotalDups = 0;

  let matched = 0n;
  let missing = 0n;
  let conflict = 0n;

  for (const entry of report.obligations) {
    if (!isPlainObject(entry) || !isValidObligation(entry.obligation)) {
      errors.push("invalid_obligation_entry");
      continue;
    }
    if (typeof entry.has_duplicates !== "boolean" || !Array.isArray(entry.matches)) {
      errors.push(`invalid_obligation_meta:${entry.obligation.obligation_id}`);
      continue;
    }
    const obId = entry.obligation.obligation_id;
    if (reportIds.has(obId)) {
      errors.push(`duplicate_obligation_in_report:${obId}`);
      continue;
    }
    const planOb = planById.get(obId);
    if (!planOb) {
      errors.push(`unknown_obligation_in_report:${obId}`);
      continue;
    }
    const obDiff = paramDiff(planOb, entry.obligation);
    if (obDiff.length > 0) {
      errors.push(`obligation_param_mismatch:${obId}:${obDiff.join(",")}`);
      continue;
    }
    reportIds.add(obId);

    const distinctOutcomes = new Set();
    const obKeyCounts = new Map();
    for (const m of entry.matches) {
      if (!isValidResult(m)) {
        errors.push(`invalid_match_result:${obId}`);
        continue;
      }
      if (m.obligation_id !== obId || paramDiff(planOb, m).length > 0) {
        errors.push(`match_key_mismatch:${obId}`);
        continue;
      }
      const key = canonicalResultKey(m);
      addCount(actualResultsMultiset, key);
      addCount(obKeyCounts, key);
      distinctOutcomes.add(`${m.outcome === null ? "<null>" : m.outcome}\u0000${m.reason}`);
    }
    matchKeyCountsById.set(obId, obKeyCounts);

    const hasDups = entry.matches.length > 1;
    if (entry.has_duplicates !== hasDups) {
      errors.push(`has_duplicates_mismatch:${obId}`);
    }
    if (hasDups) {
      const extra = entry.matches.length - 1;
      expectedDupCountById.set(obId, extra);
      expectedTotalDups += extra;
    }

    if (entry.matches.length === 0) {
      if (entry.status !== "missing") errors.push(`status_expected_missing:${obId}`);
      missing += 1n;
    } else if (distinctOutcomes.size > 1) {
      if (entry.status !== "conflict") errors.push(`status_expected_conflict:${obId}`);
      conflict += 1n;
    } else {
      if (entry.status !== "matched") errors.push(`status_expected_matched:${obId}`);
      matched += 1n;
    }
  }

  if (reportIds.size !== planById.size) {
    errors.push("obligation_count_mismatch");
  }

  for (const u of report.unmatched_results) {
    if (!isPlainObject(u) || !isValidResult(u.result) || !Array.isArray(u.parameter_mismatches)) {
      errors.push("invalid_unmatched_entry");
      continue;
    }
    const planOb = planById.get(u.result.obligation_id);
    if (!planOb) {
      if (u.kind !== "unknown_obligation" || u.parameter_mismatches.length !== 0) {
        errors.push(`invalid_unmatched_kind:${u.result.obligation_id}`);
      }
    } else {
      const expectedDiff = paramDiff(planOb, u.result);
      if (expectedDiff.length === 0) {
        errors.push(`false_unmatched_result:${u.result.obligation_id}`);
      } else if (
        u.kind !== "parameter_mismatch" ||
        u.parameter_mismatches.length !== expectedDiff.length ||
        u.parameter_mismatches.some((f, i) => f !== expectedDiff[i])
      ) {
        errors.push(`unmatched_param_diff_mismatch:${u.result.obligation_id}`);
      }
    }
    addCount(actualResultsMultiset, canonicalResultKey(u.result));
  }

  const expectedResultsMultiset = new Map();
  for (const r of inputResults) {
    addCount(expectedResultsMultiset, canonicalResultKey(r));
  }
  if (!mapsEqual(expectedResultsMultiset, actualResultsMultiset)) {
    errors.push("results_multiset_mismatch");
  }

  if (report.duplicates.length !== expectedTotalDups) {
    errors.push("duplicates_length_mismatch");
  }
  const actualDupCountById = new Map();
  const actualDupKeyCountsById = new Map();
  for (const d of report.duplicates) {
    if (!isValidResult(d)) {
      errors.push("invalid_duplicate_entry");
      continue;
    }
    const obId = d.obligation_id;
    const obKeyCounts = matchKeyCountsById.get(obId);
    if (!obKeyCounts) {
      errors.push(`duplicate_unknown_obligation:${obId}`);
      continue;
    }
    const key = canonicalResultKey(d);
    const maxAllowed = obKeyCounts.get(key) ?? 0;
    let idDupKeys = actualDupKeyCountsById.get(obId);
    if (!idDupKeys) {
      idDupKeys = new Map();
      actualDupKeyCountsById.set(obId, idDupKeys);
    }
    const nextCount = (idDupKeys.get(key) ?? 0) + 1;
    if (nextCount > maxAllowed) {
      errors.push(`duplicate_exceeds_matches:${obId}`);
    }
    idDupKeys.set(key, nextCount);
    addCount(actualDupCountById, obId);
  }
  if (!mapsEqual(expectedDupCountById, actualDupCountById)) {
    errors.push("duplicates_per_obligation_mismatch");
  }

  if (s.total_obligations !== BigInt(planObs.length)) errors.push("summary_total_mismatch");
  if (s.matched !== matched) errors.push("summary_matched_mismatch");
  if (s.missing !== missing) errors.push("summary_missing_mismatch");
  if (s.conflict !== conflict) errors.push("summary_conflict_mismatch");
  if (s.duplicate_entries !== BigInt(report.duplicates.length)) errors.push("summary_duplicate_mismatch");
  if (s.unmatched_results !== BigInt(report.unmatched_results.length)) errors.push("summary_unmatched_mismatch");

  const expectedCompleteness = missing === 0n && conflict === 0n ? "Complete" : "Incomplete";
  if (report.list_completeness !== expectedCompleteness) {
    errors.push("list_completeness_mismatch");
  }

  return { ok: errors.length === 0, errors };
}

function compareScope(expectedObs, targetRevision, planObs, results) {
  const expectedById = indexById(expectedObs);
  const planById = indexById(planObs);

  const missingFromPlan = [];
  const extraInPlan = [];
  const planParameterMismatches = [];
  for (const exp of expectedObs) {
    const planned = planById.get(exp.obligation_id);
    if (!planned) missingFromPlan.push(exp.obligation_id);
    else {
      const diff = paramDiff(exp, planned);
      if (diff.length > 0) {
        planParameterMismatches.push({ obligation_id: exp.obligation_id, fields: diff });
      }
    }
  }
  for (const planned of planObs) {
    if (!expectedById.has(planned.obligation_id)) extraInPlan.push(planned.obligation_id);
  }

  const currentResults = [];
  const staleResults = [];
  for (const r of results) {
    if (r.revision !== targetRevision) staleResults.push(r);
    else currentResults.push(r);
  }

  const missingFromResults = [];
  for (const exp of expectedObs) {
    const matched = currentResults.some(
      (r) => r.obligation_id === exp.obligation_id && paramDiff(exp, r).length === 0,
    );
    if (!matched) missingFromResults.push(exp.obligation_id);
  }

  let scopeStatus = "confirmed";
  let scopeReason = "scope_matches_expected";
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

  return {
    scope_status: scopeStatus,
    scope_reason: scopeReason,
    missing_from_plan: missingFromPlan,
    extra_in_plan: extraInPlan,
    plan_parameter_mismatches: planParameterMismatches,
    missing_from_results: missingFromResults,
    stale_results_count: staleResults.length,
    stale_revisions: [...new Set(staleResults.map((r) => r.revision))],
  };
}

function loadObservationsDir(dirPath) {
  if (!existsSync(dirPath)) return { ok: false, files: [], records: [], parseErrors: [] };
  const files = readdirSync(dirPath)
    .filter((f) => f.endsWith(".json"))
    .sort();
  const records = [];
  const parseErrors = [];
  for (const f of files) {
    const full = join(dirPath, f);
    const parsed = readJsonSafe(full);
    if (!parsed.ok || !isPlainObject(parsed.data)) {
      parseErrors.push({ file: f, reason: parsed.reason });
    } else {
      records.push({ file: f, data: parsed.data });
    }
  }
  return { ok: true, files, records, parseErrors };
}

function validateBinding(obs, expectedBinding) {
  const issues = [];
  if (expectedBinding.candidate_sha && obs.candidate_sha !== expectedBinding.candidate_sha) {
    issues.push(`candidate_sha_mismatch:${obs.candidate_sha ?? "null"}`);
  }
  if (expectedBinding.tgz_sha256 && obs.tgz_sha256 !== expectedBinding.tgz_sha256) {
    issues.push(`tgz_sha256_mismatch:${obs.tgz_sha256 ?? "null"}`);
  }
  if (expectedBinding.input_set_version && obs.input_set_version !== expectedBinding.input_set_version) {
    issues.push(`input_set_version_mismatch:${obs.input_set_version ?? "null"}`);
  }
  if (expectedBinding.run_id && String(obs.run_id) !== String(expectedBinding.run_id)) {
    issues.push(`run_id_mismatch:${obs.run_id ?? "null"}`);
  }
  if (expectedBinding.attempt && String(obs.attempt) !== String(expectedBinding.attempt)) {
    issues.push(`attempt_mismatch:${obs.attempt ?? "null"}`);
  }
  if (expectedBinding.input_sha256 && obs.input_sha256 !== expectedBinding.input_sha256) {
    issues.push(`input_sha256_mismatch:${obs.input_sha256 ?? "null"}`);
  }
  return issues;
}

function renderSummaryMarkdown(report) {
  const demoTotal = report.demo_results.length;
  const reconcileTotal = report.reconcile_results.length;
  const acceptanceTotal = report.acceptance_results.length;
  const nonExecutedStatuses = new Set(["missing", "missing_artifact", "not_executed"]);
  const demoExecuted = report.demo_results.filter((r) => !nonExecutedStatuses.has(r.status)).length;
  const lines = [
    `# SQF Pilot Verification Summary`,
    ``,
    `- **Mode:** \`${report.mode}\``,
    `- **Candidate (requested / actual):** \`${report.binding.requested_candidate_sha ?? "unknown"}\` / \`${report.binding.actual_candidate_sha ?? "unknown"}\``,
    `- **Package SHA-256:** \`${report.binding.actual_tgz_sha256 ?? "missing"}\``,
    `- **Run / Attempt:** \`${report.binding.run_id}\` / \`${report.binding.attempt}\``,
    `- **Input set version:** \`${report.binding.input_set_version}\``,
    `- **Self-check status:** \`${report.self_check_status}\``,
    `- **Candidate behavior:** \`${report.candidate_behavior}\``,
    `- **Experiment status:** \`${report.experiment_status}\``,
    `- **Infrastructure status:** \`${report.infrastructure_status}\``,
    `- **Decision:** \`null\` (informational pilot only — no Merge/Release/Deploy authority)`,
    ``,
    `## Verified Scope`,
    `- Observation records expected: ${report.expected_ids.length} (${demoTotal} demo, ${reconcileTotal} reconcile, ${acceptanceTotal} acceptance), received: ${report.received_ids.length}, missing: ${report.missing_ids.length}, duplicates: ${report.duplicate_ids.length}, extra: ${report.extra_ids.length}`,
    `- Demo CLI checks executed: ${demoExecuted} / ${demoTotal}`,
    `- Repeat byte-equality check: \`${report.repeat_check.status}\``,
    `- Reconcile checks: ${report.reconcile_results.map((r) => `${r.id}=\`${r.status}\``).join(", ") || "none"}`,
    `- Acceptance checks: ${report.acceptance_results.map((r) => `${r.id}=\`${r.scope_status}/${r.reconcile_list_completeness ?? "none"}\``).join(", ") || "none"}`,
    ``,
    `## First Root Cause`,
    report.first_root_cause ? `- \`${report.first_root_cause}\`` : `- None detected.`,
    ``,
    `## Gaps`,
    ...(report.gaps.length > 0 ? report.gaps.map((g) => `- ${g}`) : [`- None.`]),
    ``,
    `## Next Action & Owner`,
    `- **Next action:** ${report.next_action}`,
    `- **Owner:** Repository owner (B6.2/B6.3 pilot reviewer)`,
    ``,
  ];
  return lines.join("\n");
}

function main() {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (err) {
    process.stderr.write(`pilot-verify: ${err instanceof Error ? err.message : String(err)}\n`);
    return 2;
  }

  const expectationsPath = resolve(args.expectations ?? join(process.cwd(), "ci/pilot/expectations.json"));
  const outDir = resolve(args["out-dir"] ?? join(process.cwd(), "pilot-verify-out"));
  const execDir = args["exec-dir"] ? resolve(args["exec-dir"]) : null;
  const executionSkipped = args["execution-skipped"] === "true";
  mkdirSync(outDir, { recursive: true });

  const expectationsRead = readJsonSafe(expectationsPath);
  if (!expectationsRead.ok || !isPlainObject(expectationsRead.data)) {
    process.stderr.write(`pilot-verify: cannot load trusted expectations: ${expectationsRead.reason}\n`);
    return 2;
  }
  const exp = expectationsRead.data;

  const buildManifestRead = args["build-manifest"] ? readJsonSafe(args["build-manifest"]) : { ok: false, data: null };
  const execManifestRead = execDir ? readJsonSafe(join(execDir, "manifest.json")) : { ok: false, data: null };
  const buildManifest = buildManifestRead.ok ? buildManifestRead.data : null;
  const execManifest = execManifestRead.ok ? execManifestRead.data : null;

  const mode = args.mode ?? execManifest?.mode ?? buildManifest?.mode ?? "standard";
  const expectedCandidateSha =
    args["expected-candidate-sha"] ?? buildManifest?.requested_candidate_sha ?? execManifest?.requested_candidate_sha ?? null;
  const actualCandidateSha =
    execManifest?.actual_candidate_sha ?? buildManifest?.actual_candidate_sha ?? null;
  const expectedTgzSha =
    args["expected-tgz-sha256"] ?? buildManifest?.package?.sha256 ?? null;
  const actualTgzSha = execManifest?.actual_tgz_sha256 ?? buildManifest?.package?.sha256 ?? null;
  const runId = args["expected-run-id"] ?? execManifest?.run_id ?? buildManifest?.run_id ?? "local";
  const attempt = args["expected-attempt"] ?? execManifest?.attempt ?? buildManifest?.attempt ?? "1";

  const expectedDemoIds = exp.demo_cases.map((c) => c.id);
  const expectedReconcileIds = exp.reconcile_cases.map((c) => c.id);
  const expectedAcceptanceIds = exp.acceptance_cases.map((c) => c.id);
  const allExpectedIds = [...expectedDemoIds, ...expectedReconcileIds, ...expectedAcceptanceIds];

  const gaps = [];
  const bindingIssues = [];
  const fieldDiffs = [];
  const conflictingRecords = [];
  const demoResults = [];
  const reconcileResults = [];
  const acceptanceResults = [];
  let evidenceValid = true;

  if (expectedCandidateSha && actualCandidateSha && expectedCandidateSha !== actualCandidateSha) {
    bindingIssues.push(`candidate_sha_mismatch:expected=${expectedCandidateSha}:actual=${actualCandidateSha}`);
  }
  if (expectedTgzSha && actualTgzSha && expectedTgzSha !== actualTgzSha) {
    bindingIssues.push(`tgz_sha256_mismatch:expected=${expectedTgzSha}:actual=${actualTgzSha}`);
  }
  // B6.5-01: Build manifest is MANDATORY (even when Execution is skipped in CI-08)
  if (!args["build-manifest"]) {
    bindingIssues.push("build_manifest_not_provided");
    evidenceValid = false;
  } else if (!buildManifestRead.ok) {
    bindingIssues.push(
      buildManifestRead.reason === "missing_file"
        ? "build_manifest_missing"
        : "build_manifest_invalid_json",
    );
    evidenceValid = false;
  } else if (!isPlainObject(buildManifest)) {
    bindingIssues.push("build_manifest_invalid_shape");
    evidenceValid = false;
  } else {
    if (!isNonEmptyString(buildManifest.mode)) {
      bindingIssues.push("build_mode_missing");
      evidenceValid = false;
    } else if (buildManifest.mode !== mode) {
      bindingIssues.push(`build_mode_mismatch:expected=${mode}:actual=${buildManifest.mode}`);
      evidenceValid = false;
    }
    if (args["expected-candidate-sha"] && buildManifest.actual_candidate_sha !== args["expected-candidate-sha"]) {
      bindingIssues.push(`build_candidate_sha_mismatch:expected=${args["expected-candidate-sha"]}:actual=${buildManifest.actual_candidate_sha ?? "null"}`);
      evidenceValid = false;
    }
    if (args["expected-run-id"] && String(buildManifest.run_id) !== String(args["expected-run-id"])) {
      bindingIssues.push(`build_run_id_mismatch:expected=${args["expected-run-id"]}:actual=${buildManifest.run_id ?? "null"}`);
      evidenceValid = false;
    }
    if (args["expected-attempt"] && String(buildManifest.attempt) !== String(args["expected-attempt"])) {
      bindingIssues.push(`build_attempt_mismatch:expected=${args["expected-attempt"]}:actual=${buildManifest.attempt ?? "null"}`);
      evidenceValid = false;
    }
    if (args["expected-tgz-sha256"]) {
      if (!isPlainObject(buildManifest.package) || !isNonEmptyString(buildManifest.package.sha256)) {
        bindingIssues.push("build_package_missing");
        evidenceValid = false;
      } else if (buildManifest.package.sha256 !== args["expected-tgz-sha256"]) {
        bindingIssues.push(`build_tgz_sha256_mismatch:expected=${args["expected-tgz-sha256"]}:actual=${buildManifest.package.sha256}`);
        evidenceValid = false;
      }
    }
  }
  if (!executionSkipped && execManifest) {
    if (!isNonEmptyString(execManifest.mode)) {
      bindingIssues.push("exec_mode_missing");
      evidenceValid = false;
    } else if (execManifest.mode !== mode) {
      bindingIssues.push(`mode_mismatch:expected=${mode}:actual=${execManifest.mode}`);
      evidenceValid = false;
    }
    if (args["expected-run-id"] && String(execManifest.run_id) !== String(args["expected-run-id"])) {
      bindingIssues.push(`manifest_run_id_mismatch:expected=${args["expected-run-id"]}:actual=${execManifest.run_id}`);
      evidenceValid = false;
    }
    if (args["expected-attempt"] && String(execManifest.attempt) !== String(args["expected-attempt"])) {
      bindingIssues.push(`manifest_attempt_mismatch:expected=${args["expected-attempt"]}:actual=${execManifest.attempt}`);
      evidenceValid = false;
    }
  }

  let infrastructureStatus = "ok";
  if (executionSkipped) {
    infrastructureStatus = "skipped";
    evidenceValid = false;
    gaps.push("Execution job was skipped (no observations collected).");
  } else if (!execDir || !existsSync(execDir)) {
    infrastructureStatus = "missing_artifact";
    evidenceValid = false;
    gaps.push("Execution artifact directory is missing.");
  } else if (!execManifest) {
    infrastructureStatus = "missing_artifact";
    evidenceValid = false;
    gaps.push("Execution manifest.json is missing or invalid JSON.");
  } else if (execManifest.execution_status === "missing_artifact" || execManifest.execution_status === "invalid_artifact") {
    infrastructureStatus = "missing_artifact";
    evidenceValid = false;
    gaps.push(`Execution artifact error: ${execManifest.execution_reason}`);
  } else if (execManifest.execution_status === "digest_mismatch") {
    infrastructureStatus = "degraded";
    evidenceValid = false;
    bindingIssues.push("execution_detected_tgz_digest_mismatch");
  } else if (execManifest.execution_status === "partial") {
    infrastructureStatus = "degraded";
    evidenceValid = false;
    gaps.push(`Execution stopped early: ${execManifest.execution_reason}`);
  } else if (execManifest.execution_status !== "ok") {
    infrastructureStatus = "degraded";
    evidenceValid = false;
    gaps.push(`Execution status: ${execManifest.execution_status} (${execManifest.execution_reason})`);
  }

  const obsLoad = execDir && !executionSkipped ? loadObservationsDir(join(execDir, "observations")) : { ok: false, records: [], parseErrors: [] };
  const repeatLoad = execDir && !executionSkipped ? loadObservationsDir(join(execDir, "observations-repeat")) : { ok: false, records: [], parseErrors: [] };

  for (const pe of obsLoad.parseErrors) {
    evidenceValid = false;
    gaps.push(`Corrupt observation file: ${pe.file} (${pe.reason})`);
  }

  const recordsById = new Map();
  const duplicateIds = [];
  const extraIds = [];

  for (const rec of obsLoad.records) {
    const id = typeof rec.data.case_id === "string" ? rec.data.case_id : rec.file;
    if (!recordsById.has(id)) {
      recordsById.set(id, [rec]);
    } else {
      duplicateIds.push(id);
      recordsById.get(id).push(rec);
    }
    if (!allExpectedIds.includes(id)) {
      extraIds.push(id);
    }
  }

  for (const [id, list] of recordsById) {
    if (list.length > 1) {
      const firstStdout = list[0].data.stdout;
      const differs = list.some((item) => item.data.stdout !== firstStdout || item.data.technical_status !== list[0].data.technical_status);
      if (differs) {
        conflictingRecords.push(id);
        evidenceValid = false;
      }
    }
  }

  const receivedIds = [...recordsById.keys()].sort();
  const missingIds = allExpectedIds.filter((id) => !recordsById.has(id));
  if (missingIds.length > 0) {
    evidenceValid = false;
    gaps.push(`Missing observations for IDs: ${missingIds.join(", ")}`);
  }
  if (duplicateIds.length > 0) {
    evidenceValid = false;
    gaps.push(`Duplicate observation IDs: ${[...new Set(duplicateIds)].join(", ")}`);
  }
  if (extraIds.length > 0) {
    gaps.push(`Unexpected extra observation IDs: ${[...new Set(extraIds)].join(", ")}`);
  }

  const baseBinding = {
    candidate_sha: actualCandidateSha,
    tgz_sha256: expectedTgzSha,
    input_set_version: exp.input_set_version,
    run_id: runId,
    attempt,
  };

  // 1. Validate Demo cases B01-B09
  const demoById = new Map();
  let demoAllMatch = true;
  let demoAnyMismatch = false;
  let demoAnyUnusable = false;

  for (const tc of exp.demo_cases) {
    const inputObj = { ...exp.demo_defaults, ...tc.override };
    const expectedInputBytes = Buffer.from(serializeExactJson(inputObj, 0) + "\n", "utf8");
    const expectedInputSha = sha256Bytes(expectedInputBytes);
    const list = recordsById.get(tc.id);

    if (!list || list.length === 0) {
      demoAllMatch = false;
      demoAnyUnusable = true;
      demoResults.push({ id: tc.id, status: "missing", diffs: ["observation_missing"] });
      continue;
    }
    const obs = list[0].data;
    demoById.set(tc.id, obs);

    const bIssues = validateBinding(obs, { ...baseBinding, input_sha256: expectedInputSha });
    if (bIssues.length > 0) {
      bindingIssues.push(`${tc.id}:${bIssues.join(",")}`);
      evidenceValid = false;
    }

    if (obs.technical_status === "not_executed") {
      demoAllMatch = false;
      demoAnyUnusable = true;
      gaps.push(`${tc.id}: not_executed`);
      demoResults.push({ id: tc.id, status: "not_executed", diffs: ["not_executed"] });
      continue;
    }
    if (obs.technical_status !== "ok" || obs.incomplete_data === true) {
      demoAllMatch = false;
      demoAnyUnusable = true;
      gaps.push(`${tc.id}: ${obs.technical_status}`);
      demoResults.push({ id: tc.id, status: obs.technical_status, diffs: [obs.technical_status] });
      continue;
    }

    let parsedOut;
    try {
      parsedOut = parseExactJsonBytes(Buffer.from(obs.stdout, "utf8"));
    } catch {
      demoAllMatch = false;
      demoAnyUnusable = true;
      demoResults.push({ id: tc.id, status: "invalid_json", diffs: ["invalid_json"] });
      continue;
    }

    const expectedExact = parseExactJsonBytes(Buffer.from(serializeExactJson(tc.expected, 0), "utf8"));
    const inputExact = parseExactJsonBytes(expectedInputBytes);
    const diffs = [];
    if (!isPlainObject(parsedOut)) {
      diffs.push("output_not_object");
    } else {
      if (parsedOut.mode !== "demo") diffs.push(`mode:${parsedOut.mode}`);
      if (!deepEqualExact(parsedOut.input, inputExact)) diffs.push("input_mismatch");
      for (const field of ["criterion", "resolution", "evaluation", "use", "mismatches", "outcome", "reason", "decision"]) {
        if (!hasKey(parsedOut, field)) {
          diffs.push(`missing_field:${field}`);
        } else if (!deepEqualExact(parsedOut[field], expectedExact[field])) {
          diffs.push(`${field}:expected=${serializeExactJson(expectedExact[field], 0)},actual=${serializeExactJson(parsedOut[field], 0)}`);
        }
      }
      const semCheck = checkExplanationTerms(parsedOut.explanation, tc.explanation_terms ?? []);
      if (!semCheck.ok) {
        diffs.push(`explanation_missing_terms:${semCheck.missing.join(",")}`);
      }
    }

    if (diffs.length > 0) {
      demoAllMatch = false;
      demoAnyMismatch = true;
      fieldDiffs.push({ id: tc.id, diffs });
      demoResults.push({ id: tc.id, status: "mismatch", outcome: parsedOut?.outcome ?? null, diffs });
    } else {
      demoResults.push({ id: tc.id, status: "matched", outcome: parsedOut.outcome, diffs: [] });
    }
  }

  const primaryCliRunId = execManifest && isNonEmptyString(execManifest.primary_cli_run_id) ? execManifest.primary_cli_run_id : null;
  const repeatCliRunId = execManifest && isNonEmptyString(execManifest.repeat_cli_run_id) ? execManifest.repeat_cli_run_id : null;

  // 2. Repeat byte-equality check for B01-B09 WITH full provenance, distinct CLI run IDs, duplicate & extra ID checks
  const repeatMismatches = [];
  const repeatDuplicateIds = [];
  const repeatExtraIds = [];
  const repeatBindingIssues = [];
  let repeatStatus = "ok";
  if (executionSkipped || repeatLoad.records.length === 0) {
    repeatStatus = "not_available";
  } else {
    if (!primaryCliRunId || !repeatCliRunId) {
      repeatBindingIssues.push("repeat_missing_cli_run_id");
    } else if (primaryCliRunId === repeatCliRunId) {
      repeatBindingIssues.push("repeat_cli_run_id_not_distinct");
    }
    for (const pe of repeatLoad.parseErrors) {
      repeatBindingIssues.push(`repeat_corrupt_file:${pe.file}`);
    }
    const repeatById = new Map();
    for (const rec of repeatLoad.records) {
      const id = typeof rec.data.case_id === "string" ? rec.data.case_id : rec.file;
      if (!repeatById.has(id)) {
        repeatById.set(id, [rec.data]);
      } else {
        repeatDuplicateIds.push(id);
        repeatById.get(id).push(rec.data);
      }
      if (!expectedDemoIds.includes(id)) {
        repeatExtraIds.push(id);
      }
    }
    if (repeatDuplicateIds.length > 0) {
      repeatBindingIssues.push(`repeat_duplicate_ids:${[...new Set(repeatDuplicateIds)].join(",")}`);
    }
    if (repeatExtraIds.length > 0) {
      repeatBindingIssues.push(`repeat_extra_ids:${[...new Set(repeatExtraIds)].join(",")}`);
    }
    for (const tc of exp.demo_cases) {
      const inputObj = { ...exp.demo_defaults, ...tc.override };
      const expectedInputSha = sha256Bytes(Buffer.from(serializeExactJson(inputObj, 0) + "\n", "utf8"));
      const first = demoById.get(tc.id);
      const secondList = repeatById.get(tc.id);
      if (!first || !secondList || secondList.length === 0) {
        if (repeatStatus === "ok") repeatStatus = "incomplete";
        continue;
      }
      const second = secondList[0];
      if (second.scenario !== "demo_repeat") {
        repeatBindingIssues.push(`repeat:${tc.id}:invalid_scenario:${second.scenario ?? "null"}`);
      }
      if (primaryCliRunId && first.cli_run_id !== primaryCliRunId) {
        repeatBindingIssues.push(`primary:${tc.id}:cli_run_id_mismatch:${first.cli_run_id ?? "null"}`);
      }
      if (repeatCliRunId && second.cli_run_id !== repeatCliRunId) {
        repeatBindingIssues.push(`repeat:${tc.id}:cli_run_id_mismatch:${second.cli_run_id ?? "null"}`);
      }
      if (first.cli_run_id && second.cli_run_id && first.cli_run_id === second.cli_run_id) {
        repeatBindingIssues.push(`repeat:${tc.id}:cli_run_id_reused_from_primary`);
      }
      const bIssues = validateBinding(second, { ...baseBinding, input_sha256: expectedInputSha });
      if (bIssues.length > 0) {
        repeatBindingIssues.push(`repeat:${tc.id}:${bIssues.join(",")}`);
      }
      if (first.stdout !== second.stdout || first.exit_code !== second.exit_code) {
        repeatMismatches.push(tc.id);
      }
    }
    if (repeatBindingIssues.length > 0) {
      bindingIssues.push(...repeatBindingIssues);
      repeatStatus = "invalid_provenance";
      evidenceValid = false;
    } else if (repeatMismatches.length > 0) {
      repeatStatus = "mismatch";
      evidenceValid = false;
    }
  }

  // 3. Validate Reconcile cases strictly
  for (const rc of exp.reconcile_cases) {
    const inputBytes = Buffer.from(serializeExactJson(rc.input, 0) + "\n", "utf8");
    const expectedInputSha = sha256Bytes(inputBytes);
    const list = recordsById.get(rc.id);
    if (!list || list.length === 0) {
      reconcileResults.push({ id: rc.id, status: "missing", errors: ["observation_missing"] });
      continue;
    }
    const obs = list[0].data;
    const bIssues = validateBinding(obs, { ...baseBinding, input_sha256: expectedInputSha });
    if (bIssues.length > 0) bindingIssues.push(`${rc.id}:${bIssues.join(",")}`);

    if (obs.technical_status !== "ok" || obs.incomplete_data === true) {
      reconcileResults.push({ id: rc.id, status: obs.technical_status, errors: [obs.technical_status] });
      continue;
    }
    let rep;
    try {
      rep = parseExactJsonBytes(Buffer.from(obs.stdout, "utf8"));
    } catch {
      reconcileResults.push({ id: rc.id, status: "invalid_json", errors: ["invalid_json"] });
      continue;
    }
    const parsedInput = parseExactJsonBytes(inputBytes);
    const strictCheck = validateReconcileReportStrict(rep, parsedInput.obligations, parsedInput.results);
    const errors = [...strictCheck.errors];
    if (strictCheck.ok) {
      if (rep.list_completeness !== rc.expected_list_completeness) {
        errors.push(`list_completeness:expected=${rc.expected_list_completeness},actual=${rep.list_completeness}`);
      }
      if (rc.expected_summary) {
        const expSum = parseExactJsonBytes(Buffer.from(serializeExactJson(rc.expected_summary, 0), "utf8"));
        if (!deepEqualExact(rep.summary, expSum)) {
          errors.push("summary_unexpected_values");
        }
      }
    }
    reconcileResults.push({
      id: rc.id,
      status: errors.length === 0 ? "matched" : "rejected",
      list_completeness: rep?.list_completeness ?? null,
      errors,
    });
  }

  // 4. Validate Acceptance cases via trusted replay (NO candidate execution!)
  for (const ac of exp.acceptance_cases) {
    const allResults = ac.late_stale_result ? [...ac.results, ac.late_stale_result] : ac.results;
    const inputObj = { obligations: ac.plan_obligations, results: allResults };
    const inputBytes = Buffer.from(serializeExactJson(inputObj, 0) + "\n", "utf8");
    const expectedInputSha = sha256Bytes(inputBytes);
    const list = recordsById.get(ac.id);
    if (!list || list.length === 0) {
      acceptanceResults.push({
        id: ac.id,
        status: "missing",
        scope_status: "unconfirmed",
        reconcile_list_completeness: null,
        errors: ["observation_missing"],
      });
      continue;
    }
    const obs = list[0].data;
    const bIssues = validateBinding(obs, { ...baseBinding, input_sha256: expectedInputSha });
    if (bIssues.length > 0) bindingIssues.push(`${ac.id}:${bIssues.join(",")}`);

    if (obs.technical_status !== "ok" || obs.incomplete_data === true) {
      acceptanceResults.push({
        id: ac.id,
        status: obs.technical_status,
        scope_status: "error",
        reconcile_list_completeness: null,
        errors: [obs.technical_status],
      });
      continue;
    }

    let rep;
    try {
      rep = parseExactJsonBytes(Buffer.from(obs.stdout, "utf8"));
    } catch {
      acceptanceResults.push({
        id: ac.id,
        status: "invalid_json",
        scope_status: "error",
        reconcile_list_completeness: null,
        errors: ["invalid_json"],
      });
      continue;
    }

    const parsedInput = parseExactJsonBytes(inputBytes);
    const strictCheck = validateReconcileReportStrict(rep, parsedInput.obligations, parsedInput.results);
    if (!strictCheck.ok) {
      acceptanceResults.push({
        id: ac.id,
        status: "rejected",
        scope_status: "error",
        reconcile_list_completeness: null,
        errors: strictCheck.errors,
      });
      continue;
    }

    const expectedScope = parseExactJsonBytes(Buffer.from(serializeExactJson(exp.expected_scope, 0), "utf8"));
    const scopeCheck = compareScope(
      expectedScope.obligations,
      expectedScope.revision,
      parsedInput.obligations,
      parsedInput.results,
    );

    const errors = [];
    if (rep.list_completeness !== ac.expected_list_completeness) {
      errors.push(`list_completeness:expected=${ac.expected_list_completeness},actual=${rep.list_completeness}`);
    }
    if (scopeCheck.scope_status !== ac.expected_scope_status) {
      errors.push(`scope_status:expected=${ac.expected_scope_status},actual=${scopeCheck.scope_status}`);
    }
    if (scopeCheck.scope_reason !== ac.expected_scope_reason) {
      errors.push(`scope_reason:expected=${ac.expected_scope_reason},actual=${scopeCheck.scope_reason}`);
    }
    if (ac.late_stale_result && scopeCheck.stale_results_count < 1) {
      errors.push("stale_result_not_separated");
    }

    acceptanceResults.push({
      id: ac.id,
      status: errors.length === 0 ? "matched" : "mismatch",
      scope_status: scopeCheck.scope_status,
      scope_reason: scopeCheck.scope_reason,
      reconcile_list_completeness: rep.list_completeness,
      missing_from_plan: scopeCheck.missing_from_plan,
      missing_from_results: scopeCheck.missing_from_results,
      stale_results_count: scopeCheck.stale_results_count,
      stale_revisions: scopeCheck.stale_revisions,
      errors,
    });
  }

  // Determine separate axes: NEVER conflate missing/not_executed with mismatch_detected.
  const reconcileAllMatched = reconcileResults.every((r) => r.status === "matched");
  const reconcileAnyMismatch = reconcileResults.some((r) => r.status === "rejected" || r.status === "invalid_json");
  const acceptanceAllMatched = acceptanceResults.every((r) => r.status === "matched");
  const acceptanceAnyMismatch = acceptanceResults.some((r) => r.status === "mismatch" || r.status === "rejected" || r.status === "invalid_json");
  const anyUnusableOrMissing =
    demoAnyUnusable ||
    missingIds.length > 0 ||
    reconcileResults.some((r) => r.status === "missing" || r.status === "not_executed") ||
    acceptanceResults.some((r) => r.status === "missing" || r.status === "not_executed");

  const b02Result = demoResults.find((r) => r.id === "B02");
  const b02DetectedFail = b02Result && b02Result.status === "mismatch" && b02Result.outcome === "Fail";

  let candidateBehavior = "unknown";
  if (executionSkipped || infrastructureStatus === "missing_artifact") {
    candidateBehavior = "not_observed";
  } else if (bindingIssues.length > 0 || conflictingRecords.length > 0) {
    candidateBehavior = "untrusted_evidence";
  } else if (demoAnyMismatch || reconcileAnyMismatch || acceptanceAnyMismatch) {
    candidateBehavior = "mismatch_detected";
  } else if (anyUnusableOrMissing) {
    candidateBehavior = "incomplete";
  } else if (demoAllMatch && reconcileAllMatched && acceptanceAllMatched && repeatStatus === "ok") {
    candidateBehavior = "matches_expected";
  }

  const foreignTgzCheck = execManifest?.foreign_tgz_check ?? null;
  const targetExpectedTgzSha = expectedTgzSha ?? actualTgzSha;
  const foreignTgzRejected = Boolean(
    foreignTgzCheck &&
      foreignTgzCheck.attempted === true &&
      foreignTgzCheck.rejected === true &&
      foreignTgzCheck.gate_status === "digest_mismatch" &&
      foreignTgzCheck.reason === "tgz_sha256_mismatch" &&
      typeof foreignTgzCheck.expected_sha256 === "string" &&
      SHA256_RE.test(foreignTgzCheck.expected_sha256) &&
      typeof foreignTgzCheck.foreign_sha256 === "string" &&
      SHA256_RE.test(foreignTgzCheck.foreign_sha256) &&
      targetExpectedTgzSha !== null &&
      foreignTgzCheck.expected_sha256 === targetExpectedTgzSha &&
      foreignTgzCheck.foreign_sha256 !== foreignTgzCheck.expected_sha256,
  );

  let experimentStatus = "inconclusive";
  if (bindingIssues.length > 0 || conflictingRecords.length > 0) {
    experimentStatus = "failed";
  } else if (mode === "ci02_boundary" || mode === "ci03_boundary_and_expected") {
    experimentStatus = b02DetectedFail && evidenceValid ? "passed" : "failed";
  } else if (mode === "ci04_scope_gap") {
    const ci04 = acceptanceResults.find((r) => r.id === "ACC-CI04-OMIT-ARTICLE");
    experimentStatus =
      evidenceValid &&
      ci04 &&
      ci04.reconcile_list_completeness === "Complete" &&
      ci04.scope_status === "gap_detected" &&
      ci04.scope_reason === "missing_from_plan_and_results"
        ? "passed"
        : "failed";
  } else if (mode === "ci05_stale_and_foreign") {
    const ci05 = acceptanceResults.find((r) => r.id === "ACC-CI05-STALE-R156");
    const staleSeparated = Boolean(
      ci05 && ci05.stale_results_count >= 1 && Array.isArray(ci05.stale_revisions) && ci05.stale_revisions.includes("R156"),
    );
    if (!foreignTgzRejected) {
      bindingIssues.push("foreign_tgz_check_invalid_or_missing");
      evidenceValid = false;
    }
    experimentStatus = evidenceValid && staleSeparated && foreignTgzRejected ? "passed" : "failed";
  } else if (mode === "ci06_stop_after_b03") {
    const firstThreeOk = ["B01", "B02", "B03"].every(
      (id) => demoResults.find((r) => r.id === id)?.status === "matched",
    );
    const restNotExecuted = ["B04", "B05", "B06", "B07", "B08", "B09"].every(
      (id) => demoResults.find((r) => r.id === id)?.status === "not_executed",
    );
    experimentStatus = firstThreeOk && restNotExecuted ? "passed" : "failed";
  } else if (mode === "ci08_skip_execution") {
    experimentStatus = executionSkipped && missingIds.length === allExpectedIds.length ? "passed" : "failed";
  } else {
    experimentStatus =
      candidateBehavior === "matches_expected" && evidenceValid
        ? "passed"
        : "failed";
  }

  const buildFailureCause =
    buildManifest &&
    (buildManifest.build_status === "failed" || buildManifest.self_check_status === "failed") &&
    isNonEmptyString(buildManifest.failure_reason)
      ? buildManifest.failure_reason
      : null;

  const firstRootCause =
    bindingIssues[0] ??
    (conflictingRecords.length > 0 ? `conflicting_records:${conflictingRecords.join(",")}` : null) ??
    (candidateBehavior === "not_observed" ? buildFailureCause : null) ??
    (fieldDiffs.length > 0 ? `${fieldDiffs[0].id}:${fieldDiffs[0].diffs[0]}` : null) ??
    (reconcileResults.find((r) => r.errors.length > 0)?.errors[0] ?? null) ??
    (acceptanceResults.find((r) => r.errors.length > 0)?.errors[0] ?? null) ??
    buildFailureCause ??
    (gaps[0] ?? null);

  const nextAction =
    experimentStatus === "passed"
      ? "Record result and run URL in B6.3 summary table; keep reporting-only posture."
      : "Inspect report.json, binding_issues, and observations/ before re-running or accepting pilot.";

  const report = {
    schema_version: 1,
    mode,
    binding: {
      requested_candidate_sha: expectedCandidateSha,
      actual_candidate_sha: actualCandidateSha,
      github_workflow_sha: buildManifest?.github_workflow_sha ?? execManifest?.github_workflow_sha ?? null,
      github_sha: buildManifest?.github_sha ?? execManifest?.github_sha ?? null,
      workflow_sha: buildManifest?.workflow_sha ?? execManifest?.workflow_sha ?? null,
      control_sha: buildManifest?.control_sha ?? execManifest?.control_sha ?? null,
      primary_cli_run_id: primaryCliRunId,
      repeat_cli_run_id: repeatCliRunId,
      baseline_sha: buildManifest?.baseline_sha ?? execManifest?.baseline_sha ?? null,
      verifier_sha: buildManifest?.verifier_sha ?? execManifest?.verifier_sha ?? null,
      expected_tgz_sha256: expectedTgzSha,
      actual_tgz_sha256: actualTgzSha,
      input_set_version: exp.input_set_version,
      run_id: runId,
      attempt,
    },
    expectations_visible_to_execution: execManifest?.expectations_visible_to_execution ?? null,
    foreign_tgz_check: foreignTgzCheck,
    self_check_status: buildManifest?.self_check_status ?? execManifest?.self_check_status ?? "unknown",
    candidate_behavior: candidateBehavior,
    experiment_status: experimentStatus,
    infrastructure_status: infrastructureStatus,
    evidence_usable: evidenceValid && bindingIssues.length === 0 && conflictingRecords.length === 0,
    expected_ids: allExpectedIds,
    received_ids: receivedIds,
    missing_ids: missingIds,
    duplicate_ids: [...new Set(duplicateIds)],
    extra_ids: [...new Set(extraIds)],
    conflicting_records: conflictingRecords,
    binding_issues: bindingIssues,
    field_diffs: fieldDiffs,
    repeat_check: {
      status: repeatStatus,
      mismatches: repeatMismatches,
      duplicate_ids: [...new Set(repeatDuplicateIds)],
      extra_ids: [...new Set(repeatExtraIds)],
      binding_issues: repeatBindingIssues,
    },
    demo_results: demoResults,
    reconcile_results: reconcileResults,
    acceptance_results: acceptanceResults,
    gaps,
    first_root_cause: firstRootCause,
    next_action: nextAction,
    decision: null,
  };

  writeFileSync(join(outDir, "report.json"), serializeExactJson(report) + "\n", "utf8");
  writeFileSync(join(outDir, "summary.md"), renderSummaryMarkdown(report), "utf8");

  if (process.env.GITHUB_STEP_SUMMARY) {
    writeFileSync(process.env.GITHUB_STEP_SUMMARY, renderSummaryMarkdown(report), {
      encoding: "utf8",
      flag: "a",
    });
  }

  return experimentStatus === "passed" ? 0 : 1;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  process.exitCode = main();
}
