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
import { dirname, join, resolve } from "node:path";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true });

// Standalone strict JSON parser preserving exact integers as bigint.
// Kept independent of src/ and dist/ per PR-003 reviewer isolation boundary.
function parseExactJsonBytes(bytes) {
  const text = utf8Decoder.decode(bytes);
  let pos = 0;
  const len = text.length;

  function skipWs() {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) pos += 1;
      else break;
    }
  }

  function parseString() {
    const start = pos;
    pos += 1;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos += 1;
        return JSON.parse(text.slice(start, pos));
      }
      if (c < 0x20) throw new Error(`Unescaped control character at offset ${pos}`);
      if (c === 0x5c) {
        pos += 1;
        if (pos >= len) throw new Error(`Unterminated escape at offset ${pos}`);
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          if (pos + 4 >= len) throw new Error(`Incomplete unicode escape at offset ${pos}`);
          pos += 5;
        } else if (
          esc === 0x22 ||
          esc === 0x5c ||
          esc === 0x2f ||
          esc === 0x62 ||
          esc === 0x66 ||
          esc === 0x6e ||
          esc === 0x72 ||
          esc === 0x74
        ) {
          pos += 1;
        } else {
          throw new Error(`Invalid escape at offset ${pos}`);
        }
      } else {
        pos += 1;
      }
    }
    throw new Error(`Unterminated string at offset ${start}`);
  }

  function parseInteger() {
    const start = pos;
    const first = text.charCodeAt(pos);
    if (first === 0x2d) {
      throw new Error(`Negative number or -0 not allowed at offset ${pos}`);
    }
    if (first === 0x30) {
      pos += 1;
      if (pos < len) {
        const next = text.charCodeAt(pos);
        if ((next >= 0x30 && next <= 0x39) || next === 0x2e || next === 0x65 || next === 0x45) {
          throw new Error(`Invalid integer token at offset ${start}`);
        }
      }
      return 0n;
    }
    if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const c = text.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) pos += 1;
        else if (c === 0x2e || c === 0x65 || c === 0x45) {
          throw new Error(`Non-integer token not allowed at offset ${start}`);
        } else break;
      }
      return BigInt(text.slice(start, pos));
    }
    throw new Error(`Invalid number at offset ${pos}`);
  }

  function parseObject() {
    pos += 1;
    skipWs();
    const obj = Object.create(null);
    const seen = new Set();
    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return obj;
    }
    while (true) {
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new Error(`Expected object key at offset ${pos}`);
      }
      const key = parseString();
      if (seen.has(key)) throw new Error(`Duplicate key: ${JSON.stringify(key)}`);
      seen.add(key);
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new Error(`Expected ':' at offset ${pos}`);
      }
      pos += 1;
      skipWs();
      obj[key] = parseValue();
      skipWs();
      if (pos >= len) throw new Error("Unterminated object");
      const ch = text.charCodeAt(pos);
      if (ch === 0x7d) {
        pos += 1;
        return obj;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new Error(`Expected ',' or '}' at offset ${pos}`);
    }
  }

  function parseArray() {
    pos += 1;
    skipWs();
    const arr = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return arr;
    }
    while (true) {
      skipWs();
      arr.push(parseValue());
      skipWs();
      if (pos >= len) throw new Error("Unterminated array");
      const ch = text.charCodeAt(pos);
      if (ch === 0x5d) {
        pos += 1;
        return arr;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new Error(`Expected ',' or ']' at offset ${pos}`);
    }
  }

  function parseValue() {
    skipWs();
    if (pos >= len) throw new Error("Unexpected end of JSON");
    const c = text.charCodeAt(pos);
    if (c === 0x7b) return parseObject();
    if (c === 0x5b) return parseArray();
    if (c === 0x22) return parseString();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseInteger();
    throw new Error(`Unexpected token at offset ${pos}`);
  }

  const value = parseValue();
  skipWs();
  if (pos !== len) throw new Error(`Trailing content at offset ${pos}`);
  return value;
}

function serializeExactJson(value, indent = 2, depth = 0) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "bigint") return value.toString(10);
  if (typeof value === "number") return Number.isFinite(value) ? String(value) : "null";
  if (typeof value === "string") return JSON.stringify(value);
  const pad = " ".repeat(indent * depth);
  const nextPad = " ".repeat(indent * (depth + 1));
  if (Array.isArray(value)) {
    if (value.length === 0) return "[]";
    return `[\n${value.map((v) => `${nextPad}${serializeExactJson(v, indent, depth + 1)}`).join(",\n")}\n${pad}]`;
  }
  const keys = Object.keys(value);
  if (keys.length === 0) return "{}";
  return `{\n${keys
    .map((k) => `${nextPad}${JSON.stringify(k)}: ${serializeExactJson(value[k], indent, depth + 1)}`)
    .join(",\n")}\n${pad}}`;
}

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
    const bytes = readFileSync(filePath);
    return { exists: true, data: parseExactJsonBytes(bytes), error: null };
  } catch (err) {
    return { exists: true, data: null, error: err instanceof Error ? err.message : String(err) };
  }
}

function readCliVersion(cliPath) {
  if (!existsSync(cliPath)) {
    return "unknown";
  }
  const cliDir = dirname(cliPath);
  for (const candidate of [join(cliDir, "package.json"), join(dirname(cliDir), "package.json")]) {
    if (existsSync(candidate)) {
      try {
        const pkg = JSON.parse(readFileSync(candidate, "utf8"));
        if (typeof pkg.version === "string" && pkg.version.length > 0) {
          return pkg.version;
        }
      } catch {
        return "unknown";
      }
    }
  }
  return "unknown";
}

function isPlainObject(val) {
  return val !== null && typeof val === "object" && !Array.isArray(val);
}

const INT64_MAX = 9223372036854775807n;

function hasKey(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function isNonEmptyString(val) {
  return typeof val === "string" && val.length > 0;
}

function isInt64InRange(val, min, max) {
  return typeof val === "bigint" && val >= min && val <= max;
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

function validateObligationList(list) {
  const seen = new Set();
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!isValidObligation(item)) {
      return { ok: false, reason: "invalid_item", index: i };
    }
    if (seen.has(item.obligation_id)) {
      return { ok: false, reason: "duplicate_id", id: item.obligation_id };
    }
    seen.add(item.obligation_id);
  }
  return { ok: true };
}

function validateResultList(list) {
  for (let i = 0; i < list.length; i += 1) {
    if (!isValidResult(list[i])) {
      return { ok: false, reason: "invalid_item", index: i };
    }
  }
  return { ok: true };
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

function validateReconcileReport(report, planObs, inputResults) {
  if (!isPlainObject(report)) return false;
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
    if (!hasKey(report, key)) return false;
  }
  if (report.mode !== "reconcile") return false;
  if (report.scope !== "listed_obligations_only") return false;
  if (report.product_completeness !== "not_established") return false;
  if (report.decision !== null) return false;
  if (report.list_completeness !== "Complete" && report.list_completeness !== "Incomplete") {
    return false;
  }
  if (
    !isPlainObject(report.summary) ||
    !Array.isArray(report.obligations) ||
    !Array.isArray(report.duplicates) ||
    !Array.isArray(report.unmatched_results)
  ) {
    return false;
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
    if (!hasKey(s, key) || typeof s[key] !== "bigint" || s[key] < 0n) return false;
  }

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
    if (!isPlainObject(entry)) return false;
    if (!isValidObligation(entry.obligation)) return false;
    if (typeof entry.has_duplicates !== "boolean") return false;
    if (!Array.isArray(entry.matches)) return false;

    const obId = entry.obligation.obligation_id;
    if (reportIds.has(obId)) return false;
    const planOb = planById.get(obId);
    if (!planOb) return false;
    if (paramDiff(planOb, entry.obligation).length > 0) return false;
    reportIds.add(obId);

    const distinctOutcomes = new Set();
    const obKeyCounts = new Map();
    for (const m of entry.matches) {
      if (!isValidResult(m)) return false;
      if (m.obligation_id !== obId) return false;
      if (paramDiff(planOb, m).length > 0) return false;
      const key = canonicalResultKey(m);
      addCount(actualResultsMultiset, key);
      addCount(obKeyCounts, key);
      distinctOutcomes.add(`${m.outcome === null ? "<null>" : m.outcome}\u0000${m.reason}`);
    }
    matchKeyCountsById.set(obId, obKeyCounts);

    const hasDups = entry.matches.length > 1;
    if (entry.has_duplicates !== hasDups) return false;
    if (hasDups) {
      const extra = entry.matches.length - 1;
      expectedDupCountById.set(obId, extra);
      expectedTotalDups += extra;
    }

    if (entry.matches.length === 0) {
      if (entry.status !== "missing") return false;
      missing += 1n;
    } else if (distinctOutcomes.size > 1) {
      if (entry.status !== "conflict") return false;
      conflict += 1n;
    } else {
      if (entry.status !== "matched") return false;
      matched += 1n;
    }
  }

  if (reportIds.size !== planById.size) return false;

  // Validate unmatched_results against plan obligations and add to multiset
  for (const u of report.unmatched_results) {
    if (!isPlainObject(u)) return false;
    if (!isValidResult(u.result)) return false;
    if (!Array.isArray(u.parameter_mismatches)) return false;
    const planOb = planById.get(u.result.obligation_id);
    if (!planOb) {
      if (u.kind !== "unknown_obligation" || u.parameter_mismatches.length !== 0) return false;
    } else {
      const expectedDiff = paramDiff(planOb, u.result);
      if (expectedDiff.length === 0) return false;
      if (u.kind !== "parameter_mismatch") return false;
      if (
        u.parameter_mismatches.length !== expectedDiff.length ||
        u.parameter_mismatches.some((f, i) => f !== expectedDiff[i])
      ) {
        return false;
      }
    }
    addCount(actualResultsMultiset, canonicalResultKey(u.result));
  }

  // Validate input results multiset === (all matches + unmatched_results)
  const expectedResultsMultiset = new Map();
  for (const r of inputResults) {
    addCount(expectedResultsMultiset, canonicalResultKey(r));
  }
  if (!mapsEqual(expectedResultsMultiset, actualResultsMultiset)) return false;

  // Validate derived duplicates array without double-counting into results multiset
  if (report.duplicates.length !== expectedTotalDups) return false;
  const actualDupCountById = new Map();
  const actualDupKeyCountsById = new Map();
  for (const d of report.duplicates) {
    if (!isValidResult(d)) return false;
    const obId = d.obligation_id;
    const obKeyCounts = matchKeyCountsById.get(obId);
    if (!obKeyCounts) return false;
    const key = canonicalResultKey(d);
    const maxAllowed = obKeyCounts.get(key) ?? 0;
    let idDupKeys = actualDupKeyCountsById.get(obId);
    if (!idDupKeys) {
      idDupKeys = new Map();
      actualDupKeyCountsById.set(obId, idDupKeys);
    }
    const nextCount = (idDupKeys.get(key) ?? 0) + 1;
    if (nextCount > maxAllowed) return false;
    idDupKeys.set(key, nextCount);
    addCount(actualDupCountById, obId);
  }
  if (!mapsEqual(expectedDupCountById, actualDupCountById)) return false;

  if (s.total_obligations !== BigInt(planObs.length)) return false;
  if (s.total_obligations !== BigInt(report.obligations.length)) return false;
  if (s.matched !== matched || s.missing !== missing || s.conflict !== conflict) return false;
  if (s.duplicate_entries !== BigInt(report.duplicates.length)) return false;
  if (s.unmatched_results !== BigInt(report.unmatched_results.length)) return false;

  const expectedCompleteness = missing === 0n && conflict === 0n ? "Complete" : "Incomplete";
  if (report.list_completeness !== expectedCompleteness) return false;
  return true;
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

function writeReport(outDir, report) {
  writeFileSync(join(outDir, "report.json"), serializeExactJson(report) + "\n", "utf8");
  writeFileSync(
    join(outDir, "status.txt"),
    `scope_status=${report.scope_status}\nscope_reason=${report.scope_reason}\nreconcile_list_completeness=${report.reconcile_list_completeness ?? "none"}\n`,
    "utf8",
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
  const cliVersion = readCliVersion(cliPath);

  if (existsSync(expectedPath)) copyFileSync(expectedPath, join(inputsDir, "expected.json"));
  if (existsSync(planPath)) copyFileSync(planPath, join(inputsDir, "plan.json"));
  if (existsSync(resultsPath)) copyFileSync(resultsPath, join(inputsDir, "results.json"));

  const expectedRead = readJsonIfExists(expectedPath);
  const planRead = readJsonIfExists(planPath);
  const resultsRead = readJsonIfExists(resultsPath);

  const expectedObs =
    isPlainObject(expectedRead.data) && Array.isArray(expectedRead.data.obligations)
      ? expectedRead.data.obligations
      : [];
  const planObs =
    isPlainObject(planRead.data) && Array.isArray(planRead.data.obligations)
      ? planRead.data.obligations
      : [];
  const resultEntries =
    isPlainObject(resultsRead.data) && Array.isArray(resultsRead.data.results)
      ? resultsRead.data.results
      : [];

  const planRevision =
    isPlainObject(planRead.data) && hasKey(planRead.data, "revision") && typeof planRead.data.revision === "string"
      ? planRead.data.revision
      : isValidObligation(planObs[0])
        ? planObs[0].revision
        : null;
  const resultsHeaderRevision =
    isPlainObject(resultsRead.data) &&
    hasKey(resultsRead.data, "revision") &&
    typeof resultsRead.data.revision === "string"
      ? resultsRead.data.revision
      : null;

  const sourceMeta = {
    expected_scope: {
      origin:
        (isPlainObject(expectedRead.data) && expectedRead.data.origin) ||
        "independent-expected-scope",
      revision:
        isPlainObject(expectedRead.data) && typeof expectedRead.data.revision === "string"
          ? expectedRead.data.revision
          : null,
      limitations:
        isPlainObject(expectedRead.data) && Array.isArray(expectedRead.data.limitations)
          ? expectedRead.data.limitations
          : [],
      present: expectedRead.exists,
      valid: expectedRead.exists && expectedRead.error === null,
    },
    plan: {
      origin: (isPlainObject(planRead.data) && planRead.data.origin) || "candidate-plan",
      revision: planRevision,
      limitations:
        isPlainObject(planRead.data) && Array.isArray(planRead.data.limitations)
          ? planRead.data.limitations
          : [],
      present: planRead.exists,
      valid: planRead.exists && planRead.error === null,
    },
    results: {
      origin: (isPlainObject(resultsRead.data) && resultsRead.data.origin) || "candidate-results",
      revision: resultsHeaderRevision,
      limitations:
        isPlainObject(resultsRead.data) && Array.isArray(resultsRead.data.limitations)
          ? resultsRead.data.limitations
          : [],
      present: resultsRead.exists,
      valid: resultsRead.exists && resultsRead.error === null,
    },
  };

  const limitations = [
    "Scope verdict is limited strictly to the provided independent expected scope.",
    "scope_status and reconcile_list_completeness are separate axes; scope_status='confirmed' does not imply absence of conflicts.",
    "Full Discovery pipeline and action authorization are out of scope for PR-003.",
    ...sourceMeta.expected_scope.limitations,
    ...sourceMeta.plan.limitations,
    ...sourceMeta.results.limitations,
  ];

  function buildBaseReport(scopeStatus, scopeReason, extras = {}) {
    return {
      mode: "acceptance",
      cli_path: cliPath,
      cli_version: cliVersion,
      command: extras.command ?? null,
      reconcile_exit_code: extras.reconcile_exit_code ?? null,
      reconcile_list_completeness: extras.reconcile_list_completeness ?? null,
      scope_status: scopeStatus,
      scope_reason: scopeReason,
      sources: sourceMeta,
      bidirectional_diff: extras.bidirectional_diff ?? {
        missing_from_plan: [],
        extra_in_plan: [],
        plan_parameter_mismatches: [],
        missing_from_results: [],
        extra_in_results: [],
      },
      current_results: extras.current_results ?? [],
      stale_results: extras.stale_results ?? [],
      limitations,
      decision: null,
    };
  }

  // Validate all three input sources before running reconcile or comparisons
  if (!expectedRead.exists) {
    writeReport(outDir, buildBaseReport("unconfirmed", "expected_scope_missing"));
    return 0;
  }
  if (expectedRead.error !== null) {
    writeReport(outDir, buildBaseReport("unconfirmed", "expected_scope_invalid_json"));
    return 0;
  }
  if (!isPlainObject(expectedRead.data) || !Array.isArray(expectedRead.data.obligations)) {
    writeReport(outDir, buildBaseReport("unconfirmed", "expected_scope_invalid_shape"));
    return 0;
  }
  if (
    expectedRead.data.obligations.length === 0 &&
    (typeof expectedRead.data.empty_justification !== "string" ||
      expectedRead.data.empty_justification.trim().length === 0)
  ) {
    writeReport(outDir, buildBaseReport("unconfirmed", "expected_scope_empty_unjustified"));
    return 0;
  }
  if (
    typeof expectedRead.data.revision !== "string" ||
    expectedRead.data.revision.length === 0
  ) {
    writeReport(outDir, buildBaseReport("unconfirmed", "expected_scope_missing_revision"));
    return 0;
  }

  const expectedListCheck = validateObligationList(expectedRead.data.obligations);
  if (!expectedListCheck.ok) {
    writeReport(
      outDir,
      buildBaseReport(
        "unconfirmed",
        expectedListCheck.reason === "duplicate_id"
          ? "expected_scope_duplicate_obligation"
          : "expected_scope_invalid_obligation",
      ),
    );
    return 0;
  }

  if (!planRead.exists) {
    writeReport(outDir, buildBaseReport("unconfirmed", "plan_missing"));
    return 0;
  }
  if (planRead.error !== null) {
    writeReport(outDir, buildBaseReport("unconfirmed", "plan_invalid_json"));
    return 0;
  }
  if (!isPlainObject(planRead.data) || !Array.isArray(planRead.data.obligations)) {
    writeReport(outDir, buildBaseReport("unconfirmed", "plan_invalid_shape"));
    return 0;
  }
  if (hasKey(planRead.data, "revision") && !isNonEmptyString(planRead.data.revision)) {
    writeReport(outDir, buildBaseReport("unconfirmed", "plan_invalid_revision"));
    return 0;
  }
  const planListCheck = validateObligationList(planRead.data.obligations);
  if (!planListCheck.ok) {
    writeReport(
      outDir,
      buildBaseReport(
        "unconfirmed",
        planListCheck.reason === "duplicate_id"
          ? "plan_duplicate_obligation"
          : "plan_invalid_obligation",
      ),
    );
    return 0;
  }

  if (!resultsRead.exists) {
    writeReport(outDir, buildBaseReport("unconfirmed", "results_missing"));
    return 0;
  }
  if (resultsRead.error !== null) {
    writeReport(outDir, buildBaseReport("unconfirmed", "results_invalid_json"));
    return 0;
  }
  if (!isPlainObject(resultsRead.data) || !Array.isArray(resultsRead.data.results)) {
    writeReport(outDir, buildBaseReport("unconfirmed", "results_invalid_shape"));
    return 0;
  }
  if (hasKey(resultsRead.data, "revision") && !isNonEmptyString(resultsRead.data.revision)) {
    writeReport(outDir, buildBaseReport("unconfirmed", "results_invalid_revision"));
    return 0;
  }
  const resultsListCheck = validateResultList(resultsRead.data.results);
  if (!resultsListCheck.ok) {
    writeReport(outDir, buildBaseReport("unconfirmed", "results_invalid_result"));
    return 0;
  }

  const targetRevision = expectedRead.data.revision;
  if (planRevision !== null && targetRevision !== planRevision) {
    writeReport(outDir, buildBaseReport("unconfirmed", "expected_scope_revision_mismatch"));
    return 0;
  }
  if (resultsHeaderRevision !== null && resultsHeaderRevision !== targetRevision) {
    writeReport(outDir, buildBaseReport("unconfirmed", "results_revision_mismatch"));
    return 0;
  }

  // Prepare reconcile input file with exact bigint serialization
  const reconcileInputPath = join(outDir, "reconcile.input.json");
  writeFileSync(
    reconcileInputPath,
    serializeExactJson({ obligations: planObs, results: resultEntries }) + "\n",
    "utf8",
  );

  const command = [process.execPath, cliPath, "reconcile", reconcileInputPath];
  const cliRes = spawnSync(command[0], command.slice(1), { encoding: "utf8" });
  writeFileSync(join(outDir, "reconcile.stdout.json"), cliRes.stdout ?? "", "utf8");
  if (cliRes.stderr) {
    writeFileSync(join(outDir, "reconcile.stderr.txt"), cliRes.stderr, "utf8");
  }

  if (cliRes.status !== 0) {
    writeReport(
      outDir,
      buildBaseReport("error", "reconcile_cli_failed", {
        command: command.join(" "),
        reconcile_exit_code: cliRes.status,
      }),
    );
    process.stderr.write(
      `acceptance: reconcile CLI failed with exit code ${cliRes.status}\n`,
    );
    return 1;
  }

  let reconcileReport = null;
  try {
    reconcileReport = parseExactJsonBytes(Buffer.from(cliRes.stdout ?? "", "utf8"));
  } catch {
    reconcileReport = null;
  }
  if (!validateReconcileReport(reconcileReport, planObs, resultEntries)) {
    writeReport(
      outDir,
      buildBaseReport("error", "reconcile_report_invalid", {
        command: command.join(" "),
        reconcile_exit_code: cliRes.status,
      }),
    );
    process.stderr.write("acceptance: reconcile CLI returned an invalid report\n");
    return 1;
  }

  // Bidirectional comparisons against independent expected scope using exact bigint values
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
    if (res.revision !== targetRevision) {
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

  let scopeStatus = "confirmed";
  let scopeReason = "scope_matches_expected";
  if (
    missingFromPlan.length > 0 ||
    missingFromResults.length > 0 ||
    planParameterMismatches.length > 0
  ) {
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

  writeReport(
    outDir,
    buildBaseReport(scopeStatus, scopeReason, {
      command: command.join(" "),
      reconcile_exit_code: cliRes.status,
      reconcile_list_completeness: reconcileReport.list_completeness,
      bidirectional_diff: {
        missing_from_plan: missingFromPlan,
        extra_in_plan: extraInPlan,
        plan_parameter_mismatches: planParameterMismatches,
        missing_from_results: missingFromResults,
        extra_in_results: extraInResults,
      },
      current_results: currentResults,
      stale_results: staleResults,
    }),
  );
  return 0;
}

process.exitCode = main();
