import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const VERIFY = resolve(process.cwd(), "acceptance/verify.mjs");

const ARTICLE_OB = {
  obligation_id: "ob-article-p95",
  subject: "demo-backend",
  revision: "R157",
  target: "Article API",
  rule: "demo.p95",
  rule_revision: "1",
  rps: 100,
  limit_ms: 300,
};

const SEARCH_OB = {
  obligation_id: "ob-search-p95",
  subject: "demo-backend",
  revision: "R157",
  target: "Search API",
  rule: "demo.p95",
  rule_revision: "1",
  rps: 100,
  limit_ms: 300,
};

const ARTICLE_PASS = { ...ARTICLE_OB, outcome: "Pass", reason: "within_limit" };
const SEARCH_PASS = { ...SEARCH_OB, outcome: "Pass", reason: "within_limit" };

function writeJson(dir, name, obj) {
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(obj, null, 2) + "\n", "utf8");
  return file;
}

function runVerify({ expected, plan, results, out, cli }) {
  const args = [VERIFY, "--expected", expected, "--plan", plan, "--results", results, "--out", out];
  if (cli) args.push("--cli", cli);
  return spawnSync(process.execPath, args, { encoding: "utf8" });
}

test("A01: removing Article from BOTH plan and results is caught against independent expected scope", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-a01-"));
  try {
    const expected = writeJson(root, "expected.json", {
      origin: "reviewer-baseline",
      revision: "R157",
      limitations: ["Synthetic controlled scope"],
      obligations: [ARTICLE_OB, SEARCH_OB],
    });
    const plan = writeJson(root, "plan.json", {
      origin: "candidate-plan",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const results = writeJson(root, "results.json", {
      origin: "candidate-results",
      revision: "R157",
      results: [SEARCH_PASS],
    });
    const out = join(root, "run-1");

    const res = runVerify({ expected, plan, results, out });
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(readFileSync(join(out, "report.json"), "utf8"));

    // Internal reconcile sees Complete because plan and results agree on Search only
    assert.equal(report.reconcile_list_completeness, "Complete");
    // Independent check still catches simultaneous omission of Article!
    assert.equal(report.scope_status, "gap_detected");
    assert.equal(report.scope_reason, "missing_from_plan_and_results");
    assert.equal(report.bidirectional_diff.missing_from_plan.length, 1);
    assert.equal(report.bidirectional_diff.missing_from_plan[0].obligation_id, "ob-article-p95");
    assert.equal(report.bidirectional_diff.missing_from_results.length, 1);
    assert.equal(report.decision, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("A02: missing, unjustified empty, or wrong-revision expected scope marks scope unconfirmed", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-a02-"));
  try {
    const plan = writeJson(root, "plan.json", { origin: "p", revision: "R157", obligations: [SEARCH_OB] });
    const results = writeJson(root, "results.json", { origin: "r", revision: "R157", results: [SEARCH_PASS] });

    // Missing expected file
    const outMissing = join(root, "out-missing");
    const rMissing = runVerify({
      expected: join(root, "does-not-exist.json"),
      plan,
      results,
      out: outMissing,
    });
    assert.equal(rMissing.status, 0, rMissing.stderr);
    const repMissing = JSON.parse(readFileSync(join(outMissing, "report.json"), "utf8"));
    assert.equal(repMissing.scope_status, "unconfirmed");
    assert.equal(repMissing.scope_reason, "expected_scope_missing");

    // Empty unjustified expected scope
    const emptyExp = writeJson(root, "empty.json", { origin: "e", revision: "R157", obligations: [] });
    const outEmpty = join(root, "out-empty");
    const rEmpty = runVerify({ expected: emptyExp, plan, results, out: outEmpty });
    assert.equal(rEmpty.status, 0, rEmpty.stderr);
    const repEmpty = JSON.parse(readFileSync(join(outEmpty, "report.json"), "utf8"));
    assert.equal(repEmpty.scope_status, "unconfirmed");
    assert.equal(repEmpty.scope_reason, "expected_scope_empty_unjustified");

    // Wrong revision expected scope
    const wrongRevExp = writeJson(root, "wrong-rev.json", {
      origin: "e",
      revision: "R156",
      obligations: [{ ...SEARCH_OB, revision: "R156" }],
    });
    const outRev = join(root, "out-rev");
    const rRev = runVerify({ expected: wrongRevExp, plan, results, out: outRev });
    assert.equal(rRev.status, 0, rRev.stderr);
    const repRev = JSON.parse(readFileSync(join(outRev, "report.json"), "utf8"));
    assert.equal(repRev.scope_status, "unconfirmed");
    assert.equal(repRev.scope_reason, "expected_scope_revision_mismatch");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("A03: restoring Article and its result resolves the gap while preserving Search", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-a03-"));
  try {
    const expected = writeJson(root, "expected.json", {
      origin: "reviewer-baseline",
      revision: "R157",
      obligations: [ARTICLE_OB, SEARCH_OB],
    });
    const plan = writeJson(root, "plan.json", {
      origin: "candidate-plan",
      revision: "R157",
      obligations: [ARTICLE_OB, SEARCH_OB],
    });
    const results = writeJson(root, "results.json", {
      origin: "candidate-results",
      revision: "R157",
      results: [ARTICLE_PASS, SEARCH_PASS],
    });
    const out = join(root, "run-restored");

    const res = runVerify({ expected, plan, results, out });
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(readFileSync(join(out, "report.json"), "utf8"));

    assert.equal(report.scope_status, "confirmed");
    assert.equal(report.scope_reason, "scope_matches_expected");
    assert.equal(report.reconcile_list_completeness, "Complete");
    assert.equal(report.current_results.length, 2);
    assert.equal(report.decision, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("A04: late result from older revision is stored separately without replacing current revision", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-a04-"));
  try {
    const lateArticle = { ...ARTICLE_PASS, revision: "R156", outcome: "Pass" };
    const expected = writeJson(root, "expected.json", {
      origin: "reviewer-baseline",
      revision: "R157",
      obligations: [ARTICLE_OB, SEARCH_OB],
    });
    const plan = writeJson(root, "plan.json", {
      origin: "candidate-plan",
      revision: "R157",
      obligations: [ARTICLE_OB, SEARCH_OB],
    });
    const results = writeJson(root, "results.json", {
      origin: "candidate-results",
      revision: "R157",
      results: [SEARCH_PASS, lateArticle],
    });
    const out = join(root, "run-stale");

    const res = runVerify({ expected, plan, results, out });
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(readFileSync(join(out, "report.json"), "utf8"));

    assert.equal(report.stale_results.length, 1);
    assert.equal(report.stale_results[0].revision, "R156");
    assert.equal(report.scope_status, "gap_detected");
    assert.equal(report.scope_reason, "missing_from_results");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("A05: refusing to overwrite an existing non-empty run directory preserves original history", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-a05-"));
  try {
    const expected = writeJson(root, "expected.json", {
      origin: "reviewer-baseline",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const plan = writeJson(root, "plan.json", {
      origin: "candidate-plan",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const results = writeJson(root, "results.json", {
      origin: "candidate-results",
      revision: "R157",
      results: [SEARCH_PASS],
    });
    const out = join(root, "run-fixed");

    const first = runVerify({ expected, plan, results, out });
    assert.equal(first.status, 0, first.stderr);
    const originalReport = readFileSync(join(out, "report.json"), "utf8");

    const second = runVerify({ expected, plan, results, out });
    assert.equal(second.status, 2);
    assert.ok(second.stderr.includes("refusing to overwrite"));
    assert.equal(readFileSync(join(out, "report.json"), "utf8"), originalReport);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Review regression: exact int64 precision detects 2^53+1 vs 2^53 threshold mismatch", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-int64-"));
  try {
    const expected = join(root, "expected.json");
    const plan = join(root, "plan.json");
    const results = join(root, "results.json");
    writeFileSync(
      expected,
      '{"revision":"R157","obligations":[{"obligation_id":"ob-search-p95","subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":100,"limit_ms":9007199254740993}]}',
    );
    writeFileSync(
      plan,
      '{"revision":"R157","obligations":[{"obligation_id":"ob-search-p95","subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":100,"limit_ms":9007199254740992}]}',
    );
    writeFileSync(
      results,
      '{"revision":"R157","results":[{"obligation_id":"ob-search-p95","subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":100,"limit_ms":9007199254740992,"outcome":"Pass","reason":"within_limit"}]}',
    );
    const out = join(root, "out");
    const res = runVerify({ expected, plan, results, out });
    assert.equal(res.status, 0, res.stderr);
    const reportRaw = readFileSync(join(out, "report.json"), "utf8");
    const report = JSON.parse(reportRaw);
    assert.equal(report.scope_status, "gap_detected");
    assert.equal(report.scope_reason, "missing_from_results");
    assert.equal(report.bidirectional_diff.plan_parameter_mismatches.length, 1);
    assert.deepEqual(report.bidirectional_diff.plan_parameter_mismatches[0].fields, ["limit_ms"]);
    assert.ok(reportRaw.includes("9007199254740993"));
    assert.ok(reportRaw.includes("9007199254740992"));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Review regression: missing --cli and invalid outcome fail loudly without confirmed verdict", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-cli-err-"));
  try {
    const expected = writeJson(root, "expected.json", {
      origin: "e",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const plan = writeJson(root, "plan.json", { origin: "p", revision: "R157", obligations: [SEARCH_OB] });
    const validResults = writeJson(root, "results.json", {
      origin: "r",
      revision: "R157",
      results: [SEARCH_PASS],
    });

    // Missing --cli
    const outMissingCli = join(root, "out-missing-cli");
    const rMissing = runVerify({
      expected,
      plan,
      results: validResults,
      out: outMissingCli,
      cli: join(root, "missing.js"),
    });
    assert.equal(rMissing.status, 1);
    const repMissing = JSON.parse(readFileSync(join(outMissingCli, "report.json"), "utf8"));
    assert.equal(repMissing.scope_status, "error");
    assert.equal(repMissing.scope_reason, "reconcile_cli_failed");
    assert.equal(repMissing.cli_version, "unknown");
    assert.equal(repMissing.reconcile_list_completeness, null);

    // Invalid outcome
    const badResults = writeJson(root, "bad-results.json", {
      origin: "r",
      revision: "R157",
      results: [{ ...SEARCH_PASS, outcome: "invalid" }],
    });
    const outBadOutcome = join(root, "out-bad-outcome");
    const rBad = runVerify({ expected, plan, results: badResults, out: outBadOutcome });
    assert.equal(rBad.status, 1);
    const repBad = JSON.parse(readFileSync(join(outBadOutcome, "report.json"), "utf8"));
    assert.equal(repBad.scope_status, "error");
    assert.equal(repBad.scope_reason, "reconcile_cli_failed");
    assert.equal(repBad.reconcile_exit_code, 2);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Review regression: corrupt plan JSON and results header revision mismatch return unconfirmed", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-corrupt-"));
  try {
    const expected = writeJson(root, "expected.json", {
      origin: "e",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const goodPlan = writeJson(root, "good-plan.json", {
      origin: "p",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const goodResults = writeJson(root, "good-results.json", {
      origin: "r",
      revision: "R157",
      results: [SEARCH_PASS],
    });

    // Corrupt plan JSON ("{")
    const corruptPlan = join(root, "corrupt-plan.json");
    writeFileSync(corruptPlan, "{");
    const outCorrupt = join(root, "out-corrupt");
    const rCorrupt = runVerify({ expected, plan: corruptPlan, results: goodResults, out: outCorrupt });
    assert.equal(rCorrupt.status, 0, rCorrupt.stderr);
    const repCorrupt = JSON.parse(readFileSync(join(outCorrupt, "report.json"), "utf8"));
    assert.equal(repCorrupt.scope_status, "unconfirmed");
    assert.equal(repCorrupt.scope_reason, "plan_invalid_json");
    assert.equal(repCorrupt.reconcile_list_completeness, null);

    // Results header revision R156 vs entry R157
    const mismatchResults = writeJson(root, "mismatch-results.json", {
      origin: "r",
      revision: "R156",
      results: [SEARCH_PASS],
    });
    const outRevHeader = join(root, "out-rev-header");
    const rRevHeader = runVerify({
      expected,
      plan: goodPlan,
      results: mismatchResults,
      out: outRevHeader,
    });
    assert.equal(rRevHeader.status, 0, rRevHeader.stderr);
    const repRevHeader = JSON.parse(readFileSync(join(outRevHeader, "report.json"), "utf8"));
    assert.equal(repRevHeader.scope_status, "unconfirmed");
    assert.equal(repRevHeader.scope_reason, "results_revision_mismatch");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("Review regression: conflict shows scope_status=confirmed alongside list_completeness=Incomplete", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-conflict-axis-"));
  try {
    const expected = writeJson(root, "expected.json", {
      origin: "e",
      revision: "R157",
      obligations: [SEARCH_OB],
    });
    const plan = writeJson(root, "plan.json", { origin: "p", revision: "R157", obligations: [SEARCH_OB] });
    const results = writeJson(root, "results.json", {
      origin: "r",
      revision: "R157",
      results: [SEARCH_PASS, { ...SEARCH_OB, outcome: "Fail", reason: "above_limit" }],
    });
    const out = join(root, "out-conflict");
    const res = runVerify({ expected, plan, results, out });
    assert.equal(res.status, 0, res.stderr);
    const report = JSON.parse(readFileSync(join(out, "report.json"), "utf8"));
    assert.equal(report.scope_status, "confirmed");
    assert.equal(report.reconcile_list_completeness, "Incomplete");
    assert.equal(report.decision, null);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
