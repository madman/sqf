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

function runVerify({ expected, plan, results, out }) {
  return spawnSync(
    process.execPath,
    [VERIFY, "--expected", expected, "--plan", plan, "--results", results, "--out", out],
    { encoding: "utf8" },
  );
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
