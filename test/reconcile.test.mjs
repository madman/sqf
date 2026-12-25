import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const CLI = resolve(process.cwd(), "dist/cli.js");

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
const ARTICLE_FAIL = { ...ARTICLE_OB, outcome: "Fail", reason: "above_limit" };
const SEARCH_PASS = { ...SEARCH_OB, outcome: "Pass", reason: "within_limit" };
const SEARCH_FAIL = { ...SEARCH_OB, outcome: "Fail", reason: "above_limit" };

function runReconcile(payload) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-rec-test-"));
  const file = join(dir, "input.json");
  try {
    writeFileSync(file, typeof payload === "string" ? payload : JSON.stringify(payload));
    return spawnSync(process.execPath, [CLI, "reconcile", file], { encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("R01: only Search Pass marks Article missing and list Incomplete without fabricated Fail", () => {
  const res = runReconcile({
    obligations: [ARTICLE_OB, SEARCH_OB],
    results: [SEARCH_PASS],
  });
  assert.equal(res.status, 0, res.stderr);
  assert.equal(res.stderr, "");
  const report = JSON.parse(res.stdout);

  assert.equal(report.mode, "reconcile");
  assert.equal(report.scope, "listed_obligations_only");
  assert.equal(report.list_completeness, "Incomplete");
  assert.equal(report.product_completeness, "not_established");
  assert.equal(report.decision, null);
  assert.deepEqual(report.summary, {
    total_obligations: 2,
    matched: 1,
    missing: 1,
    conflict: 0,
    duplicate_entries: 0,
    unmatched_results: 0,
  });

  const article = report.obligations.find((o) => o.obligation.obligation_id === "ob-article-p95");
  assert.equal(article.status, "missing");
  assert.deepEqual(article.matches, []);
  const search = report.obligations.find((o) => o.obligation.obligation_id === "ob-search-p95");
  assert.equal(search.status, "matched");
  assert.equal(search.matches[0].outcome, "Pass");
});

test("R02: Search twice and extra profile preserve duplicate and unmatched while keeping Article missing", () => {
  const extraProfile = { ...SEARCH_OB, rps: 50, limit_ms: 200, outcome: "Pass", reason: "within_limit" };
  const unknownOb = {
    ...SEARCH_OB,
    obligation_id: "ob-other-p95",
    target: "Other API",
    outcome: "Pass",
    reason: "within_limit",
  };

  const res = runReconcile({
    obligations: [ARTICLE_OB, SEARCH_OB],
    results: [SEARCH_PASS, SEARCH_PASS, extraProfile, unknownOb],
  });
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);

  assert.equal(report.list_completeness, "Incomplete");
  assert.equal(report.summary.missing, 1);
  assert.equal(report.summary.matched, 1);
  assert.equal(report.summary.duplicate_entries, 1);
  assert.equal(report.summary.unmatched_results, 2);
  assert.equal(report.duplicates.length, 1);

  const paramMismatch = report.unmatched_results.find((u) => u.kind === "parameter_mismatch");
  assert.deepEqual(paramMismatch.parameter_mismatches, ["rps", "limit_ms"]);

  const unknown = report.unmatched_results.find((u) => u.kind === "unknown_obligation");
  assert.equal(unknown.result.obligation_id, "ob-other-p95");
});

test("R03: conflicting records for same key record conflict and keep both without picking winner", () => {
  const res = runReconcile({
    obligations: [ARTICLE_OB, SEARCH_OB],
    results: [ARTICLE_PASS, SEARCH_PASS, SEARCH_FAIL],
  });
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);

  assert.equal(report.list_completeness, "Incomplete");
  assert.equal(report.summary.conflict, 1);
  assert.equal(report.summary.matched, 1);

  const search = report.obligations.find((o) => o.obligation.obligation_id === "ob-search-p95");
  assert.equal(search.status, "conflict");
  assert.equal(search.has_duplicates, true);
  assert.equal(search.matches.length, 2);
  const outcomes = search.matches.map((m) => m.outcome).sort();
  assert.deepEqual(outcomes, ["Fail", "Pass"]);
});

test("R04: Pass and Fail for different Targets preserve both and keep product_completeness not_established", () => {
  const res = runReconcile({
    obligations: [ARTICLE_OB, SEARCH_OB],
    results: [ARTICLE_FAIL, SEARCH_PASS],
  });
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);

  assert.equal(report.list_completeness, "Complete");
  assert.equal(report.product_completeness, "not_established");
  assert.equal(report.decision, null);
  assert.equal(report.summary.matched, 2);
  assert.equal(report.summary.missing, 0);
  assert.equal(report.summary.conflict, 0);

  const article = report.obligations.find((o) => o.obligation.obligation_id === "ob-article-p95");
  const search = report.obligations.find((o) => o.obligation.obligation_id === "ob-search-p95");
  assert.equal(article.matches[0].outcome, "Fail");
  assert.equal(search.matches[0].outcome, "Pass");
});

test("R05: permutation of obligations and results produces byte-identical output", () => {
  const extraProfile = { ...SEARCH_OB, revision: "R156", outcome: "Pass", reason: "within_limit" };
  const r1 = runReconcile({
    obligations: [ARTICLE_OB, SEARCH_OB],
    results: [SEARCH_PASS, ARTICLE_FAIL, extraProfile, SEARCH_PASS],
  });
  const r2 = runReconcile({
    obligations: [SEARCH_OB, ARTICLE_OB],
    results: [extraProfile, ARTICLE_FAIL, SEARCH_PASS, SEARCH_PASS],
  });
  assert.equal(r1.status, 0, r1.stderr);
  assert.equal(r2.status, 0, r2.stderr);
  assert.equal(r1.stdout, r2.stdout);
});

test("Reconcile detects revision replacement separately from identity", () => {
  const wrongRev = { ...ARTICLE_PASS, revision: "R156" };
  const res = runReconcile({
    obligations: [ARTICLE_OB, SEARCH_OB],
    results: [wrongRev, SEARCH_PASS],
  });
  assert.equal(res.status, 0, res.stderr);
  const report = JSON.parse(res.stdout);
  assert.equal(report.list_completeness, "Incomplete");
  assert.equal(report.summary.missing, 1);
  assert.equal(report.unmatched_results[0].kind, "parameter_mismatch");
  assert.deepEqual(report.unmatched_results[0].parameter_mismatches, ["revision"]);
});

test("Reconcile rejects duplicate obligation_id and invalid numeric tokens with exit 2", () => {
  const dupOb = runReconcile({
    obligations: [ARTICLE_OB, ARTICLE_OB],
    results: [],
  });
  assert.equal(dupOb.status, 2);
  assert.equal(dupOb.stdout, "");

  const badNum = runReconcile(
    '{"obligations":[{"obligation_id":"ob-1","subject":"s","revision":"R1","target":"T","rule":"demo.p95","rule_revision":"1","rps":100,"limit_ms":300.0}],"results":[]}',
  );
  assert.equal(badNum.status, 2);
  assert.equal(badNum.stdout, "");
});

test("Reconcile core modules have zero forbidden imports or runtime side effects", () => {
  const forbidden = ["node:", "process.", "Date.", "Math.random", "fixtures", "testdata"];
  for (const file of readdirSync(resolve(process.cwd(), "src/reconcile"))) {
    if (!file.endsWith(".ts")) continue;
    const source = readFileSync(resolve(process.cwd(), "src/reconcile", file), "utf8");
    for (const token of forbidden) {
      assert.equal(
        source.includes(token),
        false,
        `Forbidden token '${token}' found in src/reconcile/${file}`,
      );
    }
  }
});
