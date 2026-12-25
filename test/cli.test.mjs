import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";

const CLI = resolve(process.cwd(), "dist/cli.js");
const fixtures = JSON.parse(readFileSync(resolve(process.cwd(), "fixtures/assessment_cases.json"), "utf8"));

function runCli(args) {
  return spawnSync(process.execPath, [CLI, ...args], {
    encoding: "utf8",
  });
}

function withTempFile(content, fn) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-cli-test-"));
  const file = join(dir, "input.json");
  try {
    writeFileSync(file, content);
    fn(file, dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("CLI B01-B09 match expected contract, keys, and exit codes", () => {
  for (const tc of fixtures.cases) {
    const merged = { ...fixtures.defaults, ...tc.override };
    withTempFile(JSON.stringify(merged), (file) => {
      const res = runCli(["demo", file]);
      assert.equal(res.status, 0, `${tc.id} stderr: ${res.stderr}`);
      assert.equal(res.stderr, "");
      assert.ok(res.stdout.endsWith("\n"));
      assert.equal(res.stdout.trimEnd().includes("\n"), false);

      const report = JSON.parse(res.stdout);
      assert.deepEqual(Object.keys(report), [
        "mode",
        "source",
        "input",
        "criterion",
        "resolution",
        "evaluation",
        "use",
        "mismatches",
        "outcome",
        "reason",
        "explanation",
        "decision",
      ]);
      assert.equal(report.mode, "demo");
      assert.equal(report.source, "synthetic-external");
      assert.ok(Object.hasOwn(report, "outcome"));
      assert.equal(report.outcome, tc.expected.outcome);
      assert.equal(report.reason, tc.expected.reason);
      assert.ok(Object.hasOwn(report, "decision"));
      assert.equal(report.decision, null);
      assert.equal(typeof report.explanation, "string");
      assert.ok(report.explanation.length > 0);
      if (tc.id === "B09") {
        assert.ok(
          report.explanation.includes("obs-1"),
          `Expected B09 explanation to mention obs-1, got: ${report.explanation}`,
        );
      }
    });
  }
});

test("CLI N04 preserves exact int64 tokens in stdout", () => {
  const json =
    '{"subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":9223372036854775807,"limit_ms":9007199254740992,"evaluated":true,"observation":{"id":"obs-p","revision":"R157","target":"Search API","p95_ms":9007199254740993,"rps":9223372036854775807,"usable":true}}';
  withTempFile(json, (file) => {
    const res = runCli(["demo", file]);
    assert.equal(res.status, 0, res.stderr);
    assert.ok(res.stdout.includes('"rps":9223372036854775807'));
    assert.ok(res.stdout.includes('"limit_ms":9007199254740992'));
    assert.ok(res.stdout.includes('"p95_ms":9007199254740993'));
    assert.ok(res.stdout.includes('"outcome":"Fail"'));
  });
});

test("CLI N05 rejects invalid numeric tokens with exit 2 and empty stdout", () => {
  const badValues = [
    ["300.0", "limit_ms"],
    ["300.4", "limit_ms"],
    ["3e2", "limit_ms"],
    ["-0", "limit_ms"],
    ["-1", "limit_ms"],
    ["0", "rps"],
    ["9223372036854775808", "limit_ms"],
    ['"300"', "limit_ms"],
    ["01", "limit_ms"],
  ];

  for (const [token, field] of badValues) {
    const base = { ...fixtures.defaults };
    const raw = JSON.stringify(base).replace(`"${field}":${JSON.stringify(base[field])}`, `"${field}":${token}`);
    withTempFile(raw, (file) => {
      const res = runCli(["demo", file]);
      assert.equal(res.status, 2, `Expected exit 2 for ${field}=${token}, got ${res.status}`);
      assert.equal(res.stdout, "");
      assert.ok(res.stderr.length > 0);
    });
  }
});

test("CLI N06 rejects missing, forbidden null, empty string, wrong rule, extra fields", () => {
  const cases = [
    () => {
      const copy = { ...fixtures.defaults };
      delete copy.subject;
      return JSON.stringify(copy);
    },
    () => JSON.stringify({ ...fixtures.defaults, rps: null }),
    () => JSON.stringify({ ...fixtures.defaults, subject: "" }),
    () => JSON.stringify({ ...fixtures.defaults, rule: "other.rule" }),
    () => JSON.stringify({ ...fixtures.defaults, rule_revision: "2" }),
    () => JSON.stringify({ ...fixtures.defaults, expected: {} }),
    () => JSON.stringify({ ...fixtures.defaults, decision: null }),
  ];

  for (const make of cases) {
    withTempFile(make(), (file) => {
      const res = runCli(["demo", file]);
      assert.equal(res.status, 2);
      assert.equal(res.stdout, "");
    });
  }
});

test("CLI N07 rejects duplicate keys, Unicode key dup, wrong case, trailing JSON, invalid UTF-8", () => {
  const dupNested =
    '{"subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":100,"limit_ms":300,"evaluated":true,"observation":{"id":"obs-1","revision":"R157","target":"Search API","p95_ms":280,"rps":100,"rps":100,"usable":true}}';
  const dupUnicode =
    '{"subject":"demo-backend","revision":"R157","target":"Search API","rule":"demo.p95","rule_revision":"1","rps":100,"\\u0072ps":100,"limit_ms":300,"evaluated":true,"observation":null}';
  const wrongCase = JSON.stringify({ ...fixtures.defaults }).replace('"rps"', '"RPS"');
  const trailing = `${JSON.stringify(fixtures.defaults)} {}`;
  const invalidUtf8 = Buffer.from([0x7b, 0x22, 0xff, 0x22, 0x3a, 0x31, 0x7d]);

  for (const payload of [dupNested, dupUnicode, wrongCase, trailing, invalidUtf8]) {
    withTempFile(payload, (file) => {
      const res = runCli(["demo", file]);
      assert.equal(res.status, 2);
      assert.equal(res.stdout, "");
    });
  }
});

test("CLI N08 handles argument errors (exit 2) and missing file (exit 1)", () => {
  assert.equal(runCli([]).status, 2);
  assert.equal(runCli(["demo"]).status, 2);
  assert.equal(runCli(["demo", "a", "b"]).status, 2);
  assert.equal(runCli(["other", "testdata/B01.json"]).status, 2);

  const missing = runCli(["demo", "/nonexistent/sqf-missing-file.json"]);
  assert.equal(missing.status, 1);
  assert.equal(missing.stdout, "");
  assert.ok(missing.stderr.length > 0);
});

test("CLI N09 determinism across repeated runs and revision change", () => {
  const dir = mkdtempSync(join(tmpdir(), "sqf-n09-"));
  try {
    const f157 = join(dir, "r157.json");
    const f158 = join(dir, "r158.json");
    const content157 = JSON.stringify(fixtures.defaults);
    const content158 = JSON.stringify({ ...fixtures.defaults, revision: "R158" });
    writeFileSync(f157, content157);
    writeFileSync(f158, content158);

    const r1 = runCli(["demo", f157]);
    const r2 = runCli(["demo", f158]);
    const r3 = runCli(["demo", f157]);

    assert.equal(r1.status, 0);
    assert.equal(r2.status, 0);
    assert.equal(r3.status, 0);
    assert.equal(JSON.parse(r2.stdout).reason, "context_mismatch");
    assert.equal(r1.stdout, r3.stdout);
    assert.equal(readFileSync(f157, "utf8"), content157);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("N11 core modules have zero forbidden imports or runtime side effects", () => {
  const coreDirs = ["src/json", "src/demo", "src/assessment", "src/report"];
  const forbidden = ["node:", "process.", "Date.", "Math.random", "fixtures", "testdata"];
  for (const dir of coreDirs) {
    for (const file of readdirSync(resolve(process.cwd(), dir))) {
      if (!file.endsWith(".ts")) continue;
      const source = readFileSync(resolve(process.cwd(), dir, file), "utf8");
      for (const token of forbidden) {
        assert.equal(
          source.includes(token),
          false,
          `Forbidden token '${token}' found in ${dir}/${file}`,
        );
      }
    }
  }
});
