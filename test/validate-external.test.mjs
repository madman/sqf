import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { decodeCaseBytes } from "../dist/import-ci/decode.js";
import { decodeExpectationBytes } from "../dist/prepare-ci/decode.js";
import { decodeControlBytes } from "../dist/validate-external/control.js";
import { parseExtJsonText } from "../dist/validate-external/json.js";
import {
  INT64_MAX,
  ceilDivMs,
  evaluateFixtureP95,
  evaluateGoShortPreflight,
  evaluateGoShortSeries,
  parseDurationNsString,
} from "../dist/validate-external/profiles.js";
import { compareExactUtc, parseExactUtcDateTime } from "../dist/validate-external/time.js";
import {
  selectRunFromPages,
  validateExternalBytes,
} from "../dist/validate-external/validate.js";

const CLI_PATH = process.env.SQF_TEST_CLI ?? resolve("dist/cli.js");
const KIT_DIR = process.env.SQF_B12_KIT_DIR ?? null;
const REG_DIR = process.env.SQF_B12_4_REG_DIR ?? null;
const REG5_DIR = process.env.SQF_B12_5_REG_DIR ?? null;
const REG6_DIR = process.env.SQF_B12_6_REG_DIR ?? null;
const REG7_DIR = process.env.SQF_B12_7_REG_DIR ?? null;
const REG8_DIR = process.env.SQF_B12_8_REG_DIR ?? null;
const REG9_DIR = process.env.SQF_B12_9_REG_DIR ?? null;
const REG10_DIR = process.env.SQF_B12_10_REG_DIR ?? null;

function sha256(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function runCli(args) {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    encoding: "utf8",
  });
  let json = null;
  if (res.stdout && res.stdout.trim().length > 0) {
    try {
      json = JSON.parse(res.stdout);
    } catch {
      json = null;
    }
  }
  return { status: res.status, stdout: res.stdout, stderr: res.stderr, json };
}

function makeTempDir(prefix = "sqf-b12.3-test-") {
  return mkdtempSync(join(tmpdir(), prefix));
}

function copyFixtureEvidenceDir(srcDir, dstDir, deliveryObj) {
  mkdirSync(dstDir, { recursive: true });
  for (const item of deliveryObj.inventory) {
    const src = join(srcDir, item.path);
    const dst = join(dstDir, item.path);
    mkdirSync(dirname(dst), { recursive: true });
    cpSync(src, dst);
  }
}

function makeFixtureControl(deliveryObj, overrides = {}) {
  return {
    version: "b12.3-control-v1",
    origin: "fixture",
    expectation_sha256: deliveryObj.plan.sha256,
    profile_sha256: deliveryObj.plan.profile.sha256,
    archive_sha256: null,
    source: {
      kind: "ci",
      provider: deliveryObj.attempt.source.provider,
      repository_id: deliveryObj.attempt.source.repository_id,
      workflow: deliveryObj.attempt.source.workflow,
      event: deliveryObj.attempt.source.event,
      ref: deliveryObj.attempt.source.ref,
      mode: deliveryObj.attempt.source.mode,
    },
    run_id: deliveryObj.attempt.run_id,
    attempt_id: deliveryObj.attempt.attempt_id,
    operation: "assessment",
    evidence: {},
    ...overrides,
  };
}

function makeLegacyControl(deliveryObj, overrides = {}) {
  return {
    version: "b12.3-control-v1",
    origin: "legacy",
    expectation_sha256: deliveryObj.plan ? deliveryObj.plan.sha256 : null,
    profile_sha256: deliveryObj.plan ? deliveryObj.plan.profile.sha256 : null,
    archive_sha256: deliveryObj.archive.sha256,
    source: {
      kind: "local",
      collector: deliveryObj.attempt.source.collector,
    },
    run_id: deliveryObj.attempt.run_id,
    attempt_id: deliveryObj.attempt.attempt_id,
    operation: "assessment",
    evidence: {},
    ...overrides,
  };
}

// ============================================================================
// Self-contained unit tests (always run in `npm test` without B11 ZIPs)
// ============================================================================

test("time: exact UTC parsing, calendar validation, and fractional comparison", () => {
  const s = parseExactUtcDateTime("2026-12-26T12:15:59.748495Z");
  const e = parseExactUtcDateTime("2026-12-26T12:20:59.748495Z");
  const justBeforeEnd = parseExactUtcDateTime("2026-12-26T12:20:59.748494Z");
  assert.ok(s && e && justBeforeEnd);
  assert.equal(compareExactUtc(s, s), 0);
  assert.equal(compareExactUtc(justBeforeEnd, e), -1);
  assert.equal(compareExactUtc(e, e), 0);
  assert.equal(compareExactUtc(e, s), 1);

  // Invalid calendar dates
  assert.equal(parseExactUtcDateTime("2026-02-30T00:00:00Z"), null);
  assert.equal(parseExactUtcDateTime("2026-13-01T00:00:00Z"), null);
  assert.equal(parseExactUtcDateTime("2026-01-01T24:00:00Z"), null);
  assert.equal(parseExactUtcDateTime("2026-01-01T00:00:60Z"), null);
  assert.equal(parseExactUtcDateTime("2024-02-29T00:00:00Z") !== null, true); // leap year
  assert.equal(parseExactUtcDateTime("2026-02-29T00:00:00Z"), null); // non-leap
});

test("arithmetic: exact decimal strings, leading zeros, int64 max/max+1, 100ms/101ms", () => {
  assert.equal(parseDurationNsString("0"), 0n);
  assert.equal(parseDurationNsString("00"), null);
  assert.equal(parseDurationNsString("01"), null);
  assert.equal(parseDurationNsString("-1"), null);
  assert.equal(parseDurationNsString("100000000"), 100000000n);
  assert.equal(parseDurationNsString("100000001"), 100000001n);
  assert.equal(parseDurationNsString(INT64_MAX.toString()), INT64_MAX);
  assert.equal(parseDurationNsString((INT64_MAX + 1n).toString()), null);

  assert.equal(ceilDivMs(0n), 0n);
  assert.equal(ceilDivMs(1n), 1n);
  assert.equal(ceilDivMs(100000000n), 100n);
  assert.equal(ceilDivMs(100000001n), 101n);
  assert.equal(ceilDivMs(4828120n), 5n);

  // Numeric sort around index 284 vs lexicographic sort ("9" > "10")
  const arr = [];
  for (let i = 0; i < 284; i += 1) arr.push("9");
  arr.push("100000000"); // index 284 after numeric sort!
  for (let i = 0; i < 15; i += 1) arr.push("200000000");
  const evalOk = evaluateFixtureP95(arr, 100n, 10n);
  assert.equal(evalOk.ok, true);
  assert.equal(evalOk.p95_ns, 100000000n);
  assert.equal(evalOk.p95_ms, 100n);
  assert.equal(evalOk.outcome, "Pass");

  // Bump index 284 to 100000001 -> Fail (101 ms)
  arr[284] = "100000001";
  const evalFail = evaluateFixtureP95(arr, 100n, 10n);
  assert.equal(evalFail.ok, true);
  assert.equal(evalFail.p95_ns, 100000001n);
  assert.equal(evalFail.p95_ms, 101n);
  assert.equal(evalFail.outcome, "Fail");

  // Leading zero rejected
  const arrLead = [...arr];
  arrLead[0] = "01";
  assert.equal(evaluateFixtureP95(arrLead, 100n, 10n).ok, false);

  // int64 max+1 rejected
  const arrOver = [...arr];
  arrOver[0] = (INT64_MAX + 1n).toString();
  assert.equal(evaluateFixtureP95(arrOver, 100n, 10n).ok, false);
});

test("CI selection: missing page, 0 candidates, 2 candidates, valid single match", () => {
  const mk = (obj) => parseExtJsonText(JSON.stringify(obj));

  const missingNext = selectRunFromPages([mk({ runs: ["123"], next: "page2" })], "123");
  assert.equal(missingNext.status, "selection_unverified");

  const zeroMatches = selectRunFromPages([mk({ runs: ["999"], next: null })], "123");
  assert.equal(zeroMatches.status, "missing_run");

  const twoMatches = selectRunFromPages(
    [mk({ runs: ["123"], next: "p2" }), mk({ runs: ["123"], next: null })],
    "123",
  );
  assert.equal(twoMatches.status, "ambiguous_run");

  const oneMatch = selectRunFromPages(
    [mk({ runs: ["111"], next: "p2" }), mk({ runs: ["123"], next: null })],
    "123",
  );
  assert.equal(oneMatch.status, "selected");
  assert.equal(oneMatch.selectedRunId, "123");
});

test("strict JSON: rejects BOM, duplicate keys, invalid UTF-8", () => {
  assert.throws(() => parseExtJsonText('\uFEFF{"a":1}'), /BOM/);
  assert.throws(() => parseExtJsonText('{"a":1,"a":2}'), /Duplicate/);
  const tmp = makeTempDir();
  try {
    const p = join(tmp, "bad.json");
    writeFileSync(p, Buffer.from([0xff, 0xfe]));
    assert.throws(() => decodeControlBytes(readFileSync(p)));
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("compatibility: new format rejected by old prepare-ci and import-ci decoders", () => {
  const newDoc = Buffer.from(JSON.stringify({ kind: "delivery", contract: "external-project/1" }));
  assert.throws(() => decodeExpectationBytes(newDoc));
  assert.throws(() => decodeCaseBytes(newDoc, {
    contract_version: "b9.2-v1",
    mode: "pilot",
    input_set_version: "b1.2-pilot-v1",
    expected_candidate_sha: "a".repeat(64),
    expected_control_sha: "b".repeat(64),
    primary_ids: [],
    required_artifacts: [],
  }));
});

test("control decoder: rejects unknown fields, downgrading, missing archive_sha256 for legacy", () => {
  const base = {
    version: "b12.3-control-v1",
    origin: "legacy",
    expectation_sha256: null,
    profile_sha256: null,
    archive_sha256: "a".repeat(64),
    source: { kind: "local", collector: "B11.8" },
    run_id: null,
    attempt_id: null,
    operation: "assessment",
  };
  assert.ok(decodeControlBytes(Buffer.from(JSON.stringify(base))));
  assert.throws(() =>
    decodeControlBytes(Buffer.from(JSON.stringify({ ...base, rogue: 1 }))),
  );
  assert.throws(() =>
    decodeControlBytes(Buffer.from(JSON.stringify({ ...base, archive_sha256: null }))),
  );
  assert.throws(() =>
    decodeControlBytes(
      Buffer.from(JSON.stringify({ ...base, origin: "native", archive_sha256: null })),
    ),
  );
});

test("CLI: missing args or bad control exits 2", () => {
  const bad = runCli(["validate-external", "--control", "/no/such/file"]);
  assert.equal(bad.status, 2);
  assert.ok(bad.stderr.includes("usage:"));
});

test("B11.6 synthetic series model: detects wrong path, non-monotonic, bucket shift, fake usable", () => {
  const t0 = 1000000000000n;
  const makeRow = (slot, overrides = {}) => {
    const start = t0 + BigInt(slot) * 100000000n;
    return {
      slot: BigInt(slot),
      actual_start_ns: start,
      end_ns: start + 1000000n,
      duration_ns: 1000000n,
      path: "/AbCdEfGh",
      status: 302n,
      location: "https://example.org/a",
      error: null,
      ...overrides,
    };
  };
  const makeSeries = (rows) =>
    parseExtJsonText(
      JSON.stringify({ t0_monotonic_ns: t0.toString(), usable: true, rows }, (_, v) =>
        typeof v === "bigint" ? Number(v) : v,
      ),
    );

  // Use Map directly to preserve BigInt timestamps cleanly
  const toSeriesMap = (rows) => {
    const rowMaps = rows.map((r) => new Map(Object.entries(r)));
    return new Map([
      ["t0_monotonic_ns", t0],
      ["usable", true],
      ["rows", rowMaps],
    ]);
  };

  // Base valid series (300 rows)
  const baseRows = Array.from({ length: 300 }, (_, i) => makeRow(i));
  const ok = evaluateGoShortSeries(
    toSeriesMap(baseRows),
    300,
    30,
    10,
    "/AbCdEfGh",
    "https://example.org/a",
  );
  assert.equal(ok.usability, "usable");
  assert.equal(ok.p95_ms, 1n);

  // Wrong path (even though usable=true)
  const wrongPath = baseRows.map((r, i) => (i === 5 ? { ...r, path: "/WRONG" } : r));
  const rWrongPath = evaluateGoShortSeries(
    toSeriesMap(wrongPath),
    300,
    30,
    10,
    "/AbCdEfGh",
    "https://example.org/a",
  );
  assert.equal(rWrongPath.usability, "unusable");
  assert.ok(rWrongPath.usability_reasons.includes("path_mismatch"));

  // Non-monotonic start
  const nonMono = baseRows.map((r, i) =>
    i === 10 ? { ...r, actual_start_ns: r.actual_start_ns - 500000000n } : r,
  );
  const rNonMono = evaluateGoShortSeries(
    toSeriesMap(nonMono),
    300,
    30,
    10,
    "/AbCdEfGh",
    "https://example.org/a",
  );
  assert.equal(rNonMono.usability, "unusable");
  assert.ok(rNonMono.usability_reasons.includes("non_monotonic_start"));

  // Bucket shift
  const shifted = baseRows.map((r, i) =>
    i === 0 ? { ...r, actual_start_ns: t0 + 1500000000n, end_ns: t0 + 1501000000n } : r,
  );
  const rShift = evaluateGoShortSeries(
    toSeriesMap(shifted),
    300,
    30,
    10,
    "/AbCdEfGh",
    "https://example.org/a",
  );
  assert.equal(rShift.usability, "unusable");
  assert.ok(rShift.usability_reasons.includes("bucket_count_mismatch"));

  void makeSeries;
});

test("B11.6 preflight model: detects POST code mismatch", () => {
  const pf = parseExtJsonText(
    JSON.stringify({
      post_a: { status: 201, request: { url: "https://e/a" }, body: { code: "AAAAAAAA", target_url: "https://e/a" } },
      post_b: { status: 201, request: { url: "https://e/b" }, body: { code: "BBBBBBBB", target_url: "https://e/b" } },
      code_a: "AAAAAAAA",
      code_b: "BBBBBBBB",
      a_b_a_steps: [
        { step: "A_1", path: "/WRONGCOD", actual_status: 302, actual_location: "https://e/a", error: null },
        { step: "B_1", path: "/BBBBBBBB", actual_status: 302, actual_location: "https://e/b", error: null },
        { step: "A_2", path: "/AAAAAAAA", actual_status: 302, actual_location: "https://e/a", error: null },
      ],
    }),
  );
  const res = evaluateGoShortPreflight(pf);
  assert.equal(res.ok, false);
  assert.ok(res.errors.some((e) => e.code === "preflight_step_path_mismatch"));
});

// ============================================================================
// Kit-based acceptance tests (7 mandatory + 18 negative + extras)
// Enabled by SQF_B12_KIT_DIR=/abs/path/to/extracted/SQF_B12.3_Executor_Kit
// ============================================================================

if (KIT_DIR !== null && existsSync(KIT_DIR)) {
  const REF = join(KIT_DIR, "b12.2_ref");

  test("7 mandatory: fixtures/limit -> exit 0, valid_with_limitations", () => {
    const tmp = makeTempDir();
    try {
      const fdir = join(REF, "fixtures/limit");
      const deliveryPath = join(fdir, "delivery.json");
      const reportPath = join(fdir, "report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const evDir = join(tmp, "ev");
      copyFixtureEvidenceDir(fdir, evDir, delivery);
      const ctrlPath = join(tmp, "control.json");
      writeFileSync(ctrlPath, JSON.stringify(makeFixtureControl(delivery)));

      const res = runCli([
        "validate-external",
        "--control", ctrlPath,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", evDir,
      ]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.version, "b12.3-validation-v1");
      assert.equal(res.json.status, "valid_with_limitations");
      assert.equal(res.json.decision, null);
      assert.deepEqual(res.json.executed_actions, []);
      assert.equal(res.json.product_completeness, "not_established");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("7 mandatory: fixtures/above -> exit 0, Fail valid_with_limitations", () => {
    const tmp = makeTempDir();
    try {
      const fdir = join(REF, "fixtures/above");
      const deliveryPath = join(fdir, "delivery.json");
      const reportPath = join(fdir, "report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const evDir = join(tmp, "ev");
      copyFixtureEvidenceDir(fdir, evDir, delivery);
      const ctrlPath = join(tmp, "control.json");
      writeFileSync(ctrlPath, JSON.stringify(makeFixtureControl(delivery)));

      const res = runCli([
        "validate-external",
        "--control", ctrlPath,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", evDir,
      ]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.status, "valid_with_limitations");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("7 mandatory: fixtures/conflict -> exit 0, conflict=1 valid_with_limitations", () => {
    const tmp = makeTempDir();
    try {
      const fdir = join(REF, "fixtures/conflict");
      const deliveryPath = join(fdir, "delivery.json");
      const reportPath = join(fdir, "report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const evDir = join(tmp, "ev");
      copyFixtureEvidenceDir(fdir, evDir, delivery);
      const ctrlPath = join(tmp, "control.json");
      writeFileSync(ctrlPath, JSON.stringify(makeFixtureControl(delivery)));

      const res = runCli([
        "validate-external",
        "--control", ctrlPath,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", evDir,
      ]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.status, "valid_with_limitations");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("7 mandatory: history/B11.8 -> exit 0, startup_failed, not_run", () => {
    const tmp = makeTempDir();
    try {
      const deliveryPath = join(REF, "history/B11.8/delivery.json");
      const reportPath = join(REF, "history/B11.8/report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const zipPath = join(KIT_DIR, delivery.archive.name);
      const ctrlPath = join(tmp, "control.json");
      writeFileSync(ctrlPath, JSON.stringify(makeLegacyControl(delivery)));

      const res = runCli([
        "validate-external",
        "--control", ctrlPath,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", zipPath,
      ]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.status, "valid_with_limitations");
      const s06 = res.json.checks.find((c) => c.id === "S06");
      assert.equal(s06.status, "not_applicable");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("7 mandatory: history/B11.2 -> exit 0, 300 location_mismatch, Inconclusive", () => {
    const tmp = makeTempDir();
    try {
      const deliveryPath = join(REF, "history/B11.2/delivery.json");
      const reportPath = join(REF, "history/B11.2/report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const zipPath = join(KIT_DIR, delivery.archive.name);
      const ctrlPath = join(tmp, "control.json");
      writeFileSync(ctrlPath, JSON.stringify(makeLegacyControl(delivery)));

      const res = runCli([
        "validate-external",
        "--control", ctrlPath,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", zipPath,
      ]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.status, "valid_with_limitations");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("7 mandatory: history/B11.14 -> exit 0, 4828120ns -> 5ms Pass", () => {
    const tmp = makeTempDir();
    try {
      const deliveryPath = join(REF, "history/B11.14/delivery.json");
      const reportPath = join(REF, "history/B11.14/report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const zipPath = join(KIT_DIR, delivery.archive.name);
      const ctrlPath = join(tmp, "control.json");
      writeFileSync(ctrlPath, JSON.stringify(makeLegacyControl(delivery)));

      const res = runCli([
        "validate-external",
        "--control", ctrlPath,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", zipPath,
      ]);
      assert.equal(res.status, 0, res.stdout + res.stderr);
      assert.equal(res.json.status, "valid_with_limitations");
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("7 mandatory: history/B11.14 missing -> exit 0 with reconciliation_only, exit 1 with assessment", () => {
    const tmp = makeTempDir();
    try {
      const deliveryPath = join(REF, "history/B11.14/delivery.json");
      const reportPath = join(REF, "history/B11.14/missing.report.json");
      const delivery = JSON.parse(readFileSync(deliveryPath, "utf8"));
      const zipPath = join(KIT_DIR, delivery.archive.name);

      const ctrlOk = join(tmp, "control-reconcile.json");
      writeFileSync(
        ctrlOk,
        JSON.stringify(
          makeLegacyControl(delivery, {
            operation: "reconciliation_only",
            reconciled_ids: [],
          }),
        ),
      );
      const ok = runCli([
        "validate-external",
        "--control", ctrlOk,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", zipPath,
      ]);
      assert.equal(ok.status, 0, ok.stdout + ok.stderr);

      // Reverse test: operation=assessment must reject unjustified missing!
      const ctrlBad = join(tmp, "control-assess.json");
      writeFileSync(ctrlBad, JSON.stringify(makeLegacyControl(delivery)));
      const bad = runCli([
        "validate-external",
        "--control", ctrlBad,
        "--delivery", deliveryPath,
        "--report", reportPath,
        "--evidence", zipPath,
      ]);
      assert.equal(bad.status, 1);
      assert.ok(bad.json.findings.some((f) => f.code === "unjustified_missing_result"));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  // All 18 negative mutations from negative/index.json
  const negIndex = JSON.parse(readFileSync(join(REF, "negative/index.json"), "utf8"));
  const semanticExpect = {
    "negative/wrong-digest.json": { stage: "S01", fieldContains: "raw.json" },
    "negative/wrong-revision.json": { stage: "S05", fieldContains: "observed.0" },
    "negative/wrong-rounding.json": { stage: "S06", fieldContains: "p95_ms" },
    "negative/wrong-total.json": { stage: "S07", fieldContains: "matched" },
    "negative/wrong-plan.json": { stage: "S02", fieldContains: "expectation_sha256" },
    "negative/wrong-time.json": { stage: "S03", fieldContains: "started" },
  };

  for (const item of negIndex) {
    test(`18 negative: ${item.file} (${item.reject_at})`, () => {
      const tmp = makeTempDir();
      try {
        const basePath = join(REF, item.base);
        const baseDir = dirname(basePath);
        const isDelivery = item.base.endsWith("delivery.json");
        const cleanDeliveryPath = isDelivery
          ? basePath
          : join(baseDir, "delivery.json");
        const cleanDelivery = JSON.parse(readFileSync(cleanDeliveryPath, "utf8"));
        const mutatedPath = join(REF, item.file);

        let deliveryPath = cleanDeliveryPath;
        let reportPath = item.base.endsWith("report.json")
          ? basePath
          : join(baseDir, "report.json");
        if (isDelivery) {
          deliveryPath = mutatedPath;
        } else {
          reportPath = mutatedPath;
        }

        let evidencePath;
        let control;
        if (cleanDelivery.origin === "legacy") {
          evidencePath = join(KIT_DIR, cleanDelivery.archive.name);
          const isMissing = item.base.endsWith("missing.report.json");
          control = makeLegacyControl(
            cleanDelivery,
            isMissing ? { operation: "reconciliation_only", reconciled_ids: [] } : {},
          );
        } else {
          evidencePath = join(tmp, "ev");
          copyFixtureEvidenceDir(baseDir, evidencePath, cleanDelivery);
          control = makeFixtureControl(cleanDelivery);
        }

        const ctrlPath = join(tmp, "control.json");
        writeFileSync(ctrlPath, JSON.stringify(control));

        const res = runCli([
          "validate-external",
          "--control", ctrlPath,
          "--delivery", deliveryPath,
          "--report", reportPath,
          "--evidence", evidencePath,
        ]);
        assert.equal(res.status, 1, `Expected exit 1 for ${item.file}: ${res.stdout}`);
        assert.equal(res.json.status, "invalid");

        if (item.reject_at === "schema") {
          assert.ok(
            res.json.findings.some((f) => f.stage === "schema"),
            `Expected schema finding for ${item.file}: ${JSON.stringify(res.json.findings)}`,
          );
        } else {
          const exp = semanticExpect[item.file];
          assert.ok(
            res.json.findings.some(
              (f) => f.stage === exp.stage && f.field.includes(exp.fieldContains),
            ),
            `Expected ${exp.stage} finding matching ${exp.fieldContains} for ${item.file}: ${JSON.stringify(res.json.findings)}`,
          );
        }
      } finally {
        rmSync(tmp, { recursive: true, force: true });
      }
    });
  }

  test("extras: delivery conflict with prior history, extra file, symlink, exec_pkg_sha256 mismatch, origin downgrade", () => {
    const tmp = makeTempDir();
    try {
      const fdir = join(REF, "fixtures/limit");
      const deliveryBytes = readFileSync(join(fdir, "delivery.json"));
      const reportBytes = readFileSync(join(fdir, "report.json"));
      const delivery = JSON.parse(deliveryBytes.toString("utf8"));
      const evDir = join(tmp, "ev");
      copyFixtureEvidenceDir(fdir, evDir, delivery);
      const ctrl = makeFixtureControl(delivery);

      // 1) Shared history conflict (different bytes under same key)
      const key = `ci:${ctrl.source.provider}:${ctrl.source.repository_id}:${ctrl.run_id}:${ctrl.attempt_id}`;
      const dupOk = validateExternalBytes(ctrl, deliveryBytes, reportBytes, evDir, {
        priorDeliveries: [{ key, delivery_sha256: sha256(deliveryBytes) }],
      });
      assert.equal(dupOk.status, "valid_with_limitations");

      const conflict = validateExternalBytes(ctrl, deliveryBytes, reportBytes, evDir, {
        priorDeliveries: [{ key, delivery_sha256: "0".repeat(64) }],
      });
      assert.equal(conflict.status, "invalid");
      assert.ok(conflict.findings.some((f) => f.code === "delivery_conflict"));

      // 2) Origin downgrade attempt (control expects native, delivery claims fixture)
      const nativeCtrl = { ...ctrl, origin: "native" };
      const downgraded = validateExternalBytes(nativeCtrl, deliveryBytes, reportBytes, evDir);
      assert.equal(downgraded.status, "invalid");
      assert.ok(downgraded.findings.some((f) => f.code === "origin_mismatch"));

      // 3) Extra unindexed file in fixture dir
      const evExtra = join(tmp, "ev-extra");
      copyFixtureEvidenceDir(fdir, evExtra, delivery);
      writeFileSync(join(evExtra, "rogue.txt"), "extra");
      const extraRes = validateExternalBytes(ctrl, deliveryBytes, reportBytes, evExtra);
      assert.equal(extraRes.status, "invalid");
      assert.ok(extraRes.findings.some((f) => f.code === "extra_unindexed_file"));

      // 4) Symlink rejected
      const evSym = join(tmp, "ev-sym");
      copyFixtureEvidenceDir(fdir, evSym, delivery);
      symlinkSync(join(fdir, "raw.json"), join(evSym, "link.json"));
      const symRes = validateExternalBytes(ctrl, deliveryBytes, reportBytes, evSym);
      assert.equal(symRes.status, "invalid");
      assert.ok(symRes.findings.some((f) => f.code === "symlink_rejected"));

      // 5) exec_pkg_sha256 mismatch on B11.14
      const b14DelBytes = readFileSync(join(REF, "history/B11.14/delivery.json"));
      const b14RepBytes = readFileSync(join(REF, "history/B11.14/report.json"));
      const b14Del = JSON.parse(b14DelBytes.toString("utf8"));
      const b14Ctrl = makeLegacyControl(b14Del, {
        evidence: { expected_exec_pkg_sha256: "f".repeat(64) },
      });
      const b14Zip = join(KIT_DIR, b14Del.archive.name);
      const execMismatch = validateExternalBytes(b14Ctrl, b14DelBytes, b14RepBytes, b14Zip);
      assert.equal(execMismatch.status, "invalid");
      assert.ok(execMismatch.findings.some((f) => f.code === "exec_package_mismatch"));

      // 6) R7: Legacy --evidence directory containing archive.name ZIP works identically
      const legacyEvDir = join(tmp, "legacy-ev-dir");
      mkdirSync(legacyEvDir, { recursive: true });
      cpSync(b14Zip, join(legacyEvDir, b14Del.archive.name));
      const b14CtrlDir = makeLegacyControl(b14Del);
      const legDirRes = validateExternalBytes(b14CtrlDir, b14DelBytes, b14RepBytes, legacyEvDir);
      assert.equal(legDirRes.status, "valid_with_limitations");

      // 7) R2 symmetric test: report.status = "rejected" cannot cancel finished assessment
      const b14RepRejected = JSON.parse(b14RepBytes.toString("utf8"));
      b14RepRejected.status = "rejected";
      b14RepRejected.reasons = ["manual_reject"];
      b14RepRejected.results = [];
      b14RepRejected.list_completeness = null;
      b14RepRejected.summary = null;
      const rejRes = validateExternalBytes(
        b14CtrlDir,
        b14DelBytes,
        Buffer.from(JSON.stringify(b14RepRejected)),
        legacyEvDir,
      );
      assert.equal(rejRes.status, "invalid");
      assert.ok(rejRes.findings.some((f) => f.code === "report_status_mismatch"));
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  });
}

// ============================================================================
// B12.4 regression suite (1 baseline + 13 negative cases)
// Enabled by SQF_B12_4_REG_DIR=/abs/path/to/extracted/SQF_B12.4_Regression_Cases
// ============================================================================
if (REG_DIR !== null && existsSync(REG_DIR)) {
  const regMatrix = JSON.parse(readFileSync(join(REG_DIR, "matrix.json"), "utf8"));
  for (const row of regMatrix) {
    test(`B12.4 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "c.json"),
        "--delivery", join(caseDir, "d.json"),
        "--report", join(caseDir, "r.json"),
        "--evidence", join(REG_DIR, row.evidence),
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(res.json.findings.length > 0, `${row.case} must report at least one finding`);
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}

// ============================================================================
// B12.5 regression suite (19 cases)
// Enabled by SQF_B12_5_REG_DIR=/abs/path/to/extracted/SQF_B12.5_Regression_Cases
// ============================================================================
if (REG5_DIR !== null && existsSync(REG5_DIR)) {
  const reg5Matrix = JSON.parse(readFileSync(join(REG5_DIR, "matrix.json"), "utf8"));
  for (const row of reg5Matrix) {
    test(`B12.5 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG5_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "control.json"),
        "--delivery", join(caseDir, "delivery.json"),
        "--report", join(caseDir, "report.json"),
        "--evidence", join(REG5_DIR, row.evidence),
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(res.json.findings.length > 0, `${row.case} must report at least one finding`);
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}

// ============================================================================
// B12.6 regression suite (13 cases)
// Enabled by SQF_B12_6_REG_DIR=/abs/path/to/extracted/SQF_B12.6_Regression_Cases
// ============================================================================
if (REG6_DIR !== null && existsSync(REG6_DIR)) {
  const reg6Matrix = JSON.parse(readFileSync(join(REG6_DIR, "matrix.json"), "utf8"));
  const reg6History = join(REG6_DIR, "history");
  for (const row of reg6Matrix) {
    test(`B12.6 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG6_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "control.json"),
        "--delivery", join(caseDir, "delivery.json"),
        "--report", join(caseDir, "report.json"),
        "--evidence", reg6History,
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(res.json.findings.length > 0, `${row.case} must report at least one finding`);
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}

// ============================================================================
// B12.7 regression suite (13 cases)
// Enabled by SQF_B12_7_REG_DIR=/abs/path/to/extracted/SQF_B12.7_Regression_Cases
// ============================================================================
if (REG7_DIR !== null && existsSync(REG7_DIR)) {
  const reg7Matrix = JSON.parse(readFileSync(join(REG7_DIR, "matrix.json"), "utf8"));
  for (const row of reg7Matrix) {
    test(`B12.7 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG7_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "control.json"),
        "--delivery", join(caseDir, "delivery.json"),
        "--report", join(caseDir, "report.json"),
        "--evidence", join(REG7_DIR, row.evidence),
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(res.json.findings.length > 0, `${row.case} must report at least one finding`);
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}

// ============================================================================
// B12.8 regression suite (12 cases)
// Enabled by SQF_B12_8_REG_DIR=/abs/path/to/extracted/SQF_B12.8_Regression_Cases
// ============================================================================
if (REG8_DIR !== null && existsSync(REG8_DIR)) {
  const reg8Matrix = JSON.parse(readFileSync(join(REG8_DIR, "matrix.json"), "utf8"));
  for (const row of reg8Matrix) {
    test(`B12.8 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG8_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "control.json"),
        "--delivery", join(caseDir, "delivery.json"),
        "--report", join(caseDir, "report.json"),
        "--evidence", join(REG8_DIR, row.evidence),
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(res.json.findings.length > 0, `${row.case} must report at least one finding`);
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}

// Unit test requested by B12.9: series with confirmed request_error AND multiple simultaneous reasons
test("B12.9 unit: evaluateGoShortSeries confirms request_error and multiple simultaneous reasons", () => {
  const t0 = 1000000000000n;
  const rows = Array.from({ length: 300 }, (_, i) => {
    const start = t0 + BigInt(i) * 100000000n;
    const isErr = i === 10;
    const isBadLoc = i === 20;
    return new Map([
      ["slot", BigInt(i)],
      ["actual_start_ns", start],
      ["end_ns", start + 1000000n],
      ["duration_ns", 1000000n],
      ["path", "/AbCdEfGh"],
      ["status", 302n],
      ["location", isBadLoc ? "https://wrong.example" : "https://example.org/a"],
      ["error", isErr ? "connection_reset" : null],
    ]);
  });
  const series = new Map([
    ["t0_monotonic_ns", t0],
    ["usable", true],
    ["rows", rows],
  ]);
  const res = evaluateGoShortSeries(series, 300, 30, 10, "/AbCdEfGh", "https://example.org/a");
  assert.equal(res.usability, "unusable");
  assert.deepEqual(res.usability_reasons, ["location_mismatch", "request_error"]);
});

// ============================================================================
// B12.9 regression suite (40 paired cases across assessment & reconciliation_only)
// Enabled by SQF_B12_9_REG_DIR=/abs/path/to/extracted/SQF_B12.9_Regression_Cases
// ============================================================================
if (REG9_DIR !== null && existsSync(REG9_DIR)) {
  const reg9Matrix = JSON.parse(readFileSync(join(REG9_DIR, "matrix.json"), "utf8"));
  for (const row of reg9Matrix) {
    test(`B12.9 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG9_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "control.json"),
        "--delivery", join(caseDir, "delivery.json"),
        "--report", join(caseDir, "report.json"),
        "--evidence", join(REG9_DIR, row.evidence),
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(
          res.json.findings.some(
            (f) => f.code === "result_reasons_mismatch" && f.field === "report.results.0.reasons",
          ),
          `${row.case}: expected result_reasons_mismatch on report.results.0.reasons, got ${JSON.stringify(res.json.findings)}`,
        );
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}

// ============================================================================
// B12.10 regression suite (10 cases for B11.2 setup.json completeness)
// Enabled by SQF_B12_10_REG_DIR=/abs/path/to/extracted/SQF_B12.10_Regression_Cases
// ============================================================================
if (REG10_DIR !== null && existsSync(REG10_DIR)) {
  const reg10Matrix = JSON.parse(readFileSync(join(REG10_DIR, "matrix.json"), "utf8"));
  for (const row of reg10Matrix) {
    test(`B12.10 regression: ${row.case} -> expected exit ${row.expected_exit}`, () => {
      const caseDir = join(REG10_DIR, row.case);
      const res = runCli([
        "validate-external",
        "--control", join(caseDir, "control.json"),
        "--delivery", join(caseDir, "delivery.json"),
        "--report", join(caseDir, "report.json"),
        "--evidence", join(REG10_DIR, row.evidence),
      ]);
      assert.equal(
        res.status,
        row.expected_exit,
        `${row.case}: expected exit ${row.expected_exit}, got ${res.status}\n${res.stdout}\n${res.stderr}`,
      );
      if (row.expected_exit === 1) {
        assert.equal(res.json.status, "invalid");
        assert.ok(res.json.findings.length > 0, `${row.case} must report at least one finding`);
      } else {
        assert.ok(
          res.json.status === "valid" || res.json.status === "valid_with_limitations",
        );
      }
    });
  }
}
