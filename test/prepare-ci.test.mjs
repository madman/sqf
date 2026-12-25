import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { crc32, deflateRawSync } from "node:zlib";

const CLI = resolve(process.cwd(), "dist/cli.js");

const CONTROL_SHA = "c".repeat(64);
const CANDIDATE_SHA = "a".repeat(64);
const OTHER_SHA = "b".repeat(64);
const RUN_ID = "12345678901";
const ATTEMPT = "1";

const PRIMARY_IDS = [
  "B01",
  "B02",
  "B03",
  "B04",
  "B05",
  "B06",
  "B07",
  "B08",
  "B09",
  "REC-BASE",
  "REC-CONFLICT",
  "REC-INT64",
  "ACC-CI04-OMIT-ARTICLE",
  "ACC-CI05-STALE-R156",
];

const REPEAT_IDS = ["B01", "B02", "B03", "B04", "B05", "B06", "B07", "B08", "B09"];

function sha256(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function runPrepareCi(args, cwd) {
  return spawnSync(process.execPath, [CLI, "prepare-ci", ...args], {
    cwd,
    encoding: "utf8",
  });
}

function runImportCi(args, cwd) {
  return spawnSync(process.execPath, [CLI, "import-ci", ...args], {
    cwd,
    encoding: "utf8",
  });
}

function withTempDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-prepare-ci-test-"));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

function writeJson(root, relPath, obj) {
  const full = join(root, relPath);
  mkdirSync(dirname(full), { recursive: true });
  const text = typeof obj === "string" ? obj : `${JSON.stringify(obj, null, 2)}\n`;
  writeFileSync(full, text, "utf8");
  return sha256(Buffer.from(text, "utf8"));
}

/**
 * Minimal pure-JS ZIP builder for unit tests (supports stored/deflated, Unix modes).
 */
function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, "utf8");
    const raw = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? "", "utf8");
    const method = entry.method ?? 8;
    const compressed = method === 8 ? deflateRawSync(raw) : raw;
    const crc = crc32(raw) >>> 0;
    const unixMode = entry.unixMode ?? (entry.name.endsWith("/") ? 0o040755 : 0o100644);
    const extAttrs = (unixMode << 16) >>> 0;
    const hostOs = entry.hostOs ?? 3;

    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(0x0800, 6); // UTF-8
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(0, 10);
    lfh.writeUInt16LE(0, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(compressed.length, 18);
    lfh.writeUInt32LE(raw.length, 22);
    lfh.writeUInt16LE(nameBuf.length, 26);
    lfh.writeUInt16LE(0, 28);
    localParts.push(lfh, nameBuf, compressed);

    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((hostOs << 8) | 20, 4);
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(0x0800, 8);
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(0, 12);
    cdh.writeUInt16LE(0, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(compressed.length, 20);
    cdh.writeUInt32LE(raw.length, 24);
    cdh.writeUInt16LE(nameBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE(extAttrs, 38);
    cdh.writeUInt32LE(offset, 42);
    centralParts.push(cdh, nameBuf);

    offset += lfh.length + nameBuf.length + compressed.length;
  }

  const cdBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(cdBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, cdBuf, eocd]);
}

function makeBaseExpectation(overrides = {}) {
  return {
    version: "b10.2-v1",
    expectation_id: "EXP-TEST-01",
    repository: "madman/sqf",
    workflow: ".github/workflows/sqf-pilot.yml",
    ref: "refs/heads/main",
    event: "workflow_dispatch",
    mode: "standard",
    control_sha: CONTROL_SHA,
    candidate_sha: CANDIDATE_SHA,
    input_set_version: "b1.2-pilot-v1",
    primary_ids: PRIMARY_IDS,
    repeat_ids: REPEAT_IDS,
    recorded_at: "2026-12-25T19:18:00Z",
    start: "2026-12-25T19:19:00Z",
    end: "2026-12-25T19:20:00Z",
    ...overrides,
  };
}

function makeSyntheticScenario(dir, opts = {}) {
  const runId = opts.runId ?? RUN_ID;
  const attempt = opts.attempt ?? ATTEMPT;
  const buildZipBuf = opts.buildZip ?? buildZip([{ name: "build-manifest.json", data: "{}\n" }]);
  const reportZipBuf = opts.reportZip ?? buildZip([{ name: "report.json", data: "{}\n" }]);

  let obsEntries = opts.obsEntries;
  if (!obsEntries) {
    obsEntries = [{ name: "manifest.json", data: "{}\n" }];
    for (const id of PRIMARY_IDS) {
      if (opts.omitPrimary === id) continue;
      const scenario = id.startsWith("REC-")
        ? "reconcile"
        : id.startsWith("ACC-")
          ? "acceptance"
          : "demo";
      obsEntries.push({
        name: `observations/${id}.json`,
        data: JSON.stringify({ case_id: opts.primaryCaseIdOverride?.[id] ?? id, scenario }),
      });
    }
    for (const id of REPEAT_IDS) {
      if (opts.omitRepeat === id) continue;
      obsEntries.push({
        name: `observations-repeat/${id}.json`,
        data: JSON.stringify({ case_id: id, scenario: "demo_repeat" }),
      });
    }
  }
  const obsZipBuf = opts.obsZip ?? buildZip(obsEntries);

  const archivesDir = join(dir, "archives");
  mkdirSync(archivesDir, { recursive: true });
  const buildId = opts.buildId ?? "200001";
  const obsId = opts.obsId ?? "200002";
  const reportId = opts.reportId ?? "200003";

  writeFileSync(join(archivesDir, `${buildId}.zip`), buildZipBuf);
  writeFileSync(join(archivesDir, `${obsId}.zip`), obsZipBuf);
  writeFileSync(join(archivesDir, `${reportId}.zip`), reportZipBuf);

  const run = {
    repository: "madman/sqf",
    workflow: ".github/workflows/sqf-pilot.yml",
    ref: "refs/heads/main",
    event: "workflow_dispatch",
    mode: "standard",
    control_sha: CONTROL_SHA,
    candidate_sha: CANDIDATE_SHA,
    run_id: runId,
    attempt,
    created_at: "2026-12-25T19:19:30Z",
    workflow_sha: CONTROL_SHA,
    artifacts: {
      build: {
        id: buildId,
        name: `sqf-pilot-build-${runId}-${attempt}`,
        sha256: sha256(buildZipBuf),
        run_id: runId,
        attempt,
      },
      observations: {
        id: obsId,
        name: `sqf-pilot-observations-${runId}-${attempt}`,
        sha256: sha256(obsZipBuf),
        run_id: runId,
        attempt,
      },
      report: {
        id: reportId,
        name: `sqf-pilot-report-${runId}-${attempt}`,
        sha256: sha256(reportZipBuf),
        run_id: runId,
        attempt,
      },
    },
    ...(opts.runOverride ?? {}),
  };

  writeJson(dir, "expectation.json", makeBaseExpectation(opts.expectationOverride));
  writeJson(dir, "inventory.json", {
    version: "b10.2-v1",
    source: "simulation",
    captured_at: "2026-12-25T19:25:00Z",
    complete: true,
    runs: [run],
    ...(opts.inventoryOverride ?? {}),
  });
}

function listFilesRecursive(root, prefix = "") {
  const out = [];
  for (const name of readdirSync(root).sort()) {
    const full = join(root, name);
    const rel = prefix ? `${prefix}/${name}` : name;
    const entries = (() => {
      try {
        return readdirSync(full);
      } catch {
        return null;
      }
    })();
    if (entries !== null) {
      out.push(...listFilesRecursive(full, rel));
    } else {
      out.push(rel);
    }
  }
  return out;
}

test("prepare-ci rejects invalid args and occupied out path with exit 2", () => {
  withTempDir((dir) => {
    makeSyntheticScenario(dir);
    const badArgs = runPrepareCi(["--expectation", "expectation.json"], dir);
    assert.equal(badArgs.status, 2);
    assert.equal(badArgs.stdout, "");
    assert.match(badArgs.stderr, /usage:/);

    const occupied = join(dir, "out");
    mkdirSync(occupied);
    writeFileSync(join(occupied, "sentinel.txt"), "keep-me", "utf8");
    const res = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out"],
      dir,
    );
    assert.equal(res.status, 2);
    assert.equal(res.stdout, "");
    assert.equal(readFileSync(join(occupied, "sentinel.txt"), "utf8"), "keep-me");
    assert.deepEqual(readdirSync(occupied), ["sentinel.txt"]);
  });
});

test("prepare-ci rejects dangling symlink at out path with exit 2", () => {
  withTempDir((dir) => {
    makeSyntheticScenario(dir);
    symlinkSync(join(dir, "does-not-exist"), join(dir, "out"));
    const res = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out"],
      dir,
    );
    assert.equal(res.status, 2);
    assert.equal(res.stdout, "");
  });
});

test("prepare-ci rejects unfilled template, duplicate keys, bad dates, and modified ID sets", () => {
  withTempDir((dir) => {
    // Unfilled template (null timestamps)
    writeJson(dir, "exp-template.json", makeBaseExpectation({ recorded_at: null, start: null, end: null }));
    writeJson(dir, "inv.json", {
      version: "b10.2-v1",
      source: "simulation",
      captured_at: "2026-12-25T19:25:00Z",
      complete: true,
      runs: [],
    });
    const r1 = runPrepareCi(
      ["--expectation", "exp-template.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out1"],
      dir,
    );
    assert.equal(r1.status, 2);
    assert.match(r1.stderr, /unfilled template/);

    // Duplicate key
    const dupText = '{"version":"b10.2-v1","version":"b10.2-v1"}';
    writeFileSync(join(dir, "exp-dup.json"), dupText, "utf8");
    const r2 = runPrepareCi(
      ["--expectation", "exp-dup.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out2"],
      dir,
    );
    assert.equal(r2.status, 2);
    assert.match(r2.stderr, /Duplicate object key/);

    // Invalid calendar date (Feb 30)
    writeJson(dir, "exp-date.json", makeBaseExpectation({ start: "2026-02-30T19:19:00Z" }));
    const r3 = runPrepareCi(
      ["--expectation", "exp-date.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out3"],
      dir,
    );
    assert.equal(r3.status, 2);
    assert.match(r3.stderr, /invalid day/);

    // Wrong timestamp ordering: recorded_at == start
    writeJson(dir, "exp-order.json", makeBaseExpectation({ recorded_at: "2026-12-25T19:19:00Z" }));
    const r4 = runPrepareCi(
      ["--expectation", "exp-order.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out4"],
      dir,
    );
    assert.equal(r4.status, 2);
    assert.match(r4.stderr, /recorded_at < start < end/);

    // Modified primary_ids for b1.2-pilot-v1
    writeJson(dir, "exp-ids.json", makeBaseExpectation({ primary_ids: PRIMARY_IDS.slice(1) }));
    const r5 = runPrepareCi(
      ["--expectation", "exp-ids.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out5"],
      dir,
    );
    assert.equal(r5.status, 2);
    assert.match(r5.stderr, /modified required ID set/);

    // B10.3 R1: unknown input_set_version (with full IDs) must be rejected before creating out
    writeJson(dir, "exp-unknown-ver.json", makeBaseExpectation({ input_set_version: "unknown-v99" }));
    const r6 = runPrepareCi(
      ["--expectation", "exp-unknown-ver.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out6"],
      dir,
    );
    assert.equal(r6.status, 2);
    assert.equal(r6.stdout, "");
    assert.match(r6.stderr, /unsupported version/);
    assert.equal(readdirSync(dir).includes("out6"), false);

    // B10.3 R1: unknown input_set_version + reduced primary_ids must be rejected before creating out
    writeJson(
      dir,
      "exp-reduced.json",
      makeBaseExpectation({ input_set_version: "unknown-v99", primary_ids: PRIMARY_IDS.slice(1) }),
    );
    const r7 = runPrepareCi(
      ["--expectation", "exp-reduced.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out7"],
      dir,
    );
    assert.equal(r7.status, 2);
    assert.equal(r7.stdout, "");
    assert.match(r7.stderr, /unsupported version/);
    assert.equal(readdirSync(dir).includes("out7"), false);

    // B10.3 R1: reduced repeat_ids must be rejected before creating out
    writeJson(dir, "exp-reduced-rep.json", makeBaseExpectation({ repeat_ids: REPEAT_IDS.slice(1) }));
    const r8 = runPrepareCi(
      ["--expectation", "exp-reduced-rep.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out8"],
      dir,
    );
    assert.equal(r8.status, 2);
    assert.equal(r8.stdout, "");
    assert.match(r8.stderr, /modified required ID set/);
    assert.equal(readdirSync(dir).includes("out8"), false);

    // B10.3 note: non-standard expectation.mode must be rejected before creating out
    writeJson(dir, "exp-mode.json", makeBaseExpectation({ mode: "nonstandard" }));
    const r9 = runPrepareCi(
      ["--expectation", "exp-mode.json", "--inventory", "inv.json", "--archives", "missing", "--out", "out9"],
      dir,
    );
    assert.equal(r9.status, 2);
    assert.equal(r9.stdout, "");
    assert.match(r9.stderr, /expected 'standard'/);
    assert.equal(readdirSync(dir).includes("out9"), false);
  });
});

test("prepare-ci handles incomplete snapshot and premature capture as unresolved", () => {
  withTempDir((dir) => {
    makeSyntheticScenario(dir, { inventoryOverride: { complete: false } });
    const r1 = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out1"],
      dir,
    );
    assert.equal(r1.status, 0);
    const p1 = JSON.parse(r1.stdout);
    assert.equal(p1.status, "unresolved");
    assert.equal(p1.reason, "inventory_incomplete");
    assert.equal(p1.output_pair, false);
    assert.equal(p1.import_required, false);
    assert.deepEqual(readdirSync(join(dir, "out1")), ["receipt.json"]);

    makeSyntheticScenario(dir, { inventoryOverride: { captured_at: "2026-12-25T19:19:59Z" } });
    const r2 = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out2"],
      dir,
    );
    assert.equal(r2.status, 0);
    const p2 = JSON.parse(r2.stdout);
    assert.equal(p2.status, "unresolved");
    assert.equal(p2.reason, "inventory_captured_before_end");
  });
});

test("prepare-ci enforces [start, end) window boundaries and control_sha/workflow_sha checks", () => {
  withTempDir((dir) => {
    // created_at === end is EXCLUDED -> missing
    makeSyntheticScenario(dir, {
      runOverride: { created_at: "2026-12-25T19:20:00Z" },
    });
    const rEnd = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out-end"],
      dir,
    );
    assert.equal(rEnd.status, 0);
    assert.equal(JSON.parse(rEnd.stdout).status, "missing");

    // created_at === start is INCLUDED -> ready (even when captured_at === end)
    makeSyntheticScenario(dir, {
      runOverride: { created_at: "2026-12-25T19:19:00Z" },
      inventoryOverride: { captured_at: "2026-12-25T19:20:00Z" },
    });
    const rStart = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out-start"],
      dir,
    );
    assert.equal(rStart.status, 0);
    assert.equal(JSON.parse(rStart.stdout).status, "ready");

    // control_sha mismatch
    makeSyntheticScenario(dir, {
      runOverride: { control_sha: OTHER_SHA },
    });
    const rCtrl = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out-ctrl"],
      dir,
    );
    assert.equal(rCtrl.status, 0);
    const pCtrl = JSON.parse(rCtrl.stdout);
    assert.equal(pCtrl.status, "mismatch");
    assert.equal(pCtrl.reason, "control_sha_mismatch");
    assert.equal(pCtrl.differences[0].expected, CONTROL_SHA);
    assert.equal(pCtrl.differences[0].actual, OTHER_SHA);

    // workflow_sha mismatch (must equal control_sha)
    makeSyntheticScenario(dir, {
      runOverride: { workflow_sha: OTHER_SHA },
    });
    const rWf = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out-wf"],
      dir,
    );
    assert.equal(rWf.status, 0);
    const pWf = JSON.parse(rWf.stdout);
    assert.equal(pWf.status, "mismatch");
    assert.equal(pWf.reason, "workflow_sha_mismatch");
  });
});

test("prepare-ci detects missing repeat observation as incomplete and reports differences", () => {
  withTempDir((dir) => {
    makeSyntheticScenario(dir, { omitRepeat: "B07" });
    const res = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out"],
      dir,
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.status, "incomplete");
    assert.equal(parsed.reason, "repeat_missing:B07");
    assert.deepEqual(parsed.differences, [
      {
        run_id: RUN_ID,
        attempt: ATTEMPT,
        field: "observations/observations-repeat/B07.json",
        expected: "B07",
        actual: "missing",
      },
    ]);
    assert.deepEqual(readdirSync(join(dir, "out")), ["receipt.json"]);
  });

  // Corrupt primary record must not mask a missing repeat record (both presence checks run first)
  withTempDir((dir) => {
    const obsEntries = [{ name: "manifest.json", data: "{}\n" }];
    for (const id of PRIMARY_IDS) {
      obsEntries.push({
        name: `observations/${id}.json`,
        data: id === "B01" ? "{not-json" : JSON.stringify({ case_id: id, scenario: "demo" }),
      });
    }
    for (const id of REPEAT_IDS) {
      if (id === "B07") continue;
      obsEntries.push({
        name: `observations-repeat/${id}.json`,
        data: JSON.stringify({ case_id: id, scenario: "demo_repeat" }),
      });
    }
    makeSyntheticScenario(dir, { obsEntries });
    const res = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out"],
      dir,
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.status, "incomplete");
    assert.equal(parsed.reason, "repeat_missing:B07");
    assert.equal(parsed.differences[0].field, "observations/observations-repeat/B07.json");
  });

  // Differing mode in inventory is still reported as mismatch/mode_mismatch
  withTempDir((dir) => {
    makeSyntheticScenario(dir, { runOverride: { mode: "nonstandard" } });
    const res = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out"],
      dir,
    );
    assert.equal(res.status, 0);
    const parsed = JSON.parse(res.stdout);
    assert.equal(parsed.status, "mismatch");
    assert.equal(parsed.reason, "mode_mismatch");
  });
});

test("prepare-ci rejects unsafe ZIP paths, symlinks, duplicates, and collisions", () => {
  const cases = [
    {
      name: "absolute_path",
      entries: [{ name: "/etc/passwd", data: "x" }],
      expectedReason: "unsafe_zip_path",
    },
    {
      name: "path_traversal",
      entries: [{ name: "../escape.json", data: "x" }],
      expectedReason: "unsafe_zip_path",
    },
    {
      name: "backslash_path",
      entries: [{ name: "observations\\B01.json", data: "x" }],
      expectedReason: "unsafe_zip_path",
    },
    {
      name: "unix_symlink",
      entries: [{ name: "link.json", data: "target.json", unixMode: 0o120777 }],
      expectedReason: "zip_symlink_rejected",
    },
    {
      name: "duplicate_entry",
      entries: [
        { name: "manifest.json", data: "{}" },
        { name: "manifest.json", data: "{}" },
      ],
      expectedReason: "zip_duplicate_entry",
    },
    {
      name: "case_collision",
      entries: [
        { name: "manifest.json", data: "{}" },
        { name: "MANIFEST.json", data: "{}" },
      ],
      expectedReason: "zip_path_collision",
    },
    {
      name: "file_dir_collision",
      entries: [
        { name: "observations", data: "file" },
        { name: "observations/B01.json", data: "{}" },
      ],
      expectedReason: "zip_path_collision",
    },
  ];

  for (const tc of cases) {
    withTempDir((dir) => {
      makeSyntheticScenario(dir, { obsZip: buildZip(tc.entries) });
      const res = runPrepareCi(
        ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out"],
        dir,
      );
      assert.equal(res.status, 0, tc.name);
      const parsed = JSON.parse(res.stdout);
      assert.equal(parsed.status, "invalid", tc.name);
      assert.equal(parsed.reason, tc.expectedReason, tc.name);
      assert.deepEqual(readdirSync(join(dir, "out")), ["receipt.json"], tc.name);
    });
  }
});

test("prepare-ci rejects case_id mismatch and extra observation records", () => {
  withTempDir((dir) => {
    makeSyntheticScenario(dir, { primaryCaseIdOverride: { B01: "B02" } });
    const r1 = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out1"],
      dir,
    );
    assert.equal(r1.status, 0);
    const p1 = JSON.parse(r1.stdout);
    assert.equal(p1.status, "invalid");
    assert.equal(p1.reason, "case_id_mismatch:B01");
  });

  withTempDir((dir) => {
    const obsEntries = [{ name: "manifest.json", data: "{}\n" }];
    for (const id of PRIMARY_IDS) {
      obsEntries.push({
        name: `observations/${id}.json`,
        data: JSON.stringify({ case_id: id, scenario: "demo" }),
      });
    }
    obsEntries.push({
      name: "observations/EXTRA-99.json",
      data: JSON.stringify({ case_id: "EXTRA-99", scenario: "demo" }),
    });
    for (const id of REPEAT_IDS) {
      obsEntries.push({
        name: `observations-repeat/${id}.json`,
        data: JSON.stringify({ case_id: id, scenario: "demo_repeat" }),
      });
    }
    makeSyntheticScenario(dir, { obsEntries });
    const r2 = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out2"],
      dir,
    );
    assert.equal(r2.status, 0);
    const p2 = JSON.parse(r2.stdout);
    assert.equal(p2.status, "invalid");
    assert.equal(p2.reason, "primary_extra:EXTRA-99");
  });
});

test("prepare-ci C-01 / C-06 reproducibility and B9 import-ci compatibility", () => {
  withTempDir((dir) => {
    makeSyntheticScenario(dir);
    const r1 = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out1"],
      dir,
    );
    const r2 = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out2"],
      dir,
    );
    assert.equal(r1.status, 0);
    assert.equal(r2.status, 0);
    assert.equal(r1.stdout, r2.stdout);

    const files1 = listFilesRecursive(join(dir, "out1"));
    const files2 = listFilesRecursive(join(dir, "out2"));
    assert.deepEqual(files1, files2);
    for (const rel of files1) {
      const b1 = readFileSync(join(dir, "out1", rel));
      const b2 = readFileSync(join(dir, "out2", rel));
      assert.ok(b1.equals(b2), `Mismatch in ${rel}`);
    }

    // Verify receipt contains no absolute paths
    assert.equal(r1.stdout.includes(dir), false);

    // Verify occupied out1 is rejected without altering existing output
    const beforeReceipt = readFileSync(join(dir, "out1", "receipt.json"));
    const rDup = runPrepareCi(
      ["--expectation", "expectation.json", "--inventory", "inventory.json", "--archives", "archives", "--out", "out1"],
      dir,
    );
    assert.equal(rDup.status, 2);
    assert.ok(readFileSync(join(dir, "out1", "receipt.json")).equals(beforeReceipt));
  });
});
