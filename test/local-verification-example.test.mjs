import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { platformPair } from "../examples/local-verification/platform.mjs";

test("B-EXT-07.9 maps platform names without a Linux fallback", () => {
  assert.equal(platformPair("linux", "x64"), "linux/amd64");
  assert.equal(platformPair("darwin", "x64"), "darwin/amd64");
  assert.equal(platformPair("darwin", "arm64"), "darwin/arm64");
  assert.throws(() => platformPair("unknown", "x64"), /Unsupported/);
});

test("B-EXT-07.9 packed local discovery, verification and replay", (t) => {
  const host = process.platform + "-" + process.arch;
  if (!["linux-x64", "darwin-x64", "darwin-arm64"].includes(host)) {
    t.skip("Unsupported example platform: " + host);
    return;
  }
  const cwd = fileURLToPath(new URL("../", import.meta.url));
  const work = mkdtempSync(join(tmpdir(), "sqf verification "));
  t.after(() => rmSync(work, { recursive: true, force: true }));
  const output = join(work, "results");
  const load = (file) => JSON.parse(readFileSync(join(output, file), "utf8"));
  const archive = execFileSync(
    "npm",
    [
      "pack",
      "--offline",
      "--ignore-scripts",
      "--silent",
      "--pack-destination",
      work,
    ],
    { cwd, encoding: "utf8" },
  ).trim();
  execFileSync(
    process.execPath,
    [
      "examples/local-verification/run.mjs",
      join(work, archive),
      output,
      "--regression",
    ],
    { cwd },
  );
  const rows = load("results.json");
  const values = new Map(rows.map((r) => [r.test, r.value]));
  assert.equal(values.size, rows.length);
  assert.equal(rows.filter((r) => r.test.startsWith("regression ")).length, 28);
  assert.equal(values.get("environment").platform, platformPair());
  assert.equal(values.get("regression X01 new user lock"), "subject_changed");
  assert.equal(values.get("regression X02 fresh with user lock"), "Pass");
  assert.equal(
    values.get("regression X03 inconsistent latest.runId"),
    "superseded",
  );
  for (const name of [
    "without proof",
    "partial",
    "conflicting responses",
    "removed marker, changed worktree",
  ]) {
    assert.equal(values.get(name).outcome, "Inconclusive");
  }
  assert.equal(values.get("removed marker, confirmed").outcome, "Fail");
  for (const [id, outcome] of [
    ["pass", "Pass"],
    ["fail", "Fail"],
  ]) {
    const b = load(id + ".json");
    const pin = load("anchors/" + id + ".json");
    const replay = values.get(id + " replay");
    assert.equal(b.report.outcome, outcome);
    assert.equal(b.report.reportDigest, pin.expectedReportDigest);
    assert.equal(replay.digest, b.report.reportDigest);
    assert.equal(replay.calls, 1);
    assert.equal(values.get(id + " stored permission ignored"), true);
    assert.equal(
      values.get(id + " historical-revoked"),
      "authorization_revoked",
    );
    assert.equal(b.capture.discovery.source.trusted, false);
    assert.equal(
      b.input.plan.subject.subjectDigest,
      b.capture.subject.subjectDigest,
    );
    assert.deepEqual(b.input.plan.expectedTargets, [
      "app/Cargo.toml",
      "app/README.md",
    ]);
    assert.equal(b.raw.length, id === "pass" ? 2 : 1);
    assert.equal(
      b.input.completenessAttestations.length,
      id === "pass" ? 0 : 1,
    );
  }
});
