import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";

import {
  captureLocalSubject,
  publishLocalRun,
  readAndVerifyLatestRun,
  readLatestPointer,
  splitNullUtf8Strict,
} from "../dist/local-subject/index.js";

function withTempRepo(fn) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-hardening-"));
  const env = {
    ...process.env,
    GIT_AUTHOR_NAME: "Test",
    GIT_AUTHOR_EMAIL: "test@example.invalid",
    GIT_COMMITTER_NAME: "Test",
    GIT_COMMITTER_EMAIL: "test@example.invalid",
  };
  const git = (...args) => {
    const res = spawnSync("git", ["-C", dir, ...args], { env, encoding: "utf8" });
    if (res.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
    return res.stdout.trim();
  };
  git("init", "-b", "main", "--object-format=sha256");
  try {
    return fn(dir, git);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("hardening: strict UTF-8 path splitter rejects invalid UTF-8 bytes without merging", () => {
  const valid = Buffer.from("a.txt\0b файл.txt\0", "utf8");
  const ok = splitNullUtf8Strict(valid);
  assert.equal(ok.ok, true);
  assert.deepEqual(ok.paths, ["a.txt", "b файл.txt"]);

  const invalidPair = Buffer.concat([
    Buffer.from("foo"),
    Buffer.from([0x80, 0x00]),
    Buffer.from("foo"),
    Buffer.from([0x81, 0x00]),
  ]);
  const bad = splitNullUtf8Strict(invalidPair);
  assert.equal(bad.ok, false);
  assert.equal(bad.reason, "non_utf8_path");
});

test("hardening: fsmonitor, diff.external, and filter.clean/smudge never execute", () => {
  withTempRepo((dir, git) => {
    const markerFs = join(dir, "fsmonitor-ran");
    const markerDiff = join(dir, "diffext-ran");
    const markerFilter = join(dir, "filter-ran");

    const mkScript = (name, marker) => {
      const p = join(dir, name);
      writeFileSync(p, `#!/bin/sh\ntouch "${marker}"\ncat\n`);
      chmodSync(p, 0o755);
      return p;
    };
    const fsScript = mkScript("fs.sh", markerFs);
    const diffScript = mkScript("diff.sh", markerDiff);
    const filterScript = mkScript("filter.sh", markerFilter);

    writeFileSync(join(dir, ".gitattributes"), "*.txt filter=evil\n");
    writeFileSync(join(dir, "f.txt"), "hello\n");
    git("add", ".gitattributes", "f.txt");
    git("commit", "-m", "init");

    git("config", "core.fsmonitor", fsScript);
    git("config", "diff.external", diffScript);
    git("config", "filter.evil.clean", filterScript);
    git("config", "filter.evil.smudge", filterScript);

    writeFileSync(join(dir, "f.txt"), "world\n");

    const t0 = performance.now();
    const res = captureLocalSubject({ startDir: dir });
    const elapsedMs = performance.now() - t0;

    assert.equal(res.ok, true);
    assert.equal(existsSync(markerFs), false, "core.fsmonitor must not run");
    assert.equal(existsSync(markerDiff), false, "diff.external must not run");
    assert.equal(existsSync(markerFilter), false, "filter.evil.clean/smudge must not run");
    assert.ok(elapsedMs >= 0);
  });
});

test("hardening: readLatestPointer reads pointer only; readAndVerifyLatestRun catches linked corruption", () => {
  withTempRepo((dir, git) => {
    writeFileSync(join(dir, "app.txt"), "v1\n");
    git("add", "app.txt");
    git("commit", "-m", "init");

    const snap = captureLocalSubject({ startDir: dir });
    assert.equal(snap.ok, true);
    const pub = publishLocalRun({ worktreeRoot: dir, runId: "run-ok", subject: snap.subject });
    assert.equal(pub.ok, true);

    const verifiedOk = readAndVerifyLatestRun(dir);
    assert.equal(verifiedOk.ok, true);
    assert.equal(verifiedOk.pointer.runId, "run-ok");

    // Corrupt linked run after publication
    writeFileSync(join(pub.runDir, "subject.json"), '{"tampered":true}');

    // Pointer-only read still succeeds (semantics: pointer metadata read only)
    const ptrOnly = readLatestPointer(dir);
    assert.equal(ptrOnly.ok, true);
    assert.equal(ptrOnly.pointer.runId, "run-ok");

    // Full verification rejects tampered run
    const verifiedFail = readAndVerifyLatestRun(dir);
    assert.equal(verifiedFail.ok, false);
    assert.equal(verifiedFail.reason, "complete_file_digest_mismatch");
  });
});
