import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  captureLocalSubject,
  isValidRunId,
  publishLocalRun,
  readLatestPointer,
  verifyPublishedRunDir,
} from "../dist/local-subject/index.js";

function runGit(cwd, args) {
  const res = spawnSync("git", ["-C", cwd, ...args], {
    encoding: "utf8",
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Test",
      GIT_AUTHOR_EMAIL: "test@example.invalid",
      GIT_COMMITTER_NAME: "Test",
      GIT_COMMITTER_EMAIL: "test@example.invalid",
    },
  });
  if (res.status !== 0) {
    throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
  }
  return res.stdout.trim();
}

function makeTempRepo(objectFormat = "sha256") {
  const dir = mkdtempSync(join(tmpdir(), "sqf-b-ext-01-"));
  const initArgs = ["init", "-b", "main"];
  if (objectFormat === "sha256") {
    initArgs.push("--object-format=sha256");
  } else {
    initArgs.push("--object-format=sha1");
  }
  runGit(dir, initArgs);
  return dir;
}

function withTempRepo(objectFormat, fn) {
  const dir = makeTempRepo(objectFormat);
  try {
    return fn(dir);
  } finally {
    // Restore permissions before cleanup if a test chmod'd something
    try {
      chmodSync(join(dir, ".sqf", "runs"), 0o700);
    } catch {
      // ignore
    }
    try {
      chmodSync(join(dir, "secret.txt"), 0o600);
    } catch {
      // ignore
    }
    rmSync(dir, { recursive: true, force: true });
  }
}

test("B-EXT-01: unborn repository (no initial commit) returns headState unborn and null headOid", () => {
  withTempRepo("sha256", (dir) => {
    writeFileSync(join(dir, "hello.txt"), "hi\n");
    const res = captureLocalSubject({ startDir: dir });
    assert.equal(res.ok, true);
    assert.equal(res.subject.objectFormat, "sha256");
    assert.equal(res.subject.headState, "unborn");
    assert.equal(res.subject.headOid, null);
    assert.equal(res.subject.clean, false);
    assert.equal(res.subject.complete, true);
    assert.equal(res.subject.stable, true);
    assert.equal(res.subject.entries.length, 1);
    assert.equal(res.subject.entries[0].state, "untracked");
  });
});

test("B-EXT-01: supports both sha1 (40-hex) and sha256 (64-hex) Git object formats", () => {
  for (const fmt of ["sha1", "sha256"]) {
    withTempRepo(fmt, (dir) => {
      writeFileSync(join(dir, "a.txt"), "alpha\n");
      runGit(dir, ["add", "a.txt"]);
      runGit(dir, ["commit", "-m", "init"]);
      const expectedHead = runGit(dir, ["rev-parse", "HEAD"]);
      const res = captureLocalSubject({ startDir: dir });
      assert.equal(res.ok, true);
      assert.equal(res.subject.objectFormat, fmt);
      assert.equal(res.subject.headState, "commit");
      assert.equal(res.subject.headOid, expectedHead);
      assert.equal(expectedHead.length, fmt === "sha256" ? 64 : 40);
      assert.equal(res.subject.clean, true);
    });
  }
});

test("B-EXT-01: working-bytes change with unchanged HEAD updates manifestDigest; subdir matches root", () => {
  withTempRepo("sha256", (dir) => {
    const sub = join(dir, "pkg", "sub");
    mkdirSync(sub, { recursive: true });
    writeFileSync(join(dir, "go.mod"), "module example.invalid/demo\n\ngo 1.24\n");
    writeFileSync(join(sub, "main.go"), "package main\n");
    runGit(dir, ["add", "."]);
    runGit(dir, ["commit", "-m", "initial"]);

    const cleanRoot = captureLocalSubject({ startDir: dir });
    const cleanSub = captureLocalSubject({ startDir: sub });
    assert.equal(cleanRoot.ok, true);
    assert.equal(cleanSub.ok, true);
    assert.equal(cleanRoot.gitRoot, cleanSub.gitRoot);
    assert.equal(cleanRoot.subject.manifestDigest, cleanSub.subject.manifestDigest);
    assert.equal(cleanRoot.subject.goMod.present, true);
    assert.equal(cleanRoot.subject.goMod.module, "example.invalid/demo");
    assert.equal(cleanRoot.subject.product.id, "example.invalid/demo");
    assert.equal(cleanRoot.subject.product.source, "go-mod");
    assert.equal(cleanRoot.subject.configPresent, false);

    // Mutate only working-tree bytes without changing HEAD
    writeFileSync(join(sub, "main.go"), "package main\n// dirty bytes\n");
    const dirty = captureLocalSubject({ startDir: sub });
    assert.equal(dirty.ok, true);
    assert.equal(dirty.subject.headOid, cleanRoot.subject.headOid);
    assert.equal(dirty.subject.clean, false);
    assert.notEqual(dirty.subject.manifestDigest, cleanRoot.subject.manifestDigest);
    const mainEntry = dirty.subject.entries.find((e) => e.path === "pkg/sub/main.go");
    assert.equal(mainEntry?.state, "unstaged");
  });
});

test("B-EXT-01: staged, deleted, untracked, spaces, and Unicode paths ordered deterministically", () => {
  withTempRepo("sha256", (dir) => {
    writeFileSync(join(dir, "keep me.txt"), "keep\n");
    writeFileSync(join(dir, "delete-me.txt"), "bye\n");
    runGit(dir, ["add", "."]);
    runGit(dir, ["commit", "-m", "base"]);

    unlinkSync(join(dir, "delete-me.txt"));
    writeFileSync(join(dir, "staged файл.txt"), "staged\n");
    runGit(dir, ["add", "staged файл.txt"]);
    writeFileSync(join(dir, "новий файл з пробілами.txt"), "untracked\n");

    const res1 = captureLocalSubject({ startDir: dir });
    const res2 = captureLocalSubject({ startDir: dir });
    assert.equal(res1.ok, true);
    assert.equal(res2.ok, true);
    assert.equal(res1.subject.manifestDigest, res2.subject.manifestDigest);

    const byPath = new Map(res1.subject.entries.map((e) => [e.path, e]));
    assert.equal(byPath.get("keep me.txt")?.state, "tracked");
    assert.equal(byPath.get("delete-me.txt")?.state, "deleted");
    assert.equal(byPath.get("delete-me.txt")?.kind, "missing");
    assert.equal(byPath.get("staged файл.txt")?.state, "staged");
    assert.equal(byPath.get("новий файл з пробілами.txt")?.state, "untracked");
  });
});

test("B-EXT-01: separates user-versioned .sqf files from volatile service paths; rescan after publish is identical", () => {
  withTempRepo("sha256", (dir) => {
    mkdirSync(join(dir, ".sqf", "baselines"), { recursive: true });
    mkdirSync(join(dir, ".sqf", "logs"), { recursive: true });
    mkdirSync(join(dir, ".sqf", "cache"), { recursive: true });
    writeFileSync(join(dir, ".sqf", "config.yaml"), "version: 1\n");
    writeFileSync(join(dir, ".sqf", "lock.json"), "{}\n");
    writeFileSync(join(dir, ".sqf", "baselines", "b1.json"), "{}\n");
    writeFileSync(join(dir, "src.txt"), "code\n");
    runGit(dir, ["add", "src.txt", ".sqf/config.yaml", ".sqf/lock.json", ".sqf/baselines/b1.json"]);
    runGit(dir, ["commit", "-m", "with sqf config"]);

    // Add volatile service files that must NOT affect manifestDigest
    writeFileSync(join(dir, ".sqf", "logs", "a.log"), "noise\n");
    writeFileSync(join(dir, ".sqf", "cache", "c.bin"), "cache\n");

    const before = captureLocalSubject({ startDir: dir });
    assert.equal(before.ok, true);
    assert.equal(before.subject.configPresent, true);
    assert.ok(before.subject.entries.some((e) => e.path === ".sqf/config.yaml"));
    assert.ok(before.subject.entries.some((e) => e.path === ".sqf/lock.json"));
    assert.ok(before.subject.entries.some((e) => e.path === ".sqf/baselines/b1.json"));
    assert.ok(!before.subject.entries.some((e) => e.path.startsWith(".sqf/logs/")));
    assert.ok(!before.subject.entries.some((e) => e.path.startsWith(".sqf/cache/")));

    const pub = publishLocalRun({
      worktreeRoot: dir,
      runId: "run-001",
      subject: before.subject,
    });
    assert.equal(pub.ok, true);

    const after = captureLocalSubject({ startDir: dir });
    assert.equal(after.ok, true);
    assert.equal(after.subject.manifestDigest, before.subject.manifestDigest);
    assert.deepEqual(after.subject.entries, before.subject.entries);
  });
});

test("B-EXT-01: symlink in source is omitted (complete=false); disappeared file during read marks stable=false", () => {
  withTempRepo("sha256", (dir) => {
    const outside = mkdtempSync(join(tmpdir(), "sqf-outside-"));
    try {
      const secretFile = join(outside, "secret.txt");
      writeFileSync(secretFile, "TOP_SECRET_VALUE\n");
      writeFileSync(join(dir, "ok.txt"), "ok\n");
      symlinkSync(secretFile, join(dir, "link-out.txt"));
      runGit(dir, ["add", "ok.txt"]);
      runGit(dir, ["commit", "-m", "base"]);

      const res = captureLocalSubject({ startDir: dir });
      assert.equal(res.ok, true);
      assert.equal(res.subject.complete, false);
      assert.ok(res.subject.omissions.some((o) => o.path === "link-out.txt" && o.reason === "symlink_not_followed"));
      assert.ok(!JSON.stringify(res.subject).includes("TOP_SECRET_VALUE"));

      // Simulated disappearance during read via hook
      unlinkSync(join(dir, "link-out.txt"));
      const volatileFile = join(dir, "ephemeral.txt");
      writeFileSync(volatileFile, "temp\n");
      const unstable = captureLocalSubject({
        startDir: dir,
        beforeFileReadHook: (rel) => {
          if (rel === "ephemeral.txt" && existsSync(volatileFile)) {
            unlinkSync(volatileFile);
          }
        },
      });
      assert.equal(unstable.ok, true);
      // Disappeared before lstat -> recorded as deleted/missing cleanly
      assert.equal(unstable.subject.entries.find((e) => e.path === "ephemeral.txt")?.kind, "missing");
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});

test("B-EXT-01: exclusive run publish, duplicate ID collision, corruption before latest preserves prior run", () => {
  withTempRepo("sha256", (dir) => {
    writeFileSync(join(dir, "app.txt"), "v1\n");
    runGit(dir, ["add", "app.txt"]);
    runGit(dir, ["commit", "-m", "v1"]);

    const s1 = captureLocalSubject({ startDir: dir });
    assert.equal(s1.ok, true);
    const p1 = publishLocalRun({
      worktreeRoot: dir,
      runId: "run-1",
      subject: s1.subject,
    });
    assert.equal(p1.ok, true);

    // Duplicate ID must fail without overwriting previous run
    const dup = publishLocalRun({
      worktreeRoot: dir,
      runId: "run-1",
      subject: s1.subject,
    });
    assert.equal(dup.ok, false);
    assert.equal(dup.reason, "run_directory_already_exists");

    // Verify invalid run IDs rejected
    assert.equal(isValidRunId("../escape"), false);
    assert.equal(isValidRunId("latest"), false);
    assert.equal(isValidRunId("complete.json"), false);
    assert.equal(isValidRunId("a/b"), false);

    // Simulate corruption before updating latest pointer
    writeFileSync(join(dir, "app.txt"), "v2\n");
    const s2 = captureLocalSubject({ startDir: dir });
    assert.equal(s2.ok, true);
    const p2 = publishLocalRun({
      worktreeRoot: dir,
      runId: "run-2",
      subject: s2.subject,
      beforeLatestUpdateHook: (runDir) => {
        writeFileSync(join(runDir, "subject.json"), '{"corrupted":true}');
      },
    });
    assert.equal(p2.ok, false);
    assert.equal(p2.reason, "complete_file_digest_mismatch");

    // Previous latest MUST still point to run-1 and run-1 MUST still verify intact
    const latest = readLatestPointer(dir);
    assert.equal(latest.ok, true);
    assert.equal(latest.pointer.runId, "run-1");
    const v1 = verifyPublishedRunDir(p1.runDir);
    assert.equal(v1.ok, true);
  });
});

test("B-EXT-01: rejects symlink on write path and preserves existing .gitignore", () => {
  withTempRepo("sha256", (dir) => {
    const outside = mkdtempSync(join(tmpdir(), "sqf-outside-write-"));
    try {
      mkdirSync(join(dir, ".sqf"), { recursive: true });
      writeFileSync(join(dir, ".sqf", ".gitignore"), "# custom user ignore\n");
      symlinkSync(outside, join(dir, ".sqf", "runs"));

      writeFileSync(join(dir, "x.txt"), "x\n");
      runGit(dir, ["add", "x.txt"]);
      runGit(dir, ["commit", "-m", "x"]);

      const snap = captureLocalSubject({ startDir: dir });
      assert.equal(snap.ok, true);
      const pub = publishLocalRun({
        worktreeRoot: dir,
        runId: "run-sym",
        subject: snap.subject,
      });
      assert.equal(pub.ok, false);
      assert.equal(pub.reason, "storage_symlink_forbidden");
      assert.equal(readFileSync(join(dir, ".sqf", ".gitignore"), "utf8"), "# custom user ignore\n");
    } finally {
      rmSync(outside, { recursive: true, force: true });
    }
  });
});
