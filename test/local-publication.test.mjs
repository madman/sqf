import test from "node:test";
import assert from "node:assert/strict";
import {execFileSync} from "node:child_process";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync} from "node:fs";
import {captureLocalSubject, publishLocalRun, readLatestPointer, readAndVerifyLatestRun} from "../dist/local-subject/index.js";

function repository(t) {
  const dir = mkdtempSync(join(tmpdir(), "sqf-publish-"));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  const git = (...args) => execFileSync("git", ["-C", dir, ...args]);
  git("init", "-q", "--object-format=sha256");
  writeFileSync(join(dir, "file"), "test");
  git("add", "file");
  const snapshot = captureLocalSubject({startDir:dir});
  assert.equal(snapshot.ok, true);
  const publish = () => publishLocalRun({worktreeRoot:dir, runId:"run1", subject:snapshot.subject});
  return {dir,git,publish};
}

test("publication does not invoke the repository fsmonitor", t => {
  const {dir,git,publish} = repository(t);
  const probe = join(dir,"monitor.sh");
  writeFileSync(probe, "#!/bin/sh\ntouch monitor-observed\n", {mode:0o755});
  git("config", "core.fsmonitor", "./monitor.sh");
  assert.equal(publish().ok, true);
  assert.equal(existsSync(join(dir,"monitor-observed")), false);
  assert.equal(readAndVerifyLatestRun(dir).ok, true);
});

for (const variant of ["duplicate", "extra", "digest"]) {
  test("latest rejects " + variant, t => {
    const {dir,publish} = repository(t);
    const result = publish();
    assert.equal(result.ok, true);
    const path = result.latestPath;
    const text = readFileSync(path,"utf8");
    const changed = variant === "duplicate" ? '{"runId":"other",'+text.slice(1)
      : variant === "extra" ? '{"extra":true,'+text.slice(1)
      : JSON.stringify({...JSON.parse(text), subjectDigest:"bad"});
    writeFileSync(path, changed);
    assert.equal(readLatestPointer(dir).ok, false);
    assert.equal(readAndVerifyLatestRun(dir).ok, false);
  });
}
