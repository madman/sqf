import assert from "node:assert/strict";
import {
  readFileSync as read,
  writeFileSync as write,
  chmodSync,
  symlinkSync,
  renameSync,
  cpSync,
  rmSync,
  lstatSync,
} from "node:fs";
import { join } from "node:path";
import { prepare, sha } from "./factory.mjs";
import { canonicalDigest as digest } from "sqf/factory-host";
const json = (p) => JSON.parse(read(p));
export function regression({
  create,
  discover,
  perform,
  hosts,
  work,
  git,
  enable,
  latest,
  record,
}) {
  function check(id, expected, action, root) {
    const before = sha(read(latest(root)));
    let actual;
    try {
      actual = action();
    } catch (e) {
      if (e.code !== "ERR_ASSERTION") throw e;
      actual = e.message.split("\n")[0];
    }
    const stable = sha(read(latest(root))) === before;
    assert.ok(stable, id + " changed latest");
    assert.equal(actual, expected, id);
    record("regression " + id, actual);
  }
  function start(root) {
    const c = discover(root),
      fx = prepare(c, hosts.get(root));
    fx.capturePin = digest(c);
    return () => perform(root, c, fx).bundle.report.outcome;
  }
  const a = create("a", true),
    b = create("b", false);
  check("A01", "Pass", start(a), a);
  check("A02", "Fail", start(b), b);
  const p = join(a, "app/README.md"),
    bytes = read(p),
    perm = lstatSync(p).mode & 511;
  let go = start(a);
  write(p, "other");
  check("A03", "subject_changed", go, a);
  write(p, bytes);
  chmodSync(p, perm ^ 64);
  check("A04", "subject_changed", go, a);
  chmodSync(p, perm);
  discover(a);
  check("A05", "superseded", go, a);
  const outside = join(a, "outside.txt");
  go = start(a);
  write(outside, "one");
  check("A06", "subject_changed", go, a);
  go = start(a);
  check("A07", "Pass", go, a);
  write(outside, "two");
  check("A06b", "subject_changed", go, a);
  go = start(a);
  rmSync(outside);
  check("A06c", "subject_changed", go, a);
  go = start(a);
  const previous = join(work, "previous");
  renameSync(a, previous);
  cpSync(previous, a, { recursive: true });
  check("A08", "worktree_reauthorization_required", go, a);
  for (const file of [
    "report.json",
    "context.json",
    "report.md",
    "subject.json",
    "complete.json",
  ]) {
    const r = create("bad-" + file, true),
      test = start(r);
    write(join(r, ".sqf/runs", json(latest(r)).runId, file), "{}");
    check("A09 " + file, "archive_corrupted:" + file, test, r);
  }
  const d = create("d", true);
  rmSync(join(d, "app/README.md"));
  check("A10", "Inconclusive", start(d), d);
  go = start(d);
  hosts.get(d).revoked = true;
  check("A11", "mandate_revoked", go, d);
  go = start(b);
  enable(false);
  check("A12", "catalog_changed", go, b);
  enable(true);
  const f = create("f", true);
  write(join(f, "app/extra.txt"), "other");
  check("A13", "Pass", start(f), f);
  go = start(f);
  symlinkSync("app/README.md", join(f, "link.md"));
  check("U01", "unsupported_subject_entry:link.md", go, f);
  rmSync(join(f, "link.md"));
  write(join(f, "staged.txt"), "x");
  git(f, "add", "staged.txt");
  check("U02", "unsupported_subject_state:A:staged.txt", go, f);
  const g = create("g", true);
  go = start(g);
  const old = json(latest(g));
  write(join(g, ".sqf/lock.json"), "{}");
  check("X01 new user lock", "subject_changed", go, g);
  const fresh = discover(g);
  assert.notEqual(fresh.subject.manifestDigest, old.manifestDigest);
  check("X02 fresh with user lock", "Pass", start(g), g);
  const h = create("h", true);
  go = start(h);
  const lp = latest(h),
    ptr = json(lp);
  write(lp, JSON.stringify({ ...ptr, runId: "different-run" }));
  check("X03 inconsistent latest.runId", "superseded", go, h);
  for (const field of ["schema", "subjectDigest", "manifestDigest"]) {
    write(lp, JSON.stringify({ ...ptr, [field]: "changed" }));
    check("pointer " + field, "invalid_latest", go, h);
  }
  const j = create("j", true);
  write(join(j, "app/README.md"), "updated");
  check("X04 fresh unstaged", "Pass", start(j), j);
}
