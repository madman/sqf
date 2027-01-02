import assert from "node:assert/strict";
import {
  readFileSync as read,
  writeFileSync as write,
  mkdtempSync,
  mkdirSync,
  readdirSync,
  lstatSync,
  realpathSync,
  rmSync,
  chmodSync,
} from "node:fs";
import { execFileSync as exec } from "node:child_process";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { canonicalDigest as digest } from "sqf/factory-host";
import { prepare, execute, sha } from "./factory.mjs";

import { platformPair } from "./platform.mjs";
const platform = platformPair();
const base = fileURLToPath(new URL(".", import.meta.url));
const work = mkdtempSync(join(tmpdir(), "sqf lab "));
const output = resolve(process.argv[2]);
mkdirSync(output, { recursive: true });
const mkdir = (p) => mkdirSync(p, { recursive: true });
const save = (path, x) =>
  write(path, JSON.stringify(x, null, 2) + "\n", { flag: "wx" });
const json = (p) => JSON.parse(read(p));
const env = {
  PATH: process.env.PATH,
  HOME: work,
  GIT_OPTIONAL_LOCKS: "0",
  XDG_CONFIG_HOME: join(work, "cfg"),
  GIT_CONFIG_NOSYSTEM: "1",
  GIT_CONFIG_GLOBAL: "/dev/null",
};
function run(cwd, cmd, ...args) {
  return exec(cmd, args, { cwd, env, encoding: "utf8" }).trim();
}
function runRaw(cwd, cmd, ...args) {
  return exec(cmd, args, { cwd, env, encoding: "utf8" });
}
function git(root, ...args) {
  return run(root, "git", ...args);
}
const cmpAscii = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const treeHash = (dir) =>
  digest(
    readdirSync(dir, { recursive: true })
      .sort()
      .map((p) => {
        const path = join(dir, p),
          s = lstatSync(path);
        return [p, s.mode, s.isFile() ? sha(read(path)) : null];
      }),
  );
const installed = join(base, "node_modules/sqf");
const initial = treeHash(installed);
const rust = join(work, "rust");
const config = join(env.XDG_CONFIG_HOME, "sqf/sources.json");
function enable(enabled) {
  write(
    config,
    JSON.stringify({
      schema: "ext-sources/1",
      sources: [
        {
          sourceId: "ext-rust",
          indexPath: join(rust, "index.canonical.json"),
          enabled,
        },
      ],
    }),
  );
}

const SUPPORTED_SUBJECT_STATES = new Set([
  "tracked",
  "unstaged",
  "untracked",
  "deleted",
]);
const SUPPORTED_SUBJECT_KINDS = new Set(["file", "missing"]);
const ARCHIVE_FILES = [
  "context.json",
  "report.json",
  "report.md",
  "subject.json",
];

const hosts = new Map();
const bindings = new Map();
const log = [];
function record(test, value) {
  log.push({ test, value });
  console.log("PASS", test, JSON.stringify(value));
}

function instanceBinding(root) {
  const st = lstatSync(root);
  assert.ok(st.isDirectory(), "invalid_worktree");
  const gitDir = join(root, ".git");
  const gst = lstatSync(gitDir);
  assert.ok(gst.isDirectory(), "invalid_worktree");
  return {
    rootPath: realpathSync(root),
    dev: String(st.dev),
    ino: String(st.ino),
    gitDev: String(gst.dev),
    gitIno: String(gst.ino),
  };
}

function assertInstanceBinding(root) {
  const expected = bindings.get(root);
  assert.ok(expected, "worktree_reauthorization_required");
  const actual = instanceBinding(root);
  assert.deepEqual(actual, expected, "worktree_reauthorization_required");
}

function create(id, withReadme) {
  const root = join(work, id);
  mkdir(join(root, "app"));
  write(
    join(root, "app/Cargo.toml"),
    '[package]\nname="demo"\nversion="0.1.0"\n',
  );
  if (withReadme) write(join(root, "app/README.md"), "# Example\n");
  git(root, "init", "-q");
  git(root, "add", ".");
  git(
    root,
    "-c",
    "user.name=Audit",
    "-c",
    "user.email=audit@example.invalid",
    "commit",
    "-qm",
    "initial",
  );
  hosts.set(root, {
    platform,
    productId: id,
    enabled: true,
    revoked: false,
    component: "app",
    targets: ["app/Cargo.toml", "app/README.md"],
    providerDigest:
      "sha256:4fa9f01075a2a8a7aba9331f9edeaf7f7e3a52e1b9fba965bee1b26441d34a0c",
    profileDigest:
      "sha256:83042980008c19e15693744ace73246e9c521c5a6a410548575b186e6fbc5ab4",
    indexDigest:
      "sha256:4b5094c64198f349529624bd7416d64471b5563ce08c05b1dca0c22e4106a0e8",
  });
  bindings.set(root, instanceBinding(root));
  return root;
}

const latest = (root) => join(root, ".sqf/runs/latest");

function verifyRunArchive(
  root,
  runId,
  expectedCompleteDigest,
  expectedSubjectDigest,
) {
  const dir = join(root, ".sqf/runs", runId);
  let completeBytes;
  try {
    completeBytes = read(join(dir, "complete.json"));
  } catch {
    assert.fail("archive_corrupted:complete.json");
  }
  assert.equal(
    sha(completeBytes),
    expectedCompleteDigest,
    "archive_corrupted:complete.json",
  );
  let c;
  try {
    c = JSON.parse(completeBytes);
  } catch {
    assert.fail("archive_corrupted:complete.json");
  }
  assert.equal(c.runId, runId, "archive_corrupted:complete.json");
  assert.equal(
    c.subjectDigest,
    expectedSubjectDigest,
    "archive_corrupted:complete.json",
  );
  assert.deepEqual(
    c.files.map((f) => f.path).sort(),
    ARCHIVE_FILES,
    "archive_corrupted:complete.json",
  );
  const files = {};
  for (const f of c.files) {
    let b;
    try {
      b = read(join(dir, f.path));
    } catch {
      assert.fail("archive_corrupted:" + f.path);
    }
    assert.equal(b.length, f.size, "archive_corrupted:" + f.path);
    assert.equal(sha(b), f.sha256, "archive_corrupted:" + f.path);
    if (f.path.endsWith(".json")) {
      try {
        files[f.path] = JSON.parse(b);
      } catch {
        assert.fail("archive_corrupted:" + f.path);
      }
    }
  }
  return { complete: c, files };
}

// Keep aligned with the pinned SQF local-subject inventory.
const volatilePaths = [
  "runs",
  "context",
  "work",
  "cache",
  "logs",
  "reports",
  "evidence",
];
function servicePath(p) {
  return (
    p === ".sqf/.gitignore" ||
    volatilePaths.some(
      (name) => p === ".sqf/" + name || p.startsWith(".sqf/" + name + "/"),
    )
  );
}

function walkSubjectFiles(root, rel = "") {
  const out = [];
  const dir = rel ? join(root, rel) : root;
  for (const name of readdirSync(dir)) {
    if (!rel && name === ".git") continue;
    const path = rel ? rel + "/" + name : name;
    if (servicePath(path)) continue;
    const st = lstatSync(join(root, path));
    if (st.isDirectory()) {
      out.push(...walkSubjectFiles(root, path));
    } else if (st.isFile()) {
      out.push(path);
    } else {
      assert.fail("unsupported_subject_entry:" + path);
    }
  }
  return out;
}

// Explicitly bounded full-Subject freshness verifier (read-only; never writes .sqf/runs/latest).
function verifySubjectFreshness(root, c) {
  assert.equal(git(root, "rev-parse", "HEAD"), c.head, "subject_changed");
  for (const e of c.entries) {
    assert.ok(
      SUPPORTED_SUBJECT_KINDS.has(e.kind),
      "unsupported_subject_entry:" + e.path,
    );
    assert.ok(
      SUPPORTED_SUBJECT_STATES.has(e.state),
      "unsupported_subject_state:" + e.state,
    );
  }
  const statusOut = runRaw(
    root,
    "git",
    "status",
    "--porcelain=v1",
    "-z",
    "-uall",
    "--ignored=matching",
  );
  const statusByPath = new Map();
  if (statusOut.length > 0) {
    const tokens = statusOut.split("\0").filter((t) => t.length > 0);
    for (const tok of tokens) {
      const xy = tok.slice(0, 2);
      const p = tok.slice(3);
      if (servicePath(p)) continue;
      if (xy === "??") {
        statusByPath.set(p, "untracked");
      } else if (xy === " M") {
        statusByPath.set(p, "unstaged");
      } else if (xy === " D") {
        statusByPath.set(p, "deleted");
      } else if (xy === "!!") {
        assert.fail("unsupported_subject_state:ignored:" + p);
      } else {
        assert.fail("unsupported_subject_state:" + xy.trim() + ":" + p);
      }
    }
  }
  const livePaths = walkSubjectFiles(root);
  const liveSet = new Set(livePaths);
  const liveEntries = [];
  for (const path of livePaths) {
    const st = lstatSync(join(root, path));
    assert.ok(st.isFile(), "unsupported_subject_entry:" + path);
    const b = read(join(root, path));
    const mode = (st.mode & 0o7777).toString(8).padStart(4, "0");
    const state = statusByPath.get(path) ?? "tracked";
    liveEntries.push({
      path,
      state,
      kind: "file",
      mode,
      size: b.length,
      sha256: sha(b),
    });
  }
  for (const [path, state] of statusByPath) {
    if (state === "deleted" && !liveSet.has(path)) {
      liveEntries.push({
        path,
        state: "deleted",
        kind: "missing",
        mode: null,
        size: null,
        sha256: null,
      });
    }
  }
  liveEntries.sort((a, b) => cmpAscii(a.path, b.path));
  assert.deepEqual(liveEntries, c.entries, "subject_changed");
}

function discover(root) {
  const policy = hosts.get(root);
  if (policy && policy.enabled && !policy.revoked) {
    assertInstanceBinding(root);
  }
  const out = run(root, join(base, "node_modules/.bin/sqf"), "suggest");
  const l = json(latest(root));
  assert.match(l.runId, /^suggest-[A-Za-z0-9-]+$/);
  assert.ok(out.includes(l.runId));
  const { complete: c, files } = verifyRunArchive(
    root,
    l.runId,
    l.completeDigest,
    l.subjectDigest,
  );
  const s = files["subject.json"],
    r = files["report.json"],
    ctx = files["context.json"];
  assert.equal(r.runId, l.runId);
  assert.equal(c.subjectDigest, l.subjectDigest);
  assert.equal(
    c.files.find((f) => f.path === "subject.json").sha256,
    l.subjectDigest,
  );
  for (const d of [
    l.manifestDigest,
    c.manifestDigest,
    ctx.subject,
    r.subject.manifestDigest,
  ])
    assert.equal(d, s.manifestDigest);
  assert.equal(ctx.catalog, r.catalog.digest);
  assert.equal(ctx.head, s.headOid);
  assert.ok(s.stable && s.complete && !s.omissions.length);
  assert.equal(r.decision, null);
  assert.equal(r.productCodeExecuted, false);
  assert.equal(r.networkUsed, false);
  const hint = r.suggestions.find((x) => x.type === "org.example/cargo-toml");
  if (!policy || !policy.enabled || policy.revoked)
    return { hintOnly: true, hint: !!hint };
  const src = r.selection.checkedSources.find((x) => x.sourceId === "ext-rust");
  assert.ok(
    src?.enabled && src.indexDigest === policy.indexDigest,
    "catalog_changed",
  );
  if (hint) {
    assert.equal(hint.component, policy.component);
    assert.equal(hint.locator, policy.component + "/Cargo.toml");
    assert.equal(hint.externalPackage.sourceId, src.sourceId);
    assert.equal(
      hint.source,
      s.entries.find((e) => e.path === hint.locator).sha256,
    );
    assert.equal(hint.externalPackage.trusted, false);
  }
  return {
    runId: l.runId,
    productId: policy.productId,
    head: s.headOid,
    completeDigest: l.completeDigest,
    subject: {
      productId: policy.productId,
      subjectDigest: l.subjectDigest,
      manifestDigest: s.manifestDigest,
      stable: s.stable,
      omissionsCount: s.omissions.length,
    },
    entries: s.entries,
    discovery: {
      component: hint?.component ?? policy.component,
      locator: hint?.locator ?? null,
      source: hint?.externalPackage ?? null,
      catalog: ctx.catalog,
      index: src.indexDigest,
      inputs: r.inputsDigest,
    },
  };
}

// Component-only completeness survey (compares app/ strictly against the app/ projection of Subject).
function inspect(root, c, policy) {
  const prefix = policy.component + "/";
  const app = join(root, policy.component);
  assert.ok(lstatSync(app).isDirectory(), "invalid_component_dir");
  const files = readdirSync(app)
    .sort()
    .map((name) => {
      const p = join(app, name);
      assert.ok(
        lstatSync(p).isFile(),
        "unsupported_component_entry:" + prefix + name,
      );
      const b = read(p);
      return { path: prefix + name, sha256: sha(b), size: b.length };
    });
  const appInventory = c.entries
    .filter(
      (e) =>
        e.kind === "file" && e.sha256 !== null && e.path.startsWith(prefix),
    )
    .map(({ path, sha256, size }) => ({ path, sha256, size }));
  assert.deepEqual(files, appInventory, "subject_changed");
  const rawNames = git(
    root,
    "ls-tree",
    "-r",
    "--name-only",
    "HEAD",
    "--",
    policy.component,
  );
  const names = rawNames ? rawNames.split("\n") : [];
  if (JSON.stringify(names) !== JSON.stringify(files.map((f) => f.path)))
    return null;
  for (const f of files)
    if (
      sha(exec("git", ["show", "HEAD:" + f.path], { cwd: root, env })) !==
      f.sha256
    )
      return null;
  return {
    at: new Date().toISOString(),
    names,
    files,
    head: c.head,
    subjectDigest: c.subject.subjectDigest,
    absent: policy.targets.filter((t) => !names.includes(t)),
  };
}

function perform(root, c, fx, opts = {}) {
  const policy = hosts.get(root);
  assert.ok(policy?.enabled && !policy.revoked, "mandate_revoked");
  assertInstanceBinding(root);
  assert.equal(fx.plan.policyDigest, digest(policy), "mandate_revoked");
  assert.equal(
    fx.plan.subject.subjectDigest,
    c.subject.subjectDigest,
    "capture_changed",
  );
  assert.equal(fx.assignment.runId, c.runId, "capture_changed");
  assert.equal(
    sha(read(join(rust, "index.canonical.json"))),
    policy.indexDigest,
    "catalog_changed",
  );
  assert.equal(
    digest(json(config)),
    digest({
      schema: "ext-sources/1",
      sources: [
        {
          sourceId: "ext-rust",
          indexPath: join(rust, "index.canonical.json"),
          enabled: true,
        },
      ],
    }),
    "catalog_changed",
  );
  assert.equal(digest(c), fx.capturePin, "capture_changed");
  const ptr = json(latest(root));
  assert.equal(ptr.completeDigest, c.completeDigest, "superseded");
  assert.equal(ptr.runId, c.runId, "superseded");
  assert.equal(ptr.schema, "sqf-local-latest/1", "invalid_latest");
  assert.equal(ptr.subjectDigest, c.subject.subjectDigest, "invalid_latest");
  assert.equal(ptr.manifestDigest, c.subject.manifestDigest, "invalid_latest");
  verifyRunArchive(root, c.runId, c.completeDigest, c.subject.subjectDigest);
  verifySubjectFreshness(root, c);
  const survey = inspect(root, c, policy);
  return execute(fx, c, opts.noProof ? null : survey, opts);
}

function trial(root, name, expected, opts = {}) {
  const c = discover(root);
  const fx = prepare(c, hosts.get(root));
  fx.capturePin = digest(c);
  const { bundle, anchor } = perform(root, c, fx, opts);
  assert.equal(
    bundle.report.outcome,
    expected,
    JSON.stringify(bundle.report.reasons),
  );
  record(name, {
    outcome: expected,
    proofs: bundle.input.completenessAttestations.length,
    marker: c.discovery.locator,
  });
  mkdir(join(output, "runs"));
  save(
    join(
      output,
      "runs",
      name.replaceAll(",", "").replaceAll(" ", "-") + ".json",
    ),
    { policy: hosts.get(root), ...bundle },
  );
  return { bundle, anchor, c, fx };
}

function replay(name, { bundle, anchor }) {
  const file = join(output, name + ".json"),
    pin = join(output, "anchors", name + ".json");
  mkdir(join(output, "anchors"));
  save(file, bundle);
  save(pin, anchor);
  const call = (mode, path = file, pinPath = pin) =>
    JSON.parse(
      run(
        base,
        process.execPath,
        join(base, "worker.mjs"),
        path,
        pinPath,
        mode,
      ),
    );
  const ok = call("authorized");
  assert.equal(ok.ok, true, ok.reason);
  assert.equal(ok.digest, bundle.report.reportDigest);
  assert.equal(ok.outcome, bundle.report.outcome);
  record(name + " replay", ok);
  for (const mode of ["omit", "deny", "historical-revoked"]) {
    const res = call(mode);
    assert.ok(!res.ok && res.calls === 0);
    record(name + " " + mode, res.reason);
  }
  // Stored fields cannot supply the current replay permission.
  const extra = structuredClone(bundle);
  extra.input.replayAuthorized = true;
  const extraPath = join(output, name + "-extra.json");
  const extraPin = join(output, "anchors", name + "-extra.json");
  save(extraPath, extra);
  save(extraPin, {
    ...anchor,
    bundleDigest: digest(extra),
    replayAuthorized: true,
  });
  for (const mode of ["omit", "deny", "invalid"]) {
    const result = call(mode, extraPath, extraPin);
    assert.equal(result.ok, false);
    assert.equal(result.calls, 0);
    assert.equal(
      result.reason,
      mode === "invalid" ? "invalid_replay_mode" : "replay_not_authorized",
    );
  }
  record(name + " stored permission ignored", true);
  const bad = structuredClone(bundle);
  bad.input.responses[0].targets[0].target = "foreign";
  const path = join(output, name + "-tampered.json");
  save(path, bad);
  const refused = call("authorized", path);
  assert.equal(refused.reason, "bundle_changed");
  record(name + " altered", refused.reason);
}

try {
  run(base, process.execPath, "create-rust-pack.mjs", rust);
  mkdir(join(env.XDG_CONFIG_HOME, "sqf"));
  enable(true);
  record("environment", { platform, node: process.version });
  const a = create("alpha", true),
    b = create("beta", false);
  const policy = hosts.get(a);
  hosts.delete(a);
  assert.deepEqual(discover(a), { hintOnly: true, hint: true });
  record("no binding", "hint only");
  hosts.set(a, policy);
  const pass = trial(a, "complete", "Pass");
  const fail = trial(b, "absent", "Fail");
  if (process.argv[3] === "--regression") {
    const { regression } = await import("./regression.mjs");
    regression({
      create,
      discover,
      perform,
      hosts,
      work,
      git,
      enable,
      latest,
      record,
    });
  }
  const fresh = discover(a);
  const pending = prepare(fresh, policy);
  pending.capturePin = digest(fresh);
  const previous = sha(read(latest(a)));
  const readme = join(a, "app/README.md"),
    original = read(readme);
  write(readme, "changed");
  assert.throws(() => perform(a, fresh, pending), /subject_changed/);
  write(readme, original);
  const origMode = lstatSync(readme).mode & 511;
  chmodSync(readme, origMode ^ 64);
  assert.throws(() => perform(a, fresh, pending), /subject_changed/);
  chmodSync(readme, origMode);
  enable(false);
  assert.throws(() => perform(a, fresh, pending), /catalog_changed/);
  enable(true);
  const index = join(rust, "index.canonical.json"),
    originalIndex = read(index);
  write(index, Buffer.concat([originalIndex, Buffer.from(" ")]));
  assert.throws(() => perform(a, fresh, pending), /catalog_changed/);
  write(index, originalIndex);
  const altered = structuredClone(fresh);
  altered.entries.pop();
  assert.throws(() => perform(a, altered, pending), /capture_changed/);
  policy.revoked = true;
  assert.throws(() => perform(a, fresh, pending), /mandate_revoked/);
  policy.revoked = false;
  const outside = join(a, "outside.txt");
  write(outside, "new");
  assert.throws(() => perform(a, fresh, pending), /subject_changed/);
  assert.equal(sha(read(latest(a))), previous);
  record(
    "stale bytes, mode change, outside file, disabled source, altered index, altered capture, revoked mandate",
    "refused, latest unchanged",
  );
  // A07: new discovery with outside.txt -> Pass
  trial(a, "outside file after new discovery", "Pass");
  // Modify existing outside.txt -> old assignment refused, latest unchanged
  const freshOut = discover(a),
    pendingOut = prepare(freshOut, policy);
  pendingOut.capturePin = digest(freshOut);
  const prevOut = sha(read(latest(a)));
  write(outside, "modified");
  assert.throws(() => perform(a, freshOut, pendingOut), /subject_changed/);
  assert.equal(sha(read(latest(a))), prevOut);
  // Delete existing outside.txt -> old assignment refused, latest unchanged
  rmSync(outside);
  assert.throws(() => perform(a, freshOut, pendingOut), /subject_changed/);
  assert.equal(sha(read(latest(a))), prevOut);
  record("outside file modified and deleted", "refused, latest unchanged");
  trial(b, "without proof", "Inconclusive", { noProof: true });
  trial(a, "partial", "Inconclusive", { partial: true });
  trial(a, "conflicting responses", "Inconclusive", { conflict: true });
  rmSync(join(a, "app/Cargo.toml"));
  const missing = trial(a, "removed marker, changed worktree", "Inconclusive");
  assert.equal(missing.c.discovery.locator, null);
  assert.deepEqual(missing.fx.plan.expectedTargets, policy.targets);
  git(a, "add", "-u");
  git(
    a,
    "-c",
    "user.name=Audit",
    "-c",
    "user.email=audit@example.invalid",
    "commit",
    "-qm",
    "remove marker",
  );
  trial(a, "removed marker, confirmed", "Fail");
  rmSync(work, { recursive: true, force: true });
  replay("pass", pass);
  replay("fail", fail);
  assert.equal(initial, treeHash(installed));
  record("installation unchanged", initial);
  save(join(output, "results.json"), log);
} finally {
  rmSync(work, { recursive: true, force: true });
}
