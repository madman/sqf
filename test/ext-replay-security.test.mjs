import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { captureLocalSubject, publishLocalRun, readAndVerifyLatestRun } from "../dist/local-subject/index.js";
import {
  LockHistoryStore,
  bindWorkToEvent,
  buildReplayExtraFiles,
  canonicalDigest,
  canonicalJsonBytes,
  parseStrictExtJsonBytes,
  readSafeRegularFile,
  replayFromFiles,
  replayFromRunDir,
  replayLocalLock,
  resolveLocalLock,
  sha256Digest,
  verifyAndPrepareBootstrap,
} from "../dist/ext/index.js";

function enc(value) {
  return new TextEncoder().encode(JSON.stringify(value));
}

function initTempGitRepo(prefix = "sqf-ext-git-") {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  const git = (...args) => {
    const res = spawnSync("git", ["-C", dir, ...args], { encoding: "utf8" });
    assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  };
  git("init", "-q", "-b", "main");
  git("config", "user.name", "Fixture");
  git("config", "user.email", "fixture@example.invalid");
  writeFileSync(join(dir, "main.txt"), "hello world\n");
  git("add", ".");
  git("commit", "-qm", "init");
  return dir;
}

function makeIndependentBundle({ domain = "cobalt.internal", authority = "cobalt-ops", scope = "prod-sim", product = "widget-x", rev = "1.0.0" } = {}) {
  const blobs = new Map();
  const entries = [];
  const cap = { id: "inspect", point: "discovery", contract: "1.0.0", method: "scan-file", methodRevision: rev };
  const art = new TextEncoder().encode(`inert cobalt payload ${rev}\n`);
  const ad = sha256Digest(art);
  blobs.set(ad, art);
  const man = enc({
    schema: "manifest/1",
    path: `${domain}/scanner`,
    revision: rev,
    authority,
    variants: [{ platform: "linux", digest: ad }],
    capabilities: [cap],
    dependencies: [],
    requested: [],
  });
  const md = sha256Digest(man);
  blobs.set(md, man);
  entries.push({ path: `${domain}/scanner`, revision: rev, locator: "local:primary", manifestDigest: md });

  const desiredBytes = enc({
    schema: "desired/1",
    scope,
    platform: "linux",
    roots: [{ path: `${domain}/scanner`, revision: rev, capability: cap }],
  });
  const resolutionPolicyBytes = enc({
    schema: "policy/1",
    owners: [{ path: `${domain}/scanner`, authority }],
    sources: ["local:primary"],
    maxNodes: 8,
  });
  const catalogBytes = enc({ schema: "catalog/1", entries });
  const resolved = resolveLocalLock({ desiredBytes, policyBytes: resolutionPolicyBytes, catalogBytes, blobs });
  assert.equal(resolved.ok, true);

  const markers = [{ schema: "marker/1", type: `${domain}/file-marker`, revision: "1.0.0", filename: "main.txt", label: "Text", operator: "regular-file-name" }];
  const policyBundle = {
    schema: "policy-bundle/1",
    path: `${domain}/rules`,
    revision: "1.0.0",
    obligations: [{ id: "r1", target: "svc", rps: "10", limitMs: "500", method: "scan-file", methodRevision: "1.0.0", rule: "demo.p95", ruleRevision: "1" }],
  };
  const pack = {
    schema: "factory-pack/1",
    path: `${domain}/bundle`,
    revision: "1.0.0",
    desired: resolved.desiredDigest,
    lock: resolved.lockDigest,
    markers: markers.map((m) => ({ type: m.type, revision: m.revision, digest: canonicalDigest(m) })),
    policy: canonicalDigest(policyBundle),
  };
  const adoption = {
    schema: "adoption/1",
    id: "ad-cobalt",
    issuer: "cobalt-owner",
    policy: canonicalDigest(policyBundle),
    pack: canonicalDigest(pack),
    scope,
    state: "adopted",
  };
  const bootstrap = {
    schema: "bootstrap/1",
    factory: "cobalt-factory",
    pack: canonicalDigest(pack),
    adoption: canonicalDigest(adoption),
    scope,
    mode: "locked",
    acquisition: "offline",
    execution: "core-only",
    language: "en",
    allowLocal: ["language"],
  };
  const activation = {
    schema: "activation/1",
    id: "act-widget-x",
    adoption: canonicalDigest(adoption),
    product,
    scope,
    state: "active",
  };

  return {
    resolved,
    bootstrap,
    trustedBootstrapDigest: canonicalDigest(bootstrap),
    pack,
    policyBundle,
    markers,
    adoption,
    activation,
    desiredBytes,
    resolutionPolicyBytes,
    catalogBytes,
    blobs,
    product,
    scope,
    adopter: "cobalt-owner",
  };
}

test("R01 & S03: B-EXT-01 integration, unchanged manifestDigest, and autonomous offline replay after chdir", () => {
  const repoDir = initTempGitRepo();
  const otherDir = mkdtempSync(join(tmpdir(), "sqf-ext-empty-cwd-"));
  const origCwd = process.cwd();
  try {
    const snap1 = captureLocalSubject({ startDir: repoDir, productId: "widget-x" });
    assert.equal(snap1.ok, true);

    const b = makeIndependentBundle();
    const boot = verifyAndPrepareBootstrap({
      trust: {
        trustedBootstrapDigest: b.trustedBootstrapDigest,
        authorizedAdopters: [b.adopter],
        expectedProduct: b.product, expectedActivationId: "act-widget-x",
        expectedScope: b.scope,
      },
      bootstrapBytes: enc(b.bootstrap),
      packBytes: enc(b.pack),
      policyBundleBytes: enc(b.policyBundle),
      markersBytes: enc(b.markers),
      adoptionBytes: enc(b.adoption),
      activationBytes: enc(b.activation),
      desiredBytes: b.desiredBytes,
      resolutionPolicyBytes: b.resolutionPolicyBytes,
      catalogBytes: b.catalogBytes,
      blobs: b.blobs,
      worktreeRoot: repoDir,
      contextDigest: snap1.subject.manifestDigest,
    });
    assert.equal(boot.ok, true);

    const store = new LockHistoryStore();
    const ev = store.commit({
      expectedPrevious: null,
      resolved: b.resolved,
      action: "create",
      actor: "operator",
      reason: "initial",
    });
    assert.equal(ev.ok, true);
    boot.objects.set(ev.eventDigest, store.getObject(ev.eventDigest));

    const workRes = bindWorkToEvent({ job: "job-1", eventDigest: ev.eventDigest, lockDigest: boot.lockDigest });
    assert.equal(workRes.ok, true);

    const built = buildReplayExtraFiles({
      subject: snap1.subject,
      bootstrap: boot,
      eventDigest: ev.eventDigest,
      work: workRes.work,
    });
    assert.equal(built.ok, true);

    const pub = publishLocalRun({
      worktreeRoot: repoDir,
      runId: "run-001",
      subject: snap1.subject,
      extraFiles: built.result.extraFiles,
    });
    assert.equal(pub.ok, true);

    // Verify existing B-EXT-01 latest verification.
    const latest = readAndVerifyLatestRun(repoDir);
    assert.equal(latest.ok, true);
    assert.equal(latest.pointer.runId, "run-001");

    // Publishing run MUST NOT alter subsequent Subject manifestDigest.
    const snap2 = captureLocalSubject({ startDir: repoDir, productId: "widget-x" });
    assert.equal(snap2.ok, true);
    assert.equal(snap2.subject.manifestDigest, snap1.subject.manifestDigest);

    // Autonomous offline replay after changing cwd to an unrelated empty directory.
    process.chdir(otherDir);
    const replayed = replayFromRunDir(pub.runDir);
    assert.equal(replayed.ok, true);
    assert.equal(replayed.historicalOnly, true);
    assert.equal(replayed.assessmentStatus, "not-assessed");
    assert.equal(replayed.work.job, "job-1");
    assert.equal(replayed.lock.scope, "prod-sim");
  } finally {
    process.chdir(origCwd);
    rmSync(repoDir, { recursive: true, force: true });
    rmSync(otherDir, { recursive: true, force: true });
  }
});

test("R02: revision change during work preserves old lock, blocks stale updates, revision-reuse, and supports explicit rollback", () => {
  const b1 = makeIndependentBundle({ rev: "1.0.0" });
  const b2 = makeIndependentBundle({ rev: "2.0.0" });
  const store = new LockHistoryStore();

  const ev1 = store.commit({
    expectedPrevious: null,
    resolved: b1.resolved,
    action: "create",
    actor: "op",
    reason: "v1",
  });
  assert.equal(ev1.ok, true);

  const ev2 = store.commit({
    expectedPrevious: ev1.eventDigest,
    resolved: b2.resolved,
    action: "update",
    actor: "op",
    reason: "v2",
  });
  assert.equal(ev2.ok, true);

  // Stale event rejected (expected ev1 instead of ev2).
  const stale = store.commit({
    expectedPrevious: ev1.eventDigest,
    resolved: b1.resolved,
    action: "rollback",
    actor: "op",
    reason: "stale-try",
  });
  assert.equal(stale.ok, false);
  assert.equal(stale.reason, "stale");

  // Revision reuse with different manifest bytes rejected.
  const b1Tampered = makeIndependentBundle({ rev: "1.0.0", authority: "cobalt-ops" });
  const badArt = new TextEncoder().encode("different payload\n");
  const badAd = sha256Digest(badArt);
  const badBlobs = new Map([[badAd, badArt]]);
  const badMan = enc({
    schema: "manifest/1",
    path: "cobalt.internal/scanner",
    revision: "1.0.0",
    authority: "cobalt-ops",
    variants: [{ platform: "linux", digest: badAd }],
    capabilities: [{ id: "inspect", point: "discovery", contract: "1.0.0", method: "scan-file", methodRevision: "1.0.0" }],
    dependencies: [],
    requested: [],
  });
  const badMd = sha256Digest(badMan);
  badBlobs.set(badMd, badMan);
  const rBad = resolveLocalLock({
    desiredBytes: b1Tampered.desiredBytes,
    policyBytes: b1Tampered.resolutionPolicyBytes,
    catalogBytes: enc({ schema: "catalog/1", entries: [{ path: "cobalt.internal/scanner", revision: "1.0.0", locator: "local:primary", manifestDigest: badMd }] }),
    blobs: badBlobs,
  });
  assert.equal(rBad.ok, true);
  const reuse = store.commit({
    expectedPrevious: ev2.eventDigest,
    resolved: rBad,
    action: "update",
    actor: "op",
    reason: "reuse-try",
  });
  assert.equal(reuse.ok, false);
  assert.equal(reuse.reason, "revision-reuse");

  // Old lock from v1 still replays cleanly and independently of current head v2.
  const oldReplay = replayLocalLock(b1.resolved.lockDigest, b1.resolved.objects);
  assert.equal(oldReplay.ok, true);
  assert.equal(oldReplay.lockDigest, b1.resolved.lockDigest);
  assert.equal(store.getHead("prod-sim"), ev2.eventDigest);

  // Explicit rollback creates a new event pointing back to v1 lock.
  const ev3 = store.commit({
    expectedPrevious: ev2.eventDigest,
    resolved: b1.resolved,
    action: "rollback",
    actor: "op",
    reason: "rb-to-v1",
  });
  assert.equal(ev3.ok, true);
  assert.equal(ev3.event.previous, ev2.eventDigest);
  assert.equal(ev3.event.lock, b1.resolved.lockDigest);
});

test("R03: missing or corrupted saved replay materials fail deterministically", () => {
  const repoDir = initTempGitRepo();
  try {
    const snap = captureLocalSubject({ startDir: repoDir, productId: "widget-x" });
    assert.equal(snap.ok, true);
    const b = makeIndependentBundle();
    const boot = verifyAndPrepareBootstrap({
      trust: { trustedBootstrapDigest: b.trustedBootstrapDigest, authorizedAdopters: [b.adopter], expectedProduct: b.product, expectedActivationId: "act-widget-x", expectedScope: b.scope },
      bootstrapBytes: enc(b.bootstrap),
      packBytes: enc(b.pack),
      policyBundleBytes: enc(b.policyBundle),
      markersBytes: enc(b.markers),
      adoptionBytes: enc(b.adoption),
      activationBytes: enc(b.activation),
      desiredBytes: b.desiredBytes,
      resolutionPolicyBytes: b.resolutionPolicyBytes,
      catalogBytes: b.catalogBytes,
      blobs: b.blobs,
      contextDigest: snap.subject.manifestDigest,
    });
    assert.equal(boot.ok, true);
    const store = new LockHistoryStore();
    const ev = store.commit({ expectedPrevious: null, resolved: b.resolved, action: "create", actor: "op", reason: "init" });
    assert.equal(ev.ok, true);
    boot.objects.set(ev.eventDigest, store.getObject(ev.eventDigest));
    const work = bindWorkToEvent({ job: "j1", eventDigest: ev.eventDigest, lockDigest: boot.lockDigest });
    assert.equal(work.ok, true);
    const built = buildReplayExtraFiles({ subject: snap.subject, bootstrap: boot, eventDigest: ev.eventDigest, work: work.work });
    assert.equal(built.ok, true);
    const pub = publishLocalRun({ worktreeRoot: repoDir, runId: "r-001", subject: snap.subject, extraFiles: built.result.extraFiles });
    assert.equal(pub.ok, true);

    // Corrupt ext-lock.json
    const lockPath = join(pub.runDir, "ext-lock.json");
    const origLock = readFileSync(lockPath);
    writeFileSync(lockPath, new TextEncoder().encode("{\"corrupted\":true}"));
    const rCorrupt = replayFromRunDir(pub.runDir);
    assert.equal(rCorrupt.ok, false);

    // Restore and remove an object blob
    writeFileSync(lockPath, origLock);
    const firstObj = `obj-${built.result.manifest.objectDigests[0].slice(7)}`;
    unlinkSync(join(pub.runDir, firstObj));
    const rMiss = replayFromRunDir(pub.runDir);
    assert.equal(rMiss.ok, false);
    assert.equal(rMiss.reason, "missing-bytes");
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
});

test("S01: strict JSON rejects duplicate keys, BOM, invalid UTF-8, trailing garbage, bad numbers, depth, and size", () => {
  const encUtf8 = (s) => new TextEncoder().encode(s);
  assert.equal(parseStrictExtJsonBytes(encUtf8('{"a":1,"a":2}')).reason, "duplicate-key");
  assert.equal(parseStrictExtJsonBytes(new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d])).ok, false);
  assert.equal(parseStrictExtJsonBytes(new Uint8Array([0xff, 0xfe])).reason, "invalid-utf8");
  assert.equal(parseStrictExtJsonBytes(encUtf8("{} trailing")).ok, false);
  assert.equal(parseStrictExtJsonBytes(encUtf8('{"n":-1}')).ok, false);
  assert.equal(parseStrictExtJsonBytes(encUtf8('{"n":1.5}')).ok, false);
  assert.equal(parseStrictExtJsonBytes(encUtf8('{"n":01}')).ok, false);
  assert.equal(parseStrictExtJsonBytes(encUtf8("[".repeat(40) + "]".repeat(40)), { maxDepth: 10 }).reason, "depth-or-encoding-exceeded");
  assert.equal(parseStrictExtJsonBytes(encUtf8("{}"), { maxBytes: 1 }).reason, "size");
});

test("S02: symlink substitution rejected and failed publish preserves previous latest pointer", () => {
  const root = mkdtempSync(join(tmpdir(), "sqf-ext-sym-"));
  const outside = mkdtempSync(join(tmpdir(), "sqf-ext-out-"));
  try {
    writeFileSync(join(outside, "secret.json"), "{}");
    symlinkSync(join(outside, "secret.json"), join(root, "link.json"));
    const readRes = readSafeRegularFile(root, "link.json");
    assert.equal(readRes.ok, false);
    assert.equal(readRes.reason, "symlink-forbidden");
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(outside, { recursive: true, force: true });
  }

  const repoDir = initTempGitRepo();
  try {
    const snap = captureLocalSubject({ startDir: repoDir, productId: "widget-x" });
    assert.equal(snap.ok, true);
    const p1 = publishLocalRun({ worktreeRoot: repoDir, runId: "good-1", subject: snap.subject });
    assert.equal(p1.ok, true);

    const p2 = publishLocalRun({
      worktreeRoot: repoDir,
      runId: "bad-2",
      subject: snap.subject,
      beforeLatestUpdateHook: () => {
        throw new Error("simulated crash before latest update");
      },
    });
    assert.equal(p2.ok, false);

    const latest = readAndVerifyLatestRun(repoDir);
    assert.equal(latest.ok, true);
    assert.equal(latest.pointer.runId, "good-1");
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
});

test("R04: enforces Subject/product/manifestDigest/event-work bindings and rejects invalid Subject", () => {
  const repoA = initTempGitRepo("sqf-ext-r04-a-");
  const repoB = initTempGitRepo("sqf-ext-r04-b-");
  try {
    writeFileSync(join(repoB, "extra.txt"), "different content\n");
    const snapA = captureLocalSubject({ startDir: repoA, productId: "widget-x" });
    const snapB = captureLocalSubject({ startDir: repoB, productId: "other-y" });
    assert.equal(snapA.ok, true);
    assert.equal(snapB.ok, true);

    const b = makeIndependentBundle();
    const boot = verifyAndPrepareBootstrap({
      trust: {
        trustedBootstrapDigest: b.trustedBootstrapDigest,
        authorizedAdopters: [b.adopter],
        expectedProduct: b.product,
        expectedActivationId: "act-widget-x",
        expectedScope: b.scope,
      },
      bootstrapBytes: enc(b.bootstrap),
      packBytes: enc(b.pack),
      policyBundleBytes: enc(b.policyBundle),
      markersBytes: enc(b.markers),
      adoptionBytes: enc(b.adoption),
      activationBytes: enc(b.activation),
      desiredBytes: b.desiredBytes,
      resolutionPolicyBytes: b.resolutionPolicyBytes,
      catalogBytes: b.catalogBytes,
      blobs: b.blobs,
      contextDigest: snapA.subject.manifestDigest,
    });
    assert.equal(boot.ok, true);

    const store = new LockHistoryStore();
    const ev = store.commit({ expectedPrevious: null, resolved: b.resolved, action: "create", actor: "op", reason: "init" });
    assert.equal(ev.ok, true);
    boot.objects.set(ev.eventDigest, store.getObject(ev.eventDigest));
    const workRes = bindWorkToEvent({ job: "j-bind", eventDigest: ev.eventDigest, lockDigest: boot.lockDigest });
    assert.equal(workRes.ok, true);

    // Valid bundle baseline
    const validBuilt = buildReplayExtraFiles({ subject: snapA.subject, bootstrap: boot, eventDigest: ev.eventDigest, work: workRes.work });
    assert.equal(validBuilt.ok, true);
    const baseFiles = () => new Map([...Object.entries(validBuilt.result.extraFiles), ["subject.json", enc(snapA.subject)]]);
    const validReplay = replayFromFiles(baseFiles());
    assert.equal(validReplay.ok, true);
    assert.equal(validReplay.historicalOnly, true);
    assert.equal(validReplay.assessmentStatus, "not-assessed");

    // 1. Foreign Subject paired with widget-x bootstrap
    const foreignBuild = buildReplayExtraFiles({ subject: snapB.subject, bootstrap: boot, eventDigest: ev.eventDigest, work: workRes.work });
    assert.equal(foreignBuild.ok, false);
    assert.equal(foreignBuild.reason, "subject-binding-mismatch");

    // 2. Same product, different manifest cannot reuse old context
    const diffManifest = buildReplayExtraFiles({ subject: { ...snapB.subject, product: snapA.subject.product }, bootstrap: boot, eventDigest: ev.eventDigest, work: workRes.work });
    assert.equal(diffManifest.ok, false);
    assert.equal(diffManifest.reason, "subject-binding-mismatch");

    // 3. Mismatched eventDigest vs work.event
    const badEvent = buildReplayExtraFiles({ subject: snapA.subject, bootstrap: boot, eventDigest: `sha256:${"f".repeat(64)}`, work: workRes.work });
    assert.equal(badEvent.ok, false);
    assert.equal(badEvent.reason, "work-binding-mismatch");

    // 4. Invalid Subject schema / non-array entries
    const badSubject = buildReplayExtraFiles({ subject: { ...snapA.subject, entries: null }, bootstrap: boot, eventDigest: ev.eventDigest, work: workRes.work });
    assert.equal(badSubject.ok, false);
    assert.equal(badSubject.reason, "subject-binding-mismatch");

    // 5. Tampered manifestDigest inside ext-replay.json
    const fTamperedManifest = baseFiles();
    const m1 = JSON.parse(Buffer.from(fTamperedManifest.get("ext-replay.json")));
    m1.manifestDigest = snapB.subject.manifestDigest;
    fTamperedManifest.set("ext-replay.json", canonicalJsonBytes(m1));
    const rTamperedManifest = replayFromFiles(fTamperedManifest);
    assert.equal(rTamperedManifest.ok, false);
    assert.equal(rTamperedManifest.reason, "subject-binding-mismatch");

    // 6. Foreign product inside subject.json even after subjectDigest is refreshed
    const fRefreshed = baseFiles();
    const otherSubjectBytes = enc({ ...snapA.subject, product: snapB.subject.product });
    const m2 = JSON.parse(Buffer.from(fRefreshed.get("ext-replay.json")));
    m2.subjectDigest = sha256Digest(otherSubjectBytes);
    fRefreshed.set("subject.json", otherSubjectBytes);
    fRefreshed.set("ext-replay.json", canonicalJsonBytes(m2));
    const rRefreshed = replayFromFiles(fRefreshed);
    assert.equal(rRefreshed.ok, false);
    assert.equal(rRefreshed.reason, "subject-binding-mismatch");
  } finally {
    rmSync(repoA, { recursive: true, force: true });
    rmSync(repoB, { recursive: true, force: true });
  }
});

test("R05: LockHistoryStore isolates internal buffers from external mutations", () => {
  const b = makeIndependentBundle();
  const store = new LockHistoryStore();
  const ev = store.commit({ expectedPrevious: null, resolved: b.resolved, action: "create", actor: "op", reason: "iso" });
  assert.equal(ev.ok, true);

  const lockId = b.resolved.lockDigest;

  // Mutate original resolved object buffer
  b.resolved.objects.get(lockId)[0] ^= 0xff;
  assert.equal(replayLocalLock(lockId, store.snapshotObjects()).ok, true);

  // Mutate buffer returned by getObject
  store.getObject(lockId)[0] ^= 0xff;
  assert.equal(replayLocalLock(lockId, store.snapshotObjects()).ok, true);

  // Mutate buffer inside snapshotObjects
  store.snapshotObjects().get(lockId)[0] ^= 0xff;
  assert.equal(replayLocalLock(lockId, store.snapshotObjects()).ok, true);
});

test("S04: supports Unicode paths in Subject and enforces large Subject size bound in replayFromRunDir", () => {
  const repoDir = initTempGitRepo("sqf-ext-s04-");
  try {
    writeFileSync(join(repoDir, "документ.txt"), "привіт\n");
    const snap = captureLocalSubject({ startDir: repoDir, productId: "widget-x" });
    assert.equal(snap.ok, true);
    assert.ok(snap.subject.entries.some((e) => e.path === "документ.txt"));

    const b = makeIndependentBundle();
    const boot = verifyAndPrepareBootstrap({
      trust: {
        trustedBootstrapDigest: b.trustedBootstrapDigest,
        authorizedAdopters: [b.adopter],
        expectedProduct: b.product,
        expectedActivationId: "act-widget-x",
        expectedScope: b.scope,
      },
      bootstrapBytes: enc(b.bootstrap),
      packBytes: enc(b.pack),
      policyBundleBytes: enc(b.policyBundle),
      markersBytes: enc(b.markers),
      adoptionBytes: enc(b.adoption),
      activationBytes: enc(b.activation),
      desiredBytes: b.desiredBytes,
      resolutionPolicyBytes: b.resolutionPolicyBytes,
      catalogBytes: b.catalogBytes,
      blobs: b.blobs,
      contextDigest: snap.subject.manifestDigest,
    });
    assert.equal(boot.ok, true);

    const store = new LockHistoryStore();
    const ev = store.commit({ expectedPrevious: null, resolved: b.resolved, action: "create", actor: "op", reason: "unicode" });
    assert.equal(ev.ok, true);
    boot.objects.set(ev.eventDigest, store.getObject(ev.eventDigest));
    const workRes = bindWorkToEvent({ job: "j-unicode", eventDigest: ev.eventDigest, lockDigest: boot.lockDigest });
    assert.equal(workRes.ok, true);

    const built = buildReplayExtraFiles({ subject: snap.subject, bootstrap: boot, eventDigest: ev.eventDigest, work: workRes.work });
    assert.equal(built.ok, true);

    const pub = publishLocalRun({ worktreeRoot: repoDir, runId: "unicode-run", subject: snap.subject, extraFiles: built.result.extraFiles });
    assert.equal(pub.ok, true);

    const replayed = replayFromRunDir(pub.runDir);
    assert.equal(replayed.ok, true);
    assert.equal(replayed.historicalOnly, true);

    // Oversized subject.json (> 16 MiB) is rejected by replayFromRunDir.
    const hugeDir = mkdtempSync(join(tmpdir(), "sqf-ext-huge-"));
    try {
      for (const [k, v] of Object.entries(built.result.extraFiles)) {
        writeFileSync(join(hugeDir, k), v);
      }
      writeFileSync(join(hugeDir, "subject.json"), Buffer.alloc(16 * 1024 * 1024 + 1, 0x20));
      const hugeRes = replayFromRunDir(hugeDir);
      assert.equal(hugeRes.ok, false);
      assert.equal(hugeRes.reason, "subject.json_size_exceeded");
    } finally {
      rmSync(hugeDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(repoDir, { recursive: true, force: true });
  }
});
