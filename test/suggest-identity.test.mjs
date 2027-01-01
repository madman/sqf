import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import test from "node:test";
import {
  bindWorkToEvent,
  buildReplayExtraFiles,
  canonicalDigest,
  LockHistoryStore,
  replayFromFiles,
  resolveLocalLock,
  sha256Digest,
  verifyAndPrepareBootstrap,
} from "../dist/ext/index.js";
import { publishLocalRun, readAndVerifyLatestRun } from "../dist/local-subject/publish.js";
import { captureLocalSubject } from "../dist/local-subject/snapshot.js";
import { formatSuggestMarkdown, formatSuggestTerminal } from "../dist/suggest/format.js";
import { classifySubjectIdentity, verifyIdentityAgainstBootstrap } from "../dist/suggest/identity.js";
import { runSuggest } from "../dist/suggest/index.js";

const enc = (obj) => new TextEncoder().encode(JSON.stringify(obj));

function git(cwd, ...args) {
  const res = spawnSync(
    "git",
    ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args],
    { encoding: "utf8" },
  );
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function withTempRepo(format, files, fn, opts = {}) {
  const base = mkdtempSync(join(tmpdir(), "sqf-ident-"));
  const root = opts.dirName ? join(base, opts.dirName) : base;
  if (opts.dirName) mkdirSync(root, { recursive: true });
  try {
    git(root, "init", "-q", "-b", "main", `--object-format=${format}`);
    for (const [rel, content] of Object.entries(files)) {
      const abs = join(root, rel);
      mkdirSync(dirname(abs), { recursive: true });
      writeFileSync(abs, content);
    }
    if (!opts.unborn) {
      const toAdd = Object.keys(files);
      if (toAdd.length > 0) git(root, "add", "-f", "--", ...toAdd);
      git(
        root,
        "-c",
        "user.name=SQF Test",
        "-c",
        "user.email=test@example.invalid",
        "commit",
        "--allow-empty",
        "-q",
        "-m",
        "init",
      );
    }
    return fn(root, base);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
}

function makeBinding(subject, opts = {}) {
  const product = opts.product ?? subject.product.id;
  const scope = opts.scope ?? "pilot";
  const adopter = opts.adopter ?? "unit-owner";
  const prefix = opts.prefix ?? "unit.test";
  const authority = "unit-auth";
  const cap = { id: "check", point: "verification", contract: "1.0.0", method: "perf", methodRevision: "1.0.0" };
  const art = new TextEncoder().encode("inert-unit-artifact\n");
  const artDigest = sha256Digest(art);
  const manifestBytes = enc({
    schema: "manifest/1",
    path: `${prefix}/verifier`,
    revision: "1.0.0",
    authority,
    variants: [{ platform: "generic", digest: artDigest }],
    capabilities: [cap],
    dependencies: [],
    requested: [],
  });
  const manifestDigest = sha256Digest(manifestBytes);
  const blobs = new Map([
    [artDigest, art],
    [manifestDigest, manifestBytes],
  ]);
  const desiredBytes = enc({
    schema: "desired/1",
    scope,
    platform: "generic",
    roots: [{ path: `${prefix}/verifier`, revision: "1.0.0", capability: cap }],
  });
  const resolutionPolicyBytes = enc({
    schema: "policy/1",
    owners: [{ path: `${prefix}/verifier`, authority }],
    sources: ["local:primary"],
    maxNodes: 8,
  });
  const catalogBytes = enc({
    schema: "catalog/1",
    entries: [{ path: `${prefix}/verifier`, revision: "1.0.0", locator: "local:primary", manifestDigest }],
  });
  const lockRes = resolveLocalLock({
    desiredBytes,
    policyBytes: resolutionPolicyBytes,
    catalogBytes,
    blobs,
  });
  assert.equal(lockRes.ok, true);

  const markers = [
    {
      schema: "marker/1",
      type: `${prefix}/go-marker`,
      revision: "1.0.0",
      filename: "go.mod",
      label: "Go",
      operator: "regular-file-name",
    },
  ];
  const policyBundle = {
    schema: "policy-bundle/1",
    path: `${prefix}/policy`,
    revision: "1.0.0",
    obligations: [
      { id: "ob-1", target: "api", rps: "50", limitMs: "250", method: "perf", methodRevision: "1.0.0", rule: "demo.p95", ruleRevision: "1" },
    ],
  };
  const pack = {
    schema: "factory-pack/1",
    path: `${prefix}/pack`,
    revision: "1.0.0",
    desired: lockRes.desiredDigest,
    lock: lockRes.lockDigest,
    markers: markers.map((m) => ({ type: m.type, revision: m.revision, digest: canonicalDigest(m) })),
    policy: canonicalDigest(policyBundle),
  };
  const adoption = {
    schema: "adoption/1",
    id: opts.adoptionId ?? "adopt-unit-1",
    issuer: opts.adoptionIssuer ?? adopter,
    policy: canonicalDigest(policyBundle),
    pack: canonicalDigest(pack),
    scope,
    state: opts.adoptionState ?? "adopted",
  };
  const bootstrap = {
    schema: "bootstrap/1",
    factory: "unit-factory",
    pack: canonicalDigest(pack),
    adoption: canonicalDigest(adoption),
    scope,
    mode: "locked",
    acquisition: "offline",
    execution: "core-only",
    language: "uk",
    allowLocal: ["language"],
  };
  const activation = {
    schema: "activation/1",
    id: opts.activationId ?? `act-${product}`,
    adoption: canonicalDigest(adoption),
    product,
    scope,
    state: "active",
  };
  return {
    trust: {
      trustedBootstrapDigest: canonicalDigest(bootstrap),
      authorizedAdopters: [adopter],
      expectedProduct: product,
      expectedScope: scope,
      expectedActivationId: activation.id,
    },
    bootstrapBytes: enc(bootstrap),
    packBytes: enc(pack),
    policyBundleBytes: enc(policyBundle),
    markersBytes: enc(markers),
    adoptionBytes: enc(adoption),
    activationBytes: enc(activation),
    desiredBytes,
    resolutionPolicyBytes,
    catalogBytes,
    blobs,
    contextDigest: subject.manifestDigest,
  };
}

test("ID-01: no config, markers, or bootstrap succeeds unconfirmed from root and subdir", () => {
  withTempRepo("sha256", { "nested/README.txt": "plain\n" }, (root) => {
    for (const startDir of [root, join(root, "nested")]) {
      const res = runSuggest({ startDir, runId: startDir === root ? "id01-root" : "id01-sub" });
      assert.equal(res.ok, true);
      assert.equal(res.report.activation.status, "unconfirmed");
      assert.equal(res.report.activation.verified, false);
      assert.equal(res.report.activation.reason, "no_factory_binding");
      assert.equal(res.report.decision, null);
      assert.equal(res.report.networkUsed, false);
      assert.equal(res.report.productCodeExecuted, false);
      assert.equal(res.report.subject.productSource, "directory-name");
      assert.equal(res.report.subject.productId, basename(root));
    }
  });
});

test("ID-02: go.mod or directory name matching a known product ID does not activate policy", () => {
  withTempRepo("sha256", { "go.mod": "module example.invalid/known-product\n" }, (root) => {
    const res = runSuggest({ startDir: root, runId: "id02-gomod" });
    assert.equal(res.ok, true);
    assert.equal(res.report.subject.productId, "example.invalid/known-product");
    assert.equal(res.report.subject.productSource, "go-mod");
    assert.equal(res.report.activation.status, "unconfirmed");
    assert.equal(res.report.activation.verified, false);
    assert.equal(res.report.activation.reason, "no_factory_binding");
    assert.equal(res.report.decision, null);
  }, { dirName: "known-product" });

  withTempRepo("sha256", { "README.md": "no go.mod\n" }, (root) => {
    const res = runSuggest({ startDir: root, runId: "id02-dir" });
    assert.equal(res.ok, true);
    assert.equal(res.report.subject.productId, "known-product");
    assert.equal(res.report.subject.productSource, "directory-name");
    assert.equal(res.report.activation.status, "unconfirmed");
    assert.equal(res.report.activation.verified, false);
    assert.equal(res.report.decision, null);
  }, { dirName: "known-product" });
});

test("ID-03: explicit productId without bootstrap remains declared-only with no rights", () => {
  withTempRepo("sha256", { "go.mod": "module example.invalid/hint\n" }, (root) => {
    const res = runSuggest({ startDir: root, productId: "claimed-product", runId: "id03-claimed" });
    assert.equal(res.ok, true);
    assert.equal(res.report.subject.productId, "claimed-product");
    assert.equal(res.report.subject.productSource, "caller");
    assert.equal(res.report.activation.status, "unconfirmed");
    assert.equal(res.report.activation.verified, false);
    assert.equal(res.report.activation.reason, "no_factory_binding");
    assert.equal(res.report.activation.product, undefined);
    assert.equal(res.report.decision, null);

    const md = formatSuggestMarkdown(res.report);
    const term = formatSuggestTerminal(res);
    assert.match(md, /claimed-product/);
    assert.match(md, /caller/);
    assert.doesNotMatch(md, /Підтверджений продукт/);
    assert.match(term, /claimed-product/);
    assert.doesNotMatch(term, /Підтверджений продукт/);
  });
});

test("ID-04: valid binding and matching product verify cleanly; JSON, Markdown, and terminal match", () => {
  withTempRepo("sha256", { "go.mod": "module example.invalid/alpha\n" }, (root) => {
    const snap = captureLocalSubject({ startDir: root, productId: "alpha" });
    assert.equal(snap.ok, true);
    const binding = makeBinding(snap.subject, { product: "alpha" });

    const res = runSuggest({
      startDir: root,
      productId: "alpha",
      runId: "id04-verified",
      bootstrap: { ...binding, worktreeRoot: realpathSync(root) },
    });
    assert.equal(res.ok, true, res.ok ? "" : `${res.reason}: ${res.detail}`);
    assert.equal(res.report.activation.status, "verified");
    assert.equal(res.report.activation.verified, true);
    assert.equal(res.report.activation.product, "alpha");
    assert.equal(res.report.subject.productId, "alpha");
    assert.equal(res.report.subject.manifestDigest, binding.contextDigest);
    assert.equal(res.report.decision, null);
    assert.equal(typeof res.report.activation.lockDigest, "string");
    assert.equal(typeof res.report.activation.policyDigest, "string");
    assert.equal(typeof res.report.activation.adoptionDigest, "string");
    assert.equal(typeof res.report.activation.effectiveDigest, "string");

    const diskJson = JSON.parse(readFileSync(join(root, res.reportPath), "utf8"));
    const md = formatSuggestMarkdown(res.report);
    const term = formatSuggestTerminal(res);
    assert.equal(diskJson.activation.product, "alpha");
    assert.equal(diskJson.subject.productId, "alpha");
    assert.match(md, /Підтверджений продукт:\*\* `alpha`/);
    assert.match(term, /Підтверджений продукт: alpha/);
  });
});

test("ID-05: binding A, explicit ID B, hint A rejects with conflict without falling back to A or B", () => {
  withTempRepo("sha256", { "go.mod": "module A\n" }, (root) => {
    const prior = runSuggest({ startDir: root, runId: "id05-prior" });
    assert.equal(prior.ok, true);

    const snap = captureLocalSubject({ startDir: root });
    assert.equal(snap.ok, true);
    assert.equal(snap.subject.product.id, "A");
    assert.equal(snap.subject.product.source, "go-mod");
    const bindingA = makeBinding(snap.subject, { product: "A" });

    const res = runSuggest({
      startDir: root,
      productId: "B",
      runId: "id05-conflict",
      bootstrap: { ...bindingA, worktreeRoot: root },
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "activation_verification_failed");
    assert.equal(res.activation?.status, "rejected");
    assert.equal(res.activation?.verified, false);
    assert.equal(res.activation?.reason, "product-mismatch");
    assert.equal(res.activation?.product, undefined);
    assert.equal(existsSync(join(root, ".sqf/runs/id05-conflict")), false);
    assert.equal(readAndVerifyLatestRun(root).pointer.runId, "id05-prior");

    // Empty explicit productId must also be treated as declared and must not fall back to hint A.
    const emptyRes = runSuggest({
      startDir: root,
      productId: "",
      runId: "id05-empty-declared",
      bootstrap: { ...bindingA, worktreeRoot: root },
    });
    assert.equal(emptyRes.ok, false);
    assert.equal(emptyRes.activation?.status, "rejected");
    assert.equal(emptyRes.activation?.verified, false);
    assert.equal(emptyRes.activation?.reason, "product-mismatch");
  });
});

test("ID-06: renamed directory with unchanged content does not transfer policy and preserves root check", () => {
  const base = mkdtempSync(join(tmpdir(), "sqf-ident-rename-"));
  const oldRoot = join(base, "product-a");
  const newRoot = join(base, "product-b");
  try {
    mkdirSync(oldRoot, { recursive: true });
    git(oldRoot, "init", "-q", "-b", "main", "--object-format=sha256");
    writeFileSync(join(oldRoot, "README.txt"), "same content\n");
    git(oldRoot, "add", "-f", "--", "README.txt");
    git(oldRoot, "-c", "user.name=SQF", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init");

    const snapOld = captureLocalSubject({ startDir: oldRoot });
    assert.equal(snapOld.ok, true);
    assert.equal(snapOld.subject.product.source, "directory-name");
    assert.equal(snapOld.subject.product.id, "product-a");
    const binding = makeBinding(snapOld.subject, { product: "product-a" });

    renameSync(oldRoot, newRoot);

    const snapNew = captureLocalSubject({ startDir: newRoot });
    assert.equal(snapNew.ok, true);
    assert.equal(snapNew.subject.manifestDigest, snapOld.subject.manifestDigest);
    assert.equal(snapNew.subject.product.id, "product-b");

    // With worktreeRoot supplied -> rejected by worktree-root-unavailable or mismatch.
    const withOldRoot = runSuggest({
      startDir: newRoot,
      runId: "id06-old-root",
      bootstrap: { ...binding, worktreeRoot: oldRoot },
    });
    assert.equal(withOldRoot.ok, false);
    assert.equal(withOldRoot.activation?.verified, false);
    assert.equal(withOldRoot.activation?.status, "rejected");

    // Without worktreeRoot -> hint changed from product-a to product-b, still rejected.
    const withoutRoot = runSuggest({
      startDir: newRoot,
      runId: "id06-no-root",
      bootstrap: binding,
    });
    assert.equal(withoutRoot.ok, false);
    assert.equal(withoutRoot.activation?.reason, "product-mismatch");
    assert.equal(withoutRoot.activation?.verified, false);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("ID-06b: matching directory hint cannot bind another worktree", () => {
  withTempRepo("sha256", { a: "a" }, (source) => {
    const binding = makeBinding(captureLocalSubject({ startDir: source }).subject);
    withTempRepo("sha256", { a: "a" }, (other, base) => {
      const prior = runSuggest({ startDir: other, runId: "id06b-prior" });
      assert.equal(prior.ok, true);
      const renamed = join(base, "alpha");
      const before = runSuggest({ startDir: other, runId: "id06b-before", bootstrap: binding });
      assert.equal(before.ok, false);
      renameSync(other, renamed);
      assert.equal(captureLocalSubject({ startDir: renamed }).subject.manifestDigest, binding.contextDigest);
      const pinned = runSuggest({
        startDir: renamed,
        runId: "id06b-pinned",
        bootstrap: { ...binding, worktreeRoot: source },
      });
      assert.equal(pinned.ok, false);
      assert.match(pinned.detail, /worktree-root-mismatch/);
      const after = runSuggest({ startDir: renamed, runId: "id06b-after", bootstrap: binding });
      assert.equal(after.ok, false);
      assert.equal(after.activation?.status, "rejected");
      assert.equal(after.activation?.verified, false);
      assert.equal(after.activation?.reason, "unbound-hint-identity");
      assert.equal(existsSync(join(renamed, ".sqf/runs/id06b-after")), false);
      assert.equal(readAndVerifyLatestRun(renamed).pointer.runId, "id06b-prior");
    }, { dirName: "beta" });
  }, { dirName: "alpha" });
});

test("ID-06c: matching go.mod hint cannot bind another worktree without verified worktreeRoot", () => {
  withTempRepo("sha256", { "go.mod": "module alpha-mod\n" }, (source) => {
    const snap = captureLocalSubject({ startDir: source });
    assert.equal(snap.ok, true);
    assert.equal(snap.subject.product.id, "alpha-mod");
    assert.equal(snap.subject.product.source, "go-mod");
    const binding = makeBinding(snap.subject, {
      product: "alpha-mod",
      activationId: "act-alpha-gomod",
    });
    withTempRepo("sha256", { "go.mod": "module alpha-mod\n" }, (other) => {
      const prior = runSuggest({ startDir: other, runId: "id06c-prior" });
      assert.equal(prior.ok, true);
      assert.equal(captureLocalSubject({ startDir: other }).subject.manifestDigest, binding.contextDigest);
      const pinned = runSuggest({
        startDir: other,
        runId: "id06c-pinned",
        bootstrap: { ...binding, worktreeRoot: source },
      });
      assert.equal(pinned.ok, false);
      assert.match(pinned.detail, /worktree-root-mismatch/);
      const unbound = runSuggest({ startDir: other, runId: "id06c-unbound", bootstrap: binding });
      assert.equal(unbound.ok, false);
      assert.equal(unbound.activation?.status, "rejected");
      assert.equal(unbound.activation?.verified, false);
      assert.equal(unbound.activation?.reason, "unbound-hint-identity");
      assert.equal(existsSync(join(other, ".sqf/runs/id06c-unbound")), false);
      assert.equal(readAndVerifyLatestRun(other).pointer.runId, "id06c-prior");
    });
  });
});

test("ID-07: changing go.mod module A to B with old contextDigest rejects stale context", () => {
  withTempRepo("sha256", { "go.mod": "module example.invalid/mod-a\n" }, (root) => {
    const snapA = captureLocalSubject({ startDir: root });
    assert.equal(snapA.ok, true);
    const bindingA = makeBinding(snapA.subject, { product: "example.invalid/mod-a" });

    writeFileSync(join(root, "go.mod"), "module example.invalid/mod-b\n");
    const res = runSuggest({
      startDir: root,
      runId: "id07-stale",
      bootstrap: bindingA,
    });
    assert.equal(res.ok, false);
    assert.equal(res.activation?.status, "rejected");
    assert.equal(res.activation?.verified, false);
    assert.equal(res.activation?.reason, "context-mismatch");
  });
});

test("ID-08: tampered root, lock, adoption, or policy with matching ID each fail with distinct reason", () => {
  withTempRepo("sha256", { "go.mod": "module example.invalid/alpha\n" }, (root) => {
    withTempRepo("sha256", { "go.mod": "module example.invalid/other\n" }, (otherRoot) => {
      const snap = captureLocalSubject({ startDir: root, productId: "alpha" });
      assert.equal(snap.ok, true);
      const valid = makeBinding(snap.subject, { product: "alpha" });

      // 1. Bad worktree root
      const badRoot = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "id08-root",
        bootstrap: { ...valid, worktreeRoot: otherRoot },
      });
      assert.equal(badRoot.ok, false);
      assert.equal(badRoot.activation?.reason, "worktree-root-mismatch");

      // 2. Bad adoption (unauthorized adopter)
      const badAdoption = makeBinding(snap.subject, { product: "alpha", adoptionIssuer: "rogue-adopter" });
      const badAdoptRes = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "id08-adoption",
        bootstrap: badAdoption,
      });
      assert.equal(badAdoptRes.ok, false);
      assert.equal(badAdoptRes.activation?.reason, "adoption");

      // 3. Bad policy bundle bytes (pin mismatch)
      const badPolicyRes = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "id08-policy",
        bootstrap: {
          ...valid,
          policyBundleBytes: enc({
            schema: "policy-bundle/1",
            path: "unit.test/policy",
            revision: "1.0.0",
            obligations: [
              { id: "ob-1", target: "api", rps: "99", limitMs: "250", method: "perf", methodRevision: "1.0.0", rule: "demo.p95", ruleRevision: "1" },
            ],
          }),
        },
      });
      assert.equal(badPolicyRes.ok, false);
      assert.equal(badPolicyRes.activation?.reason, "policy-pin");

      // 4. Bad lock (tampered local .sqf/lock.json)
      mkdirSync(join(root, ".sqf"), { recursive: true });
      writeFileSync(join(root, ".sqf", "lock.json"), "{}\n");
      const snapLock = captureLocalSubject({ startDir: root, productId: "alpha" });
      assert.equal(snapLock.ok, true);
      const validWithLockFile = makeBinding(snapLock.subject, { product: "alpha" });
      const badLockRes = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "id08-lock",
        bootstrap: validWithLockFile,
      });
      assert.equal(badLockRes.ok, false);
      assert.equal(badLockRes.activation?.reason, "local-lock");

      // 5. Tampered bootstrap with mismatched productId must fail bootstrap verification first
      // (proving we do not rely on pre-verification expectedProduct comparison).
      const tamperedAndMismatched = runSuggest({
        startDir: root,
        productId: "beta",
        runId: "id08-verify-before-compare",
        bootstrap: { ...badAdoption, contextDigest: snapLock.subject.manifestDigest },
      });
      assert.equal(tamperedAndMismatched.ok, false);
      assert.equal(tamperedAndMismatched.activation?.reason, "adoption");
    });
  });
});

test("ID-09: unstable go.mod during read, symlink, and size limit do not elevate trust", () => {
  // Unstable go.mod mutation during capture
  withTempRepo("sha256", { "go.mod": "module example.invalid/v1\n" }, (root) => {
    let mutated = false;
    const res = runSuggest({
      startDir: root,
      runId: "id09-unstable",
      beforeFileReadHook: (rel) => {
        if (!mutated && rel === "go.mod") {
          mutated = true;
          writeFileSync(join(root, "go.mod"), "module example.invalid/v2\n");
        }
      },
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "unstable_subject");
  });

  // Symlink go.mod
  withTempRepo("sha256", { "real.mod": "module example.invalid/sym\n" }, (root) => {
    symlinkSync(join(root, "real.mod"), join(root, "go.mod"));
    const res = runSuggest({ startDir: root, runId: "id09-symlink" });
    assert.equal(res.ok, true);
    assert.equal(res.report.subject.productSource, "directory-name");
    assert.equal(res.report.activation.status, "unconfirmed");
    assert.equal(res.report.execution, "limited");
  });

  // Size limit exceeded
  withTempRepo("sha256", { "go.mod": `module example.invalid/big\n// ${"x".repeat(200)}\n` }, (root) => {
    const res = runSuggest({ startDir: root, maxFileBytes: 64, runId: "id09-limit" });
    assert.equal(res.ok, true);
    assert.equal(res.report.subject.productSource, "directory-name");
    assert.equal(res.report.activation.status, "unconfirmed");
    assert.equal(res.report.execution, "limited");
  });
  // Size limit exceeded with valid bootstrap and explicit productId:
  // activation verification reflects the factory binding + canonical root + manifestDigest
  // and is independent from discovery completeness (complete=false, execution=limited).
  withTempRepo("sha256", { "go.mod": `module example.invalid/big\n// ${"x".repeat(200)}\n` }, (root) => {
    const snap = captureLocalSubject({ startDir: root, productId: "alpha", maxFileBytes: 64 });
    assert.equal(snap.ok, true);
    const binding = makeBinding(snap.subject, { product: "alpha" });
    const res = runSuggest({
      startDir: root,
      productId: "alpha",
      maxFileBytes: 64,
      runId: "id09-limit-verified",
      bootstrap: { ...binding, worktreeRoot: realpathSync(root) },
    });
    assert.equal(res.ok, true, res.ok ? "" : `${res.reason}: ${res.detail}`);
    assert.equal(res.report.subject.complete, false);
    assert.equal(res.report.execution, "limited");
    assert.equal(res.report.activation.status, "verified");
    assert.equal(res.report.activation.verified, true);
    assert.equal(res.report.decision, null);
  });
});

test("ID-10: historical sqf-local-subject/1 and replay work for Git SHA-1 and SHA-256", () => {
  for (const format of ["sha1", "sha256"]) {
    withTempRepo(format, { "go.mod": "module example.invalid/hist\n" }, (root) => {
      const snap = captureLocalSubject({ startDir: root, productId: "hist-product" });
      assert.equal(snap.ok, true);
      assert.deepEqual(Object.keys(snap.subject), [
        "schema",
        "product",
        "objectFormat",
        "headState",
        "headOid",
        "configPresent",
        "goMod",
        "clean",
        "stable",
        "complete",
        "manifestDigest",
        "entries",
        "omissions",
        "exclusions",
      ]);

      const binding = makeBinding(snap.subject, { product: "hist-product" });
      const boot = verifyAndPrepareBootstrap({ ...binding, worktreeRoot: root });
      assert.equal(boot.ok, true);

      const resolved = resolveLocalLock({
        desiredBytes: binding.desiredBytes,
        policyBytes: binding.resolutionPolicyBytes,
        catalogBytes: binding.catalogBytes,
        blobs: binding.blobs,
      });
      assert.equal(resolved.ok, true);
      const store = new LockHistoryStore();
      const ev = store.commit({
        expectedPrevious: null,
        resolved,
        action: "create",
        actor: "operator",
        reason: "initial",
      });
      assert.equal(ev.ok, true);
      boot.objects.set(ev.eventDigest, store.getObject(ev.eventDigest));
      const workRes = bindWorkToEvent({
        job: `job-${format}`,
        eventDigest: ev.eventDigest,
        lockDigest: boot.lockDigest,
      });
      assert.equal(workRes.ok, true);

      const built = buildReplayExtraFiles({
        subject: snap.subject,
        bootstrap: boot,
        eventDigest: ev.eventDigest,
        work: workRes.work,
      });
      assert.equal(built.ok, true, built.ok ? "" : `${built.reason}: ${built.detail}`);

      const pub = publishLocalRun({
        worktreeRoot: root,
        runId: `replay-${format}`,
        subject: snap.subject,
        extraFiles: built.result.extraFiles,
      });
      assert.equal(pub.ok, true);

      const files = new Map();
      files.set("subject.json", readFileSync(join(pub.runDir, "subject.json")));
      for (const name of Object.keys(built.result.extraFiles)) {
        files.set(name, readFileSync(join(pub.runDir, name)));
      }
      const replayed = replayFromFiles(files);
      assert.equal(replayed.ok, true, replayed.ok ? "" : `${replayed.reason}: ${replayed.detail}`);
      assert.equal(replayed.historicalOnly, true);
      assert.equal(replayed.effective.product, "hist-product");
    });
  }
});

test("ID-unit: neutral identity classifier separates hint, declared, and verified states", () => {
  assert.deepEqual(
    classifySubjectIdentity({ id: "example.invalid/a", source: "go-mod" }),
    { kind: "hint", id: "example.invalid/a", source: "go-mod" },
  );
  assert.deepEqual(
    classifySubjectIdentity({ id: "repo-dir", source: "directory-name" }),
    { kind: "hint", id: "repo-dir", source: "directory-name" },
  );
  assert.deepEqual(
    classifySubjectIdentity({ id: "example.invalid/a", source: "go-mod" }, ""),
    { kind: "declared", id: "", source: "caller" },
  );
  assert.deepEqual(
    verifyIdentityAgainstBootstrap(
      { kind: "declared", id: "alpha", source: "caller" },
      "alpha",
    ),
    {
      kind: "verified",
      local: { kind: "declared", id: "alpha", source: "caller" },
      verifiedProduct: "alpha",
      reason: "bootstrap_verified",
    },
  );
  assert.deepEqual(
    verifyIdentityAgainstBootstrap(
      { kind: "declared", id: "beta", source: "caller" },
      "alpha",
    ),
    {
      kind: "rejected",
      local: { kind: "declared", id: "beta", source: "caller" },
      verifiedProduct: null,
      reason: "product-mismatch",
      detail: "beta !== alpha",
    },
  );
  assert.deepEqual(
    verifyIdentityAgainstBootstrap(
      { kind: "hint", id: "alpha", source: "directory-name" },
      "alpha",
      false,
    ),
    {
      kind: "rejected",
      local: { kind: "hint", id: "alpha", source: "directory-name" },
      verifiedProduct: null,
      reason: "unbound-hint-identity",
      detail: "hint source 'directory-name' cannot bind product 'alpha' without verified worktreeRoot binding",
    },
  );
  assert.deepEqual(
    verifyIdentityAgainstBootstrap(
      { kind: "hint", id: "alpha", source: "go-mod" },
      "alpha",
      true,
    ),
    {
      kind: "verified",
      local: { kind: "hint", id: "alpha", source: "go-mod" },
      verifiedProduct: "alpha",
      reason: "bootstrap_verified",
    },
  );
});
