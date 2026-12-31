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
  writeFileSync,
  realpathSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { canonicalDigest, resolveLocalLock, sha256Digest } from "../dist/ext/index.js";
import {
  buildMarkerCatalog,
  discoverFromSubject,
  escapeMarkdownCode,
  runSuggest,
  sanitizeTerminal,
} from "../dist/suggest/index.js";
import { readAndVerifyLatestRun as verifyLatest } from "../dist/local-subject/publish.js";
import { captureLocalSubject } from "../dist/local-subject/snapshot.js";

const CLI = resolve(process.cwd(), "dist/cli.js");

function git(cwd, ...args) {
  const res = spawnSync(
    "git",
    ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args],
    { encoding: "utf8" },
  );
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function makeRepo(format = "sha256", files = {}, opts = {}) {
  const root = mkdtempSync(join(tmpdir(), "sqf-suggest-test-"));
  git(root, "init", "-q", "-b", "main", `--object-format=${format}`);
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  if (!opts.unborn) {
    const toAdd = Object.keys(files).filter((k) => !k.startsWith("ignored/"));
    if (toAdd.length > 0) {
      git(root, "add", "-f", "--", ...toAdd);
    }
    git(
      root,
      "-c",
      "user.name=SQF Test",
      "-c",
      "user.email=test@example.invalid",
      "commit",
      "--allow-empty",
      "--no-gpg-sign",
      "-qm",
      "init",
    );
  }
  return root;
}

function runCli(cwd, args = ["suggest"]) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
  });
}

function withTempRepo(format, files, fn, opts = {}) {
  const root = makeRepo(format, files, opts);
  try {
    return fn(root);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
}

const STANDARD_FILES = {
  "api/go.mod": "module example.invalid/service\n",
  "web/package.json": '{"name":"demo","private":true,"scripts":{"postinstall":"touch PWNED"}}\n',
  "tools/pyproject.toml": "[tool.demo]\n",
  "mixed/go.mod": "module example.invalid/mixed\n",
  "mixed/package.json": "{}\n",
  "Код з пробілом/Cargo.toml": "[package]\n",
  "mobile/pubspec.yaml": "name: demo\n",
  "other/GO.MOD": "case control\n",
  ".gitignore": "ignored/\n",
  "ignored/go.mod": "ignored\n",
  ".sqf/exports/go.mod": "control\n",
};

test("D01: CLI suggest works from root and subdirectory for sha1, sha256, unborn, clean and dirty trees", () => {
  for (const format of ["sha1", "sha256"]) {
    withTempRepo(format, STANDARD_FILES, (root) => {
      const rRoot = runCli(root);
      assert.equal(rRoot.status, 0, rRoot.stderr);
      assert.match(rRoot.stdout, /Активація: unconfirmed \(no_factory_binding\)/);
      assert.match(rRoot.stdout, /decision=null/);
      assert.match(rRoot.stdout, /criticality=Unknown/);

      const latest1 = verifyLatest(root);
      assert.equal(latest1.ok, true);
      const report1 = JSON.parse(readFileSync(join(latest1.runDir, "report.json"), "utf8"));
      assert.equal(report1.subject.objectFormat, format);
      assert.equal(report1.subject.headState, "commit");
      assert.equal(report1.subject.clean, true);
      assert.equal(report1.activation.status, "unconfirmed");
      assert.equal(report1.decision, null);
      assert.equal(report1.criticality, "Unknown");
      assert.equal(report1.networkUsed, false);
      assert.equal(report1.productCodeExecuted, false);
      assert.equal(report1.lockModified, false);
      assert.equal(existsSync(join(latest1.runDir, "context.json")), true);
      assert.equal(existsSync(join(latest1.runDir, "report.md")), true);
      assert.equal(existsSync(join(latest1.runDir, "subject.json")), true);
      assert.equal(existsSync(join(latest1.runDir, "complete.json")), true);
      // Verify product script did not execute (D06)
      assert.equal(existsSync(join(root, "web", "PWNED")), false);

      // Subdirectory run with dirty tree
      writeFileSync(join(root, "web", "extra.txt"), "dirty\n");
      const rSub = runCli(join(root, "api"));
      assert.equal(rSub.status, 0, rSub.stderr);
      const latest2 = verifyLatest(root);
      assert.equal(latest2.ok, true);
      assert.notEqual(latest2.pointer.runId, latest1.pointer.runId);
      const report2 = JSON.parse(readFileSync(join(latest2.runDir, "report.json"), "utf8"));
      assert.equal(report2.subject.clean, false);
      assert.equal(report2.execution, "finished");
      assert.equal(report2.coverage, "unverified");
    });
  }

  // Unborn repo
  withTempRepo(
    "sha256",
    { "api/go.mod": "module example.invalid/unborn\n" },
    (root) => {
      const res = runCli(root);
      assert.equal(res.status, 0, res.stderr);
      const latest = verifyLatest(root);
      assert.equal(latest.ok, true);
      const report = JSON.parse(readFileSync(join(latest.runDir, "report.json"), "utf8"));
      assert.equal(report.subject.headState, "unborn");
      assert.equal(report.subject.headOid, null);
    },
    { unborn: true },
  );

  // Argument error (exit 2) and non-git dir (exit 1)
  const nonGit = mkdtempSync(join(tmpdir(), "sqf-nongit-"));
  try {
    const rBad = runCli(nonGit, ["suggest", "--extra"]);
    assert.equal(rBad.status, 2);
    const rNoGit = runCli(nonGit);
    assert.equal(rNoGit.status, 1);
    assert.match(rNoGit.stderr, /not_a_git_repository/);
  } finally {
    rmSync(nonGit, { recursive: true, force: true });
  }
});

test("D02: exact case-sensitive matching, root '.', mixed dir, Unicode/spaces, exclusions", () => {
  withTempRepo(
    "sha256",
    {
      ...STANDARD_FILES,
      "go.mod": "module example.invalid/root\n",
      "deleted/go.mod": "module example.invalid/deleted\n",
    },
    (root) => {
      rmSync(join(root, "deleted", "go.mod"));
      const res = runSuggest({ startDir: root });
      assert.equal(res.ok, true);
      const locators = res.report.suggestions.map((s) => s.locator);
      assert.deepEqual(locators, [
        "api/go.mod",
        "go.mod",
        "mixed/go.mod",
        "mixed/package.json",
        "tools/pyproject.toml",
        "web/package.json",
      ]);
      const rootEntry = res.report.suggestions.find((s) => s.locator === "go.mod");
      assert.equal(rootEntry?.component, ".");
      assert.equal(locators.includes("ignored/go.mod"), false);
      assert.equal(locators.includes("other/GO.MOD"), false);
      assert.equal(locators.includes(".sqf/exports/go.mod"), false);
      assert.equal(locators.includes("deleted/go.mod"), false);
    },
  );
});

test("D03: zero markers, sensitive file exclusion, unconfirmed activation, no normative verdict", () => {
  withTempRepo(
    "sha256",
    {
      "README.md": "hello\n",
      "config/.env": "SECRET=1\n",
    },
    (root) => {
      const res = runCli(root);
      assert.equal(res.status, 0, res.stderr);
      const latest = verifyLatest(root);
      assert.equal(latest.ok, true);
      const report = JSON.parse(readFileSync(join(latest.runDir, "report.json"), "utf8"));
      assert.equal(report.suggestions.length, 0);
      assert.equal(report.execution, "limited");
      assert.equal(report.coverage, "partial");
      assert.equal(report.criticality, "Unknown");
      assert.equal(report.decision, null);
      assert.equal(report.activation.status, "unconfirmed");
      assert.equal(
        report.gaps.some((g) => g.reason === "noKnownMarker" && g.location === "."),
        true,
      );
      assert.equal(
        report.gaps.some((g) => g.reason === "excluded" && g.location === "config/.env"),
        true,
      );
      // No Pass/Fail/Gate fields
      const raw = readFileSync(join(latest.runDir, "report.json"), "utf8");
      assert.equal(/"outcome"\s*:/.test(raw), false);
      assert.equal(/"gate"\s*:/.test(raw), false);
    },
  );
});

test("D04: add Cargo.toml and pubspec.yaml via trusted declarations without changing Core; reject invalid markers", () => {
  const cargoDecl = {
    schema: "marker/1",
    type: "ext.test/cargo-marker",
    revision: "1.0.0",
    filename: "Cargo.toml",
    label: "Rust",
    operator: "regular-file-name",
  };
  const dartDecl = {
    schema: "marker/1",
    type: "ext.test/dart-marker",
    revision: "1.0.0",
    filename: "pubspec.yaml",
    label: "Dart",
    operator: "regular-file-name",
  };

  withTempRepo("sha256", STANDARD_FILES, (root) => {
    // Self-declared marker inside product repo must NOT activate anything.
    writeFileSync(join(root, "cargo-marker.json"), JSON.stringify(cargoDecl));
    const before = runSuggest({ startDir: root });
    assert.equal(before.ok, true);
    assert.equal(before.report.suggestions.length, 5);
    assert.deepEqual(before.report.suggestions.map((s) => s.locator), [
      "api/go.mod",
      "mixed/go.mod",
      "mixed/package.json",
      "tools/pyproject.toml",
      "web/package.json",
    ]);

    const after = runSuggest({
      startDir: root,
      trustedMarkerBytes: [
        { bytes: new TextEncoder().encode(JSON.stringify(cargoDecl)), expectedDigest: canonicalDigest(cargoDecl) },
        { bytes: new TextEncoder().encode(JSON.stringify(dartDecl)), expectedDigest: canonicalDigest(dartDecl) },
      ],
    });
    assert.equal(after.ok, true);
    assert.equal(after.report.catalog.origin, "builtin+trusted-factory");
    assert.equal(after.report.suggestions.length, 7);
    assert.deepEqual(after.report.suggestions.map((s) => s.locator), [
      "api/go.mod",
      "mixed/go.mod",
      "mixed/package.json",
      "mobile/pubspec.yaml",
      "tools/pyproject.toml",
      "web/package.json",
      "Код з пробілом/Cargo.toml",
    ]);
    // manifestDigest must remain identical (not replaced by catalog digest)
    assert.notEqual(before.report.catalog.digest, after.report.catalog.digest);
  });

  // Reject duplicate type with different revision
  const dupRes = buildMarkerCatalog({
    includeBuiltin: true,
    trustedMarkers: [
      { ...cargoDecl, type: "sqf.builtin/go-marker", revision: "2.0.0" },
    ],
  });
  assert.equal(dupRes.ok, false);
  assert.equal(dupRes.reason, "catalog-type-conflict");

  // Reject wrong digest
  const badDigest = buildMarkerCatalog({
    includeBuiltin: false,
    trustedMarkerBytes: [
      {
        bytes: new TextEncoder().encode(JSON.stringify(cargoDecl)),
        expectedDigest: `sha256:${"0".repeat(64)}`,
      },
    ],
  });
  assert.equal(badDigest.ok, false);
  assert.equal(badDigest.reason, "marker-digest-mismatch");

  // Reject unknown operator, extra field, path traversal filename
  for (const invalid of [
    { ...cargoDecl, operator: "regex" },
    { ...cargoDecl, command: "echo hi" },
    { ...cargoDecl, filename: "../Cargo.toml" },
    { ...cargoDecl, filename: ".." },
    { ...cargoDecl, filename: "sub/Cargo.toml" },
  ]) {
    const r = buildMarkerCatalog({
      includeBuiltin: false,
      trustedMarkerBytes: [{ bytes: new TextEncoder().encode(JSON.stringify(invalid)) }],
    });
    assert.equal(r.ok, false, `Expected rejection for ${JSON.stringify(invalid)}`);
  }
});

test("D05: determinism, duplicates, conflict, foreign context, unstable capture, symlink & unreadable", () => {
  withTempRepo(
    "sha256",
    {
      "api/go.mod": "module example.invalid/service\n",
      "web/package.json": "{}\n",
    },
    (root) => {
      // Symlink must not be followed and must appear as gap.
      symlinkSync(join(root, "api/go.mod"), join(root, "link-go.mod"));
      git(root, "add", "link-go.mod");

      // Unreadable file (skip if running as root)
      const unreadable = join(root, "secret.txt");
      writeFileSync(unreadable, "x");
      chmodSync(unreadable, 0o000);
      try {
        const cap = captureLocalSubject({ startDir: root });
        assert.equal(cap.ok, true);
        const cat = buildMarkerCatalog({ includeBuiltin: true });
        assert.equal(cat.ok, true);

        const obsGo = cap.subject.entries.find((e) => e.path === "api/go.mod");
        const head = cap.subject.headOid;
        const baseRec = {
          subjectManifestDigest: cap.subject.manifestDigest,
          head,
          component: "api",
          type: "sqf.builtin/go-marker",
          revision: "1.0.0",
          source: obsGo.sha256,
          locator: "recorded-msg-1",
          value: "absent",
          provider: "ext-recorded",
          trustedOrigin: true,
        };
        const foreignRec = {
          ...baseRec,
          locator: "recorded-foreign",
          subjectManifestDigest: `sha256:${"f".repeat(64)}`,
        };
        const unknownTypeRec = {
          ...baseRec,
          locator: "recorded-unknown",
          type: "ext.test/unknown-marker",
          value: "present",
        };

        const d1 = discoverFromSubject({
          subject: cap.subject,
          catalogEntries: cat.entries,
          catalogDigest: cat.digest,
          recordedObservations: [baseRec, baseRec, foreignRec, unknownTypeRec],
        });
        const d2 = discoverFromSubject({
          subject: { ...cap.subject, entries: [...cap.subject.entries].reverse() },
          catalogEntries: [...cat.entries].reverse(),
          catalogDigest: cat.digest,
          recordedObservations: [unknownTypeRec, foreignRec, baseRec],
        });
        assert.deepEqual(d1.observations, d2.observations);
        assert.deepEqual(d1.facts, d2.facts);
        assert.deepEqual(d1.gaps, d2.gaps);

        const goFact = d1.facts.find((f) => f.component === "api" && f.type === "sqf.builtin/go-marker");
        assert.equal(goFact?.state, "conflict");
        assert.equal(goFact?.basis.length, 2);
        assert.equal(d1.gaps.some((g) => g.reason === "conflict" && g.location === "api"), true);
        assert.equal(d1.gaps.some((g) => g.reason === "contextMismatch" && g.location === "recorded-foreign"), true);
        assert.equal(d1.gaps.some((g) => g.reason === "unknownType" && g.location === "recorded-unknown"), true);
        assert.equal(d1.gaps.some((g) => g.reason === "symlink_not_followed" && g.location === "link-go.mod"), true);
        assert.equal(d1.execution, "limited");
        assert.equal(d1.coverage, "partial");
      } finally {
        chmodSync(unreadable, 0o644);
      }

      // Tree mutation during capture must not produce a coherent context.
      const unstable = runSuggest({
        startDir: root,
        beforeFileReadHook: (rel) => {
          if (rel === "api/go.mod") {
            writeFileSync(join(root, "api/go.mod"), "module example.invalid/mutated\n");
          }
        },
      });
      assert.equal(unstable.ok, false);
      assert.equal(unstable.reason, "unstable_subject");
    },
  );
});

test("D06: failed bootstrap trust verification does not silently fall back to defaults", () => {
  withTempRepo("sha256", { "api/go.mod": "module example.invalid/s\n" }, (root) => {
    const snap = captureLocalSubject({ startDir: root, productId: "example" });
    assert.equal(snap.ok, true);
    const res = runSuggest({
      productId: "example",
      startDir: root,
      bootstrap: {
        trust: {
          trustedBootstrapDigest: `sha256:${"a".repeat(64)}`,
          authorizedAdopters: ["owner-1"],
          expectedProduct: "example",
          expectedScope: "prod",
          expectedActivationId: "act-1",
        },
        bootstrapBytes: new TextEncoder().encode("{}"),
        packBytes: new TextEncoder().encode("{}"),
        policyBundleBytes: new TextEncoder().encode("{}"),
        markersBytes: new TextEncoder().encode("[]"),
        adoptionBytes: new TextEncoder().encode("{}"),
        activationBytes: null,
        desiredBytes: new TextEncoder().encode("{}"),
        resolutionPolicyBytes: new TextEncoder().encode("{}"),
        catalogBytes: new TextEncoder().encode("{}"),
        blobs: new Map(),
        contextDigest: snap.subject.manifestDigest,
      },
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "activation_verification_failed");
    assert.equal(res.activation?.status, "rejected");
    assert.equal(res.activation?.verified, false);
    assert.equal(res.activation?.reason, "schema-bootstrap");
  });
});

function makeValidBootstrapForSubject(subject, { product = "alpha", scope = "pilot" } = {}) {
  const enc = (obj) => new TextEncoder().encode(JSON.stringify(obj, null, 2));
  const prefix = "unit.test";
  const authority = "unit-auth";
  const adopter = "unit-owner";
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
    id: "adopt-unit-1",
    issuer: adopter,
    policy: canonicalDigest(policyBundle),
    pack: canonicalDigest(pack),
    scope,
    state: "adopted",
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
    id: `act-${product}`,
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

test("D06.1: valid bootstrap binds to current subject (including macOS realpath alias) and rejects mismatches while preserving latest", () => {
  withTempRepo("sha256", { "go.mod": "module example.invalid/alpha\n" }, (root) => {
    withTempRepo("sha256", { "go.mod": "module example.invalid/other\n" }, (otherRoot) => {
      // Plain run without binding stays unconfirmed and establishes prior latest.
      const prior = runSuggest({ startDir: root, productId: "alpha", runId: "prior-unconfirmed" });
      assert.equal(prior.ok, true);
      assert.equal(prior.report.activation.status, "unconfirmed");
      assert.equal(prior.report.activation.verified, false);
      assert.equal(prior.report.activation.reason, "no_factory_binding");

      // Valid bootstrap using realpathSync alias (e.g. /private/var/... vs /var/... on macOS).
      const snap = captureLocalSubject({ startDir: root, productId: "alpha" });
      assert.equal(snap.ok, true);
      const validBinding = makeValidBootstrapForSubject(snap.subject, { product: "alpha" });
      const okRes = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "verified-alpha",
        bootstrap: { ...validBinding, worktreeRoot: realpathSync(root) },
      });
      assert.equal(okRes.ok, true, okRes.ok ? "" : `${okRes.reason}: ${okRes.detail}`);
      assert.equal(okRes.report.activation.status, "verified");
      assert.equal(okRes.report.activation.verified, true);
      assert.equal(okRes.report.activation.product, okRes.report.subject.productId);
      assert.equal(okRes.report.subject.manifestDigest, validBinding.contextDigest);
      assert.equal(okRes.report.catalog.origin, "bootstrap-verified");
      assert.equal(verifyLatest(root).pointer.runId, "verified-alpha");

      // Regression 1: other-product must be rejected and preserve latest.
      const otherProd = runSuggest({
        startDir: root,
        productId: "beta",
        runId: "reject-product",
        bootstrap: validBinding,
      });
      assert.equal(otherProd.ok, false);
      assert.equal(otherProd.activation?.verified, false);
      assert.equal(otherProd.activation?.reason, "product-mismatch");
      assert.equal(verifyLatest(root).pointer.runId, "verified-alpha");

      // Regression 2: foreign-root must be rejected even if otherRoot has no bad lock, and preserve latest.
      const foreignRoot = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "reject-root",
        bootstrap: { ...validBinding, worktreeRoot: otherRoot },
      });
      assert.equal(foreignRoot.ok, false);
      assert.equal(foreignRoot.activation?.verified, false);
      assert.equal(foreignRoot.activation?.reason, "worktree-root-mismatch");
      assert.equal(verifyLatest(root).pointer.runId, "verified-alpha");

      // Regression 3: stale-context after tree modification must be rejected and preserve latest.
      writeFileSync(join(root, "added.txt"), "drift\n");
      const staleCtx = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "reject-stale",
        bootstrap: validBinding,
      });
      assert.equal(staleCtx.ok, false);
      assert.equal(staleCtx.activation?.verified, false);
      assert.equal(staleCtx.activation?.reason, "context-mismatch");
      assert.equal(verifyLatest(root).pointer.runId, "verified-alpha");

      // Regression 4: invalid local .sqf/lock.json in current worktree must be rejected (even with matching contextDigest).
      mkdirSync(join(root, ".sqf"), { recursive: true });
      writeFileSync(join(root, ".sqf", "lock.json"), "{}\n");
      const snapAfterLock = captureLocalSubject({ startDir: root, productId: "alpha" });
      assert.equal(snapAfterLock.ok, true);
      const lockBinding = makeValidBootstrapForSubject(snapAfterLock.subject, { product: "alpha" });
      const badLock = runSuggest({
        startDir: root,
        productId: "alpha",
        runId: "reject-lock",
        bootstrap: lockBinding,
      });
      assert.equal(badLock.ok, false);
      assert.equal(badLock.activation?.verified, false);
      assert.equal(badLock.activation?.reason, "local-lock");
      assert.equal(verifyLatest(root).pointer.runId, "verified-alpha");
    });
  });
});

test("D07: repeated runs keep manifestDigest unchanged, preserve prior report, failed publish keeps previous latest", () => {
  withTempRepo("sha256", { "api/go.mod": "module example.invalid/s\n" }, (root) => {
    const r1 = runSuggest({ startDir: root, runId: "run-001" });
    assert.equal(r1.ok, true);
    const r2 = runSuggest({ startDir: root, runId: "run-002" });
    assert.equal(r2.ok, true);
    assert.equal(r1.report.subject.manifestDigest, r2.report.subject.manifestDigest);
    assert.equal(existsSync(join(root, ".sqf/runs/run-001/report.json")), true);
    assert.equal(existsSync(join(root, ".sqf/runs/run-002/report.json")), true);

    const rFail = runSuggest({
      startDir: root,
      runId: "run-003",
      beforeLatestUpdateHook: () => {
        throw new Error("simulated crash before latest update");
      },
    });
    assert.equal(rFail.ok, false);
    const latest = verifyLatest(root);
    assert.equal(latest.ok, true);
    assert.equal(latest.pointer.runId, "run-002");
  });
});

test("D08: terminal sanitizer and markdown escaping prevent injection", () => {
  assert.equal(sanitizeTerminal("a\x1b[31mb\n"), "a\\u001b[31mb\\u000a");
  assert.equal(escapeMarkdownCode("dir/`evil` name"), "``dir/`evil` name``");
  assert.equal(escapeMarkdownCode("`edge`"), "`` `edge` ``");
  assert.equal(escapeMarkdownCode("a\x1b[2Jb"), "`a\\u001b[2Jb`");
});
