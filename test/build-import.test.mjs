import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BUILD_IMPORT_MANIFEST_SCHEMA,
  computeImportClaimDigest,
  decodeBuildImportManifestBytes,
  encodeBuildImportManifest,
  evaluateBuildImport,
  loadBuildImportFromDirectory,
  publishBuildImportRun,
  replayBuildImportFromStore,
} from "../dist/build-import/index.js";
import {
  canonicalBuildDigest,
  encodeBuildRule,
  encodeBuildSubject,
  parseStrictBuildJsonBytes,
  projectToBuildSubjectV1,
  sha256PrefixedBytes,
  toBuildSubjectV2,
  utf8Encode,
} from "../dist/build-success/index.js";
import {
  canonicalDigest,
  canonicalJsonBytes,
  resolveLocalLock,
  sha256Digest,
  verifyAndPrepareBootstrap,
} from "../dist/ext/index.js";
import {
  captureLocalSubject,
  readLatestPointer,
} from "../dist/local-subject/index.js";

function git(cwd, args) {
  execFileSync("git", args, {
    cwd,
    env: {
      ...process.env,
      GIT_AUTHOR_NAME: "Test",
      GIT_AUTHOR_EMAIL: "test@example.invalid",
      GIT_COMMITTER_NAME: "Test",
      GIT_COMMITTER_EMAIL: "test@example.invalid",
    },
    stdio: "pipe",
  });
}

function makeTempGitRepo(objectFormat = "sha256") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b05-repo-"));
  git(dir, ["init", `--object-format=${objectFormat}`]);
  fs.writeFileSync(path.join(dir, "go.mod"), "module example.invalid/b05\n\ngo 1.24\n");
  fs.mkdirSync(path.join(dir, "cmd", "app"), { recursive: true });
  fs.writeFileSync(path.join(dir, "cmd", "app", "main.go"), "package main\nfunc main() {}\n");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "init"]);
  return dir;
}

function makeRule() {
  return {
    schema: "lab.build.rule/1",
    ruleId: "build.success",
    revision: "0.1.0-draft",
    semantics: "lab/1",
    criterion: "all-prescribed-targets-with-required-output",
  };
}

function makeMethod() {
  return {
    schema: "lab.build.method/1",
    methodId: "go.build",
    revision: "1.0.0",
    input: "go-module",
    output: "regular-executable",
    unit: "artifact",
    host: "darwin/arm64",
    platform: "linux/amd64",
    capabilities: ["build"],
    limitations: ["cross-compile-only"],
  };
}

function makeContext(overrides = {}) {
  return {
    platform: "linux/amd64",
    cgo: 0,
    tags: [],
    flags: ["-trimpath"],
    toolchain: "go1.24.0",
    moduleDigest: sha256PrefixedBytes(utf8Encode("go.mod-fixture")),
    network: "none",
    cache: "isolated",
    boundary: "local-import",
    path: "./cmd/app",
    output: "dist/app",
    requires: "regular-executable",
    limitSeconds: 60,
    ...overrides,
  };
}

function makeFixture(repoDir, overrides = {}) {
  const cap = captureLocalSubject({ startDir: repoDir, productId: "example-app" });
  assert.equal(cap.ok, true);
  const localSubject = cap.subject;
  const subjV2 = toBuildSubjectV2(localSubject);
  const projected = projectToBuildSubjectV1(localSubject);
  assert.equal(projected.ok, true);
  const subjV1 = projected.subject;
  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(subjV1));

  const rule = makeRule();
  const method = makeMethod();
  const policyDigest = sha256PrefixedBytes(utf8Encode("policy-anchor-v2"));
  const lockDigest = sha256PrefixedBytes(utf8Encode("lock-anchor-v1"));
  const defDigest = sha256PrefixedBytes(encodeBuildRule(rule));

  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-build-app",
    definitionDigest: defDigest,
    policyDigest,
    scope: "repo",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets: overrides.expectedTargets !== undefined ? overrides.expectedTargets : ["app"],
  };

  const context = makeContext(overrides.contextOverrides);
  const artifactBytes = overrides.artifactBytes ?? Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
  const artifactDigest = sha256PrefixedBytes(artifactBytes);

  const factsObj = { tool: "go", version: "1.24.0", target: "app" };
  const factsBytes = utf8Encode(JSON.stringify(factsObj));
  const factsDigest = sha256PrefixedBytes(factsBytes);

  const files = [
    {
      role: "facts",
      name: "facts.json",
      mediaType: "application/json",
      size: factsBytes.byteLength,
      sha256: factsDigest,
    },
    {
      role: "artifact",
      name: "app.bin",
      mediaType: "application/octet-stream",
      size: artifactBytes.byteLength,
      sha256: artifactDigest,
    },
  ];
  const roleBytes = {
    "facts.json": factsBytes,
    "app.bin": artifactBytes,
  };

  const makeClaim = (cOverrides = {}) => ({
    claimId: "c1",
    messageId: "m1",
    obligationId: "ob-build-app",
    target: "app",
    actualSubject: subjectDigest,
    actualTarget: "app",
    actualContext: context,
    host: method.host,
    methodRevision: method.revision,
    started: true,
    terminalState: "exit",
    exitCode: 0,
    signal: null,
    timeout: false,
    wrapperExit: 0,
    diagnostic: null,
    output: "present",
    materialRef: artifactDigest,
    materialComplete: true,
    originRef: {
      run: null,
      requestId: null,
      attempt: null,
      provider: null,
    },
    ...cOverrides,
  });

  const claims = overrides.claims ?? [makeClaim()];

  const manifest = {
    schema: BUILD_IMPORT_MANIFEST_SCHEMA,
    importId: overrides.importId ?? "imp-001",
    importedAt: overrides.importedAt ?? "2026-12-31T12:00:00Z",
    purpose: overrides.purpose ?? "verification-reuse",
    origin: {
      originId: "hist-local-archive",
      originDigest: sha256PrefixedBytes(utf8Encode("origin-archive-id")),
      tool: "go",
      toolVersion: "1.24.0",
      host: method.host,
      provenanceRefs: [factsDigest],
      observedAt: overrides.observedAt ?? "2026-12-31T11:30:00Z",
      redactions: ["env-stripped"],
      losses: [],
      originBindings: {
        run: null,
        requestId: null,
        attempt: null,
        provider: null,
      },
      ...overrides.originOverrides,
    },
    scope: {
      productId: subjV2.product.id,
      objectFormat: subjV2.objectFormat,
      headState: subjV2.headState,
      headOid: subjV2.headOid,
      manifestDigest: subjV2.manifestDigest,
      baseOid: subjV2.headOid,
      target: "app",
      scope: "repo",
      ruleId: rule.ruleId,
      ruleRevision: rule.revision,
      methodId: method.methodId,
      methodRevision: method.revision,
      policyDigest,
      lockDigest,
      ...overrides.scopeOverrides,
    },
    files: overrides.files ?? files,
    claims,
  };

  const manifestBytes = encodeBuildImportManifest(manifest);
  const manifestRawDigest = sha256PrefixedBytes(manifestBytes);

  const makeInspection = (claim, iOverrides = {}) => ({
    schema: "lab.build.inspection/1",
    payloadDigest: computeImportClaimDigest(claim),
    before: [],
    after: [
      {
        path: context.output,
        kind: "regular",
        mode: "0755",
        size: artifactBytes.byteLength,
        digest: artifactDigest,
        fresh: true,
        format: "ELF64",
        arch: "amd64",
        goMetadata: "go1.24.0",
      },
    ],
    complete: true,
    beforeCleanup: true,
    cause: null,
    ...iOverrides,
  });

  const inspections = overrides.inspections ?? claims.map((c) => makeInspection(c));

  const task = {
    importId: manifest.importId,
    importedAt: "2026-12-31T12:00:00Z",
    evaluatedAt: "2026-12-31T12:05:00Z",
    allowedPurposes: ["verification-reuse"],
    freshRunRequired: false,
    maxAgeSeconds: 3600,
    providerAvailable: false,
    independentAnchor: {
      manifestRawDigest,
      expectedFileDigests: {
        "facts.json": factsDigest,
        "app.bin": artifactDigest,
      },
    },
    plan: {
      rule,
      method,
      requirement,
      subject: subjV1,
      stop: null,
      requests: [],
    },
    expectedTargets: requirement.targets,
    expectedObligations: overrides.expectedObligations ?? [
      { obligationId: "ob-build-app", target: "app" },
    ],
    expectedBaseOid: subjV2.headOid,
    expectedScope: "repo",
    expectedPolicyDigest: policyDigest,
    expectedLockDigest: lockDigest,
    expectedSubjectV2: subjV2,
    expectedContext: context,
    ...overrides.taskOverrides,
  };

  return {
    capturedGitRoot: cap.gitRoot,
    localSubject,
    subjV1,
    subjV2,
    subjectDigest,
    context,
    artifactBytes,
    artifactDigest,
    factsDigest,
    manifest,
    manifestBytes,
    manifestRawDigest,
    roleBytes,
    inspections,
    task,
    makeClaim,
    makeInspection,
    planDigest: canonicalBuildDigest(task.plan),
    lockDigest,
  };
}

test("1. full allowed import with confirmed output and unavailable provider -> Pass + visible capability gap", () => {
  const repo = makeTempGitRepo();
  try {
    const f = makeFixture(repo);
    const res = evaluateBuildImport({
      task: f.task,
      manifestBytes: f.manifestBytes,
      roleBytes: f.roleBytes,
      review: { inspections: f.inspections },
    });

    assert.equal(res.ok, true);
    assert.equal(res.historicalOnly, true);
    assert.equal(res.report.evaluationState, "Completed");
    assert.equal(res.report.outcome, "Pass");
    assert.equal(res.report.reconciliation, "matched");
    assert.equal(res.report.productCompleteness, "undetermined");
    assert.equal(res.capabilityGap.executionAvailable, false);
    assert.equal(res.capabilityGap.reason, "execution-provider-unavailable");
    assert.equal(res.capabilityGap.importConfirmsRerunnability, false);
    assert.notEqual(res.origin.observedAt, res.importedAt);
    assert.equal(res.origin.originBindings.run, null);
    assert.equal(res.origin.originBindings.requestId, null);
    assert.equal(res.origin.originBindings.attempt, null);
    assert.equal(res.origin.originBindings.provider, null);
    assert.equal(res.summary.usableFor.historicalOnly, true);
    assert.deepEqual(res.summary.redactions, ["env-stripped"]);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("2. proven source defect and confirmed absent output -> Fail while preserving other missing targets", () => {
  const repo = makeTempGitRepo();
  try {
    // Source defect with a second missing target
    const f1 = makeFixture(repo, { expectedTargets: ["app", "worker"] });
    const failClaim = f1.makeClaim({
      output: "not-inspected",
      exitCode: 2,
      materialComplete: false,
    });
    const manifest1 = { ...f1.manifest, claims: [failClaim] };
    const manifestBytes1 = encodeBuildImportManifest(manifest1);
    const res1 = evaluateBuildImport({
      task: {
        ...f1.task,
        independentAnchor: {
          ...f1.task.independentAnchor,
          manifestRawDigest: sha256PrefixedBytes(manifestBytes1),
        },
      },
      manifestBytes: manifestBytes1,
      roleBytes: f1.roleBytes,
      review: {
        inspections: [
          f1.makeInspection(failClaim, { after: null, cause: "source" }),
        ],
      },
    });
    assert.equal(res1.ok, true);
    assert.equal(res1.report.outcome, "Fail");
    assert.deepEqual(res1.report.missing, ["worker"]);
    assert.equal(res1.report.reconciliation, "missing");

    // Confirmed absent required output with a second missing target
    const f2 = makeFixture(repo, { expectedTargets: ["app", "cli"] });
    const absClaim = f2.makeClaim({
      output: "absent",
      exitCode: 0,
      materialComplete: true,
    });
    const manifest2 = { ...f2.manifest, claims: [absClaim] };
    const manifestBytes2 = encodeBuildImportManifest(manifest2);
    const res2 = evaluateBuildImport({
      task: {
        ...f2.task,
        independentAnchor: {
          ...f2.task.independentAnchor,
          manifestRawDigest: sha256PrefixedBytes(manifestBytes2),
        },
      },
      manifestBytes: manifestBytes2,
      roleBytes: f2.roleBytes,
      review: {
        inspections: [
          f2.makeInspection(absClaim, { after: [], cause: "required-output-missing" }),
        ],
      },
    });
    assert.equal(res2.ok, true);
    assert.equal(res2.report.outcome, "Fail");
    assert.deepEqual(res2.report.missing, ["cli"]);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("3. timeout, infra error, lost output, incomplete review -> Inconclusive (never automatic Fail/Pass)", () => {
  const repo = makeTempGitRepo();
  try {
    const cases = [
      {
        name: "timeout",
        claimPatch: { output: "not-inspected", terminalState: "timeout", timeout: true, exitCode: null },
        inspPatch: { after: null, complete: false, cause: "timeout" },
      },
      {
        name: "infra",
        claimPatch: { output: "not-inspected", exitCode: 1, diagnostic: "disk-full" },
        inspPatch: { after: null, complete: false, cause: "infrastructure" },
      },
      {
        name: "lost",
        claimPatch: { output: "lost", exitCode: 0, materialComplete: false },
        inspPatch: { after: null, complete: false, cause: "lost" },
      },
      {
        name: "incomplete-review",
        claimPatch: { output: "present", exitCode: 0, materialComplete: true },
        inspPatch: { complete: false, beforeCleanup: false, cause: null },
      },
    ];

    for (const tc of cases) {
      const f = makeFixture(repo);
      const claim = f.makeClaim(tc.claimPatch);
      const manifest = { ...f.manifest, claims: [claim] };
      const mb = encodeBuildImportManifest(manifest);
      const res = evaluateBuildImport({
        task: {
          ...f.task,
          independentAnchor: { ...f.task.independentAnchor, manifestRawDigest: sha256PrefixedBytes(mb) },
        },
        manifestBytes: mb,
        roleBytes: f.roleBytes,
        review: { inspections: [f.makeInspection(claim, tc.inspPatch)] },
      });
      assert.equal(res.ok, true, tc.name);
      assert.equal(res.report.evaluationState, "Completed", tc.name);
      assert.equal(res.report.outcome, "Inconclusive", tc.name);
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("4. refusals: dirty tree at same HEAD, foreign target/method/policy/purpose, expired, freshRunRequired -> no outcome", () => {
  const repo = makeTempGitRepo();
  try {
    // Dirty tree with same HEAD OID
    const baseFixture = makeFixture(repo);
    fs.writeFileSync(path.join(repo, "cmd", "app", "main.go"), "package main\n// dirty\nfunc main() {}\n");
    const dirtyCap = captureLocalSubject({ startDir: repo, productId: "example-app" });
    assert.equal(dirtyCap.ok, true);
    assert.equal(dirtyCap.subject.headOid, baseFixture.subjV2.headOid); // Same HEAD OID!
    assert.notEqual(dirtyCap.subject.manifestDigest, baseFixture.subjV2.manifestDigest);
    const dirtyProj = projectToBuildSubjectV1(dirtyCap.subject);
    assert.equal(dirtyProj.ok, true);
    const dirtyRes = evaluateBuildImport({
      task: {
        ...baseFixture.task,
        expectedSubjectV2: toBuildSubjectV2(dirtyCap.subject),
        plan: { ...baseFixture.task.plan, subject: dirtyProj.subject },
      },
      manifestBytes: baseFixture.manifestBytes,
      roleBytes: baseFixture.roleBytes,
      review: { inspections: baseFixture.inspections },
    });
    assert.equal(dirtyRes.ok, false);
    assert.equal(dirtyRes.error.reason, "worktree-manifest-digest-mismatch");
    assert.equal("outcome" in dirtyRes, false);

    // Foreign target
    const fTarget = makeFixture(repo, { scopeOverrides: { target: "other" } });
    const rTarget = evaluateBuildImport({
      task: fTarget.task,
      manifestBytes: fTarget.manifestBytes,
      roleBytes: fTarget.roleBytes,
      review: { inspections: fTarget.inspections },
    });
    assert.equal(rTarget.ok, false);
    assert.equal(rTarget.error.reason, "foreign-target");
    assert.equal("outcome" in rTarget, false);

    // Foreign method revision
    const fMethod = makeFixture(repo, { scopeOverrides: { methodRevision: "9.9.9" } });
    const rMethod = evaluateBuildImport({
      task: fMethod.task,
      manifestBytes: fMethod.manifestBytes,
      roleBytes: fMethod.roleBytes,
      review: { inspections: fMethod.inspections },
    });
    assert.equal(rMethod.ok, false);
    assert.equal(rMethod.error.reason, "method-mismatch");
    assert.equal("outcome" in rMethod, false);

    // Foreign policy
    const fPolicy = makeFixture(repo, { scopeOverrides: { policyDigest: sha256PrefixedBytes(utf8Encode("foreign-policy")) } });
    const rPolicy = evaluateBuildImport({
      task: fPolicy.task,
      manifestBytes: fPolicy.manifestBytes,
      roleBytes: fPolicy.roleBytes,
      review: { inspections: fPolicy.inspections },
    });
    assert.equal(rPolicy.ok, false);
    assert.equal(rPolicy.error.reason, "policy-mismatch");
    assert.equal("outcome" in rPolicy, false);

    // Foreign purpose
    const fPurpose = makeFixture(repo, { purpose: "release-gate" });
    const rPurpose = evaluateBuildImport({
      task: fPurpose.task,
      manifestBytes: fPurpose.manifestBytes,
      roleBytes: fPurpose.roleBytes,
      review: { inspections: fPurpose.inspections },
    });
    assert.equal(rPurpose.ok, false);
    assert.equal(rPurpose.error.code, "PURPOSE_DENIED");
    assert.equal("outcome" in rPurpose, false);

    // Expired freshness (explicit time)
    const fExp = makeFixture(repo, { observedAt: "2026-12-30T00:00:00Z" });
    const rExp = evaluateBuildImport({
      task: fExp.task,
      manifestBytes: fExp.manifestBytes,
      roleBytes: fExp.roleBytes,
      review: { inspections: fExp.inspections },
    });
    assert.equal(rExp.ok, false);
    assert.equal(rExp.error.code, "FRESHNESS_EXPIRED");
    assert.equal("outcome" in rExp, false);

    // freshRunRequired
    const fFresh = makeFixture(repo, { taskOverrides: { freshRunRequired: true } });
    const rFresh = evaluateBuildImport({
      task: fFresh.task,
      manifestBytes: fFresh.manifestBytes,
      roleBytes: fFresh.roleBytes,
      review: { inspections: fFresh.inspections },
    });
    assert.equal(rFresh.ok, false);
    assert.equal(rFresh.error.code, "FRESH_RUN_REQUIRED");
    assert.equal("outcome" in rFresh, false);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("5. tampering with recomputed internal digest, dup key, unknown version, budget overflow, forbidden fields, path/symlink", () => {
  const repo = makeTempGitRepo();
  try {
    const f = makeFixture(repo);

    // Tampered file bytes + recomputed manifest digest, independent anchor unchanged
    const tamperedBytes = Buffer.from([0xde, 0xad, 0xbe, 0xef]);
    const tamperedManifest = {
      ...f.manifest,
      files: f.manifest.files.map((x) =>
        x.name === "app.bin"
          ? { ...x, size: tamperedBytes.byteLength, sha256: sha256PrefixedBytes(tamperedBytes) }
          : x,
      ),
    };
    const rTamper = evaluateBuildImport({
      task: f.task,
      manifestBytes: encodeBuildImportManifest(tamperedManifest),
      roleBytes: { ...f.roleBytes, "app.bin": tamperedBytes },
      review: { inspections: f.inspections },
    });
    assert.equal(rTamper.ok, false);
    assert.equal(rTamper.error.code, "ANCHOR_MISMATCH");

    // Duplicate JSON key
    const dupBytes = utf8Encode('{"schema":"sqf.build.import-manifest/1","schema":"sqf.build.import-manifest/1"}');
    assert.throws(() => decodeBuildImportManifestBytes(dupBytes), (err) => err.code === "DUPLICATE_KEY");

    // Unknown schema version
    const unkBytes = utf8Encode('{"schema":"sqf.build.import-manifest/99"}');
    assert.throws(() => decodeBuildImportManifestBytes(unkBytes), (err) => err.code === "SCHEMA_VERSION");

    // Budget overflow
    const rBudget = evaluateBuildImport({
      task: { ...f.task, budgets: { maxFileBytes: 4 } },
      manifestBytes: f.manifestBytes,
      roleBytes: f.roleBytes,
      review: { inspections: f.inspections },
    });
    assert.equal(rBudget.ok, false);
    assert.equal(rBudget.error.code, "SIZE_LIMIT");

    // Forbidden source-supplied usable / outcome / mandate / policy / p95
    for (const key of ["usable", "outcome", "mandate", "policy", "p95"]) {
      const bad = utf8Encode(`{"schema":"sqf.build.import-manifest/1","${key}":true}`);
      assert.throws(() => decodeBuildImportManifestBytes(bad), (err) => err.code === "FORBIDDEN_FIELD", key);
    }

    // Dual fingerprints: whitespace change changes rawDigest but preserves structuralDigest
    const prettyBytes = utf8Encode(JSON.stringify(f.manifest, null, 2));
    const d1 = decodeBuildImportManifestBytes(f.manifestBytes);
    const d2 = decodeBuildImportManifestBytes(prettyBytes);
    assert.notEqual(d1.rawDigest, d2.rawDigest);
    assert.equal(d1.structuralDigest, d2.structuralDigest);

    // Path traversal & symlink refusal in fs loader
    const impDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b05-imp-"));
    try {
      fs.writeFileSync(path.join(impDir, "import-manifest.json"), f.manifestBytes);
      fs.writeFileSync(path.join(impDir, "facts.json"), f.roleBytes["facts.json"]);
      const outside = path.join(os.tmpdir(), `sqf-b05-out-${Date.now()}.bin`);
      fs.writeFileSync(outside, f.artifactBytes);
      fs.symlinkSync(outside, path.join(impDir, "app.bin"));
      try {
        assert.throws(
          () => loadBuildImportFromDirectory({ rootDir: impDir }),
          (err) => err.code === "SYMLINK_FORBIDDEN",
        );
      } finally {
        fs.rmSync(outside, { force: true });
      }
    } finally {
      fs.rmSync(impDir, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("6. duplicate repeat, conflict in both orders (A/B and B/A), two targets with one missing", () => {
  const repo = makeTempGitRepo();
  try {
    const f = makeFixture(repo);
    const claimA = f.makeClaim({ claimId: "cA", messageId: "m-dup", diagnostic: null });
    const claimB = f.makeClaim({ claimId: "cB", messageId: "m-dup", diagnostic: "alt-note" });
    const inspA = f.makeInspection(claimA);
    const inspB = f.makeInspection(claimB);

    // Duplicate repeat produces single contribution
    const dupManifest = { ...f.manifest, claims: [claimA, claimA] };
    const dupBytes = encodeBuildImportManifest(dupManifest);
    const dupRes = evaluateBuildImport({
      task: {
        ...f.task,
        independentAnchor: { ...f.task.independentAnchor, manifestRawDigest: sha256PrefixedBytes(dupBytes) },
      },
      manifestBytes: dupBytes,
      roleBytes: f.roleBytes,
      review: { inspections: [inspA] },
    });
    assert.equal(dupRes.ok, true);
    assert.equal(dupRes.report.outcome, "Pass");
    assert.deepEqual(dupRes.duplicates, ["m-dup"]);
    assert.equal(dupRes.uses.length, 1);

    // Conflict in A/B vs B/A order yields identical deterministic records
    const abManifest = { ...f.manifest, claims: [claimA, claimB] };
    const abBytes = encodeBuildImportManifest(abManifest);
    const resAB = evaluateBuildImport({
      task: {
        ...f.task,
        independentAnchor: { ...f.task.independentAnchor, manifestRawDigest: sha256PrefixedBytes(abBytes) },
      },
      manifestBytes: abBytes,
      roleBytes: f.roleBytes,
      review: { inspections: [inspA, inspB] },
    });

    const baManifest = { ...f.manifest, claims: [claimB, claimA] };
    const baBytes = encodeBuildImportManifest(baManifest);
    const resBA = evaluateBuildImport({
      task: {
        ...f.task,
        independentAnchor: { ...f.task.independentAnchor, manifestRawDigest: sha256PrefixedBytes(baBytes) },
      },
      manifestBytes: baBytes,
      roleBytes: f.roleBytes,
      review: { inspections: [inspB, inspA] },
    });

    assert.equal(resAB.ok, true);
    assert.equal(resBA.ok, true);
    assert.equal(resAB.report.outcome, "Inconclusive");
    assert.equal(resBA.report.outcome, "Inconclusive");
    assert.equal(resAB.report.reconciliation, "conflict");
    assert.deepEqual(resAB.conflictRecords, resBA.conflictRecords);
    assert.equal(resAB.conflictRecords[0].variants.length, 2);

    // Real-size binary artifact (~1.9 MB) passes under default budget
    const bigBytes = Buffer.alloc(1891487, 0x42);
    const fBig = makeFixture(repo, { artifactBytes: bigBytes });
    const resBig = evaluateBuildImport({
      task: fBig.task,
      manifestBytes: fBig.manifestBytes,
      roleBytes: fBig.roleBytes,
      review: { inspections: fBig.inspections },
    });
    assert.equal(resBig.ok, true);
    assert.equal(resBig.report.outcome, "Pass");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("7. B-EXT-01 store publish, offline replay without original source, and latest preserved on refusal", () => {
  const repo = makeTempGitRepo();
  const impDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b05-src-"));
  try {
    const f = makeFixture(repo);
    fs.writeFileSync(path.join(impDir, "import-manifest.json"), f.manifestBytes);
    fs.writeFileSync(path.join(impDir, "facts.json"), f.roleBytes["facts.json"]);
    fs.writeFileSync(path.join(impDir, "app.bin"), f.roleBytes["app.bin"]);

    const loaded = loadBuildImportFromDirectory({ rootDir: impDir });
    const res = evaluateBuildImport({
      task: f.task,
      manifestBytes: loaded.manifestBytes,
      roleBytes: loaded.roleBytes,
      review: { inspections: f.inspections },
    });
    assert.equal(res.ok, true);

    const pub = publishBuildImportRun({
      worktreeRoot: repo,
      capturedGitRoot: f.capturedGitRoot,
      runId: "import-run-1",
      localSubject: f.localSubject,
      result: res,
      lockDigest: f.lockDigest,
      planDigest: f.planDigest,
      task: f.task,
      manifestBytes: loaded.manifestBytes,
      roleBytes: loaded.roleBytes,
      review: { inspections: f.inspections },
    });
    assert.equal(pub.ok, true);
    assert.equal(pub.historicalOnly, true);

    const latestBefore = readLatestPointer(repo);
    assert.equal(latestBefore.ok, true);
    assert.equal(latestBefore.pointer.runId, "import-run-1");

    // Refusal before publish must leave previous latest untouched
    const refused = evaluateBuildImport({
      task: { ...f.task, freshRunRequired: true },
      manifestBytes: loaded.manifestBytes,
      roleBytes: loaded.roleBytes,
      review: { inspections: f.inspections },
    });
    assert.equal(refused.ok, false);
    const pubRefused = publishBuildImportRun({
      worktreeRoot: repo,
      capturedGitRoot: f.capturedGitRoot,
      runId: "import-run-2",
      localSubject: f.localSubject,
      result: refused,
      lockDigest: f.lockDigest,
      planDigest: f.planDigest,
      task: f.task,
      manifestBytes: loaded.manifestBytes,
      roleBytes: loaded.roleBytes,
      review: { inspections: f.inspections },
    });
    assert.equal(pubRefused.ok, false);
    const latestAfter = readLatestPointer(repo);
    assert.equal(latestAfter.ok, true);
    assert.equal(latestAfter.pointer.runId, "import-run-1");

    // Remove original source directory completely and replay offline from store
    fs.rmSync(impDir, { recursive: true, force: true });
    const replayed = replayBuildImportFromStore(pub.published.runDir);
    assert.equal(replayed.ok, true);
    assert.equal(replayed.historicalOnly, true);
    assert.equal(replayed.reportDigestMatches, true);
    assert.equal(replayed.evaluation.report.outcome, "Pass");
    assert.ok(replayed.replayLimits.includes("replayed-offline-without-original-source-access"));
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(impDir, { recursive: true, force: true });
  }
});

test("8. end-to-end verified bootstrap (policy-bundle/2) -> import -> publish -> offline replay", () => {
  const repo = makeTempGitRepo();
  const enc = (o) => canonicalJsonBytes(o);
  try {
    const cap = captureLocalSubject({ startDir: repo, productId: "example-app" });
    assert.equal(cap.ok, true);
    const localSubject = cap.subject;
    const subjV2 = toBuildSubjectV2(localSubject);
    const projected = projectToBuildSubjectV1(localSubject);
    assert.equal(projected.ok, true);
    const subjV1 = projected.subject;
    const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(subjV1));

    const rule = makeRule();
    const method = makeMethod();
    const context = makeContext({ path: "cmd/app" });

    // Build real B-EXT-02 lock & bootstrap with policy-bundle/2
    const extArtifactBytes = new TextEncoder().encode("synth-ext-artifact");
    const extArtifactDigest = sha256Digest(extArtifactBytes);
    const extManifest = {
      schema: "manifest/1",
      path: "example.invalid/ext/build",
      revision: "1.0.0",
      authority: "owner-build",
      variants: [{ platform: "darwin-amd64", digest: extArtifactDigest }],
      capabilities: [
        {
          id: "cap-build",
          point: "verification",
          contract: "1.0.0",
          method: "build-check",
          methodRevision: "1.0.0",
        },
      ],
      dependencies: [],
      requested: ["readSnapshot"],
    };
    const extManifestBytes = enc(extManifest);
    const extManifestDigest = sha256Digest(extManifestBytes);
    const desired = {
      schema: "desired/1",
      scope: "repo",
      platform: "darwin-amd64",
      roots: [{ path: extManifest.path, revision: extManifest.revision, capability: extManifest.capabilities[0] }],
    };
    const policy = {
      schema: "policy/1",
      owners: [{ path: extManifest.path, authority: "owner-build" }],
      sources: ["local:factory"],
      maxNodes: 8,
    };
    const catalog = {
      schema: "catalog/1",
      entries: [{ path: extManifest.path, revision: extManifest.revision, locator: "local:factory", manifestDigest: extManifestDigest }],
    };
    const blobs = new Map([
      [extManifestDigest, extManifestBytes],
      [extArtifactDigest, extArtifactBytes],
    ]);
    const lockRes = resolveLocalLock({
      desiredBytes: enc(desired),
      policyBytes: enc(policy),
      catalogBytes: enc(catalog),
      blobs,
    });
    assert.equal(lockRes.ok, true);

    const policyBundleV2 = {
      schema: "policy-bundle/2",
      path: "example.invalid/policies/build",
      revision: "1.0.0",
      obligations: [
        {
          id: "ob-build-app",
          target: "app",
          method: method.methodId,
          methodRevision: method.revision,
          rule: "build.success",
          ruleRevision: rule.revision,
          platform: context.platform,
          cgo: context.cgo,
          tags: context.tags,
          flags: context.flags,
          toolchain: context.toolchain,
          moduleDigest: context.moduleDigest,
          network: context.network,
          cache: context.cache,
          boundary: context.boundary,
          path: context.path,
          output: context.output,
          requires: context.requires,
          limitSeconds: context.limitSeconds,
          providerBinding: "recorded-provider",
        },
      ],
    };
    const policyBundleDigest = canonicalDigest(policyBundleV2);
    const markerRule = {
      schema: "marker/1",
      type: "example.invalid/marker/go",
      revision: "1.0.0",
      filename: "go.mod",
      label: "go-module",
      operator: "regular-file-name",
    };
    const pack = {
      schema: "factory-pack/1",
      path: "example.invalid/packs/build",
      revision: "1.0.0",
      desired: lockRes.desiredDigest,
      lock: lockRes.lockDigest,
      markers: [{ type: markerRule.type, revision: markerRule.revision, digest: canonicalDigest(markerRule) }],
      policy: policyBundleDigest,
    };
    const packDigest = canonicalDigest(pack);
    const adoption = {
      schema: "adoption/1",
      id: "adopt-1",
      issuer: "factory-owner",
      policy: policyBundleDigest,
      pack: packDigest,
      scope: "repo",
      state: "adopted",
    };
    const adoptionDigest = canonicalDigest(adoption);
    const activation = {
      schema: "activation/1",
      id: "act-1",
      adoption: adoptionDigest,
      product: subjV2.product.id,
      scope: "repo",
      state: "active",
    };
    const bootstrapSpec = {
      schema: "bootstrap/1",
      factory: "factory-owner",
      pack: packDigest,
      adoption: adoptionDigest,
      scope: "repo",
      mode: "locked",
      acquisition: "offline",
      execution: "core-only",
      language: "uk",
      allowLocal: ["language"],
    };
    const trust = {
      trustedBootstrapDigest: canonicalDigest(bootstrapSpec),
      authorizedAdopters: ["factory-owner"],
      expectedProduct: subjV2.product.id,
      expectedScope: "repo",
      expectedActivationId: activation.id,
    };
    const bootstrapRes = verifyAndPrepareBootstrap({
      trust,
      bootstrapBytes: enc(bootstrapSpec),
      packBytes: enc(pack),
      policyBundleBytes: enc(policyBundleV2),
      markersBytes: enc([markerRule]),
      adoptionBytes: enc(adoption),
      activationBytes: enc(activation),
      desiredBytes: enc(desired),
      resolutionPolicyBytes: enc(policy),
      catalogBytes: enc(catalog),
      blobs,
      contextDigest: subjV2.manifestDigest,
    });
    assert.equal(bootstrapRes.ok, true, bootstrapRes.ok ? "" : `${bootstrapRes.reason}: ${bootstrapRes.detail ?? ""}`);

    const artifactBytes = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
    const artifactDigest = sha256PrefixedBytes(artifactBytes);
    const factsBytes = utf8Encode(JSON.stringify({ tool: "go", version: "1.24.0", target: "app" }));
    const factsDigest = sha256PrefixedBytes(factsBytes);

    const claim = {
      claimId: "c1",
      messageId: "m-bs-1",
      obligationId: "ob-build-app",
      target: "app",
      actualSubject: subjectDigest,
      actualTarget: "app",
      actualContext: context,
      host: method.host,
      methodRevision: method.revision,
      started: true,
      terminalState: "exit",
      exitCode: 0,
      signal: null,
      timeout: false,
      wrapperExit: 0,
      diagnostic: null,
      output: "present",
      materialRef: artifactDigest,
      materialComplete: true,
      originRef: { run: null, requestId: null, attempt: null, provider: null },
    };

    const manifest = {
      schema: BUILD_IMPORT_MANIFEST_SCHEMA,
      importId: "imp-bs-001",
      importedAt: "2026-12-31T12:00:00Z",
      purpose: "verification-reuse",
      origin: {
        originId: "hist-bs",
        originDigest: sha256PrefixedBytes(utf8Encode("hist-bs-origin")),
        tool: "go",
        toolVersion: "1.24.0",
        host: method.host,
        provenanceRefs: [factsDigest],
        observedAt: "2026-12-31T11:30:00Z",
        redactions: [],
        losses: [],
        originBindings: { run: null, requestId: null, attempt: null, provider: null },
      },
      scope: {
        productId: subjV2.product.id,
        objectFormat: subjV2.objectFormat,
        headState: subjV2.headState,
        headOid: subjV2.headOid,
        manifestDigest: subjV2.manifestDigest,
        baseOid: subjV2.headOid,
        target: "app",
        scope: "repo",
        ruleId: rule.ruleId,
        ruleRevision: rule.revision,
        methodId: method.methodId,
        methodRevision: method.revision,
        policyDigest: bootstrapRes.policyBundleDigest,
        lockDigest: bootstrapRes.lockDigest,
      },
      files: [
        { role: "facts", name: "facts.json", mediaType: "application/json", size: factsBytes.byteLength, sha256: factsDigest },
        { role: "artifact", name: "app.bin", mediaType: "application/octet-stream", size: artifactBytes.byteLength, sha256: artifactDigest },
      ],
      claims: [claim],
    };

    const manifestBytes = encodeBuildImportManifest(manifest);
    const roleBytes = { "facts.json": factsBytes, "app.bin": artifactBytes };
    const plan = {
      rule,
      method,
      requirement: {
        schema: "lab.build.requirement/1",
        requirementId: "req-build-app",
        definitionDigest: sha256PrefixedBytes(encodeBuildRule(rule)),
        policyDigest: bootstrapRes.policyBundleDigest,
        scope: "repo",
        applicability: "Applicable",
        activation: "Active",
        resolution: "Resolved",
        targets: ["app"],
      },
      subject: subjV1,
      stop: null,
      requests: [],
    };
    const task = {
      importId: manifest.importId,
      importedAt: "2026-12-31T12:00:00Z",
      evaluatedAt: "2026-12-31T12:05:00Z",
      allowedPurposes: ["verification-reuse"],
      freshRunRequired: false,
      maxAgeSeconds: 3600,
      providerAvailable: false,
      independentAnchor: {
        manifestRawDigest: sha256PrefixedBytes(manifestBytes),
        expectedFileDigests: { "facts.json": factsDigest, "app.bin": artifactDigest },
      },
      plan,
      expectedTargets: ["app"],
      expectedBaseOid: subjV2.headOid,
      expectedScope: "repo",
      expectedPolicyDigest: bootstrapRes.policyBundleDigest,
      expectedLockDigest: bootstrapRes.lockDigest,
      expectedSubjectV2: subjV2,
      expectedContext: context,
      bootstrap: bootstrapRes,
    };
    const review = {
      inspections: [
        {
          schema: "lab.build.inspection/1",
          payloadDigest: computeImportClaimDigest(claim),
          before: [],
          after: [
            {
              path: context.output,
              kind: "regular",
              mode: "0755",
              size: artifactBytes.byteLength,
              digest: artifactDigest,
              fresh: true,
              format: "ELF64",
              arch: "amd64",
              goMetadata: "go1.24.0",
            },
          ],
          complete: true,
          beforeCleanup: true,
          cause: null,
        },
      ],
    };

    const res = evaluateBuildImport({ task, manifestBytes, roleBytes, review });
    assert.equal(res.ok, true);
    assert.equal(res.bindingChecks.bootstrap, true);
    assert.equal(res.report.outcome, "Pass");

    const pub = publishBuildImportRun({
      worktreeRoot: repo,
      capturedGitRoot: cap.gitRoot,
      runId: "bs-import-run-1",
      localSubject,
      result: res,
      lockDigest: bootstrapRes.lockDigest,
      planDigest: canonicalBuildDigest(plan),
      task,
      manifestBytes,
      roleBytes,
      review,
    });
    assert.equal(pub.ok, true);
    const replayed = replayBuildImportFromStore(pub.published.runDir);
    assert.equal(replayed.ok, true);
    assert.equal(replayed.reportDigestMatches, true);
    assert.equal(replayed.evaluation.report.outcome, "Pass");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("9. synthetic historical facts.json with fractional elapsedSeconds -> UNSUPPORTED_HISTORICAL_FORMAT without weakening global parser", () => {
  const repo = makeTempGitRepo();
  try {
    const f = makeFixture(repo);
    const histFactsBytes = utf8Encode('{"tool":"go","version":"1.24.0","elapsedSeconds":1.234}');
    const histFactsDigest = sha256PrefixedBytes(histFactsBytes);

    // Global strict JSON parser must remain strict and reject floating-point numbers.
    assert.throws(() => parseStrictBuildJsonBytes(histFactsBytes));

    const manifest = {
      ...f.manifest,
      origin: { ...f.manifest.origin, provenanceRefs: [histFactsDigest] },
      files: f.manifest.files.map((x) =>
        x.name === "facts.json"
          ? { ...x, size: histFactsBytes.byteLength, sha256: histFactsDigest }
          : x,
      ),
    };
    const manifestBytes = encodeBuildImportManifest(manifest);
    const res = evaluateBuildImport({
      task: {
        ...f.task,
        independentAnchor: {
          manifestRawDigest: sha256PrefixedBytes(manifestBytes),
          expectedFileDigests: {
            "facts.json": histFactsDigest,
            "app.bin": f.artifactDigest,
          },
        },
      },
      manifestBytes,
      roleBytes: { ...f.roleBytes, "facts.json": histFactsBytes },
      review: { inspections: f.inspections },
    });
    assert.equal(res.ok, false);
    assert.equal(res.error.code, "UNSUPPORTED_HISTORICAL_FORMAT");
    assert.equal(res.error.reason, "historical-facts-fractional-number");
    assert.ok(res.error.detail?.includes(histFactsDigest));
    assert.equal("outcome" in res, false);
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("file digests cannot establish freshness without independently pinned manifest metadata", () => {
  const repo = makeTempGitRepo();
  try {
    const f = makeFixture(repo);
    const old = structuredClone(f.manifest);
    old.origin.observedAt = "2026-12-31T10:00:00Z";
    const oldBytes = encodeBuildImportManifest(old);
    const oldDigest = sha256PrefixedBytes(oldBytes);
    const check = (manifestBytes, manifestRawDigest) => evaluateBuildImport({
      task: { ...f.task, independentAnchor: { ...f.task.independentAnchor, manifestRawDigest } },
      manifestBytes,
      roleBytes: f.roleBytes,
      review: { inspections: f.inspections },
    });
    assert.equal(check(oldBytes, oldDigest).error?.reason, "material-expired");
    assert.equal(check(f.manifestBytes, oldDigest).error?.reason, "manifest-anchor-mismatch");
    assert.equal(check(f.manifestBytes, null).error?.reason, "missing-independent-anchor");
    assert.equal(check(f.manifestBytes, f.manifestRawDigest).report?.outcome, "Pass");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
