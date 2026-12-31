import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  FileAttemptLedger,
  InMemoryAttemptLedger,
  buildWasmProviderModuleBytes,
  encodeWasmInputBytes,
  executeWasmProviderInWorker,
  replayPublishedBuildRunOffline,
  runBuildVerificationProvider,
  verifyProviderBoundary,
  verifyWasmDeclaredMemoryLimit,
} from "../dist/build-provider/index.js";
import {
  encodeBuildContextBytes,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
  evaluateBuildSuccess,
  projectToBuildSubjectV1,
  sha256PrefixedBytes,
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
  readAndVerifyLatestRun,
} from "../dist/local-subject/index.js";

const enc = (o) => canonicalJsonBytes(o);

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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b06-repo-"));
  git(dir, ["init", `--object-format=${objectFormat}`]);
  fs.writeFileSync(path.join(dir, "go.mod"), "module example.invalid/synth\n\ngo 1.24\n");
  fs.mkdirSync(path.join(dir, "cmd", "app"), { recursive: true });
  fs.writeFileSync(path.join(dir, "cmd", "app", "main.go"), "package main\nfunc main() {}\n");
  fs.mkdirSync(path.join(dir, "cmd", "worker"), { recursive: true });
  fs.writeFileSync(path.join(dir, "cmd", "worker", "main.go"), "package main\nfunc main() {}\n");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "init"]);
  return dir;
}

function buildWasmModuleWithOneImport() {
  // Minimal valid Wasm module importing env.f: () -> ()
  return new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // type section: 1 type () -> ()
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    // import section: 1 import "env"."f" func type 0
    0x02, 0x09, 0x01,
    0x03, 0x65, 0x6e, 0x76, // "env"
    0x01, 0x66,             // "f"
    0x00, 0x00,             // func type 0
    // memory section: 1 page min=1 max=1
    0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
    // export memory
    0x07, 0x0a, 0x01, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
  ]);
}

function makeFixture({
  variant = "alpha",
  targets = ["app"],
  requestedRights = ["readSnapshot"],
  allowedRights = ["readSnapshot"],
  productId = "synth-b06-product",
  runId = "run-b06-1",
  attempt = 1,
  requestId = `req-${variant}-${attempt}`,
  authorizationId = `auth-${variant}-${runId}-${attempt}`,
  pointVersion = "p1",
  nowMs = 1_700_000_000_000,
  expiresAtMs = 1_700_000_060_000,
  revoked = false,
  owner = "operator-local",
  purpose = "build.success",
  artifactBytesOverride = undefined,
} = {}) {
  const repoDir = makeTempGitRepo("sha256");
  const captured = captureLocalSubject({ startDir: repoDir, productId });
  assert.equal(captured.ok, true, "captureLocalSubject failed");

  const wasmBytes = artifactBytesOverride ?? buildWasmProviderModuleBytes(variant);
  const wasmDigest = sha256PrefixedBytes(wasmBytes);
  const providerRootPath = `providers.local/${variant}`;
  const providerBinding = `synth.provider.${variant}/build-check`;
  const platform = "darwin/amd64";
  const lockPlatform = "linux";

  const capability = {
    id: "build-check",
    point: "verification",
    contract: "1.0.0",
    method: "build",
    methodRevision: "1.0.0",
  };

  const manifest = {
    schema: "manifest/1",
    path: providerRootPath,
    revision: "1.0.0",
    authority: "local-test-authority",
    variants: [{ platform: lockPlatform, digest: wasmDigest }],
    capabilities: [capability],
    dependencies: [],
    requested: requestedRights,
  };
  const manifestBytes = enc(manifest);
  const manifestDigest = sha256Digest(manifestBytes);

  const desired = {
    schema: "desired/1",
    scope: productId,
    platform: lockPlatform,
    roots: [{ path: providerRootPath, revision: "1.0.0", capability }],
  };
  const resolutionPolicy = {
    schema: "policy/1",
    owners: [{ path: providerRootPath, authority: "local-test-authority" }],
    sources: ["local:primary"],
    maxNodes: 8,
  };
  const catalog = {
    schema: "catalog/1",
    entries: [{ path: providerRootPath, revision: "1.0.0", locator: "local:primary", manifestDigest }],
  };
  const blobs = new Map([
    [manifestDigest, manifestBytes],
    [wasmDigest, wasmBytes],
  ]);

  const desiredBytes = enc(desired);
  const resolutionPolicyBytes = enc(resolutionPolicy);
  const catalogBytes = enc(catalog);
  const lockRes = resolveLocalLock({
    desiredBytes,
    policyBytes: resolutionPolicyBytes,
    catalogBytes,
    blobs,
  });
  assert.equal(lockRes.ok, true, `resolveLocalLock failed: ${JSON.stringify(lockRes)}`);

  const marker = {
    schema: "marker/1",
    type: "synth.lab/go-marker",
    revision: "1.0.0",
    filename: "go.mod",
    label: "Go",
    operator: "regular-file-name",
  };
  const markerDigest = canonicalDigest(marker);

  const makeCtx = (target) => ({
    platform: "linux/amd64",
    cgo: 0,
    tags: [],
    flags: ["-mod=readonly", "-trimpath"],
    toolchain: "go1.27.2",
    moduleDigest: `sha256:${"3".repeat(64)}`,
    network: "off",
    cache: "fresh",
    boundary: "wasm-snapshot-local",
    path: `cmd/${target}`,
    output: `out/${target}`,
    requires: "regular-executable",
    limitSeconds: 120,
  });

  const obligations = targets.map((target) => ({
    id: `o-${target}`,
    target,
    method: "G-BUILD",
    methodRevision: "lab/1",
    rule: "build.success",
    ruleRevision: "0.1.0-draft",
    platform: "linux/amd64",
    cgo: 0,
    tags: [],
    flags: ["-mod=readonly", "-trimpath"],
    toolchain: "go1.27.2",
    moduleDigest: `sha256:${"3".repeat(64)}`,
    network: "off",
    cache: "fresh",
    boundary: "wasm-snapshot-local",
    path: `cmd/${target}`,
    output: `out/${target}`,
    requires: "regular-executable",
    limitSeconds: 120,
    providerBinding,
  }));

  const policyBundle = {
    schema: "policy-bundle/2",
    path: "synth.lab/policy-b06",
    revision: "1.0.0",
    obligations,
  };
  const policyBundleBytes = enc(policyBundle);
  const policyBundleDigest = canonicalDigest(policyBundle);

  const packObj = {
    schema: "factory-pack/1",
    path: "factory.lab/pack-b06",
    revision: "1.0.0",
    desired: lockRes.desiredDigest,
    lock: lockRes.lockDigest,
    markers: [{ type: marker.type, revision: marker.revision, digest: markerDigest }],
    policy: policyBundleDigest,
  };
  const packBytes = enc(packObj);
  const packDigest = canonicalDigest(packObj);

  const adoptionObj = {
    schema: "adoption/1",
    id: "adopt-b06",
    issuer: "req-owner",
    policy: policyBundleDigest,
    pack: packDigest,
    scope: productId,
    state: "adopted",
  };
  const adoptionBytes = enc(adoptionObj);
  const adoptionDigest = canonicalDigest(adoptionObj);

  const bootstrapObj = {
    schema: "bootstrap/1",
    factory: "sqf-test-factory",
    pack: packDigest,
    adoption: adoptionDigest,
    scope: productId,
    mode: "locked",
    acquisition: "offline",
    execution: "core-only",
    language: "uk",
    allowLocal: ["language"],
  };
  const bootstrapBytes = enc(bootstrapObj);
  const bootstrapDigest = canonicalDigest(bootstrapObj);

  const activationObj = {
    schema: "activation/1",
    id: `act-${productId}`,
    adoption: adoptionDigest,
    product: productId,
    scope: productId,
    state: "active",
  };
  const activationBytes = enc(activationObj);

  const trust = {
    trustedBootstrapDigest: bootstrapDigest,
    authorizedAdopters: ["req-owner"],
    expectedProduct: productId,
    expectedScope: productId,
    expectedActivationId: activationObj.id,
  };

  const boot = verifyAndPrepareBootstrap({
    trust,
    bootstrapBytes,
    packBytes,
    policyBundleBytes,
    markersBytes: enc([marker]),
    adoptionBytes,
    activationBytes,
    desiredBytes,
    resolutionPolicyBytes,
    catalogBytes,
    blobs,
    worktreeRoot: repoDir,
    contextDigest: captured.subject.manifestDigest,
  });
  assert.equal(boot.ok, true, `verifyAndPrepareBootstrap failed: ${JSON.stringify(boot)}`);

  const projected = projectToBuildSubjectV1(captured.subject);
  assert.equal(projected.ok, true);

  const rule = {
    schema: "lab.build.rule/1",
    ruleId: "build.success",
    revision: "0.1.0-draft",
    semantics: "lab/1",
    criterion: "all-prescribed-targets-with-required-output",
  };
  const method = {
    schema: "lab.build.method/1",
    methodId: "G-BUILD",
    revision: "lab/1",
    input: "lab.build.request/1",
    output: "lab.build.fact/1",
    unit: "target",
    host: platform,
    platform: "linux/amd64",
    capabilities: ["compile", "inspect"],
    limitations: ["synthetic", "no-go-sdk"],
  };
  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-b06",
    definitionDigest: sha256PrefixedBytes(encodeBuildRule(rule)),
    policyDigest: boot.policyBundleDigest,
    scope: "module",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets,
  };
  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(projected.subject));
  const inventoryDigest = sha256PrefixedBytes(utf8Encode(JSON.stringify(targets)));
  const methodRef = sha256PrefixedBytes(encodeBuildMethod(method));
  const requirementRef = sha256PrefixedBytes(encodeBuildRequirement(requirement));

  const requests = targets.map((target) => {
    const context = makeCtx(target);
    return {
      schema: "lab.build.request/1",
      binding: {
        run: runId,
        requestId: target === targets[0] ? requestId : `req-${variant}-${target}-${attempt}`,
        attempt,
        pointVersion,
        obligationId: `o-${target}`,
        target,
        subjectDigest,
        expectedInventoryDigest: inventoryDigest,
        contextDigest: sha256PrefixedBytes(encodeBuildContextBytes(context)),
        methodRef,
        requirementRef,
        providerBinding,
        lockDigest: boot.lockDigest,
        authorizationRef: authorizationId,
      },
      context,
    };
  });

  const plan = {
    rule,
    method,
    requirement,
    subject: projected.subject,
    stop: null,
    requests,
  };

  const authorization = {
    schema: "sqf.provider.authorization/1",
    authorizationId,
    owner,
    purpose,
    issuedAtMs: nowMs - 1000,
    expiresAtMs,
    revoked,
    allowedRights,
    run: runId,
    requestId: requests[0].binding.requestId,
    attempt,
    pointVersion,
    obligationId: requests[0].binding.obligationId,
    target: requests[0].binding.target,
    subjectDigest,
    policyDigest: boot.policyBundleDigest,
    lockDigest: boot.lockDigest,
    providerBinding,
    providerArtifactDigest: wasmDigest,
    profileId: "wasm-snapshot-local/1",
    maxInputBytes: 65536,
    maxOutputBytes: 4096,
    maxWallMs: 3000,
    maxMemoryBytes: 64 * 1024 * 1024,
  };

  return {
    repoDir,
    captured,
    bootstrap: boot,
    plan,
    request: requests[0],
    requests,
    providerRootPath,
    wasmBytes,
    wasmDigest,
    authorization,
    nowMs,
  };
}

test("1. two compatible Wasm providers (alpha & beta) run through same Core with distinct bytes and checksums", async () => {
  const fA = makeFixture({ variant: "alpha" });
  const fB = makeFixture({ variant: "beta" });
  assert.notDeepEqual(fA.wasmBytes, fB.wasmBytes);
  assert.notEqual(fA.wasmDigest, fB.wasmDigest);

  try {
    const resA = await runBuildVerificationProvider({
      worktreeRoot: fA.repoDir,
      capturedGitRoot: fA.captured.gitRoot,
      runId: "run-b06-1",
      bootstrap: fA.bootstrap,
      localSubject: fA.captured.subject,
      plan: fA.plan,
      request: fA.request,
      providerRootPath: fA.providerRootPath,
      providerArtifactBytes: fA.wasmBytes,
      authorization: fA.authorization,
      expectedAuthorizationRef: fA.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fA.nowMs },
      wireMode: "emit-valid",
      wirePayloadText: "input-one",
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(resA.ok, true, JSON.stringify(resA));
    assert.equal(resA.startCount, 1);
    assert.equal(resA.exitCount, 1);
    assert.equal(resA.containmentState, "closed");
    assert.equal(resA.receipt.artifactDigest, fA.wasmDigest);
    assert.equal(resA.receipt.providerBinding, "synth.provider.alpha/build-check");
    assert.equal(resA.evaluation.report.evaluationState, "Completed");
    assert.equal(resA.evaluation.report.outcome, "Pass");
    assert.equal(resA.evaluation.uses[0].assurance, "simulated");
    assert.equal(resA.evaluation.uses[0].freshness, "fixture-only");
    assert.equal(resA.boundary.wasmImportsCount, 0);
    assert.equal(resA.boundary.wasi, false);

    // Provider B with different input payload changes observable output checksum.
    const resB = await runBuildVerificationProvider({
      worktreeRoot: fB.repoDir,
      capturedGitRoot: fB.captured.gitRoot,
      runId: "run-b06-1",
      bootstrap: fB.bootstrap,
      localSubject: fB.captured.subject,
      plan: fB.plan,
      request: fB.request,
      providerRootPath: fB.providerRootPath,
      providerArtifactBytes: fB.wasmBytes,
      authorization: fB.authorization,
      expectedAuthorizationRef: fB.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fB.nowMs },
      wireMode: "emit-valid",
      wirePayloadText: "input-two-different",
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(resB.ok, true, JSON.stringify(resB));
    assert.equal(resB.receipt.artifactDigest, fB.wasmDigest);
    assert.equal(resB.receipt.providerBinding, "synth.provider.beta/build-check");
    assert.notEqual(resA.delivery.material.digest, resB.delivery.material.digest);
    assert.notEqual(resA.receipt.rawOutputDigest, resB.receipt.rawOutputDigest);
    assert.notEqual(resA.receipt.rawOutputDigest, resA.receipt.structuralDigest);
    assert.notEqual(resA.receipt.rawOutputDigest, resA.receipt.artifactDigest);

    // Offline replay returns startCount=0 and does not grant new authorization.
    const replay = replayPublishedBuildRunOffline(fA.repoDir, "run-b06-1");
    assert.equal(replay.ok, true, JSON.stringify(replay));
    assert.equal(replay.startCount, 0);
    assert.equal(replay.grantsNewAuthorization, false);
    assert.equal(replay.report.outcome, "Pass");
  } finally {
    fs.rmSync(fA.repoDir, { recursive: true, force: true });
    fs.rmSync(fB.repoDir, { recursive: true, force: true });
  }
});

test("2. independently confirmed missing-output defect yields Fail (with synthetic markers)", async () => {
  const f = makeFixture({ variant: "alpha" });
  try {
    const res = await runBuildVerificationProvider({
      worktreeRoot: f.repoDir,
      capturedGitRoot: f.captured.gitRoot,
      runId: "run-b06-1",
      bootstrap: f.bootstrap,
      localSubject: f.captured.subject,
      plan: f.plan,
      request: f.request,
      providerRootPath: f.providerRootPath,
      providerArtifactBytes: f.wasmBytes,
      authorization: f.authorization,
      expectedAuthorizationRef: f.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => f.nowMs },
      wireMode: "emit-missing-output",
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.delivery.fact.origin, "synthetic");
    assert.equal(res.delivery.fact.output, "absent");
    assert.equal(res.evaluation.report.evaluationState, "Completed");
    assert.equal(res.evaluation.report.outcome, "Fail");
    assert.equal(res.evaluation.uses[0].freshness, "fixture-only");
  } finally {
    fs.rmSync(f.repoDir, { recursive: true, force: true });
  }
});

test("3. pre-launch refusals: excessive rights, Wasm with imports, tampered bytes, expired (equality), revoked, foreign mandate", async () => {
  // Excessive manifest requested rights
  const fExcessReq = makeFixture({ requestedRights: ["readSnapshot", "network"] });
  // Excessive authorization allowed rights
  const fExcessAllow = makeFixture({ allowedRights: ["readSnapshot", "secrets"] });
  // Wasm module with non-zero import
  const fImports = makeFixture({ artifactBytesOverride: buildWasmModuleWithOneImport() });
  // Normal fixture for tampering / expiry / revoke tests
  const fNorm = makeFixture();

  try {
    for (const [label, fixture, overrides] of [
      ["excess requested rights", fExcessReq, {}],
      ["excess allowed rights", fExcessAllow, {}],
      ["wasm with imports", fImports, {}],
      [
        "tampered wasm bytes",
        fNorm,
        {
          providerArtifactBytes: (() => {
            const copy = Uint8Array.from(fNorm.wasmBytes);
            copy[copy.length - 1] ^= 0xff;
            return copy;
          })(),
        },
      ],
      ["expired at exact boundary (equality)", fNorm, { clock: { nowMs: () => fNorm.authorization.expiresAtMs } }],
      [
        "revoked authorization",
        fNorm,
        { authorization: { ...fNorm.authorization, revoked: true } },
      ],
      ["wrong expectedAuthorizationRef", fNorm, { expectedAuthorizationRef: "foreign-auth" }],
      ["wrong expectedPointVersion", fNorm, { expectedPointVersion: "p99" }],
    ]) {
      const res = await runBuildVerificationProvider({
        worktreeRoot: fixture.repoDir,
        capturedGitRoot: fixture.captured.gitRoot,
        runId: "run-b06-1",
        bootstrap: fixture.bootstrap,
        localSubject: fixture.captured.subject,
        plan: fixture.plan,
        request: fixture.request,
        providerRootPath: fixture.providerRootPath,
        providerArtifactBytes: fixture.wasmBytes,
        authorization: fixture.authorization,
        expectedAuthorizationRef: fixture.authorization.authorizationId,
        expectedPointVersion: "p1",
        clock: { nowMs: () => fixture.nowMs },
        wireMode: "emit-valid",
        ledger: new InMemoryAttemptLedger(),
        ...overrides,
      });
      assert.equal(res.ok, false, `${label} should refuse`);
      assert.equal(res.stage, "pre-launch", `${label} must refuse pre-launch`);
      assert.equal(res.startCount, 0, `${label} must have 0 launches`);
      assert.equal(res.bytesTransferred, 0, `${label} must transfer 0 bytes`);
      assert.equal(res.evaluationState, "Not Evaluated");
      assert.equal("outcome" in res.report, false, `${label} Not Evaluated report must omit outcome`);
    }
  } finally {
    fs.rmSync(fExcessReq.repoDir, { recursive: true, force: true });
    fs.rmSync(fExcessAllow.repoDir, { recursive: true, force: true });
    fs.rmSync(fImports.repoDir, { recursive: true, force: true });
    fs.rmSync(fNorm.repoDir, { recursive: true, force: true });
  }
});

test("4. concurrent parallel race, single-use mandate, and durable FileAttemptLedger block reuse", async () => {
  const f = makeFixture();
  const ledgerDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b06-ledger-"));
  const ledger = new FileAttemptLedger(ledgerDir);
  try {
    const common = {
      worktreeRoot: f.repoDir,
      capturedGitRoot: f.captured.gitRoot,
      runId: "run-b06-1",
      bootstrap: f.bootstrap,
      localSubject: f.captured.subject,
      plan: f.plan,
      request: f.request,
      providerRootPath: f.providerRootPath,
      providerArtifactBytes: f.wasmBytes,
      authorization: f.authorization,
      expectedAuthorizationRef: f.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => f.nowMs },
      wireMode: "emit-valid",
      ledger,
    };

    const [r1, r2] = await Promise.all([
      runBuildVerificationProvider(common),
      runBuildVerificationProvider(common),
    ]);
    const successes = [r1, r2].filter((r) => r.ok);
    const refusals = [r1, r2].filter((r) => !r.ok);
    assert.equal(successes.length, 1);
    assert.equal(refusals.length, 1);
    assert.equal(refusals[0].stage, "pre-launch");
    assert.equal(refusals[0].startCount, 0);

    // Simulate fresh process restart with new FileAttemptLedger pointing to same dir.
    const ledgerAfterRestart = new FileAttemptLedger(ledgerDir);
    const r3 = await runBuildVerificationProvider({ ...common, ledger: ledgerAfterRestart });
    assert.equal(r3.ok, false);
    assert.equal(r3.stage, "pre-launch");
    assert.equal(r3.startCount, 0);
  } finally {
    fs.rmSync(f.repoDir, { recursive: true, force: true });
    fs.rmSync(ledgerDir, { recursive: true, force: true });
  }
});

test("5. real timeout (worker.terminate), AbortSignal cancellation, Wasm trap, late response, and containment-open", async () => {
  const makeFresh = (suffix, extraAuth = {}) => {
    const fx = makeFixture({ authorizationId: `auth-${suffix}`, attempt: 1, runId: `run-${suffix}` });
    return { fx, auth: { ...fx.authorization, ...extraAuth } };
  };

  // Real infinite loop timeout + confirmed terminate
  const { fx: fxTimeout, auth: authTimeout } = makeFresh("timeout", { maxWallMs: 80 });
  try {
    const rTimeout = await runBuildVerificationProvider({
      worktreeRoot: fxTimeout.repoDir,
      capturedGitRoot: fxTimeout.captured.gitRoot,
      runId: "run-timeout",
      bootstrap: fxTimeout.bootstrap,
      localSubject: fxTimeout.captured.subject,
      plan: fxTimeout.plan,
      request: fxTimeout.request,
      providerRootPath: fxTimeout.providerRootPath,
      providerArtifactBytes: fxTimeout.wasmBytes,
      authorization: authTimeout,
      expectedAuthorizationRef: authTimeout.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fxTimeout.nowMs },
      wireMode: "hang",
      publish: false,
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rTimeout.ok, false);
    assert.equal(rTimeout.stage, "execution");
    assert.equal(rTimeout.reason, "timeout");
    assert.equal(rTimeout.containmentState, "closed");
    assert.equal(rTimeout.startCount, 1);
    assert.equal(rTimeout.exitCount, 1);

    const { fx: fxTrap, auth: authTrap } = makeFresh("trap");
    const rTrap = await runBuildVerificationProvider({
      worktreeRoot: fxTrap.repoDir,
      capturedGitRoot: fxTrap.captured.gitRoot,
      runId: "run-trap",
      bootstrap: fxTrap.bootstrap,
      localSubject: fxTrap.captured.subject,
      plan: fxTrap.plan,
      request: fxTrap.request,
      providerRootPath: fxTrap.providerRootPath,
      providerArtifactBytes: fxTrap.wasmBytes,
      authorization: authTrap,
      expectedAuthorizationRef: authTrap.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fxTrap.nowMs },
      wireMode: "trap",
      publish: false,
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rTrap.ok, false);
    assert.equal(rTrap.reason, "provider-trap");
    assert.equal(rTrap.containmentState, "closed");
    assert.equal(rTrap.exitCount, 1);
    fs.rmSync(fxTrap.repoDir, { recursive: true, force: true });

    // Real AbortSignal cancellation mid-hang (wait until worker is running)
    const { fx: fxCancel, auth: authCancel } = makeFresh("cancel");
    const ac = new AbortController();
    const cancelTimer = setTimeout(() => ac.abort(), 400);
    const rCancel = await runBuildVerificationProvider({
      worktreeRoot: fxCancel.repoDir,
      capturedGitRoot: fxCancel.captured.gitRoot,
      runId: "run-cancel",
      bootstrap: fxCancel.bootstrap,
      localSubject: fxCancel.captured.subject,
      plan: fxCancel.plan,
      request: fxCancel.request,
      providerRootPath: fxCancel.providerRootPath,
      providerArtifactBytes: fxCancel.wasmBytes,
      authorization: authCancel,
      expectedAuthorizationRef: authCancel.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fxCancel.nowMs },
      wireMode: "hang",
      signal: ac.signal,
      publish: false,
      ledger: new InMemoryAttemptLedger(),
    });
    clearTimeout(cancelTimer);
    assert.equal(rCancel.ok, false);
    assert.ok(rCancel.reason === "cancelled" || rCancel.reason === "cancelled_before_launch");
    if (rCancel.reason === "cancelled") {
      assert.equal(rCancel.containmentState, "closed");
    }
    fs.rmSync(fxCancel.repoDir, { recursive: true, force: true });

    // Containment-open when close cannot be confirmed
    const { fx: fxOpen, auth: authOpen } = makeFresh("open");
    const rOpen = await runBuildVerificationProvider({
      worktreeRoot: fxOpen.repoDir,
      capturedGitRoot: fxOpen.captured.gitRoot,
      runId: "run-open",
      bootstrap: fxOpen.bootstrap,
      localSubject: fxOpen.captured.subject,
      plan: fxOpen.plan,
      request: fxOpen.request,
      providerRootPath: fxOpen.providerRootPath,
      providerArtifactBytes: fxOpen.wasmBytes,
      authorization: authOpen,
      expectedAuthorizationRef: authOpen.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fxOpen.nowMs },
      wireMode: "hang",
      simulateTerminateFailure: true,
      publish: false,
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rOpen.ok, false);
    assert.equal(rOpen.reason, "containment_open");
    assert.equal(rOpen.containmentState, "containment-open");
    assert.equal(rOpen.exitCount, 0);
    fs.rmSync(fxOpen.repoDir, { recursive: true, force: true });

    // Deterministic clock: receipt at exact deadline (equality) is rejected as late_response
    const { fx: fxLate, auth: authLate } = makeFresh("late");
    let tick = 0;
    const rLate = await runBuildVerificationProvider({
      worktreeRoot: fxLate.repoDir,
      capturedGitRoot: fxLate.captured.gitRoot,
      runId: "run-late",
      bootstrap: fxLate.bootstrap,
      localSubject: fxLate.captured.subject,
      plan: fxLate.plan,
      request: fxLate.request,
      providerRootPath: fxLate.providerRootPath,
      providerArtifactBytes: fxLate.wasmBytes,
      authorization: authLate,
      expectedAuthorizationRef: authLate.authorizationId,
      expectedPointVersion: "p1",
      clock: {
        nowMs: () => {
          tick += 1;
          return tick <= 3 ? fxLate.nowMs : authLate.expiresAtMs; // equality at receipt
        },
      },
      wireMode: "emit-valid",
      publish: false,
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rLate.ok, false);
    assert.equal(rLate.reason, "late_response");
    fs.rmSync(fxLate.repoDir, { recursive: true, force: true });
  } finally {
    fs.rmSync(fxTimeout.repoDir, { recursive: true, force: true });
  }
});

test("6. empty stream, oversized output, duplicate JSON key, unknown schema version, foreign attempt", async () => {
  const cases = [
    ["empty stream", "empty", undefined, "empty_output"],
    ["oversized output", "oversized", undefined, "output-limit-exceeded"],
    ["duplicate JSON key", "duplicate-key", undefined, "duplicate-json-key"],
    [
      "unknown schema version",
      "emit-valid",
      utf8Encode(JSON.stringify({ schema: "sqf.provider.wire-response/99" })),
      "schema-version-mismatch",
    ],
    [
      "foreign attempt correlation",
      "emit-valid",
      utf8Encode(
        JSON.stringify({
          schema: "sqf.provider.wire-response/1",
          run: "run-b06-1",
          requestId: "req-alpha-1",
          attempt: 99,
          providerId: 1,
          inputChecksumHex: "00000000",
          inputLen: 1,
          outputState: "present",
          exitCode: 0,
          diagnostic: null,
          materialText: "x",
        }),
      ),
      "correlation_mismatch",
    ],
  ];

  for (const [label, wireMode, overrideRawOutputBytes, expectedReason] of cases) {
    const f = makeFixture({ variant: "alpha" });
    try {
      const res = await runBuildVerificationProvider({
        worktreeRoot: f.repoDir,
        capturedGitRoot: f.captured.gitRoot,
        runId: "run-b06-1",
        bootstrap: f.bootstrap,
        localSubject: f.captured.subject,
        plan: f.plan,
        request: f.request,
        providerRootPath: f.providerRootPath,
        providerArtifactBytes: f.wasmBytes,
        authorization: f.authorization,
        expectedAuthorizationRef: f.authorization.authorizationId,
        expectedPointVersion: "p1",
        clock: { nowMs: () => f.nowMs },
        wireMode,
        ...(overrideRawOutputBytes !== undefined ? { overrideRawOutputBytes, allowTestWireOverride: true } : {}),
        publish: false,
        ledger: new InMemoryAttemptLedger(),
      });
      assert.equal(res.ok, false, `${label} should fail`);
      assert.equal(res.reason, expectedReason, `${label} reason mismatch`);
    } finally {
      fs.rmSync(f.repoDir, { recursive: true, force: true });
    }
  }
});

test("7. mutating worktree during run blocks publish and preserves previous latest; two targets partial stays Inconclusive", async () => {
  // First publish a valid run-1
  const f = makeFixture({ variant: "alpha", runId: "run-stable-1" });
  try {
    const ok1 = await runBuildVerificationProvider({
      worktreeRoot: f.repoDir,
      capturedGitRoot: f.captured.gitRoot,
      runId: "run-stable-1",
      bootstrap: f.bootstrap,
      localSubject: f.captured.subject,
      plan: f.plan,
      request: f.request,
      providerRootPath: f.providerRootPath,
      providerArtifactBytes: f.wasmBytes,
      authorization: f.authorization,
      expectedAuthorizationRef: f.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => f.nowMs },
      wireMode: "emit-valid",
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(ok1.ok, true);
    const prevLatest = readAndVerifyLatestRun(f.repoDir);
    assert.equal(prevLatest.ok, true);
    assert.equal(prevLatest.pointer.runId, "run-stable-1");

    // Mutate worktree mid-flight before publication: fails publish and keeps latest == run-stable-1!
    const ok2 = await runBuildVerificationProvider({
      worktreeRoot: f.repoDir,
      capturedGitRoot: f.captured.gitRoot,
      runId: "run-stable-1",
      bootstrap: f.bootstrap,
      localSubject: f.captured.subject,
      plan: f.plan,
      request: f.request,
      providerRootPath: f.providerRootPath,
      providerArtifactBytes: f.wasmBytes,
      authorization: { ...f.authorization, authorizationId: f.authorization.authorizationId },
      expectedAuthorizationRef: f.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => f.nowMs },
      wireMode: "emit-valid",
      onBeforePublish: () => {
        fs.writeFileSync(path.join(f.repoDir, "drift.txt"), "mutated\n");
      },
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(ok2.ok, false);
    const afterLatest = readAndVerifyLatestRun(f.repoDir);
    assert.equal(afterLatest.ok, true);
    assert.equal(afterLatest.pointer.runId, "run-stable-1");
  } finally {
    fs.rmSync(f.repoDir, { recursive: true, force: true });
  }

  // Two targets, only one delivered -> Inconclusive with missing=["worker"]
  const fTwo = makeFixture({ targets: ["app", "worker"], runId: "run-two-1" });
  try {
    const res = await runBuildVerificationProvider({
      worktreeRoot: fTwo.repoDir,
      capturedGitRoot: fTwo.captured.gitRoot,
      runId: "run-two-1",
      bootstrap: fTwo.bootstrap,
      localSubject: fTwo.captured.subject,
      plan: fTwo.plan,
      request: fTwo.requests[0],
      providerRootPath: fTwo.providerRootPath,
      providerArtifactBytes: fTwo.wasmBytes,
      authorization: fTwo.authorization,
      expectedAuthorizationRef: fTwo.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => fTwo.nowMs },
      wireMode: "emit-valid",
      publish: false,
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(res.ok, true, JSON.stringify(res));
    assert.equal(res.evaluation.report.outcome, "Inconclusive");
    assert.deepEqual(res.evaluation.report.expected, ["app", "worker"]);
    assert.deepEqual(res.evaluation.report.observed, ["app"]);
    assert.deepEqual(res.evaluation.report.missing, ["worker"]);
  } finally {
    fs.rmSync(fTwo.repoDir, { recursive: true, force: true });
  }
});

test("8. conflict preservation is deterministic in both A/B and B/A delivery orders", () => {
  const f = makeFixture({ variant: "alpha", targets: ["app"] });
  try {
    const makeDeliv = (text, output) => {
      const matBytes = utf8Encode(text);
      const matDigest = sha256PrefixedBytes(matBytes);
      const fact = {
        schema: "lab.build.fact/1",
        binding: f.request.binding,
        messageId: "msg-conflict-1",
        origin: "synthetic",
        actualSubject: f.request.binding.subjectDigest,
        actualTarget: "app",
        actualContext: f.request.context,
        host: f.plan.method.host,
        methodRevision: f.plan.method.revision,
        started: true,
        terminalState: "exit",
        exitCode: output === "present" ? 0 : 2,
        signal: null,
        timeout: false,
        wrapperExit: 0,
        diagnostic: null,
        output,
        materialRef: matDigest,
      };
      const payloadDigest = sha256PrefixedBytes(encodeBuildFact(fact));
      const material = {
        schema: "lab.build.material/1",
        digest: matDigest,
        size: matBytes.byteLength,
        mediaType: "application/octet-stream",
        producer: f.request.binding.providerBinding,
        sourceAttempt: f.request.binding.attempt,
        complete: output === "present",
        redactions: [],
        derivedFrom: [],
        retention: "fixture",
        storageRef: "inline",
        base64: Buffer.from(matBytes).toString("base64"),
      };
      const inspection = {
        schema: "lab.build.inspection/1",
        payloadDigest,
        before: [],
        after: output === "present" ? [{ path: f.request.context.output, kind: "regular", mode: "0755", size: matBytes.byteLength, digest: matDigest, fresh: true, format: "synthetic", arch: "amd64", goMetadata: "none" }] : [],
        complete: true,
        beforeCleanup: true,
        cause: output === "present" ? null : "missing-target-output",
      };
      return { delivery: { fact, payloadDigest, material }, inspection };
    };

    const a = makeDeliv("variant-A", "present");
    const b = makeDeliv("variant-B", "absent");

    const ab = evaluateBuildSuccess({
      plan: f.plan,
      deliveries: [a.delivery, b.delivery],
      review: { inspections: [a.inspection, b.inspection] },
      bootstrap: f.bootstrap,
    });
    const ba = evaluateBuildSuccess({
      plan: f.plan,
      deliveries: [b.delivery, a.delivery],
      review: { inspections: [b.inspection, a.inspection] },
      bootstrap: f.bootstrap,
    });
    assert.equal(ab.report.outcome, "Inconclusive");
    assert.equal(ba.report.outcome, "Inconclusive");
    assert.deepEqual(ab.conflicts, ["msg-conflict-1"]);
    assert.deepEqual(ba.conflicts, ["msg-conflict-1"]);
  } finally {
    fs.rmSync(f.repoDir, { recursive: true, force: true });
  }
});

test("9. B-EXT-06.1 regressions: pre-launch capability/stale/context/deadline/owner/override/memory checks", async () => {
  // Wasm module without declared memory max (flags=0x00) is refused
  const unboundedWasm = new Uint8Array([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x05, 0x03, 0x01, 0x00, 0x01, // memory section: 1 mem, flags=0 (no max!), min=1
  ]);
  const memCheck = verifyWasmDeclaredMemoryLimit(unboundedWasm, 64 * 1024 * 1024);
  assert.equal(memCheck.ok, false);
  assert.equal(memCheck.reason, "wasm_memory_limit_invalid");

  // Too-tight memory budget against declared maxPages=1 is refused
  const alphaWasm = buildWasmProviderModuleBytes("alpha");
  const tightCheck = verifyWasmDeclaredMemoryLimit(alphaWasm, 32768);
  assert.equal(tightCheck.ok, false);
  assert.equal(tightCheck.reason, "memory_budget_too_small");

  // Unrelated capability, stale worktree, different request context, deadline at start,
  // wrong owner, and wire override without opt-in must all refuse PRE-LAUNCH (startCount=0).
  const f = makeFixture({ variant: "alpha" });
  try {
    const base = {
      worktreeRoot: f.repoDir,
      capturedGitRoot: f.captured.gitRoot,
      runId: f.authorization.run,
      bootstrap: f.bootstrap,
      localSubject: f.captured.subject,
      plan: f.plan,
      request: f.request,
      providerRootPath: f.providerRootPath,
      providerArtifactBytes: f.wasmBytes,
      authorization: f.authorization,
      expectedAuthorizationRef: f.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => f.nowMs },
      wireMode: "emit-valid",
    };

    const rCap = await runBuildVerificationProvider({
      ...base,
      expectedCapability: {
        id: "other-check",
        point: "verification",
        contract: "1.0.0",
        method: "build",
        methodRevision: "1.0.0",
      },
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rCap.ok, false);
    assert.equal(rCap.stage, "pre-launch");
    assert.equal(rCap.startCount, 0);
    assert.equal(rCap.reason, "capability_mismatch");

    const rOwner = await runBuildVerificationProvider({
      ...base,
      expectedAuthorizationOwner: "trusted-other-owner",
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rOwner.ok, false);
    assert.equal(rOwner.stage, "pre-launch");
    assert.equal(rOwner.startCount, 0);
    assert.equal(rOwner.reason, "authorization_owner_mismatch");

    const rCtx = await runBuildVerificationProvider({
      ...base,
      request: { ...f.request, context: { ...f.request.context, output: "dist/other" } },
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rCtx.ok, false);
    assert.equal(rCtx.stage, "pre-launch");
    assert.equal(rCtx.startCount, 0);
    assert.equal(rCtx.reason, "BINDING_MISMATCH");

    const rOverride = await runBuildVerificationProvider({
      ...base,
      overrideRawOutputBytes: utf8Encode("{}"),
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rOverride.ok, false);
    assert.equal(rOverride.stage, "pre-launch");
    assert.equal(rOverride.startCount, 0);
    assert.equal(rOverride.reason, "wire_override_forbidden");

    let tick = 0;
    const rDeadline = await runBuildVerificationProvider({
      ...base,
      clock: { nowMs: () => (tick++ === 0 ? f.nowMs : f.authorization.expiresAtMs) },
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rDeadline.ok, false);
    assert.equal(rDeadline.stage, "pre-launch");
    assert.equal(rDeadline.startCount, 0);
    assert.equal(rDeadline.reason, "deadline_expired");

    fs.appendFileSync(path.join(f.repoDir, "go.mod"), "// pre-start drift\n");
    const rStale = await runBuildVerificationProvider({
      ...base,
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(rStale.ok, false);
    assert.equal(rStale.stage, "pre-launch");
    assert.equal(rStale.startCount, 0);
    assert.equal(rStale.reason, "stale_worktree_subject");
  } finally {
    fs.rmSync(f.repoDir, { recursive: true, force: true });
  }
});

test("10. B-EXT-06.1 regressions: revoke/abort/lock-change after worker keep previous latest; raw digest & offline recompute", async () => {
  const f1 = makeFixture({ variant: "alpha", runId: "run-keep-1", authorizationId: "auth-keep-1" });
  try {
    // First valid run establishes latest = run-keep-1
    const ok1 = await runBuildVerificationProvider({
      worktreeRoot: f1.repoDir,
      capturedGitRoot: f1.captured.gitRoot,
      runId: "run-keep-1",
      bootstrap: f1.bootstrap,
      localSubject: f1.captured.subject,
      plan: f1.plan,
      request: f1.request,
      providerRootPath: f1.providerRootPath,
      providerArtifactBytes: f1.wasmBytes,
      authorization: f1.authorization,
      expectedAuthorizationRef: f1.authorization.authorizationId,
      expectedPointVersion: "p1",
      clock: { nowMs: () => f1.nowMs },
      wireMode: "emit-valid",
      wirePayloadText: "replay-probe",
      ledger: new InMemoryAttemptLedger(),
    });
    assert.equal(ok1.ok, true);

    // Compare receipt rawOutputDigest with direct worker execution on same input
    const directWorker = await executeWasmProviderInWorker({
      wasmBytes: f1.wasmBytes,
      inputBytes: encodeWasmInputBytes("emit-valid", "replay-probe"),
      maxOutputBytes: 4096,
      maxWallMs: 3000,
      terminateGraceMs: 1000,
    });
    assert.equal(ok1.receipt.rawOutputSize, directWorker.rawOutput.byteLength);
    assert.equal(ok1.receipt.rawOutputDigest, sha256PrefixedBytes(directWorker.rawOutput));
    assert.notEqual(ok1.receipt.rawOutputDigest, ok1.receipt.wireOutputDigest);
    assert.notEqual(ok1.receipt.rawOutputDigest, ok1.receipt.materialDigest);

    // Receipt, boundary, raw output, deliveries, and review are all inside atomic complete.json
    const runDir = ok1.published.runDir;
    const completeJson = JSON.parse(fs.readFileSync(path.join(runDir, "complete.json"), "utf8"));
    const recordedPaths = completeJson.files.map((x) => x.path);
    for (const reqFile of [
      "provider-boundary.json",
      "provider-receipt.json",
      "provider-raw-output.b64",
      "build-deliveries.json",
      "build-review.json",
      "build-uses.json",
      "build-report.json",
    ]) {
      assert.ok(recordedPaths.includes(reqFile), `missing ${reqFile} in complete.json`);
    }

    // Offline replay recomputes uses & report with zero launches
    const replayOk = replayPublishedBuildRunOffline(f1.repoDir, "run-keep-1");
    assert.equal(replayOk.ok, true, JSON.stringify(replayOk));
    assert.equal(replayOk.startCount, 0);
    assert.equal(replayOk.grantsNewAuthorization, false);
    assert.ok(Array.isArray(replayOk.recomputedUses) && replayOk.recomputedUses.length === 1);
    assert.equal(replayOk.recomputedReport.outcome, "Pass");

    // Attempt a second runId with mutation in beforeLatestUpdateHook -> preserves latest == run-keep-1
    const makeSameRepoSecondRun = (runId, authId, mutator) => {
      const captured2 = captureLocalSubject({ startDir: f1.repoDir, productId: "synth-b06-product" });
      assert.equal(captured2.ok, true);
      const proj = projectToBuildSubjectV1(captured2.subject);
      assert.equal(proj.ok, true);
      const ctx = f1.request.context;
      const req2 = {
        schema: "lab.build.request/1",
        binding: {
          ...f1.request.binding,
          run: runId,
          requestId: `req-${runId}`,
          authorizationRef: authId,
        },
        context: ctx,
      };
      const plan2 = { ...f1.plan, subject: proj.subject, requests: [req2] };
      const auth2 = {
        ...f1.authorization,
        authorizationId: authId,
        run: runId,
        requestId: req2.binding.requestId,
      };
      const ac = new AbortController();
      return runBuildVerificationProvider({
        worktreeRoot: f1.repoDir,
        capturedGitRoot: captured2.gitRoot,
        runId,
        bootstrap: f1.bootstrap,
        localSubject: captured2.subject,
        plan: plan2,
        request: req2,
        providerRootPath: f1.providerRootPath,
        providerArtifactBytes: f1.wasmBytes,
        authorization: auth2,
        expectedAuthorizationRef: authId,
        expectedPointVersion: "p1",
        clock: { nowMs: () => f1.nowMs },
        wireMode: "emit-valid",
        signal: ac.signal,
        onBeforePublish: () => mutator({ auth2, ac }),
        ledger: new InMemoryAttemptLedger(),
      });
    };

    const rRevoked = await makeSameRepoSecondRun("run-revoked-2", "auth-revoked-2", ({ auth2 }) => {
      auth2.revoked = true;
    });
    assert.equal(rRevoked.ok, false);
    assert.equal(rRevoked.reason, "authorization_revoked");
    assert.equal(rRevoked.containmentState, "closed");

    const rAborted = await makeSameRepoSecondRun("run-aborted-3", "auth-aborted-3", ({ ac }) => {
      ac.abort();
    });
    assert.equal(rAborted.ok, false);
    assert.equal(rAborted.reason, "cancelled_before_publish");
    assert.equal(rAborted.containmentState, "closed");

    assert.equal(readAndVerifyLatestRun(f1.repoDir).pointer.runId, "run-keep-1");

    // Tamper with provider-raw-output.b64 and verify offline replay rejects mismatch
    fs.writeFileSync(path.join(runDir, "provider-raw-output.b64"), Buffer.from("tampered").toString("base64"));
    const replayBad = replayPublishedBuildRunOffline(f1.repoDir, "run-keep-1");
    assert.equal(replayBad.ok, false);
  } finally {
    fs.rmSync(f1.repoDir, { recursive: true, force: true });
  }
});

for (const scenario of ["deadline during claim", "revocation during claim", "revocation while running"]) {
  test(scenario, async () => {
    const f = makeFixture();
    const ledger = new InMemoryAttemptLedger();
    const active = scenario === "revocation while running";
    let timer;
    try {
      const claim = ledger.claimAtomic.bind(ledger);
      ledger.claimAtomic = (args) => {
        const result = claim(args);
        if (result.ok && scenario === "deadline during claim") f.nowMs = f.authorization.expiresAtMs;
        if (result.ok && scenario === "revocation during claim") f.authorization.revoked = true;
        return result;
      };
      if (active) {
        f.authorization.maxWallMs = 1500;
        const start = ledger.incrementStart.bind(ledger);
        ledger.incrementStart = (id) => {
          timer = setTimeout(() => { f.authorization.revoked = true; }, 100);
          return start(id);
        };
      }
      const res = await runBuildVerificationProvider({
        worktreeRoot: f.repoDir,
        capturedGitRoot: f.captured.gitRoot,
        runId: f.authorization.run,
        bootstrap: f.bootstrap,
        localSubject: f.captured.subject,
        plan: f.plan,
        request: f.request,
        providerRootPath: f.providerRootPath,
        providerArtifactBytes: f.wasmBytes,
        authorization: f.authorization,
        expectedAuthorizationRef: f.authorization.authorizationId,
        expectedPointVersion: "p1",
        clock: { nowMs: () => f.nowMs },
        wireMode: active ? "hang" : "emit-valid",
        ledger,
      });
      assert.equal(res.ok, false);
      assert.equal(readAndVerifyLatestRun(f.repoDir).ok, false);
      assert.equal(ledger.getState(f.authorization.authorizationId),
        scenario === "deadline during claim" ? "timeout" : "revoked");
      if (active) {
        assert.equal(res.startCount, 1);
        assert.equal(res.exitCount, 1);
        assert.equal(res.containmentState, "closed");
        assert.equal(res.receipt.terminalReason, "revoked");
      } else {
        assert.equal(res.stage, "pre-launch");
        assert.equal(res.startCount, 0);
        assert.equal(res.bytesTransferred, 0);
      }
    } finally {
      clearTimeout(timer);
      fs.rmSync(f.repoDir, { recursive: true, force: true });
    }
  });
}
