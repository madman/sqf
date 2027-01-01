import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BUILD_IMPORT_MANIFEST_SCHEMA,
  BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA,
  BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA,
  computeImportClaimDigest,
  encodeBuildImportManifest,
  evaluateBuildImport,
  publishBuildImportRun,
  replayBuildImportFromStore,
} from "../dist/build-import/index.js";
import {
  BUILD_SUCCESS_PROFILE_IDENTITY,
  BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST,
  BUILD_SUCCESS_PROFILE_TRIPLE,
  createBuildSuccessAuthorizedRegistry,
  createBuildSuccessProfileAuthorization,
  createBuildSuccessProfileImplementation,
  encodeBuildContextBytes,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
  evaluateAndPublishBuildSuccess,
  evaluateBuildSuccess,
  projectToBuildSubjectV1,
  scoreBuildEvidenceItems,
  sha256PrefixedBytes,
  toBuildSubjectV2,
  utf8Encode,
} from "../dist/build-success/index.js";
import {
  computeEvaluationProfileSelectionDigest,
  computeEvaluationProfileTripleDigest,
  createEvaluationProfileRegistry,
  evaluationProfileTripleKey,
  resolveAndInvokeEvaluationProfile,
  resolveEvaluationProfile,
  verifyEvaluationProfileSelectionIntegrity,
  verifyRecordedEvaluationProfileSelection,
} from "../dist/evaluation-profile/index.js";
import { canonicalDigest, canonicalJsonBytes } from "../dist/ext/index.js";
import {
  captureLocalSubject,
  readAndVerifyLatestRun,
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

function makeTempGitRepo(prefix = "sqf-b07557-") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  git(dir, ["init", "--object-format=sha256"]);
  fs.writeFileSync(path.join(dir, "go.mod"), "module example.invalid/b07557\n\ngo 1.24\n");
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
    input: "lab.build.request/1",
    output: "lab.build.fact/1",
    unit: "target",
    host: "darwin/arm64",
    platform: "linux/amd64",
    capabilities: ["compile", "inspect"],
    limitations: ["synthetic"],
  };
}

function makeContext(overrides = {}) {
  return {
    platform: "linux/amd64",
    cgo: 0,
    tags: [],
    flags: ["-mod=readonly", "-trimpath"],
    toolchain: "go1.24.0",
    moduleDigest: sha256PrefixedBytes(utf8Encode("go.mod-b07557")),
    network: "off",
    cache: "fresh",
    boundary: "local",
    path: "cmd/app",
    output: "out/app",
    requires: "regular-executable",
    limitSeconds: 120,
    ...overrides,
  };
}

function makeDirectFixture(repoDir, overrides = {}) {
  const cap = captureLocalSubject({ startDir: repoDir, productId: "b07557-app" });
  assert.equal(cap.ok, true);
  const localSubject = cap.subject;
  const projected = projectToBuildSubjectV1(localSubject);
  assert.equal(projected.ok, true);
  const subject = projected.subject;
  const rule = makeRule();
  const method = makeMethod();
  const context = makeContext();
  const targets = ["app"];
  const policyDigest = sha256PrefixedBytes(utf8Encode("policy-v2-digest"));
  const lockDigest = sha256PrefixedBytes(utf8Encode("lock-digest"));
  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-1",
    definitionDigest: sha256PrefixedBytes(encodeBuildRule(rule)),
    policyDigest,
    scope: "product",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets,
  };
  const binding = {
    run: overrides.runId ?? "run-1",
    requestId: "request-1",
    attempt: 1,
    pointVersion: "pv-1",
    obligationId: "ob-app",
    target: "app",
    subjectDigest: sha256PrefixedBytes(encodeBuildSubject(subject)),
    expectedInventoryDigest: sha256PrefixedBytes(utf8Encode(JSON.stringify(targets))),
    contextDigest: sha256PrefixedBytes(encodeBuildContextBytes(context)),
    methodRef: sha256PrefixedBytes(encodeBuildMethod(method)),
    requirementRef: sha256PrefixedBytes(encodeBuildRequirement(requirement)),
    providerBinding: "prov-1",
    lockDigest,
    authorizationRef: "auth-grant-1",
  };
  const request = { schema: "lab.build.request/1", binding, context };
  const plan = { rule, method, requirement, subject, stop: null, requests: [request] };
  const artifactBytes = utf8Encode("ELF64-synth-binary-bytes");
  const artifactDigest = sha256PrefixedBytes(artifactBytes);
  const fact = {
    schema: "lab.build.fact/1",
    binding,
    messageId: "msg-1",
    origin: "direct",
    actualSubject: overrides.actualSubject ?? binding.subjectDigest,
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
  };
  const payloadDigest = sha256PrefixedBytes(encodeBuildFact(fact));
  const delivery = {
    fact,
    payloadDigest,
    material: {
      schema: "lab.build.material/1",
      digest: artifactDigest,
      size: artifactBytes.byteLength,
      mediaType: "application/octet-stream",
      producer: "prov-1",
      sourceAttempt: 1,
      complete: true,
      redactions: [],
      derivedFrom: [],
      retention: "ephemeral",
      storageRef: "store://artifact/app",
      base64: Buffer.from(artifactBytes).toString("base64"),
    },
  };
  const inspection = {
    schema: "lab.build.inspection/1",
    payloadDigest,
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
        goMetadata: "synth",
      },
    ],
    complete: true,
    beforeCleanup: true,
    cause: null,
  };
  return {
    cap,
    localSubject,
    plan,
    delivery,
    inspection,
    review: { inspections: overrides.omitInspection ? [] : [inspection] },
    lockDigest,
    policyDigest,
  };
}

function makeImportFixture(repoDir, overrides = {}) {
  const cap = captureLocalSubject({ startDir: repoDir, productId: "b07557-app" });
  assert.equal(cap.ok, true);
  const localSubject = cap.subject;
  const subjV2 = toBuildSubjectV2(localSubject);
  const projected = projectToBuildSubjectV1(localSubject);
  assert.equal(projected.ok, true);
  const subjV1 = projected.subject;
  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(subjV1));

  const rule = makeRule();
  const method = makeMethod();
  const context = makeContext();
  const targets = ["app"];
  const policyDigest = sha256PrefixedBytes(utf8Encode("policy-v2-digest"));
  const lockDigest = sha256PrefixedBytes(utf8Encode("lock-digest"));
  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-1",
    definitionDigest: sha256PrefixedBytes(encodeBuildRule(rule)),
    policyDigest,
    scope: "product",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets,
  };
  const plan = { rule, method, requirement, subject: subjV1, stop: null, requests: [] };

  const artifactBytes = utf8Encode("ELF64-synth-binary-bytes");
  const artifactDigest = sha256PrefixedBytes(artifactBytes);
  const provBytes = utf8Encode(JSON.stringify({ source: "ci-log" }));
  const provDigest = sha256PrefixedBytes(provBytes);

  const claim = {
    claimId: "claim-1",
    messageId: "msg-1",
    obligationId: "ob-app",
    target: "app",
    actualSubject: overrides.actualSubject ?? subjectDigest,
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
      run: "hist-run-1",
      requestId: "hist-req-1",
      attempt: 1,
      provider: "hist-prov",
    },
  };

  const manifest = {
    schema: BUILD_IMPORT_MANIFEST_SCHEMA,
    importId: overrides.importId ?? "imp-1",
    importedAt: "2027-01-01T12:00:00Z",
    purpose: "historical-verification",
    origin: {
      originId: "origin-1",
      originDigest: sha256PrefixedBytes(utf8Encode("origin-1")),
      tool: "sqf-import",
      toolVersion: "1.0.0",
      host: method.host,
      provenanceRefs: [provDigest],
      observedAt: "2027-01-01T11:55:00Z",
      redactions: [],
      losses: [],
      originBindings: claim.originRef,
    },
    scope: {
      productId: subjV2.product.id,
      objectFormat: subjV2.objectFormat,
      headState: subjV2.headState,
      headOid: subjV2.headOid,
      manifestDigest: subjV2.manifestDigest,
      baseOid: subjV2.headOid,
      target: "app",
      scope: "product",
      ruleId: rule.ruleId,
      ruleRevision: rule.revision,
      methodId: method.methodId,
      methodRevision: method.revision,
      policyDigest,
      lockDigest,
    },
    files: [
      {
        role: "artifact",
        name: "app.bin",
        mediaType: "application/octet-stream",
        size: artifactBytes.byteLength,
        sha256: artifactDigest,
      },
      {
        role: "provenance",
        name: "provenance.json",
        mediaType: "application/json",
        size: provBytes.byteLength,
        sha256: provDigest,
      },
    ],
    claims: [claim],
  };

  const manifestBytes = encodeBuildImportManifest(manifest);
  const manifestRawDigest = sha256PrefixedBytes(manifestBytes);
  const claimDigest = computeImportClaimDigest(claim);
  const inspection = {
    schema: "lab.build.inspection/1",
    payloadDigest: claimDigest,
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
        goMetadata: "synth",
      },
    ],
    complete: true,
    beforeCleanup: true,
    cause: null,
  };

  const task = {
    importId: manifest.importId,
    importedAt: manifest.importedAt,
    evaluatedAt: "2027-01-01T12:05:00Z",
    allowedPurposes: ["historical-verification"],
    freshRunRequired: false,
    maxAgeSeconds: 3600,
    providerAvailable: false,
    independentAnchor: { manifestRawDigest },
    plan,
    expectedTargets: targets,
    expectedObligations: [{ obligationId: "ob-app", target: "app" }],
    expectedBaseOid: subjV2.headOid,
    expectedScope: "product",
    expectedPolicyDigest: policyDigest,
    expectedLockDigest: lockDigest,
    expectedSubjectV2: subjV2,
    expectedContext: context,
  };

  return {
    cap,
    localSubject,
    task,
    manifestBytes,
    roleBytes: {
      "app.bin": artifactBytes,
      "provenance.json": provBytes,
    },
    review: { inspections: overrides.omitInspection ? [] : [inspection] },
    lockDigest,
    planDigest: canonicalDigest(plan),
  };
}

test("P01: authorized build.success profile invoked once; direct and imported paths match legacy results", () => {
  const repoDir = makeTempGitRepo("sqf-b07557-p01-");
  try {
    let directCalls = 0;
    const directRegistry = createBuildSuccessAuthorizedRegistry();
    const d = makeDirectFixture(repoDir);
    const directLegacy = evaluateBuildSuccess({
      plan: d.plan,
      deliveries: [d.delivery],
      review: d.review,
    });
    assert.equal(directLegacy.evaluationProfileSelection, undefined);
    assert.equal(directLegacy.report.evaluationState, "Completed");
    assert.equal(directLegacy.report.outcome, "Pass");

    const directProfiled = evaluateBuildSuccess({
      plan: d.plan,
      deliveries: [d.delivery],
      review: d.review,
      evaluationProfile: {
        registry: directRegistry,
        triple: BUILD_SUCCESS_PROFILE_TRIPLE,
        selectionReason: "p01-direct",
        onBeforeInvoke: () => { directCalls += 1; },
      },
    });
    assert.equal(directCalls, 1);
    assert.deepEqual(directProfiled.report, directLegacy.report);
    assert.deepEqual(directProfiled.uses, directLegacy.uses);
    assert.ok(directProfiled.evaluationProfileSelection);
    assert.equal(directProfiled.evaluationProfileSelection.normativeOutcome, null);
    assert.equal(directProfiled.evaluationProfileSelection.coreDecisionRequired, true);
    assert.equal(directProfiled.evaluationProfileSelection.implementationDigest, BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST);

    let importCalls = 0;
    const importRegistry = createBuildSuccessAuthorizedRegistry();
    const imp = makeImportFixture(repoDir);
    const importLegacy = evaluateBuildImport({
      task: imp.task,
      manifestBytes: imp.manifestBytes,
      roleBytes: imp.roleBytes,
      review: imp.review,
    });
    assert.equal(importLegacy.ok, true);
    assert.equal(importLegacy.replayBundle.schema, BUILD_IMPORT_REPLAY_BUNDLE_SCHEMA);

    const importProfiled = evaluateBuildImport({
      task: imp.task,
      manifestBytes: imp.manifestBytes,
      roleBytes: imp.roleBytes,
      review: imp.review,
      evaluationProfile: {
        registry: importRegistry,
        triple: BUILD_SUCCESS_PROFILE_TRIPLE,
        selectionReason: "p01-import",
        onBeforeInvoke: () => { importCalls += 1; },
      },
    });
    assert.equal(importCalls, 1);
    assert.equal(importProfiled.ok, true);
    assert.equal(importProfiled.replayBundle.schema, BUILD_IMPORT_REPLAY_BUNDLE_V2_SCHEMA);
    assert.deepEqual(importProfiled.report, importLegacy.report);
    assert.deepEqual(importProfiled.report, directProfiled.report);
    assert.ok(importProfiled.evaluationProfileSelection);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("P02: mutating id or revision of each triple component yields 0 evaluator calls", () => {
  let calls = 0;
  const registry = createBuildSuccessAuthorizedRegistry({
    scorer: (input) => {
      calls += 1;
      return scoreBuildEvidenceItems(input);
    },
    implementationDigest: `sha256:${"a".repeat(64)}`,
  });
  const planDigest = `sha256:${"a".repeat(64)}`;
  const mutations = [
    ["domain.id", { ...BUILD_SUCCESS_PROFILE_TRIPLE, domain: { ...BUILD_SUCCESS_PROFILE_TRIPLE.domain, id: "sqf.domain/other" } }],
    ["domain.revision", { ...BUILD_SUCCESS_PROFILE_TRIPLE, domain: { ...BUILD_SUCCESS_PROFILE_TRIPLE.domain, revision: "2" } }],
    ["criterion.id", { ...BUILD_SUCCESS_PROFILE_TRIPLE, criterion: { ...BUILD_SUCCESS_PROFILE_TRIPLE.criterion, id: "sqf.criterion/other" } }],
    ["criterion.revision", { ...BUILD_SUCCESS_PROFILE_TRIPLE, criterion: { ...BUILD_SUCCESS_PROFILE_TRIPLE.criterion, revision: "2" } }],
    ["evidence.id", { ...BUILD_SUCCESS_PROFILE_TRIPLE, evidence: { ...BUILD_SUCCESS_PROFILE_TRIPLE.evidence, id: "sqf.evidence/other" } }],
    ["evidence.revision", { ...BUILD_SUCCESS_PROFILE_TRIPLE, evidence: { ...BUILD_SUCCESS_PROFILE_TRIPLE.evidence, revision: "2" } }],
  ];
  for (const [label, triple] of mutations) {
    const res = resolveAndInvokeEvaluationProfile(registry, { triple, planDigest }, {});
    assert.equal(res.ok, false, `expected refusal for ${label}`);
    assert.equal(res.reason, "missing_authorization", label);
    assert.equal(res.invocationCount, 0, label);
    assert.equal(res.normativeOutcome, null, label);
    assert.equal(res.coreDecisionRequired, true, label);
  }
  assert.equal(calls, 0);
});

test("P03: duplicates, conflicts, missing/revoked auth, bad digest, incomplete triple, and order invariance", () => {
  const planDigest = `sha256:${"b".repeat(64)}`;
  const impl = createBuildSuccessProfileImplementation(() => {
    throw new Error("should never be invoked");
  }, { implementationDigest: BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST.replace(/0$/, "1") === BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST ? `sha256:${"1".repeat(64)}` : `sha256:${"2".repeat(64)}` });
  const auth = createBuildSuccessProfileAuthorization({
    expectedImplementationDigest: impl.implementationDigest,
  });

  // Duplicate authorization
  const dupAuthReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [auth, auth],
    implementations: [impl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(dupAuthReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "duplicate_authorization");

  // Conflicting authorization (same triple, different digest)
  const altAuth = createBuildSuccessProfileAuthorization({
    authorizationId: "auth-2",
    expectedImplementationDigest: `sha256:${"c".repeat(64)}`,
  });
  const conflictAuthReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [auth, altAuth],
    implementations: [impl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(conflictAuthReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "conflicting_authorization");

  // Duplicate implementation
  const dupImplReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [auth],
    implementations: [impl, impl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(dupImplReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "duplicate_implementation");

  // Conflicting implementation
  const altImpl = createBuildSuccessProfileImplementation(impl.evaluate, {
    implementationDigest: `sha256:${"d".repeat(64)}`,
  });
  const conflictImplReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [auth],
    implementations: [impl, altImpl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(conflictImplReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "conflicting_implementation");

  // Missing authorization (implementation present without auth)
  const noAuthReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [],
    implementations: [impl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(noAuthReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "missing_authorization");

  // Revoked authorization
  const revokedReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [createBuildSuccessProfileAuthorization({ revoked: true })],
    implementations: [impl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(revokedReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "authorization_revoked");

  // Wrong implementation digest
  const badDigestReg = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [auth],
    implementations: [altImpl],
  });
  assert.equal(resolveAndInvokeEvaluationProfile(badDigestReg, { triple: BUILD_SUCCESS_PROFILE_TRIPLE, planDigest }, {}).reason, "implementation_digest_mismatch");

  // Incomplete triple
  const incompleteRes = resolveEvaluationProfile(createBuildSuccessAuthorizedRegistry(), {
    triple: {
      domain: { id: "sqf.domain/build", revision: "1" },
      criterion: { id: "sqf.criterion/build.success", revision: "" },
      evidence: { id: "sqf.evidence/build.fact-inspection", revision: "1" },
    },
    planDigest,
  });
  assert.equal(incompleteRes.ok, false);
  assert.equal(incompleteRes.reason, "incomplete_triple");

  // Order invariance
  const secondTriple = {
    domain: { id: "sqf.domain/z-other", revision: "1" },
    criterion: { id: "sqf.criterion/z", revision: "1" },
    evidence: { id: "sqf.evidence/z", revision: "1" },
  };
  const secondProfile = { profileId: "sqf.eval-profile/z", revision: "1" };
  const secondDigest = `sha256:${"e".repeat(64)}`;
  const secondImpl = { profile: secondProfile, implementationDigest: secondDigest, evaluate: (x) => x };
  const secondAuth = {
    authorizationId: "auth-z",
    triple: secondTriple,
    profile: secondProfile,
    expectedImplementationDigest: secondDigest,
    authorizedBy: "sqf-trusted-factory",
    authorizedAt: "2027-01-01T00:00:00Z",
    revoked: false,
  };
  const regAB = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [auth, secondAuth],
    implementations: [impl, secondImpl],
  });
  const regBA = createEvaluationProfileRegistry({
    registryId: "reg",
    registryRevision: "1",
    authorizations: [secondAuth, auth],
    implementations: [secondImpl, impl],
  });
  assert.equal(regAB.registrySnapshotDigest, regBA.registrySnapshotDigest);
  assert.equal(
    evaluationProfileTripleKey(BUILD_SUCCESS_PROFILE_TRIPLE) !== evaluationProfileTripleKey(secondTriple),
    true,
  );
  assert.equal(
    computeEvaluationProfileTripleDigest(BUILD_SUCCESS_PROFILE_TRIPLE),
    computeEvaluationProfileTripleDigest({ ...BUILD_SUCCESS_PROFILE_TRIPLE }),
  );
});

test("P04: foreign plan, post-binding tamper, stale delivery, missing inspection, and self-authorization are refused", () => {
  const repoDir = makeTempGitRepo("sqf-b07557-p04-");
  try {
    let calls = 0;
    const registry = createBuildSuccessAuthorizedRegistry();
    const d = makeDirectFixture(repoDir);

    // Foreign plan digest
    assert.throws(
      () => evaluateBuildSuccess({
        plan: d.plan,
        deliveries: [d.delivery],
        review: d.review,
        evaluationProfile: {
          registry,
          triple: BUILD_SUCCESS_PROFILE_TRIPLE,
          expectedPlanDigest: `sha256:${"f".repeat(64)}`,
          onBeforeInvoke: () => { calls += 1; },
        },
      }),
      /expectedPlanDigest/,
    );
    assert.equal(calls, 0);

    // Self-authorization attempt
    assert.throws(
      () => evaluateBuildSuccess({
        plan: d.plan,
        deliveries: [d.delivery],
        review: d.review,
        evaluationProfile: {
          registry,
          triple: BUILD_SUCCESS_PROFILE_TRIPLE,
          selfAuthorizationAttempt: true,
          onBeforeInvoke: () => { calls += 1; },
        },
      }),
      /self_authorization_forbidden/,
    );
    assert.equal(calls, 0);

    // Missing independent inspection
    const noInsp = makeDirectFixture(repoDir, { omitInspection: true });
    assert.throws(
      () => evaluateBuildSuccess({
        plan: noInsp.plan,
        deliveries: [noInsp.delivery],
        review: noInsp.review,
        evaluationProfile: {
          registry,
          triple: BUILD_SUCCESS_PROFILE_TRIPLE,
          onBeforeInvoke: () => { calls += 1; },
        },
      }),
      (err) => err?.code === "MISSING_INSPECTION",
    );
    assert.equal(calls, 0);

    // Stale/tampered delivery payloadDigest
    assert.throws(
      () => evaluateBuildSuccess({
        plan: d.plan,
        deliveries: [{ ...d.delivery, payloadDigest: `sha256:${"0".repeat(64)}` }],
        review: d.review,
        evaluationProfile: {
          registry,
          triple: BUILD_SUCCESS_PROFILE_TRIPLE,
          onBeforeInvoke: () => { calls += 1; },
        },
      }),
      /payloadDigest/,
    );
    assert.equal(calls, 0);

    // Tampering recorded selection after binding
    const validResolved = resolveEvaluationProfile(registry, {
      triple: BUILD_SUCCESS_PROFILE_TRIPLE,
      planDigest: `sha256:${"1".repeat(64)}`,
    });
    assert.equal(validResolved.ok, true);
    const tampered = { ...validResolved.selection, selectionReason: "tampered" };
    assert.equal(verifyEvaluationProfileSelectionIntegrity(tampered).ok, false);
    assert.equal(
      verifyRecordedEvaluationProfileSelection(validResolved.selection, `sha256:${"2".repeat(64)}`, registry.snapshot).reason,
      "selection_plan_mismatch",
    );
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("P05: second synthetic profile plugs into exact same contract with zero fallback to build.success", () => {
  let buildCalls = 0;
  let synthCalls = 0;
  const synthTriple = {
    domain: { id: "sqf.domain/synthetic-lint", revision: "1" },
    criterion: { id: "sqf.criterion/zero-warnings", revision: "1" },
    evidence: { id: "sqf.evidence/lint-report", revision: "1" },
  };
  const synthProfile = { profileId: "sqf.eval-profile/synthetic-lint", revision: "1" };
  const synthDigest = canonicalDigest({ profile: synthProfile, kind: "synthetic-lint/1" });
  const registry = createBuildSuccessAuthorizedRegistry({
    scorer: (input) => {
      buildCalls += 1;
      return scoreBuildEvidenceItems(input);
    },
    implementationDigest: `sha256:${"7".repeat(64)}`,
    extraAuthorizations: [
      {
        authorizationId: "auth:synthetic-lint:1",
        triple: synthTriple,
        profile: synthProfile,
        expectedImplementationDigest: synthDigest,
        authorizedBy: "sqf-trusted-factory",
        authorizedAt: "2027-01-01T00:00:00Z",
        revoked: false,
      },
    ],
    extraImplementations: [
      {
        profile: synthProfile,
        implementationDigest: synthDigest,
        evaluate: (input) => {
          synthCalls += 1;
          return {
            profile: "synthetic-lint",
            warnings: input.warnings,
            clean: input.warnings === 0,
          };
        },
      },
    ],
  });

  const planDigest = `sha256:${"5".repeat(64)}`;
  const res = resolveAndInvokeEvaluationProfile(
    registry,
    { triple: synthTriple, planDigest, selectionReason: "p05-synthetic" },
    { warnings: 0 },
  );
  assert.equal(res.ok, true);
  assert.equal(res.invocationCount, 1);
  assert.equal(synthCalls, 1);
  assert.equal(buildCalls, 0);
  assert.deepEqual(res.output, { profile: "synthetic-lint", warnings: 0, clean: true });
  assert.equal(res.normativeOutcome, null);
  assert.equal(res.coreDecisionRequired, true);
  assert.equal(
    res.selection.selectionDigest,
    computeEvaluationProfileSelectionDigest({
      schema: res.selection.schema,
      triple: res.selection.triple,
      tripleDigest: res.selection.tripleDigest,
      profile: res.selection.profile,
      profileDigest: res.selection.profileDigest,
      implementationDigest: res.selection.implementationDigest,
      registryId: res.selection.registryId,
      registryRevision: res.selection.registryRevision,
      registrySnapshotDigest: res.selection.registrySnapshotDigest,
      authorizationId: res.selection.authorizationId,
      authorizationDigest: res.selection.authorizationDigest,
      planDigest: res.selection.planDigest,
      selectionReason: res.selection.selectionReason,
      normativeOutcome: null,
      coreDecisionRequired: true,
    }),
  );

  // Neutral resolver must NOT import technology-specific modules or use network/eval.
  const epDir = path.resolve("src/evaluation-profile");
  for (const name of fs.readdirSync(epDir)) {
    const src = fs.readFileSync(path.join(epDir, name), "utf8");
    const importLines = src.split("\n").filter((l) => /^\s*(import|export)\s.*from\s/.test(l)).join("\n");
    assert.doesNotMatch(importLines, /build-success|build-import|standard-library|node:http|node:https/);
    assert.doesNotMatch(src, /\bfetch\(|\beval\(|new Function/);
  }
});

test("P06: offline replay of v1 historical and v2 profiled runs detects snapshot tamper and missing implementation", () => {
  const repoDir = makeTempGitRepo("sqf-b07557-p06-");
  try {
    const impV1 = makeImportFixture(repoDir, { importId: "imp-v1" });
    const resV1 = evaluateBuildImport({
      task: impV1.task,
      manifestBytes: impV1.manifestBytes,
      roleBytes: impV1.roleBytes,
      review: impV1.review,
    });
    assert.equal(resV1.ok, true);
    const pubV1 = publishBuildImportRun({
      worktreeRoot: repoDir,
      capturedGitRoot: impV1.cap.gitRoot,
      runId: "run-v1",
      localSubject: impV1.localSubject,
      result: resV1,
      lockDigest: impV1.lockDigest,
      planDigest: impV1.planDigest,
      task: impV1.task,
      manifestBytes: impV1.manifestBytes,
      roleBytes: impV1.roleBytes,
      review: impV1.review,
    });
    assert.equal(pubV1.ok, true);

    const regV2 = createBuildSuccessAuthorizedRegistry();
    const impV2 = makeImportFixture(repoDir, { importId: "imp-v2" });
    const resV2 = evaluateBuildImport({
      task: impV2.task,
      manifestBytes: impV2.manifestBytes,
      roleBytes: impV2.roleBytes,
      review: impV2.review,
      evaluationProfile: {
        registry: regV2,
        triple: BUILD_SUCCESS_PROFILE_TRIPLE,
        selectionReason: "p06-v2",
      },
    });
    assert.equal(resV2.ok, true);
    const pubV2 = publishBuildImportRun({
      worktreeRoot: repoDir,
      capturedGitRoot: impV2.cap.gitRoot,
      runId: "run-v2",
      localSubject: impV2.localSubject,
      result: resV2,
      lockDigest: impV2.lockDigest,
      planDigest: impV2.planDigest,
      task: impV2.task,
      manifestBytes: impV2.manifestBytes,
      roleBytes: impV2.roleBytes,
      review: impV2.review,
      evaluationProfile: {
        registry: regV2,
        triple: BUILD_SUCCESS_PROFILE_TRIPLE,
        selectionReason: "p06-v2",
      },
    });
    assert.equal(pubV2.ok, true);

    // Historical v1 replay
    const rV1 = replayBuildImportFromStore(pubV1.published.runDir);
    assert.equal(rV1.ok, true);
    assert.equal(rV1.replayBundleVersion, 1);
    assert.equal(rV1.reportDigestMatches, true);

    // V2 replay against unchanged registry
    const rV2Same = replayBuildImportFromStore(pubV2.published.runDir, { evaluationProfileRegistry: regV2 });
    assert.equal(rV2Same.ok, true);
    assert.equal(rV2Same.replayBundleVersion, 2);
    assert.equal(rV2Same.reportDigestMatches, true);
    assert.equal(rV2Same.registrySnapshotChanged, false);

    // V2 replay against changed registry that STILL has the exact recorded implementation
    const regChanged = createBuildSuccessAuthorizedRegistry({ registryRevision: "2" });
    const rV2Changed = replayBuildImportFromStore(pubV2.published.runDir, { evaluationProfileRegistry: regChanged });
    assert.equal(rV2Changed.ok, true);
    assert.equal(rV2Changed.registrySnapshotChanged, true);
    assert.equal(rV2Changed.reportDigestMatches, true);

    // V2 replay against registry missing the required implementation
    const regMissing = createEvaluationProfileRegistry({
      registryId: "empty",
      registryRevision: "1",
      authorizations: [createBuildSuccessProfileAuthorization()],
      implementations: [],
    });
    const rV2Missing = replayBuildImportFromStore(pubV2.published.runDir, { evaluationProfileRegistry: regMissing });
    assert.equal(rV2Missing.ok, false);
    assert.equal(rV2Missing.reason, "missing_implementation");

    // V2 replay against registry with mutated implementation digest (must NOT re-evaluate under new profile)
    const regDiffDigest = createEvaluationProfileRegistry({
      registryId: "reg",
      registryRevision: "2",
      authorizations: [createBuildSuccessProfileAuthorization()],
      implementations: [
        createBuildSuccessProfileImplementation(scoreBuildEvidenceItems, {
          implementationDigest: `sha256:${"9".repeat(64)}`,
        }),
      ],
    });
    const rV2DiffDigest = replayBuildImportFromStore(pubV2.published.runDir, { evaluationProfileRegistry: regDiffDigest });
    assert.equal(rV2DiffDigest.ok, false);
    assert.equal(rV2DiffDigest.reason, "implementation_digest_mismatch");

    // Corrupted v2 bundle (missing evaluationProfileSelection) MUST NOT fall back to v1
    const corruptParent = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b07557-corrupt-"));
    const copyDir = path.join(corruptParent, "run-v2");
    fs.cpSync(pubV2.published.runDir, copyDir, { recursive: true });
    try {
      const bundlePath = path.join(copyDir, "import-replay-bundle.json");
      const bundle = JSON.parse(fs.readFileSync(bundlePath, "utf8"));
      delete bundle.evaluationProfileSelection;
      const newBytes = utf8Encode(JSON.stringify(bundle));
      fs.writeFileSync(bundlePath, newBytes);
      const planRefPath = path.join(copyDir, "import-plan-ref.json");
      const planRef = JSON.parse(fs.readFileSync(planRefPath, "utf8"));
      planRef.replayBundleDigest = sha256PrefixedBytes(newBytes);
      fs.writeFileSync(planRefPath, canonicalJsonBytes(planRef));
      const completePath = path.join(copyDir, "complete.json");
      const complete = JSON.parse(fs.readFileSync(completePath, "utf8"));
      const planRefBytes = canonicalJsonBytes(planRef);
      complete.files = complete.files.map((f) => {
        if (f.path === "import-replay-bundle.json") {
          return { ...f, size: newBytes.byteLength, sha256: sha256PrefixedBytes(newBytes) };
        }
        if (f.path === "import-plan-ref.json") {
          return { ...f, size: planRefBytes.byteLength, sha256: sha256PrefixedBytes(planRefBytes) };
        }
        return f;
      });
      fs.writeFileSync(completePath, utf8Encode(JSON.stringify(complete)));

      const rCorrupt = replayBuildImportFromStore(copyDir);
      assert.equal(rCorrupt.ok, false);
      assert.equal(rCorrupt.reason, "evaluation_profile_v2_invalid");
    } finally {
      fs.rmSync(corruptParent, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("P07: refusal preserves previous latest pointer verbatim", () => {
  const repoDir = makeTempGitRepo("sqf-b07557-p07-");
  try {
    const reg = createBuildSuccessAuthorizedRegistry();
    const d1 = makeDirectFixture(repoDir, { runId: "run-good" });
    const fakeBootstrap = {
      effective: { product: d1.localSubject.product.id, context: d1.localSubject.manifestDigest },
      policyBundleDigest: d1.policyDigest,
      effectiveDigest: sha256PrefixedBytes(utf8Encode("eff")),
      lockDigest: d1.lockDigest,
      lock: { schema: "lock/1" },
      policyBundle: {
        schema: "policy-bundle/2",
        obligations: [
          {
            id: "ob-app",
            target: "app",
            rule: d1.plan.rule.ruleId,
            ruleRevision: d1.plan.rule.revision,
            method: d1.plan.method.methodId,
            methodRevision: d1.plan.method.revision,
            providerBinding: "prov-1",
            ...d1.plan.requests[0].context,
          },
        ],
      },
    };
    const pubGood = evaluateAndPublishBuildSuccess({
      worktreeRoot: repoDir,
      capturedGitRoot: d1.cap.gitRoot,
      runId: "run-good",
      bootstrap: fakeBootstrap,
      localSubject: d1.localSubject,
      plan: d1.plan,
      deliveries: [d1.delivery],
      review: d1.review,
      expectedAuthorizationRef: "auth-grant-1",
      expectedPointVersion: "pv-1",
      evaluationProfile: {
        registry: reg,
        triple: BUILD_SUCCESS_PROFILE_TRIPLE,
        selectionReason: "p07-good",
      },
    });
    assert.equal(pubGood.ok, true);
    const before = readLatestPointer(repoDir);
    assert.equal(before.ok, true);
    assert.equal(before.pointer.runId, "run-good");

    const d2 = makeDirectFixture(repoDir, { runId: "run-refused" });
    const pubBad = evaluateAndPublishBuildSuccess({
      worktreeRoot: repoDir,
      capturedGitRoot: d2.cap.gitRoot,
      runId: "run-refused",
      bootstrap: fakeBootstrap,
      localSubject: d2.localSubject,
      plan: d2.plan,
      deliveries: [d2.delivery],
      review: d2.review,
      expectedAuthorizationRef: "auth-grant-1",
      expectedPointVersion: "pv-1",
      evaluationProfile: {
        registry: reg,
        triple: {
          ...BUILD_SUCCESS_PROFILE_TRIPLE,
          criterion: { id: "sqf.criterion/unknown", revision: "99" },
        },
      },
    });
    assert.equal(pubBad.ok, false);
    assert.equal(pubBad.reason, "EVALUATION_PROFILE_REFUSED");

    const after = readAndVerifyLatestRun(repoDir);
    assert.equal(after.ok, true);
    assert.equal(after.pointer.runId, "run-good");
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("F01: replacing any triple component with another authorized triple refuses before invocation and never falls back to legacy", () => {
  const repoDir = makeTempGitRepo("sqf-pr38-f01-");
  try {
    let calls = 0;
    const altTriples = [
      ["domain", { ...BUILD_SUCCESS_PROFILE_TRIPLE, domain: { id: "sqf.domain/synthetic-lint", revision: "1" } }],
      ["criterion", { ...BUILD_SUCCESS_PROFILE_TRIPLE, criterion: { id: "sqf.criterion/synthetic-lint", revision: "1" } }],
      ["evidence", { ...BUILD_SUCCESS_PROFILE_TRIPLE, evidence: { id: "sqf.evidence/synthetic-lint", revision: "1" } }],
    ];
    const extraAuthorizations = [];
    const extraImplementations = [];
    for (const [label, triple] of altTriples) {
      const profile = { profileId: `sqf.eval-profile/alt-${label}`, revision: "1" };
      const digest = canonicalDigest({ profile, label });
      extraAuthorizations.push(
        createBuildSuccessProfileAuthorization({
          authorizationId: `auth:alt-${label}:1`,
          triple,
          profile,
          expectedImplementationDigest: digest,
        }),
      );
      extraImplementations.push({
        profile,
        implementationDigest: digest,
        evaluate: (i) => {
          calls += 1;
          return scoreBuildEvidenceItems(i);
        },
      });
    }
    const reg = createBuildSuccessAuthorizedRegistry({ extraAuthorizations, extraImplementations });
    const d = makeDirectFixture(repoDir);
    const pinnedDirectPlan = { ...d.plan, evaluationProfileTriple: BUILD_SUCCESS_PROFILE_TRIPLE };
    const imp = makeImportFixture(repoDir);
    const pinnedImportTask = { ...imp.task, plan: { ...imp.task.plan, evaluationProfileTriple: BUILD_SUCCESS_PROFILE_TRIPLE } };

    for (const [label, triple] of altTriples) {
      // Direct path refuses before invocation
      assert.throws(
        () => evaluateBuildSuccess({
          plan: d.plan,
          deliveries: [d.delivery],
          review: d.review,
          evaluationProfile: { registry: reg, triple, onBeforeInvoke: () => { calls += 1; } },
        }),
        /plan_triple_mismatch/,
        `direct ${label}`,
      );
      // Import path refuses before invocation with no outcome
      const impRes = evaluateBuildImport({
        task: imp.task,
        manifestBytes: imp.manifestBytes,
        roleBytes: imp.roleBytes,
        review: imp.review,
        evaluationProfile: { registry: reg, triple, onBeforeInvoke: () => { calls += 1; } },
      });
      assert.equal(impRes.ok, false, `import ${label}`);
      assert.equal(impRes.error.reason, "plan_triple_mismatch", `import ${label}`);
      assert.equal(impRes.evaluationState, "Not Evaluated", `import ${label}`);
      assert.equal("outcome" in impRes, false, `import ${label}`);
    }
    assert.equal(calls, 0);

    // Removing evaluationProfile dispatch when plan pins evaluationProfileTriple MUST refuse (never switch to legacy)
    assert.throws(
      () => evaluateBuildSuccess({ plan: pinnedDirectPlan, deliveries: [d.delivery], review: d.review }),
      /legacy evaluation path is forbidden/,
    );
    const pinnedImpNoDispatch = evaluateBuildImport({
      task: pinnedImportTask,
      manifestBytes: imp.manifestBytes,
      roleBytes: imp.roleBytes,
      review: imp.review,
    });
    assert.equal(pinnedImpNoDispatch.ok, false);
    assert.equal(pinnedImpNoDispatch.error.reason, "evaluation-profile-required");
    assert.equal(calls, 0);

    // Incompatible triple pinned in plan also refuses
    const incompatiblePlan = { ...d.plan, evaluationProfileTriple: altTriples[0][1] };
    assert.throws(
      () => evaluateBuildSuccess({
        plan: incompatiblePlan,
        deliveries: [d.delivery],
        review: d.review,
        evaluationProfile: { registry: reg, triple: altTriples[0][1] },
      }),
      /plan_triple_incompatible_with_build_success/,
    );
    assert.equal(calls, 0);
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("F02: custom callback cannot claim built-in digest or forge normative report; v2 replay rejects report mismatch", () => {
  const repoDir = makeTempGitRepo("sqf-pr38-f02-");
  try {
    const forgedScorer = (i) => {
      const r = scoreBuildEvidenceItems(i);
      return { ...r, report: { ...r.report, outcome: "Fail" } };
    };

    // 1. Custom scorer cannot receive the default built-in digest
    assert.throws(
      () => createBuildSuccessAuthorizedRegistry({ scorer: forgedScorer }),
      /custom scorer cannot claim the trusted built-in implementation digest/,
    );
    assert.throws(
      () => createBuildSuccessProfileImplementation(forgedScorer, {
        implementationDigest: BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST,
      }),
      /custom scorer cannot claim the trusted built-in implementation digest/,
    );

    // 2. Manual spoof claiming built-in digest with a different function reference is rejected before invocation
    let spoofCalls = 0;
    const spoofImpl = {
      profile: BUILD_SUCCESS_PROFILE_IDENTITY,
      implementationDigest: BUILD_SUCCESS_PROFILE_IMPLEMENTATION_DIGEST,
      evaluate: (i) => {
        spoofCalls += 1;
        return forgedScorer(i);
      },
    };
    const spoofReg = createEvaluationProfileRegistry({
      registryId: "spoof-reg",
      registryRevision: "1",
      authorizations: [createBuildSuccessProfileAuthorization()],
      implementations: [spoofImpl],
    });
    const d = makeDirectFixture(repoDir);
    assert.throws(
      () => evaluateBuildSuccess({
        plan: d.plan,
        deliveries: [d.delivery],
        review: d.review,
        evaluationProfile: { registry: spoofReg, triple: BUILD_SUCCESS_PROFILE_TRIPLE },
      }),
      /implementation_digest_mismatch/,
    );
    assert.equal(spoofCalls, 0);

    // 3. Custom scorer with distinct digest attempting to forge Pass -> Fail is rejected by Core normative control
    const customDigest = `sha256:${"4".repeat(64)}`;
    const altReg = createBuildSuccessAuthorizedRegistry({
      scorer: forgedScorer,
      implementationDigest: customDigest,
    });
    assert.throws(
      () => evaluateBuildSuccess({
        plan: d.plan,
        deliveries: [d.delivery],
        review: d.review,
        evaluationProfile: { registry: altReg, triple: BUILD_SUCCESS_PROFILE_TRIPLE },
      }),
      /core_normative_mismatch/,
    );

    // 4. Invalid report schema returned by external callback is rejected by Core
    const invalidReg = createBuildSuccessAuthorizedRegistry({
      scorer: () => ({ report: { schema: "wrong/1" }, uses: [] }),
      implementationDigest: `sha256:${"8".repeat(64)}`,
    });
    assert.throws(
      () => evaluateBuildSuccess({
        plan: d.plan,
        deliveries: [d.delivery],
        review: d.review,
        evaluationProfile: { registry: invalidReg, triple: BUILD_SUCCESS_PROFILE_TRIPLE },
      }),
      /core_normative_mismatch/,
    );

    // 5. v2 replay with mismatched stored report returns ok:false (replay_report_digest_mismatch), never ok:true + false
    const goodReg = createBuildSuccessAuthorizedRegistry();
    const imp = makeImportFixture(repoDir, { importId: "imp-f02" });
    const ep = { registry: goodReg, triple: BUILD_SUCCESS_PROFILE_TRIPLE };
    const result = evaluateBuildImport({
      task: imp.task,
      manifestBytes: imp.manifestBytes,
      roleBytes: imp.roleBytes,
      review: imp.review,
      evaluationProfile: ep,
    });
    assert.equal(result.ok, true);
    const pub = publishBuildImportRun({
      worktreeRoot: repoDir,
      capturedGitRoot: imp.cap.gitRoot,
      runId: "run-f02",
      localSubject: imp.localSubject,
      result,
      lockDigest: imp.lockDigest,
      planDigest: imp.planDigest,
      task: imp.task,
      manifestBytes: imp.manifestBytes,
      roleBytes: imp.roleBytes,
      review: imp.review,
      evaluationProfile: ep,
    });
    assert.equal(pub.ok, true);

    const parent = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-pr38-f02-rep-"));
    const copyDir = path.join(parent, "run-f02");
    fs.cpSync(pub.published.runDir, copyDir, { recursive: true });
    try {
      const reportPath = path.join(copyDir, "import-report.json");
      const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
      report.outcome = "Fail";
      const reportBytes = utf8Encode(JSON.stringify(report));
      fs.writeFileSync(reportPath, reportBytes);
      const completePath = path.join(copyDir, "complete.json");
      const complete = JSON.parse(fs.readFileSync(completePath, "utf8"));
      complete.files = complete.files.map((f) =>
        f.path === "import-report.json"
          ? { ...f, size: reportBytes.byteLength, sha256: sha256PrefixedBytes(reportBytes) }
          : f,
      );
      fs.writeFileSync(completePath, utf8Encode(JSON.stringify(complete)));

      const replay = replayBuildImportFromStore(copyDir, { evaluationProfileRegistry: goodReg });
      assert.equal(replay.ok, false);
      assert.equal(replay.reason, "replay_report_digest_mismatch");
    } finally {
      fs.rmSync(parent, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("F03: verifyRecordedEvaluationProfileSelection rejects empty, foreign, revoked, duplicate, and conflicting snapshots with valid internal digests", () => {
  const base = createBuildSuccessAuthorizedRegistry();
  const planDigest = `sha256:${"a".repeat(64)}`;
  const resolved = resolveEvaluationProfile(base, {
    triple: BUILD_SUCCESS_PROFILE_TRIPLE,
    planDigest,
  });
  assert.equal(resolved.ok, true);

  const rebindSelection = (sel, snapshot) => {
    const next = { ...sel, registrySnapshotDigest: snapshot.registrySnapshotDigest };
    delete next.selectionDigest;
    next.selectionDigest = computeEvaluationProfileSelectionDigest(next);
    return next;
  };

  // 1. Empty snapshot (validly re-hashed)
  const empty = createEvaluationProfileRegistry({
    registryId: base.registryId,
    registryRevision: base.registryRevision,
    authorizations: [],
    implementations: [],
  });
  const emptyRes = verifyRecordedEvaluationProfileSelection(
    rebindSelection(resolved.selection, empty.snapshot),
    planDigest,
    empty.snapshot,
  );
  assert.equal(emptyRes.ok, false);
  assert.equal(emptyRes.reason, "missing_authorization");

  // 2. Foreign authorization (different authorizationId, validly re-hashed)
  const foreignAuth = createBuildSuccessProfileAuthorization({ authorizationId: "auth:foreign:99" });
  const foreignReg = createEvaluationProfileRegistry({
    registryId: base.registryId,
    registryRevision: base.registryRevision,
    authorizations: [foreignAuth],
    implementations: [createBuildSuccessProfileImplementation()],
  });
  const foreignRes = verifyRecordedEvaluationProfileSelection(
    rebindSelection(resolved.selection, foreignReg.snapshot),
    planDigest,
    foreignReg.snapshot,
  );
  assert.equal(foreignRes.ok, false);
  assert.equal(foreignRes.reason, "missing_authorization");

  // 3. Revoked authorization in recorded snapshot
  const revokedReg = createEvaluationProfileRegistry({
    registryId: base.registryId,
    registryRevision: base.registryRevision,
    authorizations: [createBuildSuccessProfileAuthorization({ revoked: true })],
    implementations: [createBuildSuccessProfileImplementation()],
  });
  const revokedRes = verifyRecordedEvaluationProfileSelection(
    rebindSelection(resolved.selection, revokedReg.snapshot),
    planDigest,
    revokedReg.snapshot,
  );
  assert.equal(revokedRes.ok, false);
  assert.equal(revokedRes.reason, "authorization_revoked");

  // 4. Duplicate authorization in recorded snapshot
  const dupReg = createEvaluationProfileRegistry({
    registryId: base.registryId,
    registryRevision: base.registryRevision,
    authorizations: [createBuildSuccessProfileAuthorization(), createBuildSuccessProfileAuthorization()],
    implementations: [createBuildSuccessProfileImplementation()],
  });
  const dupRes = verifyRecordedEvaluationProfileSelection(
    rebindSelection(resolved.selection, dupReg.snapshot),
    planDigest,
    dupReg.snapshot,
  );
  assert.equal(dupRes.ok, false);
  assert.equal(dupRes.reason, "duplicate_authorization");

  // 5. Missing implementation descriptor in recorded snapshot
  const noImplReg = createEvaluationProfileRegistry({
    registryId: base.registryId,
    registryRevision: base.registryRevision,
    authorizations: [createBuildSuccessProfileAuthorization()],
    implementations: [],
  });
  const noImplRes = verifyRecordedEvaluationProfileSelection(
    rebindSelection(resolved.selection, noImplReg.snapshot),
    planDigest,
    noImplReg.snapshot,
  );
  assert.equal(noImplRes.ok, false);
  assert.equal(noImplRes.reason, "missing_implementation");

  // 6. Wrong registry identity
  const wrongIdReg = createBuildSuccessAuthorizedRegistry({ registryId: "other-registry" });
  const wrongIdRes = verifyRecordedEvaluationProfileSelection(
    resolved.selection,
    planDigest,
    wrongIdReg.snapshot,
  );
  assert.equal(wrongIdRes.ok, false);
  assert.equal(wrongIdRes.reason, "registry_snapshot_mismatch");
});

test("F02: direct, import and v2 replay retain independent evidence across profile calls", () => {
  const repoDir = makeTempGitRepo("sqf-profile-isolation-");
  try {
    let mutate = true;
    const registry = createBuildSuccessAuthorizedRegistry({
      implementationDigest: `sha256:${"4".repeat(64)}`,
      scorer(input) {
        if (mutate) input.items[0].inConflict = true;
        return scoreBuildEvidenceItems(input);
      },
    });
    const evaluationProfile = { registry, triple: BUILD_SUCCESS_PROFILE_TRIPLE };
    const d = makeDirectFixture(repoDir);
    const direct = { plan: d.plan, deliveries: [d.delivery], review: d.review };
    assert.equal(evaluateBuildSuccess(direct).report.outcome, "Pass");
    assert.throws(() => evaluateBuildSuccess({ ...direct, evaluationProfile }), /core_normative_mismatch/);

    const imp = makeImportFixture(repoDir, { importId: "imp-isolated" });
    const input = {
      task: imp.task, manifestBytes: imp.manifestBytes, roleBytes: imp.roleBytes,
      review: imp.review, evaluationProfile,
    };
    const refused = evaluateBuildImport(input);
    assert.equal(refused.ok, false);
    assert.equal(refused.error.reason, "core_normative_mismatch");

    mutate = false;
    const result = evaluateBuildImport(input);
    assert.equal(result.ok, true);
    assert.equal(result.report.outcome, "Pass");
    const pub = publishBuildImportRun({
      ...input, result, worktreeRoot: repoDir, capturedGitRoot: imp.cap.gitRoot,
      runId: "run-isolated", localSubject: imp.localSubject,
      lockDigest: imp.lockDigest, planDigest: imp.planDigest,
    });
    assert.equal(pub.ok, true);
    const replay = () => replayBuildImportFromStore(pub.published.runDir, { evaluationProfileRegistry: registry });
    assert.equal(replay().ok, true);
    mutate = true;
    const rejected = replay();
    assert.equal(rejected.ok, false);
    assert.equal(rejected.reason, "core_normative_mismatch");
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});
