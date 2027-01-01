import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  encodeBuildContextBytes,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
  sha256PrefixedBytes,
  utf8Encode,
} from "../dist/build-success/index.js";
import {
  GO_STANDARD_LIBRARY_PATH,
  runGoBuildThroughNeutralApi,
  toNeutralFactContractFromGoBuild,
  toNeutralMethodRevisionFromGoBuild,
} from "../dist/standard-library/go/verification-adapter.js";
import {
  buildExpectedWorkPlan,
  canonicalMethodRef,
  computeExpectedWorkPlanDigest,
  computeMethodRevisionDigest,
  computeRuleDefinitionDigest,
  computeToolConstraintDigest,
  createWorkAssignment,
  selectMethodAndProvider,
  validateAssignmentContinuity,
  verifyAndReconcileResponses,
} from "../dist/verification-method/index.js";

const LOCK = "sha256:" + "1".repeat(64);
const POLICY = "sha256:" + "2".repeat(64);
const AUTH_REF = "auth-001";
const ARTIFACT = "sha256:" + "3".repeat(64);
const ARTIFACT_2 = "sha256:" + "4".repeat(64);
const SUBJECT_DIGEST = "sha256:" + "5".repeat(64);
const MANIFEST_DIGEST = "sha256:" + "6".repeat(64);
const RAW_DIGEST_A = "sha256:" + "a".repeat(64);
const RAW_DIGEST_B = "sha256:" + "b".repeat(64);
const TOOL_DIGEST = "sha256:" + "7".repeat(64);
const TOOL_DIGEST_BAD = "sha256:" + "8".repeat(64);

function makeContract(overrides = {}) {
  return {
    inputType: "snapshot",
    inputVersion: "1",
    factType: "check-result",
    factVersion: "1",
    unit: "target",
    ...overrides,
  };
}

function makeMethod(overrides = {}) {
  return {
    libraryPath: "org.example/neutral",
    localId: "check.artifact",
    revision: "1.0.0",
    contract: makeContract(),
    supportedConditions: ["offline"],
    limitations: ["synthetic-fixture"],
    platforms: ["linux/amd64"],
    requiredCapabilities: ["verify"],
    ...overrides,
  };
}

function makeProvider(method, overrides = {}) {
  const ref = canonicalMethodRef(method);
  return {
    identity: { providerId: "prov.alpha", revision: "1.0.0" },
    artifactDigest: ARTIFACT,
    declaredMethods: [ref],
    declaredContracts: [method.contract],
    declaredPlatforms: ["linux/amd64"],
    declaredCapabilities: ["verify"],
    declaredRights: ["readSnapshot"],
    declaredTool: { kind: "none" },
    ...overrides,
  };
}

function makeBinding(method, provider = { providerId: "prov.alpha", revision: "1.0.0" }, overrides = {}) {
  return {
    bindingRef: "bind-001",
    methodCanonicalRef: canonicalMethodRef(method),
    provider,
    expectedArtifactDigest: ARTIFACT,
    allowedPlatforms: ["linux/amd64"],
    allowedCapabilities: ["verify"],
    allowedRights: ["readSnapshot"],
    authorizedBy: "factory-authority",
    lockDigest: LOCK,
    policyDigest: POLICY,
    authorizationRef: AUTH_REF,
    revoked: false,
    ...overrides,
  };
}

function makeAuth(overrides = {}) {
  return {
    lockDigest: LOCK,
    policyDigest: POLICY,
    authorizationRef: AUTH_REF,
    ...overrides,
  };
}

function makeRule(contract = makeContract(), overrides = {}) {
  return {
    ruleId: "neutral.integrity",
    revision: "1.0.0",
    semantics: "neutral/1",
    criterion: "all-expected-targets-observed",
    factContract: contract,
    ...overrides,
  };
}

function makeSubject(overrides = {}) {
  return {
    productId: "prod-neutral",
    subjectDigest: SUBJECT_DIGEST,
    manifestDigest: MANIFEST_DIGEST,
    stable: true,
    omissionsCount: 0,
    ...overrides,
  };
}

function makeGoFixtures() {
  const rule = {
    schema: "lab.build.rule/1",
    ruleId: "build.success",
    revision: "0.1.0-draft",
    semantics: "lab/1",
    criterion: "all-prescribed-targets-with-required-output",
  };
  const method = {
    schema: "lab.build.method/1",
    methodId: "go.build",
    revision: "1.0.0",
    input: "go-module",
    output: "regular-executable",
    unit: "artifact",
    host: "darwin/arm64",
    platform: "linux/amd64",
    capabilities: ["build"],
    limitations: ["synthetic"],
  };
  const subject = {
    schema: "lab.build.subject/1",
    productId: "prod-go",
    objectFormat: "sha256",
    fullOid: "c".repeat(64),
    manifestDigest: MANIFEST_DIGEST,
    stable: true,
    omissions: [],
    exclusions: [],
    actualChanges: [],
  };
  const context = {
    platform: "linux/amd64",
    cgo: 0,
    tags: ["prod"],
    flags: ["-trimpath"],
    toolchain: "go1.24.0",
    moduleDigest: sha256PrefixedBytes(utf8Encode("go.mod")),
    network: "none",
    cache: "isolated",
    boundary: "sandbox",
    path: "./cmd/app",
    output: "dist/app",
    requires: "regular-executable",
    limitSeconds: 60,
  };
  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-1",
    definitionDigest: sha256PrefixedBytes(encodeBuildRule(rule)),
    policyDigest: POLICY,
    scope: "repo",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets: ["app"],
  };
  const binding = {
    run: "run-go-1",
    requestId: "req-go-1",
    attempt: 1,
    pointVersion: "1",
    obligationId: "ob-app",
    target: "app",
    subjectDigest: sha256PrefixedBytes(encodeBuildSubject(subject)),
    expectedInventoryDigest: sha256PrefixedBytes(utf8Encode(JSON.stringify(requirement.targets))),
    contextDigest: sha256PrefixedBytes(encodeBuildContextBytes(context)),
    methodRef: sha256PrefixedBytes(encodeBuildMethod(method)),
    requirementRef: sha256PrefixedBytes(encodeBuildRequirement(requirement)),
    providerBinding: "synth.local/go",
    lockDigest: LOCK,
    authorizationRef: AUTH_REF,
  };
  const request = { schema: "lab.build.request/1", binding, context };
  const plan = { rule, method, requirement, subject, stop: null, requests: [request] };
  const matBytes = Buffer.from("synthetic-bin", "utf8");
  const matDigest = sha256PrefixedBytes(matBytes);
  const fact = {
    schema: "lab.build.fact/1",
    binding,
    messageId: "msg-go-1",
    origin: "direct",
    actualSubject: binding.subjectDigest,
    actualTarget: "app",
    actualContext: context,
    host: "darwin/arm64",
    methodRevision: "1.0.0",
    started: true,
    terminalState: "exit",
    exitCode: 0,
    signal: null,
    timeout: false,
    wrapperExit: 0,
    diagnostic: null,
    output: "present",
    materialRef: matDigest,
  };
  const delivery = {
    fact,
    payloadDigest: sha256PrefixedBytes(encodeBuildFact(fact)),
    material: {
      schema: "lab.build.material/1",
      digest: matDigest,
      size: matBytes.byteLength,
      mediaType: "application/octet-stream",
      producer: "synth.local/go",
      sourceAttempt: 1,
      complete: true,
      redactions: [],
      derivedFrom: [],
      retention: "ephemeral",
      storageRef: "mem://bin",
      base64: matBytes.toString("base64"),
    },
  };
  return { plan, request, delivery };
}

function makeIndependentGoCatalog(plan, request, overrides = {}) {
  const method = toNeutralMethodRevisionFromGoBuild(plan.method, overrides.libraryPath ?? GO_STANDARD_LIBRARY_PATH);
  const methodRef = canonicalMethodRef(method);
  const contract = toNeutralFactContractFromGoBuild(plan.method);
  const providerIdentity = overrides.providerIdentity ?? { providerId: request.binding.providerBinding, revision: "1.0.0" };
  const artifactDigest = overrides.artifactDigest ?? ARTIFACT;
  const declaredArtifactDigest = overrides.declaredArtifactDigest ?? artifactDigest;
  const allowedRights = overrides.allowedRights ?? ["readSnapshot"];
  const declaredRights = overrides.declaredRights ?? ["readSnapshot"];
  const binding = {
    bindingRef: overrides.bindingRef ?? `binding:${providerIdentity.providerId}`,
    methodCanonicalRef: methodRef,
    provider: providerIdentity,
    expectedArtifactDigest: artifactDigest,
    allowedPlatforms: [request.context.platform],
    allowedCapabilities: [...plan.method.capabilities],
    allowedRights,
    authorizedBy: "factory-authority",
    lockDigest: request.binding.lockDigest,
    policyDigest: plan.requirement.policyDigest,
    authorizationRef: request.binding.authorizationRef,
    revoked: overrides.revoked ?? false,
  };
  const implementation = {
    identity: overrides.implIdentity ?? providerIdentity,
    artifactDigest: declaredArtifactDigest,
    declaredMethods: [methodRef],
    declaredContracts: [contract],
    declaredPlatforms: [request.context.platform],
    declaredCapabilities: [...plan.method.capabilities],
    declaredRights,
    declaredTool: {
      kind: "tool",
      name: "go",
      version: request.context.toolchain,
    },
  };
  return {
    methodCatalog: [method],
    providerBindings: [binding],
    providerImplementations: [implementation],
    method,
    methodRef,
    binding,
    implementation,
  };
}

function makeExpectedNeutralPlanDigestForGo(plan, request, catalog, assignmentId) {
  const sel = selectMethodAndProvider(
    {
      libraryPath: catalog.method.libraryPath,
      localId: catalog.method.localId,
      revision: catalog.method.revision,
      requiredContract: catalog.method.contract,
      platform: request.context.platform,
      requiredCapabilities: [...plan.method.capabilities],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "required", name: "go", version: request.context.toolchain },
      providerId: request.binding.providerBinding,
      authorization: {
        lockDigest: request.binding.lockDigest,
        policyDigest: plan.requirement.policyDigest,
        authorizationRef: request.binding.authorizationRef,
      },
    },
    catalog.methodCatalog,
    catalog.providerBindings,
    catalog.providerImplementations,
  );
  assert.equal(sel.ok, true);
  const built = buildExpectedWorkPlan({
    productId: plan.subject.productId,
    subject: {
      productId: plan.subject.productId,
      subjectDigest: sha256PrefixedBytes(encodeBuildSubject(plan.subject)),
      manifestDigest: plan.subject.manifestDigest,
      stable: plan.subject.stable,
      omissionsCount: plan.subject.omissions.length,
    },
    requirementId: plan.requirement.requirementId,
    rule: {
      ruleId: plan.rule.ruleId,
      revision: plan.rule.revision,
      semantics: plan.rule.semantics,
      criterion: plan.rule.criterion,
      factContract: catalog.method.contract,
    },
    policyDigest: plan.requirement.policyDigest,
    scope: plan.requirement.scope,
    expectedTargets: plan.requirement.targets ?? [],
    expectedOutputs: [request.context.output],
    context: {
      platform: request.context.platform,
      cgo: request.context.cgo,
      tags: [...request.context.tags],
      flags: [...request.context.flags],
      toolchain: request.context.toolchain,
      moduleDigest: request.context.moduleDigest,
      network: request.context.network,
      cache: request.context.cache,
      boundary: request.context.boundary,
      path: request.context.path,
      output: request.context.output,
      requires: request.context.requires,
      limitSeconds: request.context.limitSeconds,
    },
    selection: sel,
    authorization: {
      lockDigest: request.binding.lockDigest,
      policyDigest: plan.requirement.policyDigest,
      authorizationRef: request.binding.authorizationRef,
    },
  });
  assert.equal(built.ok, true);
  return {
    assignmentId,
    planDigest: built.plan.planDigest,
    providerRevision: catalog.binding.provider.revision,
  };
}

test("M01: Go build.success adapter and synthetic non-Go method share one neutral API", () => {
  const { plan, request, delivery } = makeGoFixtures();
  const catalog = makeIndependentGoCatalog(plan, request);
  const link = makeExpectedNeutralPlanDigestForGo(plan, request, catalog, "asgn-go-1");
  const goRes = runGoBuildThroughNeutralApi({
    plan,
    request,
    methodCatalog: catalog.methodCatalog,
    providerBindings: catalog.providerBindings,
    providerImplementations: catalog.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [delivery],
    verifiedLegacyLinks: {
      [delivery.fact.messageId]: link,
    },
  });
  assert.equal(goRes.ok, true);
  assert.equal(goRes.handoff.normativeOutcome, null);
  assert.equal(goRes.handoff.coreDecisionRequired, true);
  assert.deepEqual(goRes.handoff.reconciliation.observedTargets, ["app"]);
  assert.deepEqual(goRes.handoff.reconciliation.missingTargets, []);
  assert.equal(goRes.legacyMethodDigest, sha256PrefixedBytes(encodeBuildMethod(plan.method)));
  assert.equal(goRes.legacyMismatches.length, 0);

  const method = makeMethod();
  const provider = makeProvider(method);
  const binding = makeBinding(method);
  const sel = selectMethodAndProvider(
    {
      libraryPath: method.libraryPath,
      localId: method.localId,
      revision: method.revision,
      requiredContract: method.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "none" },
      authorization: makeAuth(),
    },
    [method],
    [binding],
    [provider],
  );
  assert.equal(sel.ok, true);
  const built = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-neutral-1",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["T1"],
    expectedOutputs: ["report.json"],
    context: { profile: "strict", retries: 0 },
    selection: sel,
    authorization: makeAuth(),
  });
  assert.equal(built.ok, true);
  const asgn = createWorkAssignment(built.plan, {
    assignmentId: "asgn-n-1",
    runId: "run-n-1",
    attempt: 1,
    freshRunRequired: true,
    issuedAtMs: 2000,
  });
  assert.equal(asgn.ok, true);
  const handoff = verifyAndReconcileResponses(asgn.assignment, built.plan, [
    {
      responseId: "resp-1",
      messageId: "msg-1",
      origin: "direct",
      assignmentId: "asgn-n-1",
      runId: "run-n-1",
      attempt: 1,
      planDigest: built.plan.planDigest,
      methodCanonicalRef: sel.methodCanonicalRef,
      methodDigest: sel.methodDigest,
      provider: provider.identity,
      subjectDigest: SUBJECT_DIGEST,
      lockDigest: LOCK,
      authorizationRef: AUTH_REF,
      observedTool: { kind: "none" },
      started: true,
      exitCode: 0,
      completed: true,
      targets: [{ target: "T1", status: "observed" }],
      rawDigest: RAW_DIGEST_A,
      sourceRef: "mem://resp-1",
      adapterVersion: "neutral-fixture/1",
      knownLosses: [],
    },
  ]);
  assert.equal(handoff.ok, true);
  assert.equal(handoff.reconciliation.acceptedResponseCount, 1);
  assert.equal(handoff.normativeOutcome, null);
});

test("M02: Same local ID in two libraries is unambiguous by exact path and rejected when ambiguous", () => {
  const mAlpha = makeMethod({ libraryPath: "org.alpha/lib", localId: "check.artifact" });
  const mBeta = makeMethod({ libraryPath: "org.beta/lib", localId: "check.artifact" });
  const bBeta = makeBinding(mBeta, { providerId: "prov.beta", revision: "1.0.0" }, { bindingRef: "bind-beta" });
  const pBeta = makeProvider(mBeta, { identity: { providerId: "prov.beta", revision: "1.0.0" } });

  const reqExact = {
    libraryPath: "org.beta/lib",
    localId: "check.artifact",
    revision: "1.0.0",
    requiredContract: makeContract(),
    platform: "linux/amd64",
    requiredCapabilities: ["verify"],
    requiredRights: ["readSnapshot"],
    toolConstraint: { kind: "none" },
    authorization: makeAuth(),
  };

  const forward = selectMethodAndProvider(reqExact, [mAlpha, mBeta], [bBeta], [pBeta]);
  const reversed = selectMethodAndProvider(reqExact, [mBeta, mAlpha], [bBeta], [pBeta]);
  assert.equal(forward.ok, true);
  assert.equal(reversed.ok, true);
  assert.equal(forward.methodCanonicalRef, "org.beta/lib/check.artifact@1.0.0");
  assert.equal(reversed.methodCanonicalRef, forward.methodCanonicalRef);
  assert.equal(reversed.methodDigest, forward.methodDigest);

  const ambiguous = selectMethodAndProvider(
    { ...reqExact, libraryPath: undefined },
    [mAlpha, mBeta],
    [bBeta],
    [pBeta],
  );
  assert.equal(ambiguous.ok, false);
  assert.equal(ambiguous.reason, "ambiguous_method");
  assert.equal(ambiguous.startCount, 0);
});

test("M03: Compatible method revision keeps rule definitionDigest, changes planDigest, rejects stale response, accepts new", () => {
  const m1 = makeMethod({ revision: "1.0.0" });
  const m2 = makeMethod({ revision: "1.1.0" });
  const rule = makeRule();
  const baseReq = {
    libraryPath: m1.libraryPath,
    localId: m1.localId,
    requiredContract: m1.contract,
    platform: "linux/amd64",
    requiredCapabilities: ["verify"],
    requiredRights: ["readSnapshot"],
    toolConstraint: { kind: "none" },
    authorization: makeAuth(),
  };

  const s1 = selectMethodAndProvider(
    { ...baseReq, revision: "1.0.0" },
    [m1, m2],
    [makeBinding(m1)],
    [makeProvider(m1)],
  );
  const s2 = selectMethodAndProvider(
    { ...baseReq, revision: "1.1.0" },
    [m1, m2],
    [makeBinding(m2, undefined, { bindingRef: "bind-002" })],
    [makeProvider(m2)],
  );
  assert.equal(s1.ok, true);
  assert.equal(s2.ok, true);

  const p1 = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-1",
    rule,
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A"],
    expectedOutputs: ["out"],
    context: { mode: "std" },
    selection: s1,
    authorization: makeAuth(),
  });
  const p2 = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-1",
    rule,
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A"],
    expectedOutputs: ["out"],
    context: { mode: "std" },
    selection: s2,
    authorization: makeAuth(),
  });
  assert.equal(p1.ok, true);
  assert.equal(p2.ok, true);
  assert.equal(p1.plan.definitionDigest, p2.plan.definitionDigest);
  assert.notEqual(p1.plan.planDigest, p2.plan.planDigest);

  const a1 = createWorkAssignment(p1.plan, { assignmentId: "a1", runId: "r1", attempt: 1, freshRunRequired: true, issuedAtMs: 1 });
  const a2SameRun = createWorkAssignment(p2.plan, { assignmentId: "a2", runId: "r1", attempt: 2, previousAttempt: 1, freshRunRequired: true, issuedAtMs: 2 });
  const a2NewRun = createWorkAssignment(p2.plan, { assignmentId: "a2", runId: "r2", attempt: 1, freshRunRequired: true, issuedAtMs: 2 });
  assert.equal(a1.ok && a2SameRun.ok && a2NewRun.ok, true);
  assert.equal(validateAssignmentContinuity(a1.assignment, a2SameRun.assignment).ok, false);
  assert.equal(validateAssignmentContinuity(a1.assignment, a2SameRun.assignment).reason, "new_run_required");
  assert.deepEqual(validateAssignmentContinuity(a1.assignment, a2NewRun.assignment), { ok: true, mode: "new-run" });

  // Stale response from m1/r1/a1 with identical facts & targets must be rejected for a2NewRun
  const staleCheck = verifyAndReconcileResponses(a2NewRun.assignment, p2.plan, [
    {
      responseId: "resp-stale",
      messageId: "msg-stale",
      origin: "direct",
      assignmentId: "a1",
      runId: "r1",
      attempt: 1,
      planDigest: p1.plan.planDigest,
      methodCanonicalRef: s1.methodCanonicalRef,
      methodDigest: s1.methodDigest,
      provider: s1.provider.identity,
      subjectDigest: SUBJECT_DIGEST,
      lockDigest: LOCK,
      authorizationRef: AUTH_REF,
      observedTool: { kind: "none" },
      started: true,
      exitCode: 0,
      completed: true,
      targets: [{ target: "A", status: "observed" }],
      rawDigest: RAW_DIGEST_A,
      sourceRef: "mem://stale",
      adapterVersion: "neutral-fixture/1",
      knownLosses: [],
    },
  ]);
  assert.equal(staleCheck.ok, true);
  assert.equal(staleCheck.reconciliation.acceptedResponseCount, 0);
  assert.equal(staleCheck.reconciliation.rejectedResponseCount, 1);
  assert.ok(staleCheck.responses[0].rejections.includes("stale_response_assignment_mismatch"));
  assert.ok(staleCheck.responses[0].rejections.includes("stale_response_method_mismatch"));
  assert.ok(staleCheck.responses[0].rejections.includes("stale_response_plan_mismatch"));

  // Positive control: response matching new assignment a2NewRun
  const freshCheck = verifyAndReconcileResponses(a2NewRun.assignment, p2.plan, [
    {
      responseId: "resp-fresh",
      messageId: "msg-fresh",
      origin: "direct",
      assignmentId: "a2",
      runId: "r2",
      attempt: 1,
      planDigest: p2.plan.planDigest,
      methodCanonicalRef: s2.methodCanonicalRef,
      methodDigest: s2.methodDigest,
      provider: s2.provider.identity,
      subjectDigest: SUBJECT_DIGEST,
      lockDigest: LOCK,
      authorizationRef: AUTH_REF,
      observedTool: { kind: "none" },
      started: true,
      exitCode: 0,
      completed: true,
      targets: [{ target: "A", status: "observed" }],
      rawDigest: RAW_DIGEST_B,
      sourceRef: "mem://fresh",
      adapterVersion: "neutral-fixture/1",
      knownLosses: [],
    },
  ]);
  assert.equal(freshCheck.ok, true);
  assert.equal(freshCheck.reconciliation.acceptedResponseCount, 1);
  assert.deepEqual(freshCheck.reconciliation.observedTargets, ["A"]);
  assert.deepEqual(freshCheck.reconciliation.missingTargets, []);
});

test("M04: Provider-only and Tool-only changes preserve Method; pre-launch vs post-launch tool mismatch", () => {
  const m = makeMethod();
  const baseDigest = computeMethodRevisionDigest(m);
  const pAlpha = makeProvider(m, {
    identity: { providerId: "prov.alpha", revision: "1.0.0" },
    declaredTool: { kind: "tool", name: "runner", version: "2.0.0", digest: TOOL_DIGEST },
  });
  const pBeta = makeProvider(m, {
    identity: { providerId: "prov.beta", revision: "1.0.0" },
    artifactDigest: ARTIFACT_2,
    declaredTool: { kind: "tool", name: "runner", version: "2.0.0", digest: TOOL_DIGEST },
  });
  const bAlpha = makeBinding(m, pAlpha.identity);
  const bBeta = makeBinding(m, pBeta.identity, { bindingRef: "bind-beta", expectedArtifactDigest: ARTIFACT_2 });

  const sAlpha = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "required", name: "runner", version: "2.0.0", digest: TOOL_DIGEST },
      providerId: "prov.alpha",
      authorization: makeAuth(),
    },
    [m],
    [bAlpha, bBeta],
    [pAlpha, pBeta],
  );
  const sBeta = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "required", name: "runner", version: "2.0.0", digest: TOOL_DIGEST },
      providerId: "prov.beta",
      authorization: makeAuth(),
    },
    [m],
    [bAlpha, bBeta],
    [pAlpha, pBeta],
  );
  assert.equal(sAlpha.ok && sBeta.ok, true);
  assert.equal(sAlpha.methodDigest, baseDigest);
  assert.equal(sBeta.methodDigest, baseDigest);

  // Pre-launch tool digest mismatch -> refused before start (startCount: 0)
  const preFail = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "required", name: "runner", version: "2.0.0", digest: TOOL_DIGEST_BAD },
      providerId: "prov.alpha",
      authorization: makeAuth(),
    },
    [m],
    [bAlpha],
    [pAlpha],
  );
  assert.equal(preFail.ok, false);
  assert.equal(preFail.reason, "tool_digest_mismatch");
  assert.equal(preFail.startCount, 0);

  // Post-launch tool version mismatch -> attempt is preserved, evidence rejected
  const built = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-tool",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A"],
    expectedOutputs: ["out"],
    context: {},
    selection: sAlpha,
    authorization: makeAuth(),
  });
  const asgn = createWorkAssignment(built.plan, { assignmentId: "a-t", runId: "r-t", attempt: 1, freshRunRequired: true, issuedAtMs: 1 });
  const postFail = verifyAndReconcileResponses(asgn.assignment, built.plan, [
    {
      responseId: "resp-bad-tool",
      messageId: "msg-bad-tool",
      origin: "direct",
      assignmentId: "a-t",
      runId: "r-t",
      attempt: 1,
      planDigest: built.plan.planDigest,
      methodCanonicalRef: sAlpha.methodCanonicalRef,
      methodDigest: sAlpha.methodDigest,
      provider: pAlpha.identity,
      subjectDigest: SUBJECT_DIGEST,
      lockDigest: LOCK,
      authorizationRef: AUTH_REF,
      observedTool: { kind: "observed", name: "runner", version: "2.1.0", digest: TOOL_DIGEST },
      started: true,
      exitCode: 0,
      completed: true,
      targets: [{ target: "A", status: "observed" }],
      rawDigest: RAW_DIGEST_A,
      sourceRef: "mem://bad-tool",
      adapterVersion: "neutral-fixture/1",
      knownLosses: [],
    },
  ]);
  assert.equal(postFail.ok, true);
  assert.equal(postFail.attempt, 1);
  assert.equal(postFail.reconciliation.rejectedResponseCount, 1);
  assert.equal(postFail.responses[0].toolCheck.ok, false);
  assert.ok(postFail.responses[0].rejections.includes("tool_mismatch_post_launch"));
  assert.equal(postFail.responses[0].toolCheck.reason, "tool_version_mismatch:2.1.0!==2.0.0");
});

test("M05: Wrong capability, fact type, version, unit, or platform fail distinctly before launch", () => {
  const m = makeMethod();
  const base = {
    libraryPath: m.libraryPath,
    localId: m.localId,
    revision: m.revision,
    requiredContract: m.contract,
    platform: "linux/amd64",
    requiredCapabilities: ["verify"],
    requiredRights: ["readSnapshot"],
    toolConstraint: { kind: "none" },
    authorization: makeAuth(),
  };

  const cases = [
    ["incompatible_input_type", { ...base, requiredContract: makeContract({ inputType: "archive" }) }, makeBinding(m), makeProvider(m)],
    ["incompatible_input_version", { ...base, requiredContract: makeContract({ inputVersion: "2" }) }, makeBinding(m), makeProvider(m)],
    ["incompatible_fact_type", { ...base, requiredContract: makeContract({ factType: "other-fact" }) }, makeBinding(m), makeProvider(m)],
    ["incompatible_fact_version", { ...base, requiredContract: makeContract({ factVersion: "2" }) }, makeBinding(m), makeProvider(m)],
    ["incompatible_unit", { ...base, requiredContract: makeContract({ unit: "bytes" }) }, makeBinding(m), makeProvider(m)],
    ["platform_unsupported", { ...base, platform: "windows/amd64" }, makeBinding(m), makeProvider(m)],
    ["capability_not_authorized", base, makeBinding(m, undefined, { allowedCapabilities: [] }), makeProvider(m)],
  ];

  for (const [expectedReason, req, b, p] of cases) {
    const res = selectMethodAndProvider(req, [m], [b], [p]);
    assert.equal(res.ok, false, `expected failure for ${expectedReason}`);
    assert.equal(res.reason, expectedReason);
    assert.equal(res.startCount, 0);
  }
});

test("M06: Tampered lock, authorization, policy, product, or Subject are refused", () => {
  const m = makeMethod();
  const b = makeBinding(m);
  const p = makeProvider(m);
  const base = {
    libraryPath: m.libraryPath,
    localId: m.localId,
    revision: m.revision,
    requiredContract: m.contract,
    platform: "linux/amd64",
    requiredCapabilities: ["verify"],
    requiredRights: ["readSnapshot"],
    toolConstraint: { kind: "none" },
    authorization: makeAuth(),
  };

  assert.equal(
    selectMethodAndProvider({ ...base, authorization: makeAuth({ lockDigest: "sha256:" + "9".repeat(64) }) }, [m], [b], [p]).reason,
    "lock_mismatch",
  );
  assert.equal(
    selectMethodAndProvider({ ...base, authorization: makeAuth({ policyDigest: "sha256:" + "9".repeat(64) }) }, [m], [b], [p]).reason,
    "policy_mismatch",
  );
  assert.equal(
    selectMethodAndProvider({ ...base, authorization: makeAuth({ authorizationRef: "auth-wrong" }) }, [m], [b], [p]).reason,
    "authorization_mismatch",
  );
  assert.equal(
    selectMethodAndProvider({ ...base, authorization: makeAuth({ revoked: true }) }, [m], [b], [p]).reason,
    "authorization_revoked",
  );

  const sel = selectMethodAndProvider(base, [m], [b], [p]);
  const badProduct = buildExpectedWorkPlan({
    productId: "prod-other",
    subject: makeSubject({ productId: "prod-neutral" }),
    requirementId: "req-1",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  });
  assert.equal(badProduct.ok, false);
  assert.equal(badProduct.reason, "product_subject_mismatch");
});

test("M07: Expected A and B, observed A and extra C with exit 0 keeps B missing", () => {
  const m = makeMethod();
  const sel = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "none" },
      authorization: makeAuth(),
    },
    [m],
    [makeBinding(m)],
    [makeProvider(m)],
  );
  const built = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-m07",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A", "B"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  });
  const asgn = createWorkAssignment(built.plan, { assignmentId: "a-7", runId: "r-7", attempt: 1, freshRunRequired: true, issuedAtMs: 1 });
  const handoff = verifyAndReconcileResponses(asgn.assignment, built.plan, [
    {
      responseId: "resp-7",
      messageId: "msg-7",
      origin: "direct",
      assignmentId: "a-7",
      runId: "r-7",
      attempt: 1,
      planDigest: built.plan.planDigest,
      methodCanonicalRef: sel.methodCanonicalRef,
      methodDigest: sel.methodDigest,
      provider: sel.provider.identity,
      subjectDigest: SUBJECT_DIGEST,
      lockDigest: LOCK,
      authorizationRef: AUTH_REF,
      observedTool: { kind: "none" },
      started: true,
      exitCode: 0,
      completed: true,
      targets: [
        { target: "A", status: "observed" },
        { target: "C", status: "observed" },
      ],
      rawDigest: RAW_DIGEST_A,
      sourceRef: "mem://m07",
      adapterVersion: "neutral-fixture/1",
      knownLosses: [],
    },
  ]);
  assert.equal(handoff.ok, true);
  assert.deepEqual(handoff.reconciliation.observedTargets, ["A", "C"]);
  assert.deepEqual(handoff.reconciliation.missingTargets, ["B"]);
  assert.deepEqual(handoff.reconciliation.unexpectedTargets, ["C"]);
});

test("M08: Retry continuity and order-independent conflict preservation (A/B vs B/A)", () => {
  const m = makeMethod();
  const sel = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "none" },
      authorization: makeAuth(),
    },
    [m],
    [makeBinding(m)],
    [makeProvider(m)],
  );
  const built = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-m08",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  });
  const a1 = createWorkAssignment(built.plan, { assignmentId: "a-1", runId: "r-8", attempt: 1, freshRunRequired: true, issuedAtMs: 1 });
  const a2 = createWorkAssignment(built.plan, { assignmentId: "a-2", runId: "r-8", attempt: 2, previousAttempt: 1, freshRunRequired: true, issuedAtMs: 2 });
  assert.deepEqual(validateAssignmentContinuity(a1.assignment, a2.assignment), { ok: true, mode: "retry" });

  const baseResp = {
    origin: "direct",
    assignmentId: "a-2",
    runId: "r-8",
    attempt: 2,
    planDigest: built.plan.planDigest,
    methodCanonicalRef: sel.methodCanonicalRef,
    methodDigest: sel.methodDigest,
    provider: sel.provider.identity,
    subjectDigest: SUBJECT_DIGEST,
    lockDigest: LOCK,
    authorizationRef: AUTH_REF,
    observedTool: { kind: "none" },
    started: true,
    exitCode: 0,
    completed: true,
    sourceRef: "mem://m08",
    adapterVersion: "neutral-fixture/1",
    knownLosses: [],
  };
  const rA = {
    ...baseResp,
    responseId: "resp-A",
    messageId: "msg-dup",
    targets: [{ target: "A", status: "observed" }],
    rawDigest: RAW_DIGEST_A,
  };
  const rB = {
    ...baseResp,
    responseId: "resp-B",
    messageId: "msg-dup",
    targets: [{ target: "A", status: "error", detail: "boom" }],
    rawDigest: RAW_DIGEST_B,
  };

  const ab = verifyAndReconcileResponses(a2.assignment, built.plan, [rA, rB]);
  const ba = verifyAndReconcileResponses(a2.assignment, built.plan, [rB, rA]);
  assert.equal(ab.ok && ba.ok, true);
  assert.equal(ab.reconciliation.hasConflict, true);
  assert.equal(ab.reconciliation.conflictGroups[0].variants.length, 2);
  assert.deepEqual(ab.reconciliation.conflictGroups, ba.reconciliation.conflictGroups);
  assert.deepEqual(ab.reconciliation.missingTargets, ba.reconciliation.missingTargets);
});

test("M09 & M10: Import preserves historical origin without fabricating attempt; provider Pass claim ignored", () => {
  const m = makeMethod();
  const sel = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "none" },
      authorization: makeAuth(),
    },
    [m],
    [makeBinding(m)],
    [makeProvider(m)],
  );
  const built = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-m09",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A", "B"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  });
  const asgnFresh = createWorkAssignment(built.plan, { assignmentId: "a-9f", runId: "r-9f", attempt: 1, freshRunRequired: true, issuedAtMs: 1 });
  const asgnHist = createWorkAssignment(built.plan, { assignmentId: "a-9h", runId: "r-9h", attempt: 1, freshRunRequired: false, issuedAtMs: 1 });

  const importedResp = {
    responseId: "resp-imp",
    messageId: "msg-imp",
    origin: "imported",
    assignmentId: null,
    runId: null,
    attempt: null,
    planDigest: null,
    methodCanonicalRef: sel.methodCanonicalRef,
    methodDigest: sel.methodDigest,
    provider: null,
    subjectDigest: SUBJECT_DIGEST,
    lockDigest: LOCK,
    authorizationRef: AUTH_REF,
    observedTool: { kind: "unknown", reason: "not-in-archive" },
    started: true,
    exitCode: 0,
    completed: true,
    targets: [{ target: "A", status: "observed" }],
    rawDigest: RAW_DIGEST_A,
    sourceRef: "archive://old",
    adapterVersion: "import-adapter/1",
    knownLosses: ["attempt-omitted"],
    providerClaimedPass: true,
  };

  const blockedFresh = verifyAndReconcileResponses(asgnFresh.assignment, built.plan, [importedResp]);
  assert.equal(blockedFresh.ok, true);
  assert.equal(blockedFresh.reconciliation.rejectedResponseCount, 1);
  assert.ok(blockedFresh.responses[0].rejections.includes("import_cannot_satisfy_fresh_run"));
  assert.equal(blockedFresh.responses[0].attempt, null);
  assert.equal(blockedFresh.responses[0].freshness, "historical");
  assert.equal(blockedFresh.responses[0].providerClaimedPassIgnored, true);
  assert.equal(blockedFresh.normativeOutcome, null);

  const histCheck = verifyAndReconcileResponses(asgnHist.assignment, built.plan, [
    { ...importedResp, observedTool: { kind: "none" } },
  ]);
  assert.equal(histCheck.ok, true);
  assert.equal(histCheck.reconciliation.acceptedResponseCount, 1);
  assert.equal(histCheck.responses[0].attempt, null);
  assert.equal(histCheck.responses[0].providerClaimedPassIgnored, true);
  assert.deepEqual(histCheck.reconciliation.missingTargets, ["B"]);
  assert.equal(histCheck.normativeOutcome, null);
});

test("M12: Isolated compilation of src/verification-method with zero Go/adapter dependencies", () => {
  const neutralDir = path.resolve("src/verification-method");
  const files = fs.readdirSync(neutralDir).filter((f) => f.endsWith(".ts")).sort();
  assert.ok(files.length >= 5);

  const forbidden = ["go.mod", "go.build", "cgo", "build.success", "demo.p95", "build-success", "build-provider", "build-import", "standard-library"];
  for (const file of files) {
    const src = fs.readFileSync(path.join(neutralDir, file), "utf8");
    for (const token of forbidden) {
      assert.equal(src.includes(token), false, `neutral file ${file} must not reference "${token}"`);
    }
    const importMatches = [...src.matchAll(/(?:from\s+["']([^"']+)["']|import\s*\(\s*["']([^"']+)["']\s*\))/g)];
    for (const m of importMatches) {
      const spec = m[1] ?? m[2];
      assert.ok(
        spec === "node:crypto" || spec.startsWith("./"),
        `neutral file ${file} has unexpected import "${spec}"`,
      );
    }
  }

  const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-neutral-tsc-"));
  const tsconfigPath = path.join(tmpOut, "tsconfig.json");
  fs.writeFileSync(
    tsconfigPath,
    JSON.stringify({
      compilerOptions: {
        module: "NodeNext",
        moduleResolution: "NodeNext",
        target: "ES2023",
        lib: ["ES2023"],
        types: ["node"],
        typeRoots: [path.resolve("node_modules/@types")],
        strict: true,
        noUncheckedIndexedAccess: true,
        exactOptionalPropertyTypes: true,
        verbatimModuleSyntax: true,
        noEmit: true,
      },
      include: [path.join(neutralDir, "*.ts")],
    }),
  );
  execFileSync("npx", ["tsc", "-p", tsconfigPath], { stdio: "pipe" });
  fs.rmSync(tmpOut, { recursive: true, force: true });
});

test("F01: verifyAndReconcileResponses rejects mismatched (assignment, plan) pair and tampered plan targets", () => {
  const m = makeMethod();
  const sel = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "none" },
      authorization: makeAuth(),
    },
    [m],
    [makeBinding(m)],
    [makeProvider(m)],
  );
  const p1 = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-f01",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A", "B"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  }).plan;
  const p2 = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-f01",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A", "C"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  }).plan;
  assert.notEqual(p1.planDigest, p2.planDigest);

  const a1 = createWorkAssignment(p1, {
    assignmentId: "a-f01",
    runId: "r-f01",
    attempt: 1,
    freshRunRequired: true,
    issuedAtMs: 1,
  }).assignment;
  const rDirect = {
    responseId: "resp-f01",
    messageId: "msg-f01",
    origin: "direct",
    assignmentId: "a-f01",
    runId: "r-f01",
    attempt: 1,
    planDigest: p1.planDigest,
    methodCanonicalRef: sel.methodCanonicalRef,
    methodDigest: sel.methodDigest,
    provider: sel.provider.identity,
    subjectDigest: SUBJECT_DIGEST,
    lockDigest: LOCK,
    authorizationRef: AUTH_REF,
    observedTool: { kind: "none" },
    started: true,
    exitCode: 0,
    completed: true,
    targets: [
      { target: "A", status: "observed" },
      { target: "C", status: "observed" },
    ],
    rawDigest: RAW_DIGEST_A,
    sourceRef: "mem://f01",
    adapterVersion: "neutral-fixture/1",
    knownLosses: [],
  };
  const rImport = { ...rDirect, origin: "imported", assignmentId: null, runId: null, attempt: null, planDigest: null };

  // Mismatched pair: direct, imported, and empty responses must all fail
  for (const responses of [[rDirect], [rImport], []]) {
    const mismatch = verifyAndReconcileResponses(a1, p2, responses);
    assert.equal(mismatch.ok, false);
    assert.equal(mismatch.reason, "assignment_plan_mismatch");
    assert.equal(mismatch.acceptedResponseCount, 0);
    assert.equal(mismatch.normativeOutcome, null);
  }

  // Tampered expectedTargets keeping old planDigest must fail integrity check
  const tamperedPlan = { ...p1, expectedTargets: ["A", "C"] };
  const tampered = verifyAndReconcileResponses(a1, tamperedPlan, [rDirect]);
  assert.equal(tampered.ok, false);
  assert.equal(tampered.reason, "plan_integrity_mismatch");
  assert.equal(tampered.acceptedResponseCount, 0);

  // Positive control: matched pair (a1, p1) keeps B missing
  const matched = verifyAndReconcileResponses(a1, p1, [rDirect]);
  assert.equal(matched.ok, true);
  assert.deepEqual(matched.reconciliation.missingTargets, ["B"]);
  assert.deepEqual(matched.reconciliation.unexpectedTargets, ["C"]);
});

test("F02: Go adapter rejects mismatched delivery fields without fabricating expected values", () => {
  const cases = [
    ["methodRevision=0.9.0", (f) => { f.delivery.fact.methodRevision = "0.9.0"; }, "legacy_method_revision_mismatch"],
    ["binding.requestId=old", (f) => { f.delivery.fact.binding = { ...f.delivery.fact.binding, requestId: "old" }; }, "legacy_request_id_mismatch"],
    ["binding.methodRef=RAW_A", (f) => { f.delivery.fact.binding = { ...f.delivery.fact.binding, methodRef: RAW_DIGEST_A }; }, "legacy_method_ref_mismatch"],
    ["material.producer=other", (f) => { f.delivery.material = { ...f.delivery.material, producer: "other.provider" }; }, "legacy_producer_mismatch"],
    ["actualContext.toolchain=go1.23.0", (f) => { f.delivery.fact.actualContext = { ...f.delivery.fact.actualContext, toolchain: "go1.23.0" }; }, "legacy_context_mismatch"],
  ];

  for (const [label, mutate, expectedLegacyReason] of cases) {
    const f = makeGoFixtures();
    const catalog = makeIndependentGoCatalog(f.plan, f.request);
    const link = makeExpectedNeutralPlanDigestForGo(f.plan, f.request, catalog, "asgn-go-1");
    mutate(f);
    const res = runGoBuildThroughNeutralApi({
      plan: f.plan,
      request: f.request,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-1",
      issuedAtMs: 1000,
      deliveries: [f.delivery],
      verifiedLegacyLinks: { [f.delivery.fact.messageId]: link },
    });
    assert.equal(res.ok, true, `${label}: should reach reconcile after valid provider selection`);
    assert.equal(res.handoff.reconciliation.acceptedResponseCount, 0, `${label}: delivery must be rejected`);
    assert.deepEqual(res.handoff.reconciliation.observedTargets, [], `${label}: no target may be accepted`);
    assert.ok(res.legacyMismatches[0].reasons.includes(expectedLegacyReason), `${label}: expected ${expectedLegacyReason}`);
  }

  // Missing verifiedLegacyLinks: legacy delivery without independent correlation is not treated as fresh live acceptance
  {
    const f = makeGoFixtures();
    const catalog = makeIndependentGoCatalog(f.plan, f.request);
    const res = runGoBuildThroughNeutralApi({
      plan: f.plan,
      request: f.request,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-1",
      issuedAtMs: 1000,
      deliveries: [f.delivery],
    });
    assert.equal(res.ok, true);
    assert.equal(res.handoff.reconciliation.acceptedResponseCount, 0);
    assert.ok(res.handoff.responses[0].knownLosses.includes("legacy-assignment-id-not-recorded"));
  }

  // Stale delivery from 1.0.0 plan rejected on 2.0.0 plan; fresh 2.0.0 delivery accepted
  {
    const oldF = makeGoFixtures();
    const newF = makeGoFixtures();
    const newMethod = { ...newF.plan.method, revision: "2.0.0" };
    const newReq = {
      ...newF.request,
      binding: {
        ...newF.request.binding,
        requestId: "req-go-2",
        methodRef: sha256PrefixedBytes(encodeBuildMethod(newMethod)),
      },
    };
    const newPlan = { ...newF.plan, method: newMethod, requests: [newReq] };
    const catalog = makeIndependentGoCatalog(newPlan, newReq);
    const link = makeExpectedNeutralPlanDigestForGo(newPlan, newReq, catalog, "asgn-go-2");

    const staleRes = runGoBuildThroughNeutralApi({
      plan: newPlan,
      request: newReq,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-2",
      issuedAtMs: 2000,
      deliveries: [oldF.delivery],
    });
    assert.equal(staleRes.ok, true);
    assert.equal(staleRes.handoff.reconciliation.acceptedResponseCount, 0);
    assert.ok(staleRes.handoff.responses[0].rejections.includes("stale_response_method_mismatch"));

    const freshFact = {
      ...newF.delivery.fact,
      binding: { ...newReq.binding },
      methodRevision: "2.0.0",
      messageId: "msg-go-2",
    };
    const freshDelivery = {
      ...newF.delivery,
      fact: freshFact,
      payloadDigest: sha256PrefixedBytes(encodeBuildFact(freshFact)),
    };
    const freshRes = runGoBuildThroughNeutralApi({
      plan: newPlan,
      request: newReq,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-2",
      issuedAtMs: 2000,
      deliveries: [freshDelivery],
      verifiedLegacyLinks: { "msg-go-2": link },
    });
    assert.equal(freshRes.ok, true);
    assert.equal(freshRes.handoff.reconciliation.acceptedResponseCount, 1);
    assert.deepEqual(freshRes.handoff.reconciliation.observedTargets, ["app"]);
  }

  // Request not in plan.requests refused before launch
  {
    const f = makeGoFixtures();
    const catalog = makeIndependentGoCatalog(f.plan, f.request);
    const foreignReq = { ...f.request, binding: { ...f.request.binding, requestId: "foreign" } };
    const res = runGoBuildThroughNeutralApi({
      plan: f.plan,
      request: foreignReq,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-x",
      issuedAtMs: 1000,
      deliveries: [],
    });
    assert.equal(res.ok, false);
    assert.equal(res.stage, "plan-binding");
    assert.equal(res.reason, "request_not_in_plan");
    assert.equal(res.startCount, 0);
  }
});

test("F03: Go adapter requires independent methodCatalog, providerBindings, and providerImplementations", () => {
  const f = makeGoFixtures();
  const catalog = makeIndependentGoCatalog(f.plan, f.request);

  const missingBindings = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: catalog.methodCatalog,
    providerBindings: [],
    providerImplementations: catalog.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(missingBindings.ok, false);
  assert.equal(missingBindings.reason, "missing_provider_binding");
  assert.equal(missingBindings.startCount, 0);

  const badCatalogMissing = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: [],
    providerBindings: catalog.providerBindings,
    providerImplementations: catalog.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(badCatalogMissing.ok, false);
  assert.equal(badCatalogMissing.reason, "missing_method_catalog");
  assert.equal(badCatalogMissing.startCount, 0);

  const badImplMissing = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: catalog.methodCatalog,
    providerBindings: catalog.providerBindings,
    providerImplementations: [],
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(badImplMissing.ok, false);
  assert.equal(badImplMissing.reason, "missing_provider_implementation");
  assert.equal(badImplMissing.startCount, 0);

  const badArtifact = makeIndependentGoCatalog(f.plan, f.request, {
    artifactDigest: ARTIFACT,
    declaredArtifactDigest: RAW_DIGEST_A,
  });
  const resBadArtifact = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: badArtifact.methodCatalog,
    providerBindings: badArtifact.providerBindings,
    providerImplementations: badArtifact.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(resBadArtifact.ok, false);
  assert.equal(resBadArtifact.reason, "provider_artifact_mismatch");
  assert.equal(resBadArtifact.startCount, 0);

  const extraRight = makeIndependentGoCatalog(f.plan, f.request, {
    allowedRights: ["readSnapshot"],
    declaredRights: ["readSnapshot", "extra"],
  });
  const resExtraRight = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: extraRight.methodCatalog,
    providerBindings: extraRight.providerBindings,
    providerImplementations: extraRight.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(resExtraRight.ok, false);
  assert.equal(resExtraRight.reason, "rights_excessive");
  assert.equal(resExtraRight.startCount, 0);

  const revoked = makeIndependentGoCatalog(f.plan, f.request, { revoked: true });
  const resRevoked = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: revoked.methodCatalog,
    providerBindings: revoked.providerBindings,
    providerImplementations: revoked.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(resRevoked.ok, false);
  assert.equal(resRevoked.reason, "authorization_revoked");
  assert.equal(resRevoked.startCount, 0);

  const wrongRev = makeIndependentGoCatalog(f.plan, f.request, {
    providerIdentity: { providerId: f.request.binding.providerBinding, revision: "1.0.0" },
    implIdentity: { providerId: f.request.binding.providerBinding, revision: "2.0.0" },
  });
  const resWrongRev = runGoBuildThroughNeutralApi({
    plan: f.plan,
    request: f.request,
    methodCatalog: wrongRev.methodCatalog,
    providerBindings: wrongRev.providerBindings,
    providerImplementations: wrongRev.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [f.delivery],
  });
  assert.equal(resWrongRev.ok, false);
  assert.equal(resWrongRev.reason, "missing_provider_implementation");
  assert.equal(resWrongRev.startCount, 0);
});

test("F02-imported, F04-origin, F05-integrity: follow-up matrix with exact reasons", () => {
  const modes = [
    ["direct", true, "live", null],
    ["historical", true, "historical", null],
    ["old-request", false, "historical", "binding_contradiction"],
    ["changed-context", false, "historical", "binding_contradiction"],
    ["other-producer", false, "historical", "binding_contradiction"],
    ["synthetic", false, "synthetic", "synthetic_cannot_satisfy_fresh_run"],
    ["unknown", false, "unknown", "unknown_origin"],
    ["wrong-digest", false, "live", "integrity_mismatch"],
    ["wrong-material", false, "live", "integrity_mismatch"],
  ];

  for (const [mode, expectAccepted, expectedFreshness, expectedRejection] of modes) {
    const { plan, request, delivery: d } = makeGoFixtures();
    const catalog = makeIndependentGoCatalog(plan, request);
    const link = makeExpectedNeutralPlanDigestForGo(plan, request, catalog, "asgn-go-1");
    const historical = ["historical", "old-request", "changed-context", "other-producer"].includes(mode);
    d.fact.origin = historical ? "imported" : ["synthetic", "unknown"].includes(mode) ? mode : "direct";
    if (mode === "old-request") d.fact.binding = { ...d.fact.binding, requestId: "old" };
    if (mode === "changed-context") d.fact.actualContext = { ...d.fact.actualContext, tags: ["other"] };
    if (mode === "other-producer") d.material.producer = "other";
    d.payloadDigest = sha256PrefixedBytes(encodeBuildFact(d.fact));
    if (mode === "wrong-digest") d.payloadDigest = RAW_DIGEST_A;
    if (mode === "wrong-material") d.material.base64 = Buffer.from("different-bin").toString("base64");

    const r = runGoBuildThroughNeutralApi({
      plan,
      request,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-1",
      issuedAtMs: 1000,
      deliveries: [d],
      freshRunRequired: !historical,
      verifiedLegacyLinks: { [d.fact.messageId]: link },
    });
    assert.equal(r.ok, true, `${mode}: should reach reconcile`);
    const rec = r.handoff.reconciliation;
    assert.equal(r.handoff.responses[0].freshness, expectedFreshness, `${mode}: freshness`);
    assert.equal(r.handoff.normativeOutcome, null, `${mode}: no normative outcome`);
    if (expectAccepted) {
      assert.equal(rec.acceptedResponseCount, 1, `${mode}: expected accepted`);
      assert.deepEqual(rec.observedTargets, ["app"], `${mode}: observed`);
    } else {
      assert.equal(rec.acceptedResponseCount, 0, `${mode}: expected rejected`);
      assert.deepEqual(rec.observedTargets, [], `${mode}: observed must be empty`);
      assert.deepEqual(rec.missingTargets, ["app"], `${mode}: app must remain missing`);
      assert.ok(r.handoff.responses[0].rejections.includes(expectedRejection), `${mode}: expected ${expectedRejection}`);
    }
  }
});

test("F04 & F05 mixed delivery and neutral origin boundary", () => {
  // Mixed historical delivery: rejected contradicting item does not cover target, valid historical item is preserved
  const { plan, request, delivery: validHist } = makeGoFixtures();
  validHist.fact.origin = "imported";
  validHist.fact.messageId = "msg-valid-hist";
  validHist.payloadDigest = sha256PrefixedBytes(encodeBuildFact(validHist.fact));

  const badFact = {
    ...validHist.fact,
    messageId: "msg-bad-hist",
    binding: { ...validHist.fact.binding, requestId: "old" },
  };
  const badHist = {
    ...validHist,
    fact: badFact,
    payloadDigest: sha256PrefixedBytes(encodeBuildFact(badFact)),
  };

  const catalog = makeIndependentGoCatalog(plan, request);
  const link = makeExpectedNeutralPlanDigestForGo(plan, request, catalog, "asgn-go-1");
  const mixed = runGoBuildThroughNeutralApi({
    plan,
    request,
    methodCatalog: catalog.methodCatalog,
    providerBindings: catalog.providerBindings,
    providerImplementations: catalog.providerImplementations,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [badHist, validHist],
    freshRunRequired: false,
    verifiedLegacyLinks: { "msg-valid-hist": link, "msg-bad-hist": link },
  });
  assert.equal(mixed.ok, true);
  assert.equal(mixed.handoff.reconciliation.acceptedResponseCount, 1);
  assert.equal(mixed.handoff.reconciliation.rejectedResponseCount, 1);
  const badRec = mixed.handoff.responses.find((x) => x.messageId === "msg-bad-hist");
  const goodRec = mixed.handoff.responses.find((x) => x.messageId === "msg-valid-hist");
  assert.ok(badRec.rejections.includes("binding_contradiction"));
  assert.equal(goodRec.accepted, true);
  assert.equal(goodRec.freshness, "historical");
  assert.equal(mixed.handoff.normativeOutcome, null);

  // Neutral boundary: synthetic allowed only when freshRunRequired=false (marked synthetic), unknown always rejected
  const m = makeMethod();
  const sel = selectMethodAndProvider(
    {
      libraryPath: m.libraryPath,
      localId: m.localId,
      revision: m.revision,
      requiredContract: m.contract,
      platform: "linux/amd64",
      requiredCapabilities: ["verify"],
      requiredRights: ["readSnapshot"],
      toolConstraint: { kind: "none" },
      authorization: makeAuth(),
    },
    [m],
    [makeBinding(m)],
    [makeProvider(m)],
  );
  const built = buildExpectedWorkPlan({
    productId: "prod-neutral",
    subject: makeSubject(),
    requirementId: "req-f04",
    rule: makeRule(),
    policyDigest: POLICY,
    scope: "repo",
    expectedTargets: ["A"],
    expectedOutputs: ["out"],
    context: {},
    selection: sel,
    authorization: makeAuth(),
  }).plan;
  const asgnFresh = createWorkAssignment(built, { assignmentId: "a-f", runId: "r-f", attempt: 1, freshRunRequired: true, issuedAtMs: 1 }).assignment;
  const asgnTest = createWorkAssignment(built, { assignmentId: "a-t", runId: "r-t", attempt: 1, freshRunRequired: false, issuedAtMs: 1 }).assignment;
  const baseResp = {
    responseId: "r1",
    messageId: "m1",
    assignmentId: null,
    runId: null,
    attempt: null,
    planDigest: null,
    methodCanonicalRef: sel.methodCanonicalRef,
    methodDigest: sel.methodDigest,
    provider: null,
    subjectDigest: SUBJECT_DIGEST,
    lockDigest: LOCK,
    authorizationRef: AUTH_REF,
    observedTool: { kind: "none" },
    started: true,
    exitCode: 0,
    completed: true,
    targets: [{ target: "A", status: "observed" }],
    rawDigest: RAW_DIGEST_A,
    sourceRef: "mem://f04",
    adapterVersion: "neutral-fixture/1",
    knownLosses: [],
  };
  const synFresh = verifyAndReconcileResponses(asgnFresh, built, [{ ...baseResp, origin: "synthetic" }]);
  assert.equal(synFresh.ok, true);
  assert.equal(synFresh.reconciliation.acceptedResponseCount, 0);
  assert.ok(synFresh.responses[0].rejections.includes("synthetic_cannot_satisfy_fresh_run"));

  const synTest = verifyAndReconcileResponses(asgnTest, built, [{ ...baseResp, origin: "synthetic" }]);
  assert.equal(synTest.ok, true);
  assert.equal(synTest.reconciliation.acceptedResponseCount, 1);
  assert.equal(synTest.responses[0].freshness, "synthetic");

  const unkTest = verifyAndReconcileResponses(asgnTest, built, [{ ...baseResp, origin: "unknown" }]);
  assert.equal(unkTest.ok, true);
  assert.equal(unkTest.reconciliation.acceptedResponseCount, 0);
  assert.ok(unkTest.responses[0].rejections.includes("unknown_origin"));
});

test("F06: a rejected material copy cannot shadow an accepted historical duplicate", () => {
  const { plan, request, delivery: good } = makeGoFixtures();
  const catalog = makeIndependentGoCatalog(plan, request);
  good.fact.origin = "imported";
  good.payloadDigest = sha256PrefixedBytes(encodeBuildFact(good.fact));
  const bad = structuredClone(good);
  bad.material.base64 = Buffer.from("different-bin").toString("base64");

  function check(deliveries) {
    const result = runGoBuildThroughNeutralApi({
      plan, request, deliveries,
      methodCatalog: catalog.methodCatalog,
      providerBindings: catalog.providerBindings,
      providerImplementations: catalog.providerImplementations,
      assignmentId: "asgn-go-1", issuedAtMs: 1000, freshRunRequired: false,
    });
    assert.equal(result.ok, true);
    for (const [i, record] of result.handoff.responses.entries()) {
      assert.equal(record.accepted, deliveries[i] === good);
      if (!record.accepted) assert.ok(record.rejections.includes("integrity_mismatch"));
    }
    return result.handoff.reconciliation;
  }

  const mixed = check([good, bad]);
  assert.deepEqual(check([bad, good]), mixed);
  assert.equal(mixed.acceptedResponseCount, 1);
  assert.equal(mixed.rejectedResponseCount, 1);
  assert.deepEqual(mixed.observedTargets, ["app"]);
  assert.deepEqual(mixed.missingTargets, []);
  assert.deepEqual(mixed.duplicateMessageIds, [good.fact.messageId]);
  assert.equal(check([bad, good, good]).acceptedResponseCount, 1);
  assert.equal(check([good, good]).acceptedResponseCount, 1);
  const rejected = check([bad, bad]);
  assert.equal(rejected.acceptedResponseCount, 0);
  assert.deepEqual(rejected.missingTargets, ["app"]);
});
