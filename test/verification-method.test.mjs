import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  encodeBuildContextBytes,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
  sha256PrefixedBytes,
  utf8Encode,
} from "../dist/build-success/index.js";
import { runGoBuildThroughNeutralApi } from "../dist/standard-library/go/verification-adapter.js";
import {
  buildExpectedWorkPlan,
  canonicalMethodRef,
  computeMethodRevisionDigest,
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
  const delivery = {
    fact: {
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
    },
    payloadDigest: RAW_DIGEST_A,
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

test("M01: Go build.success adapter and synthetic non-Go method share one neutral API", () => {
  const { plan, request, delivery } = makeGoFixtures();
  const goRes = runGoBuildThroughNeutralApi({
    plan,
    request,
    providerArtifactDigest: ARTIFACT,
    assignmentId: "asgn-go-1",
    issuedAtMs: 1000,
    deliveries: [delivery],
  });
  assert.equal(goRes.ok, true);
  assert.equal(goRes.handoff.normativeOutcome, null);
  assert.equal(goRes.handoff.coreDecisionRequired, true);
  assert.deepEqual(goRes.handoff.reconciliation.observedTargets, ["app"]);
  assert.deepEqual(goRes.handoff.reconciliation.missingTargets, []);
  assert.equal(goRes.legacyMethodDigest, sha256PrefixedBytes(encodeBuildMethod(plan.method)));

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
  assert.equal(blockedFresh.reconciliation.rejectedResponseCount, 1);
  assert.ok(blockedFresh.responses[0].rejections.includes("import_cannot_satisfy_fresh_run"));
  assert.equal(blockedFresh.responses[0].attempt, null);
  assert.equal(blockedFresh.responses[0].freshness, "historical");
  assert.equal(blockedFresh.responses[0].providerClaimedPassIgnored, true);
  assert.equal(blockedFresh.normativeOutcome, null);

  const histCheck = verifyAndReconcileResponses(asgnHist.assignment, built.plan, [
    { ...importedResp, observedTool: { kind: "none" } },
  ]);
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
