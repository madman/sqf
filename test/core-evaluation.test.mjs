import assert from "node:assert/strict";
import test from "node:test";
import {
  buildExpectedWorkPlan,
  canonicalDigest,
  COMPLETENESS_ATTESTATION_SCHEMA,
  computeCoreCriterionDigest,
  CORE_CRITERION_SCHEMA,
  CORE_CRITERION_VERSION,
  CORE_EVALUATION_REPORT_SCHEMA,
  createCompletenessAttestation,
  createEvaluationProfileRegistry,
  createWorkAssignment,
  evaluateCoreCriterion,
  OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED,
  replayCoreEvaluationReport,
  resolveAndInvokeEvaluationProfile,
  selectMethodAndProvider,
  verifyAndReconcileResponses,
} from "../dist/factory-host/index.js";

function makeFixture(options = {}) {
  const domainId = options.domainId ?? "org.example/domain.inventory";
  const criterionId = options.criterionId ?? "org.example/criterion.inventory-complete";
  const evidenceId = options.evidenceId ?? "org.example/evidence.component-list";
  const ruleId = options.ruleId ?? "org.example/rule.all-components-observed";
  const ruleRevision = options.ruleRevision ?? "1";
  const expectedTargets = options.expectedTargets ?? ["comp-a", "comp-b"];
  const planTargets = options.planTargets ?? expectedTargets;
  const scope = options.scope ?? "repo:example/release-1";
  const profileId = options.profileId ?? "org.example/eval-profile.inventory-completeness";
  const profileRevision = options.profileRevision ?? "1";

  const factContract = {
    inputType: "org.example/input.inventory",
    inputVersion: "1",
    factType: "org.example/fact.component-observation",
    factVersion: "1",
    unit: "component",
  };
  const auth = {
    lockDigest: canonicalDigest({ lock: "demo-lock-1" }),
    policyDigest: canonicalDigest({ policy: "demo-policy-1" }),
    authorizationRef: "auth:demo:1",
    revoked: false,
  };
  const method = {
    libraryPath: "org.example/methods",
    localId: "inventory-scan",
    revision: "1.0.0",
    contract: factContract,
    supportedConditions: ["complete-survey"],
    limitations: [],
    platforms: ["linux/amd64"],
    requiredCapabilities: ["read-inventory"],
  };
  const provider = {
    identity: { providerId: "org.example/provider.scanner", revision: "1.0.0" },
    artifactDigest: canonicalDigest({ provider: "scanner", rev: "1.0.0" }),
    declaredMethods: ["org.example/methods/inventory-scan@1.0.0"],
    declaredContracts: [factContract],
    declaredPlatforms: ["linux/amd64"],
    declaredCapabilities: ["read-inventory"],
    declaredRights: ["read"],
    declaredTool: { kind: "none" },
  };
  const binding = {
    bindingRef: "binding:scanner:1",
    methodCanonicalRef: "org.example/methods/inventory-scan@1.0.0",
    provider: provider.identity,
    expectedArtifactDigest: provider.artifactDigest,
    allowedPlatforms: ["linux/amd64"],
    allowedCapabilities: ["read-inventory"],
    allowedRights: ["read"],
    authorizedBy: "factory-operator",
    lockDigest: auth.lockDigest,
    policyDigest: auth.policyDigest,
    authorizationRef: auth.authorizationRef,
    revoked: false,
  };

  const selection = selectMethodAndProvider(
    {
      libraryPath: "org.example/methods",
      localId: "inventory-scan",
      revision: "1.0.0",
      requiredContract: factContract,
      platform: "linux/amd64",
      requiredCapabilities: ["read-inventory"],
      requiredRights: ["read"],
      toolConstraint: { kind: "none" },
      authorization: auth,
    },
    [method],
    [binding],
    [provider],
  );
  assert.equal(selection.ok, true);

  const rule = {
    ruleId,
    revision: ruleRevision,
    semantics: "Every expected target must have a confirmed observation",
    criterion: criterionId,
    factContract,
  };
  const subject = {
    productId: "org.example/product",
    subjectDigest: canonicalDigest({ product: "org.example/product", commit: "abc123" }),
    manifestDigest: canonicalDigest({ manifest: "m1" }),
    stable: true,
    omissionsCount: 0,
  };
  const planRes = buildExpectedWorkPlan({
    productId: "org.example/product",
    subject,
    requirementId: "req:inventory-1",
    rule,
    policyDigest: auth.policyDigest,
    scope,
    expectedTargets: planTargets,
    expectedOutputs: ["component-facts"],
    context: { env: "test" },
    selection,
    authorization: auth,
  });
  assert.equal(planRes.ok, true);
  const plan = planRes.plan;

  const assignRes = createWorkAssignment(plan, {
    assignmentId: "assign:1",
    runId: "run:1",
    attempt: 1,
    freshRunRequired: true,
    issuedAtMs: 1700000000000,
  });
  assert.equal(assignRes.ok, true);
  const assignment = assignRes.assignment;

  const triple = {
    domain: { id: domainId, revision: "1" },
    criterion: { id: criterionId, revision: "1" },
    evidence: { id: evidenceId, revision: "1" },
  };
  const profile = { profileId, revision: profileRevision };
  const implDigest = canonicalDigest({ impl: profileId, rev: profileRevision });

  let calls = 0;
  const impl = {
    profile,
    implementationDigest: implDigest,
    evaluate(input) {
      calls += 1;
      const exp = input.handoff.reconciliation.expectedTargets;
      const obs = input.handoff.reconciliation.observedTargets;
      const missing = exp.filter((t) => !obs.includes(t));
      return {
        schema: "org.example/inventory-hint/1",
        expectedCount: exp.length,
        observedCount: obs.length,
        missing,
        hint:
          missing.length === 0 && !input.handoff.reconciliation.hasConflict
            ? "targets-complete"
            : "targets-incomplete",
        normativeOutcome: null,
      };
    },
  };
  const registry = createEvaluationProfileRegistry({
    registryId: "org.example/registry",
    registryRevision: "1",
    authorizations: [
      {
        authorizationId: `auth:${ruleId}:1`,
        triple,
        profile,
        expectedImplementationDigest: implDigest,
        authorizedBy: "factory-operator",
        authorizedAt: "2027-01-02T00:00:00Z",
        revoked: false,
      },
    ],
    implementations: [impl],
  });

  const criterion = {
    schema: CORE_CRITERION_SCHEMA,
    operator: OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED,
    version: CORE_CRITERION_VERSION,
    parameters: { expectedTargets },
  };

  function makeResponse(overrides = {}) {
    return {
      responseId: overrides.responseId ?? "resp:1",
      messageId: overrides.messageId ?? "msg:1",
      origin: overrides.origin ?? "direct",
      assignmentId: "assignmentId" in overrides ? overrides.assignmentId : assignment.assignmentId,
      runId: "runId" in overrides ? overrides.runId : assignment.runId,
      attempt: "attempt" in overrides ? overrides.attempt : assignment.attempt,
      planDigest: "planDigest" in overrides ? overrides.planDigest : plan.planDigest,
      methodCanonicalRef: plan.methodCanonicalRef,
      methodDigest: plan.methodDigest,
      provider: plan.provider,
      subjectDigest: overrides.subjectDigest ?? subject.subjectDigest,
      lockDigest: auth.lockDigest,
      authorizationRef: auth.authorizationRef,
      observedTool: { kind: "none" },
      started: true,
      exitCode: 0,
      completed: true,
      targets: overrides.targets ?? expectedTargets.map((target) => ({ target, status: "observed" })),
      rawDigest: overrides.rawDigest ?? canonicalDigest({ raw: overrides.responseId ?? "resp:1" }),
      sourceRef: overrides.sourceRef ?? "source:scanner-1",
      adapterVersion: "1.0.0",
      knownLosses: [],
      ...(overrides.providerClaimedPass !== undefined
        ? { providerClaimedPass: overrides.providerClaimedPass }
        : {}),
    };
  }

  return {
    rule,
    plan,
    assignment,
    triple,
    profile,
    impl,
    getCalls: () => calls,
    registry,
    criterion,
    makeResponse,
  };
}

function responsePayloadDigest(r) {
  return canonicalDigest({
    messageId: r.messageId,
    origin: r.origin,
    assignmentId: r.assignmentId,
    runId: r.runId,
    attempt: r.attempt,
    planDigest: r.planDigest,
    methodCanonicalRef: r.methodCanonicalRef,
    methodDigest: r.methodDigest,
    provider: r.provider,
    subjectDigest: r.subjectDigest,
    lockDigest: r.lockDigest,
    authorizationRef: r.authorizationRef,
    observedTool: r.observedTool,
    started: r.started,
    exitCode: r.exitCode,
    completed: r.completed,
    targets: r.targets,
    rawDigest: r.rawDigest,
    sourceRef: r.sourceRef,
    adapterVersion: r.adapterVersion,
    knownLosses: r.knownLosses,
  });
}

test("N01: both targets observed yields Completed Pass with evidence refs", () => {
  const fx = makeFixture();
  const responses = [fx.makeResponse()];
  const handoff = verifyAndReconcileResponses(fx.assignment, fx.plan, responses);
  assert.equal(handoff.ok, true);
  assert.equal(handoff.normativeOutcome, null);
  assert.equal(handoff.coreDecisionRequired, true);

  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    { handoff },
  );
  assert.equal(prof.ok, true);
  assert.equal(prof.normativeOutcome, null);
  assert.equal(prof.coreDecisionRequired, true);

  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    profileOutput: prof.output,
  });
  assert.equal(report.schema, CORE_EVALUATION_REPORT_SCHEMA);
  assert.equal(report.evaluationState, "Completed");
  assert.equal(report.outcome, "Pass");
  assert.deepEqual(report.reasons, ["all_expected_targets_observed"]);
  assert.deepEqual(report.observedTargets, ["comp-a", "comp-b"]);
  assert.equal(report.evidenceRefs.length, 2);
  assert.equal("decision" in report, false);
  assert.equal("gate" in report, false);
});

test("N02: explicit absence with valid completeness attestation yields Completed Fail", () => {
  const fx = makeFixture();
  const r1 = fx.makeResponse({
    responseId: "resp:survey-complete",
    messageId: "msg:survey-complete",
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "missing", detail: "absent in complete directory scan" },
    ],
  });
  const attestation = createCompletenessAttestation({
    attestationId: "att:survey:1",
    planDigest: fx.plan.planDigest,
    assignmentId: fx.assignment.assignmentId,
    runId: fx.assignment.runId,
    attempt: fx.assignment.attempt,
    subjectDigest: fx.plan.subject.subjectDigest,
    scope: fx.plan.scope,
    coveredTargets: ["comp-a", "comp-b"],
    absentTargets: ["comp-b"],
    evidenceResponseId: r1.responseId,
    evidenceMessageId: r1.messageId,
    evidencePayloadDigest: responsePayloadDigest(r1),
    evidenceRawDigest: r1.rawDigest,
    sourceRef: r1.sourceRef,
    attestedBy: "independent-surveyor",
    attestedAt: "2027-01-02T00:05:00Z",
    complete: true,
  });
  assert.equal(attestation.schema, COMPLETENESS_ATTESTATION_SCHEMA);

  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [r1],
    completenessAttestations: [attestation],
    trustedCompletenessAttesters: ["independent-surveyor"],
    trustedAttestationDigests: [attestation.attestationDigest],
  });
  assert.equal(report.evaluationState, "Completed");
  assert.equal(report.outcome, "Fail");
  assert.deepEqual(report.reasons, ["required_target_explicitly_absent"]);
  assert.deepEqual(report.absentTargets, ["comp-b"]);
  assert.equal(report.completenessProofs.length, 1);
  assert.equal(report.completenessProofs[0].attestationId, "att:survey:1");
});

test("N03: missing response or unattested absence yields Inconclusive (never Fail)", () => {
  const fx = makeFixture();
  // Case A: comp-b never arrived
  const rA = fx.makeResponse({
    targets: [{ target: "comp-a", status: "observed" }],
  });
  const reportA = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [rA],
  });
  assert.equal(reportA.evaluationState, "Completed");
  assert.equal(reportA.outcome, "Inconclusive");
  assert.deepEqual(reportA.unobservedTargets, ["comp-b"]);
  assert.ok(reportA.reasons.includes("completeness_not_proven"));

  // Case B: status missing without completeness attestation
  const rB = fx.makeResponse({
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "missing" },
    ],
  });
  const reportB = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [rB],
  });
  assert.equal(reportB.evaluationState, "Completed");
  assert.equal(reportB.outcome, "Inconclusive");
});

test("N04: contradicting sources yield Inconclusive with order-independent reportDigest", () => {
  const fx = makeFixture();
  const rPos = fx.makeResponse({
    responseId: "resp:a",
    messageId: "msg:a",
    sourceRef: "source:a",
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "observed" },
    ],
  });
  const rNeg = fx.makeResponse({
    responseId: "resp:b",
    messageId: "msg:b",
    sourceRef: "source:b",
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "missing" },
    ],
  });

  const repAB = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [rPos, rNeg],
  });
  const repBA = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [rNeg, rPos],
  });
  assert.equal(repAB.evaluationState, "Completed");
  assert.equal(repAB.outcome, "Inconclusive");
  assert.deepEqual(repAB.reasons, ["contradictory_evidence"]);
  assert.equal(repAB.contradictions.length, 1);
  assert.equal(repAB.contradictions[0].kind, "cross_source_target_conflict");
  assert.equal(repAB.contradictions[0].variants.length, 2);
  assert.equal(repAB.reportDigest, repBA.reportDigest);
});

test("N05: missing authorization, missing param, or non-applicable/unknown yields Not Evaluated", () => {
  const fx = makeFixture();
  const responses = [fx.makeResponse()];

  const noAuth = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: false },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(noAuth.evaluationState, "Not Evaluated");
  assert.equal(noAuth.outcome, null);
  assert.deepEqual(noAuth.reasons, ["authorization_missing"]);

  const noParam = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: {
      schema: CORE_CRITERION_SCHEMA,
      operator: OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED,
      version: CORE_CRITERION_VERSION,
    },
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(noParam.evaluationState, "Not Evaluated");
  assert.equal(noParam.outcome, null);
  assert.deepEqual(noParam.reasons, ["required_parameter_missing"]);

  const unknownApp = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Unknown" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(unknownApp.evaluationState, "Not Evaluated");
  assert.equal(unknownApp.outcome, null);
  assert.deepEqual(unknownApp.reasons, ["applicability_unknown"]);
});

test("N06: extra target, duplicate, foreign subject, stale assignment, narrowed plan, profile spoof", () => {
  const fx = makeFixture();

  // Extra target does not substitute for missing comp-b
  const extraOnly = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [
      fx.makeResponse({
        targets: [
          { target: "comp-a", status: "observed" },
          { target: "comp-c", status: "observed" },
        ],
      }),
    ],
  });
  assert.equal(extraOnly.outcome, "Inconclusive");
  assert.deepEqual(extraOnly.unexpectedTargets, ["comp-c"]);

  // Duplicate delivery does not increase coverage
  const rDup = fx.makeResponse({ targets: [{ target: "comp-a", status: "observed" }] });
  const dupReport = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [rDup, rDup],
  });
  assert.equal(dupReport.outcome, "Inconclusive");
  assert.deepEqual(dupReport.observedTargets, ["comp-a"]);
  assert.deepEqual(dupReport.duplicateMessageIds, ["msg:1"]);

  // Foreign subject rejected
  const foreignReport = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [
      fx.makeResponse({ subjectDigest: canonicalDigest({ foreign: true }) }),
    ],
  });
  assert.equal(foreignReport.outcome, "Inconclusive");
  assert.equal(foreignReport.acceptedResponseCount, 0);
  assert.equal(foreignReport.rejectedResponseCount, 1);

  // Stale assignment rejected
  const staleReport = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [fx.makeResponse({ assignmentId: "assign:old" })],
  });
  assert.equal(staleReport.outcome, "Inconclusive");
  assert.equal(staleReport.acceptedResponseCount, 0);

  // Narrowed plan rejected before evaluation
  const narrowedFx = makeFixture({
    expectedTargets: ["comp-a", "comp-b"],
    planTargets: ["comp-a"],
  });
  const narrowedReport = evaluateCoreCriterion({
    rule: narrowedFx.rule,
    criterion: narrowedFx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: narrowedFx.plan,
    assignment: narrowedFx.assignment,
    responses: [narrowedFx.makeResponse({ targets: [{ target: "comp-a", status: "observed" }] })],
  });
  assert.equal(narrowedReport.evaluationState, "Not Evaluated");
  assert.equal(narrowedReport.outcome, null);
  assert.deepEqual(narrowedReport.reasons, ["plan_scope_narrowed"]);

  // Profile spoofing targets-complete when comp-b is missing cannot yield Pass
  const spoofReport = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [fx.makeResponse({ targets: [{ target: "comp-a", status: "observed" }] })],
    profileOutput: {
      hint: "targets-complete",
      observedTargets: ["comp-a", "comp-b"],
      normativeOutcome: null,
    },
  });
  assert.equal(spoofReport.evaluationState, "Completed");
  assert.equal(spoofReport.outcome, "Inconclusive");
  assert.equal(spoofReport.warnings.includes("profile_hint_diverged"), false);
});

test("N07: hint/claimedPass ignored; forbidden authority fields rejected", () => {
  const fx = makeFixture();
  const responses = [
    fx.makeResponse({
      targets: [{ target: "comp-a", status: "observed" }],
      providerClaimedPass: true,
    }),
  ];
  const r1 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileOutput: { hint: "targets-incomplete", normativeOutcome: null },
  });
  const r2 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileOutput: { hint: "targets-complete", claimedPass: true, normativeOutcome: null },
  });
  assert.equal(r1.outcome, "Inconclusive");
  assert.equal(r2.outcome, "Inconclusive");

  const forbidden = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileOutput: { hint: "targets-complete", gate: "auto-approve" },
  });
  assert.equal(forbidden.evaluationState, "Not Evaluated");
  assert.equal(forbidden.outcome, null);
  assert.deepEqual(forbidden.reasons, ["forbidden_authority_field"]);
});

test("N08: empty scope, unknown operator, unsupported version never Pass or fall back", () => {
  const fx = makeFixture();
  const responses = [fx.makeResponse()];

  const emptyScope = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: { ...fx.criterion, parameters: { expectedTargets: [] } },
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(emptyScope.evaluationState, "Not Evaluated");
  assert.equal(emptyScope.outcome, null);
  assert.deepEqual(emptyScope.reasons, ["empty_scope"]);

  const badOp = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: { ...fx.criterion, operator: "unknown-op" },
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(badOp.evaluationState, "Not Evaluated");
  assert.deepEqual(badOp.reasons, ["unknown_operator"]);

  const badVer = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: { ...fx.criterion, version: "9.9.9" },
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(badVer.evaluationState, "Not Evaluated");
  assert.deepEqual(badVer.reasons, ["unsupported_criterion_version"]);
});

test("N09: second rule with different IDs and targets reuses same generic operator", () => {
  const fx2 = makeFixture({
    domainId: "org.other/domain.services",
    criterionId: "org.other/criterion.services-ready",
    evidenceId: "org.other/evidence.service-probe",
    ruleId: "org.other/rule.all-services-observed",
    expectedTargets: ["svc-x", "svc-y", "svc-z"],
    scope: "cluster:prod-eu/deploy-42",
    profileId: "org.other/eval-profile.service-readiness",
  });
  const report = evaluateCoreCriterion({
    rule: fx2.rule,
    criterion: fx2.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx2.plan,
    assignment: fx2.assignment,
    responses: [fx2.makeResponse()],
  });
  assert.equal(report.evaluationState, "Completed");
  assert.equal(report.outcome, "Pass");
  assert.deepEqual(report.observedTargets, ["svc-x", "svc-y", "svc-z"]);
  assert.equal(report.bindings.ruleId, "org.other/rule.all-services-observed");
});

test("N10: offline replay verifies historical report and refuses tampering before invocation", () => {
  const fx = makeFixture();
  const responses = [fx.makeResponse()];
  const handoff = verifyAndReconcileResponses(fx.assignment, fx.plan, responses);
  assert.equal(handoff.ok, true);
  const profileInput = { handoff };
  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    profileInput,
  );
  assert.equal(prof.ok, true);
  assert.equal(fx.getCalls(), 1);

  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    profileOutput: prof.output,
  });

  const baseReq = {
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    replayAuthorized: true,
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    implementations: [fx.impl],
    profileInput,
    expectedProfileInputDigest: canonicalDigest(profileInput),
    expectedProfileOutputDigest: canonicalDigest(prof.output),
    expectedPlanDigest: fx.plan.planDigest,
    expectedCriterionDigest: computeCoreCriterionDigest(fx.criterion),
    expectedReportDigest: report.reportDigest,
  };

  // Control replay succeeds with 1 call
  const ok = replayCoreEvaluationReport(baseReq);
  assert.equal(ok.ok, true);
  assert.equal(ok.invocationCount, 1);
  assert.equal(ok.reportDigest, report.reportDigest);
  assert.equal(fx.getCalls(), 2);

  // Tampered criterion refuses BEFORE call (0 invocations)
  const badCrit = replayCoreEvaluationReport({
    ...baseReq,
    criterion: { ...fx.criterion, parameters: { expectedTargets: ["comp-a"] } },
  });
  assert.equal(badCrit.ok, false);
  assert.equal(badCrit.invocationCount, 0);
  assert.equal(fx.getCalls(), 2);

  // Missing plan / assignment / responses refuse BEFORE call
  for (const key of ["plan", "assignment", "responses"]) {
    const req = { ...baseReq, [key]: undefined };
    const res = replayCoreEvaluationReport(req);
    assert.equal(res.ok, false);
    assert.equal(res.invocationCount, 0);
  }
  assert.equal(fx.getCalls(), 2);

  // Tampered expectedReportDigest detects mismatch AFTER 1 invocation
  const badReport = replayCoreEvaluationReport({
    ...baseReq,
    expectedReportDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  });
  assert.equal(badReport.ok, false);
  assert.equal(badReport.reason, "replay_report_digest_mismatch");
  assert.equal(badReport.invocationCount, 1);
  assert.equal(fx.getCalls(), 3);
});

test("F01: delimiter collision (a, b|c) vs (a|b, c) never leaks rejected facts", () => {
  const fx = makeFixture();
  const good = fx.makeResponse({
    responseId: "a|b",
    messageId: "c",
    targets: [{ target: "comp-a", status: "observed" }],
  });
  const rejected = fx.makeResponse({
    responseId: "a",
    messageId: "b|c",
    subjectDigest: canonicalDigest("foreign"),
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "observed" },
    ],
  });

  const rep1 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [rejected, good],
  });
  const rep2 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [good, rejected],
  });
  assert.equal(rep1.outcome, "Inconclusive");
  assert.equal(rep2.outcome, "Inconclusive");
  assert.deepEqual(rep1.observedTargets, ["comp-a"]);
  assert.deepEqual(rep2.observedTargets, ["comp-a"]);
  assert.equal(rep1.acceptedResponseCount, 1);
  assert.equal(rep1.rejectedResponseCount, 1);
  assert.deepEqual(rep1.evidenceRefs.map((e) => e.responseId), ["a|b"]);
  assert.equal(rep1.reportDigest, rep2.reportDigest);
});

test("F02: duplicate response order never changes reportDigest or completeness proof binding", () => {
  const fx = makeFixture();
  const r1 = fx.makeResponse({ responseId: "resp:1" });
  const r2 = { ...r1, responseId: "resp:2" };
  const dup1 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [r1, r2],
  });
  const dup2 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [r2, r1],
  });
  assert.equal(dup1.outcome, "Pass");
  assert.equal(dup2.outcome, "Pass");
  assert.equal(dup1.reportDigest, dup2.reportDigest);
  assert.deepEqual(dup1.evidenceRefs.map((e) => e.responseId), ["resp:1", "resp:1"]);

  const bad = fx.makeResponse({
    responseId: "resp:1",
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "missing" },
    ],
  });
  const copy = { ...bad, responseId: "resp:2" };
  const proof = createCompletenessAttestation({
    attestationId: "att:dup:1",
    planDigest: fx.plan.planDigest,
    assignmentId: fx.assignment.assignmentId,
    runId: fx.assignment.runId,
    attempt: fx.assignment.attempt,
    subjectDigest: fx.plan.subject.subjectDigest,
    scope: fx.plan.scope,
    coveredTargets: ["comp-a", "comp-b"],
    absentTargets: ["comp-b"],
    evidenceResponseId: bad.responseId,
    evidenceMessageId: bad.messageId,
    evidencePayloadDigest: responsePayloadDigest(bad),
    evidenceRawDigest: bad.rawDigest,
    sourceRef: bad.sourceRef,
    attestedBy: "independent-surveyor",
    attestedAt: "2027-01-02T00:05:00Z",
    complete: true,
  });
  const p1 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [bad, copy],
    completenessAttestations: [proof],
    trustedCompletenessAttesters: ["independent-surveyor"],
    trustedAttestationDigests: [proof.attestationDigest],
  });
  const p2 = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [copy, bad],
    completenessAttestations: [proof],
    trustedCompletenessAttesters: ["independent-surveyor"],
    trustedAttestationDigests: [proof.attestationDigest],
  });
  assert.equal(p1.outcome, "Fail");
  assert.equal(p2.outcome, "Fail");
  assert.equal(p1.reportDigest, p2.reportDigest);
});

test("F03: inadmissible direct execution, forged digest, and untrusted/empty attestations rejected", () => {
  const fx = makeFixture();
  const base = {
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
  };

  const neverStarted = evaluateCoreCriterion({
    ...base,
    responses: [fx.makeResponse({ started: false, completed: false, exitCode: null })],
  });
  // Verify explicitly via object literal override (makeResponse defaults started/completed to true)
  const nsResp = { ...fx.makeResponse(), started: false, completed: false, exitCode: null };
  const nsReport = evaluateCoreCriterion({ ...base, responses: [nsResp] });
  assert.equal(nsReport.outcome, "Inconclusive");
  assert.equal(nsReport.acceptedResponseCount, 0);
  assert.equal(nsReport.rejectedResponseCount, 1);
  assert.equal(neverStarted.outcome, "Pass"); // sanity: makeResponse kept defaults

  const forgedDigest = evaluateCoreCriterion({
    ...base,
    responses: [{ ...fx.makeResponse(), rawDigest: "x" }],
  });
  assert.equal(forgedDigest.outcome, "Inconclusive");
  assert.equal(forgedDigest.acceptedResponseCount, 0);
  assert.equal(forgedDigest.rejectedResponseCount, 1);

  const nonZeroExit = evaluateCoreCriterion({
    ...base,
    responses: [{ ...fx.makeResponse(), started: true, completed: true, exitCode: 1 }],
  });
  assert.equal(nonZeroExit.outcome, "Pass");

  const bad = fx.makeResponse({
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "missing" },
    ],
  });
  const emptyAtt = createCompletenessAttestation({
    attestationId: "att:empty",
    planDigest: fx.plan.planDigest,
    assignmentId: fx.assignment.assignmentId,
    runId: fx.assignment.runId,
    attempt: fx.assignment.attempt,
    subjectDigest: fx.plan.subject.subjectDigest,
    scope: fx.plan.scope,
    coveredTargets: ["comp-a", "comp-b"],
    absentTargets: ["comp-b"],
    evidenceResponseId: bad.responseId,
    evidenceMessageId: bad.messageId,
    evidencePayloadDigest: responsePayloadDigest(bad),
    evidenceRawDigest: bad.rawDigest,
    sourceRef: bad.sourceRef,
    attestedBy: "",
    attestedAt: "",
    complete: true,
  });
  const emptyRep = evaluateCoreCriterion({
    ...base,
    responses: [bad],
    completenessAttestations: [emptyAtt],
    trustedCompletenessAttesters: [""],
  });
  assert.equal(emptyRep.outcome, "Inconclusive");

  const selfNamedAtt = createCompletenessAttestation({
    attestationId: "att:self",
    planDigest: fx.plan.planDigest,
    assignmentId: fx.assignment.assignmentId,
    runId: fx.assignment.runId,
    attempt: fx.assignment.attempt,
    subjectDigest: fx.plan.subject.subjectDigest,
    scope: fx.plan.scope,
    coveredTargets: ["comp-a", "comp-b"],
    absentTargets: ["comp-b"],
    evidenceResponseId: bad.responseId,
    evidenceMessageId: bad.messageId,
    evidencePayloadDigest: responsePayloadDigest(bad),
    evidenceRawDigest: bad.rawDigest,
    sourceRef: bad.sourceRef,
    attestedBy: "untrusted-self-declared-author",
    attestedAt: "2027-01-02T00:05:00Z",
    complete: true,
  });
  const untrustedRep = evaluateCoreCriterion({
    ...base,
    responses: [bad],
    completenessAttestations: [selfNamedAtt],
    trustedCompletenessAttesters: ["independent-surveyor"],
  });
  assert.equal(untrustedRep.outcome, "Inconclusive");
});

test("F04: strict authorization types, replay authorization separation, and direct handoff verification", () => {
  const fx = makeFixture();
  const responses = [fx.makeResponse()];
  const handoff = verifyAndReconcileResponses(fx.assignment, fx.plan, responses);
  assert.equal(handoff.ok, true);
  const profileInput = { handoff };
  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    profileInput,
  );
  assert.equal(prof.ok, true);
  assert.equal(fx.getCalls(), 1);

  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    profileOutput: prof.output,
  });

  // String "false" rejected by evaluateCoreCriterion
  const strAuth = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: "false" },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
  });
  assert.equal(strAuth.evaluationState, "Not Evaluated");
  assert.equal(strAuth.outcome, null);
  assert.deepEqual(strAuth.reasons, ["invalid_authorization_input"]);

  const baseReq = {
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    replayAuthorized: true,
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    implementations: [fx.impl],
    profileInput,
    expectedProfileInputDigest: canonicalDigest(profileInput),
    expectedProfileOutputDigest: canonicalDigest(prof.output),
    expectedPlanDigest: fx.plan.planDigest,
    expectedCriterionDigest: computeCoreCriterionDigest(fx.criterion),
    expectedAuthorizationDigest: canonicalDigest({ authorized: true, revoked: false, reason: null }),
    expectedApplicabilityDigest: canonicalDigest({ status: "Applicable", reason: null }),
    expectedReportDigest: report.reportDigest,
  };

  // String "false" rejected BEFORE invocation
  const rStr = replayCoreEvaluationReport({ ...baseReq, authorization: { authorized: "false" } });
  assert.equal(rStr.ok, false);
  assert.equal(rStr.reason, "invalid_authorization_input");
  assert.equal(rStr.invocationCount, 0);

  // Revoked rejected BEFORE invocation
  const rRev = replayCoreEvaluationReport({ ...baseReq, authorization: { authorized: false, revoked: true } });
  assert.equal(rRev.ok, false);
  assert.equal(rRev.reason, "authorization_revoked");
  assert.equal(rRev.invocationCount, 0);

  // Separate replayAuthorized=false rejected BEFORE invocation
  const rNoReplay = replayCoreEvaluationReport({ ...baseReq, replayAuthorized: false });
  assert.equal(rNoReplay.ok, false);
  assert.equal(rNoReplay.reason, "replay_not_authorized");
  assert.equal(rNoReplay.invocationCount, 0);

  // Direct API with tampered responses and stale profileInput.handoff rejected BEFORE invocation
  const rTamperedResp = replayCoreEvaluationReport({
    ...baseReq,
    responses: [fx.makeResponse({ targets: [{ target: "comp-a", status: "observed" }] })],
  });
  assert.equal(rTamperedResp.ok, false);
  assert.equal(rTamperedResp.reason, "handoff_reconciliation_mismatch");
  assert.equal(rTamperedResp.invocationCount, 0);
  assert.equal(fx.getCalls(), 1);
});

test("F05: Core ignores opaque hints without interpreting example-specific strings", () => {
  const fx = makeFixture();
  const r = [fx.makeResponse({ targets: [{ target: "comp-a", status: "observed" }] })];
  const rep = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: r,
    profileOutput: { hint: "targets-complete", normativeOutcome: null },
  });
  assert.equal(rep.outcome, "Inconclusive");
  assert.equal(rep.warnings.includes("profile_hint_diverged"), false);
  assert.deepEqual(rep.ignoredHints, ["targets-complete"]);
});

test("R01: all 6 permutations of conflict + duplicate produce identical reports and digests", () => {
  const fx = makeFixture();
  const r = fx.makeResponse({ responseId: "resp:1" });
  const dup = { ...r, responseId: "resp:2" };
  const bad = { ...r, targets: [r.targets[0], { target: "comp-b", status: "missing" }] };

  const perms = [
    [r, dup, bad],
    [r, bad, dup],
    [dup, r, bad],
    [dup, bad, r],
    [bad, r, dup],
    [bad, dup, r],
  ];
  const reports = perms.map((responses) =>
    evaluateCoreCriterion({
      rule: fx.rule,
      criterion: fx.criterion,
      applicability: { status: "Applicable" },
      authorization: { authorized: true },
      plan: fx.plan,
      assignment: fx.assignment,
      responses,
    }),
  );
  const baseline = reports[0];
  assert.equal(baseline.evaluationState, "Completed");
  assert.equal(baseline.outcome, "Inconclusive");
  assert.equal(baseline.conflictGroups.length, 1);
  assert.equal(baseline.conflictGroups[0].variants.length, 2);
  assert.deepEqual(baseline.duplicateMessageIds, ["msg:1"]);
  for (let i = 1; i < reports.length; i += 1) {
    assert.deepEqual(reports[i], baseline, `permutation ${i} diverged`);
    assert.equal(reports[i].reportDigest, baseline.reportDigest);
  }
});

test("R02 & R03: completeness attestation verified before invocation; exact digest trust required", () => {
  const fx = makeFixture();
  const bad = fx.makeResponse({
    responseId: "resp:1",
    targets: [
      { target: "comp-a", status: "observed" },
      { target: "comp-b", status: "missing" },
    ],
  });
  const valid = createCompletenessAttestation({
    attestationId: "att:r02:1",
    planDigest: fx.plan.planDigest,
    assignmentId: fx.assignment.assignmentId,
    runId: fx.assignment.runId,
    attempt: fx.assignment.attempt,
    subjectDigest: fx.plan.subject.subjectDigest,
    scope: fx.plan.scope,
    coveredTargets: ["comp-a", "comp-b"],
    absentTargets: ["comp-b"],
    evidenceResponseId: bad.responseId,
    evidenceMessageId: bad.messageId,
    evidencePayloadDigest: responsePayloadDigest(bad),
    evidenceRawDigest: bad.rawDigest,
    sourceRef: bad.sourceRef,
    attestedBy: "independent-surveyor",
    attestedAt: "2027-01-02T00:05:00Z",
    complete: true,
  });
  // R03: same attestedBy with different id/timestamp and recomputed digest MUST NOT pass trust check
  const alt = createCompletenessAttestation({
    ...valid,
    attestationId: "att:r02:alt",
    attestedAt: "2027-01-02T00:06:00Z",
  });

  const pinnedRep = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [bad],
    completenessAttestations: [valid],
    trustedCompletenessAttesters: [valid.attestedBy],
    trustedAttestationDigests: [valid.attestationDigest],
  });
  assert.equal(pinnedRep.outcome, "Fail");

  const altRep = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [bad],
    completenessAttestations: [alt],
    trustedCompletenessAttesters: [valid.attestedBy],
    trustedAttestationDigests: [valid.attestationDigest],
  });
  assert.equal(altRep.outcome, "Inconclusive");

  // R02: replay verifies completenessAttestations BEFORE invoking profile
  const handoff = verifyAndReconcileResponses(fx.assignment, fx.plan, [bad]);
  assert.equal(handoff.ok, true);
  const profileInput = { handoff };
  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    profileInput,
  );
  assert.equal(prof.ok, true);

  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [bad],
    completenessAttestations: [valid],
    trustedAttestationDigests: [valid.attestationDigest],
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    profileOutput: prof.output,
  });
  assert.equal(report.outcome, "Fail");

  const baseReq = {
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    replayAuthorized: true,
    plan: fx.plan,
    assignment: fx.assignment,
    responses: [bad],
    completenessAttestations: [valid],
    trustedAttestationDigests: [valid.attestationDigest],
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    implementations: [fx.impl],
    profileInput,
    expectedProfileInputDigest: canonicalDigest(profileInput),
    expectedProfileOutputDigest: canonicalDigest(prof.output),
    expectedPlanDigest: fx.plan.planDigest,
    expectedCriterionDigest: computeCoreCriterionDigest(fx.criterion),
    expectedAuthorizationDigest: canonicalDigest({ authorized: true, revoked: false, reason: null }),
    expectedApplicabilityDigest: canonicalDigest({ status: "Applicable", reason: null }),
    expectedCompletenessAttestationsDigest: canonicalDigest([valid.attestationDigest]),
    expectedReportDigest: report.reportDigest,
  };

  // Control Fail replay succeeds with 1 call
  let before = fx.getCalls();
  const ok = replayCoreEvaluationReport(baseReq);
  assert.equal(ok.ok, true);
  assert.equal(ok.report.outcome, "Fail");
  assert.equal(ok.invocationCount, 1);
  assert.equal(fx.getCalls() - before, 1);

  // Tampered attestedBy keeping old digest -> refused BEFORE invocation (0 calls)
  before = fx.getCalls();
  const tamperedRaw = replayCoreEvaluationReport({
    ...baseReq,
    completenessAttestations: [{ ...valid, attestedBy: "other" }],
  });
  assert.equal(tamperedRaw.ok, false);
  assert.equal(tamperedRaw.reason, "invalid_completeness_attestation");
  assert.equal(tamperedRaw.invocationCount, 0);
  assert.equal(fx.getCalls() - before, 0);

  // Tampered attestation with recomputed digest -> refused BEFORE invocation (0 calls)
  before = fx.getCalls();
  const tamperedRecomp = replayCoreEvaluationReport({
    ...baseReq,
    completenessAttestations: [alt],
  });
  assert.equal(tamperedRecomp.ok, false);
  assert.equal(tamperedRecomp.reason, "completeness_attestations_digest_mismatch");
  assert.equal(tamperedRecomp.invocationCount, 0);
  assert.equal(fx.getCalls() - before, 0);

  // Removed attestation -> refused BEFORE invocation (0 calls)
  before = fx.getCalls();
  const removed = replayCoreEvaluationReport({
    ...baseReq,
    completenessAttestations: [],
  });
  assert.equal(removed.ok, false);
  assert.equal(removed.reason, "completeness_attestations_digest_mismatch");
  assert.equal(removed.invocationCount, 0);
  assert.equal(fx.getCalls() - before, 0);

  // Added attestation -> refused BEFORE invocation (0 calls)
  before = fx.getCalls();
  const added = replayCoreEvaluationReport({
    ...baseReq,
    completenessAttestations: [valid, alt],
  });
  assert.equal(added.ok, false);
  assert.equal(added.reason, "completeness_attestations_digest_mismatch");
  assert.equal(added.invocationCount, 0);
  assert.equal(fx.getCalls() - before, 0);

  // Genuine report digest mismatch -> 1 call
  before = fx.getCalls();
  const badReport = replayCoreEvaluationReport({
    ...baseReq,
    expectedReportDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  });
  assert.equal(badReport.ok, false);
  assert.equal(badReport.reason, "replay_report_digest_mismatch");
  assert.equal(badReport.invocationCount, 1);
  assert.equal(fx.getCalls() - before, 1);
});

test("B-EXT-07.5.8: replayCoreEvaluationReport refuses when own replayAuthorized field is omitted", () => {
  const fx = makeFixture();
  const responses = [fx.makeResponse()];
  const handoff = verifyAndReconcileResponses(fx.assignment, fx.plan, responses);
  assert.equal(handoff.ok, true);
  const profileInput = { handoff };
  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    profileInput,
  );
  assert.equal(prof.ok, true);
  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    profileOutput: prof.output,
  });

  const baseReqWithoutFlag = {
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    implementations: [fx.impl],
    profileInput,
    expectedProfileInputDigest: canonicalDigest(profileInput),
    expectedProfileOutputDigest: canonicalDigest(prof.output),
    expectedPlanDigest: fx.plan.planDigest,
    expectedCriterionDigest: computeCoreCriterionDigest(fx.criterion),
    expectedReportDigest: report.reportDigest,
  };
  assert.equal(Object.hasOwn(baseReqWithoutFlag, "replayAuthorized"), false);

  const callsBefore = fx.getCalls();
  const res = replayCoreEvaluationReport(baseReqWithoutFlag);
  const actualCalls = fx.getCalls() - callsBefore;
  assert.equal(res.ok, false, `expected refusal without replayAuthorized, got ok=${res.ok}, invocationCount=${res.invocationCount}, actualCalls=${actualCalls}`);
  assert.equal(res.reason, "replay_not_authorized");
  assert.equal(res.invocationCount, 0);
  assert.equal(res.report, null);
  assert.equal(actualCalls, 0);
});

test("B-EXT-07.5.8: table-driven matrix for own primitive boolean replayAuthorized", () => {
  const fx = makeFixture();
  const sideEffects = [];
  const baseImpl = fx.impl;
  let independentCalls = 0;
  const wrappedImpl = {
    ...baseImpl,
    evaluate(input) {
      independentCalls += 1;
      sideEffects.push("evaluate-invoked");
      return baseImpl.evaluate(input);
    },
  };
  const responses = [fx.makeResponse()];
  const handoff = verifyAndReconcileResponses(fx.assignment, fx.plan, responses);
  assert.equal(handoff.ok, true);
  const profileInput = { handoff };
  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    profileInput,
  );
  assert.equal(prof.ok, true);
  const report = evaluateCoreCriterion({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    profileOutput: prof.output,
  });

  const makeBaseReq = () => ({
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
    implementations: [wrappedImpl],
    profileInput,
    expectedProfileInputDigest: canonicalDigest(profileInput),
    expectedProfileOutputDigest: canonicalDigest(prof.output),
    expectedPlanDigest: fx.plan.planDigest,
    expectedCriterionDigest: computeCoreCriterionDigest(fx.criterion),
    expectedAuthorizationDigest: canonicalDigest({ authorized: true, revoked: false, reason: null }),
    expectedApplicabilityDigest: canonicalDigest({ status: "Applicable", reason: null }),
    expectedReportDigest: report.reportDigest,
  });

  const cases = [
    { name: "own true", build: () => ({ ...makeBaseReq(), replayAuthorized: true }), ok: true, reason: null, calls: 1 },
    { name: "own false", build: () => ({ ...makeBaseReq(), replayAuthorized: false }), ok: false, reason: "replay_not_authorized", calls: 0 },
    { name: "omitted", build: () => makeBaseReq(), ok: false, reason: "replay_not_authorized", calls: 0 },
    {
      name: "inherited true from prototype",
      build: () => Object.assign(Object.create({ replayAuthorized: true }), makeBaseReq()),
      ok: false,
      reason: "replay_not_authorized",
      calls: 0,
    },
    { name: "own undefined", build: () => ({ ...makeBaseReq(), replayAuthorized: undefined }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: "own null", build: () => ({ ...makeBaseReq(), replayAuthorized: null }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: 'string "true"', build: () => ({ ...makeBaseReq(), replayAuthorized: "true" }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: 'string "false"', build: () => ({ ...makeBaseReq(), replayAuthorized: "false" }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: "number 1", build: () => ({ ...makeBaseReq(), replayAuthorized: 1 }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: "number 0", build: () => ({ ...makeBaseReq(), replayAuthorized: 0 }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: "object {}", build: () => ({ ...makeBaseReq(), replayAuthorized: {} }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    { name: "array []", build: () => ({ ...makeBaseReq(), replayAuthorized: [] }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
    // eslint-disable-next-line no-new-wrappers
    { name: "new Boolean(true)", build: () => ({ ...makeBaseReq(), replayAuthorized: new Boolean(true) }), ok: false, reason: "invalid_replay_authorization", calls: 0 },
  ];

  for (const tc of cases) {
    const req = tc.build();
    const beforeCalls = independentCalls;
    const beforeFx = sideEffects.length;
    const res = replayCoreEvaluationReport(req);
    const actualCalls = independentCalls - beforeCalls;
    const actualEffects = sideEffects.length - beforeFx;
    assert.equal(res.ok, tc.ok, `${tc.name}: unexpected ok=${res.ok}`);
    assert.equal(res.invocationCount, tc.calls, `${tc.name}: unexpected invocationCount=${res.invocationCount}`);
    assert.equal(actualCalls, tc.calls, `${tc.name}: unexpected actualCalls=${actualCalls}`);
    assert.equal(actualEffects, tc.calls, `${tc.name}: unexpected side effects=${actualEffects}`);
    if (tc.ok) {
      assert.equal(res.reportDigest, report.reportDigest, `${tc.name}: reportDigest mismatch`);
    } else {
      assert.equal(res.reason, tc.reason, `${tc.name}: unexpected reason=${res.reason}`);
      assert.equal(res.report, null, `${tc.name}: expected report=null`);
      assert.equal(typeof res.detail, "string");
      assert.ok(res.detail.length > 0);
    }
  }

  // Single-read getter protection (no TOCTOU double-read)
  let getterReads = 0;
  const getterReq = makeBaseReq();
  Object.defineProperty(getterReq, "replayAuthorized", {
    enumerable: true,
    get() {
      getterReads += 1;
      return getterReads === 1 ? false : true;
    },
  });
  const beforeGetter = independentCalls;
  const getterRes = replayCoreEvaluationReport(getterReq);
  assert.equal(getterRes.ok, false);
  assert.equal(getterRes.reason, "replay_not_authorized");
  assert.equal(getterRes.invocationCount, 0);
  assert.equal(getterRes.report, null);
  assert.equal(independentCalls - beforeGetter, 0);
  assert.equal(getterReads, 1);

  // Trust boundary: package claims replayAuthorized=true, host adapter does NOT grant permission
  const untrustedPackage = { replayAuthorized: true, manifest: "example" };
  function hostReplayAdapter(pkg, hostPolicyAllowsReplay) {
    return replayCoreEvaluationReport({
      ...makeBaseReq(),
      // Intentionally sourced strictly from host policy, never from `pkg`.
      replayAuthorized: hostPolicyAllowsReplay,
      profileInput,
    });
  }
  const beforeHost = independentCalls;
  const hostDenied = hostReplayAdapter(untrustedPackage, false);
  assert.equal(hostDenied.ok, false);
  assert.equal(hostDenied.reason, "replay_not_authorized");
  assert.equal(hostDenied.invocationCount, 0);
  assert.equal(hostDenied.report, null);
  assert.equal(independentCalls - beforeHost, 0);

  // Explicit true never masks revoked historical auth, input digest mismatch, or report mismatch
  const validReq = { ...makeBaseReq(), replayAuthorized: true };
  const rev = replayCoreEvaluationReport({
    ...validReq,
    authorization: { authorized: false, revoked: true },
  });
  assert.equal(rev.ok, false);
  assert.equal(rev.reason, "authorization_revoked");
  assert.equal(rev.invocationCount, 0);

  const badIn = replayCoreEvaluationReport({
    ...validReq,
    expectedProfileInputDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  });
  assert.equal(badIn.ok, false);
  assert.equal(badIn.reason, "replay_input_digest_mismatch");
  assert.equal(badIn.invocationCount, 0);

  const badOutRep = replayCoreEvaluationReport({
    ...validReq,
    expectedReportDigest: "sha256:0000000000000000000000000000000000000000000000000000000000000000",
  });
  assert.equal(badOutRep.ok, false);
  assert.equal(badOutRep.reason, "replay_report_digest_mismatch");
  assert.equal(badOutRep.invocationCount, 1);

  // replayAuthorized is never leaked into persisted report or reportDigest
  assert.equal(Object.hasOwn(report, "replayAuthorized"), false);
  assert.equal(Object.hasOwn(report.bindings, "replayAuthorized"), false);
});
