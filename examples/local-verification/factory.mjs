import { readFileSync as read } from "node:fs";
import { createHash } from "node:crypto";
import { evaluate } from "./profile.mjs";
import { scan } from "./provider.mjs";
export const sha = (x) =>
  "sha256:" + createHash("sha256").update(x).digest("hex");
const artifact = (file) => sha(read(new URL(file, import.meta.url)));
export const impl = {
  profile: {
    profileId: "org.example/eval-profile.inventory-completeness",
    revision: "1",
  },
  implementationDigest: artifact("./profile.mjs"),
  evaluate,
};
import assert from "node:assert/strict";
import {
  buildExpectedWorkPlan,
  canonicalDigest,
  computeCoreCriterionDigest,
  CORE_CRITERION_SCHEMA,
  CORE_CRITERION_VERSION,
  createCompletenessAttestation,
  createEvaluationProfileRegistry,
  createWorkAssignment,
  evaluateCoreCriterion,
  OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED,
  resolveAndInvokeEvaluationProfile,
  selectMethodAndProvider,
  verifyAndReconcileResponses,
} from "sqf/factory-host";

import { platformPair } from "./platform.mjs";
export function prepare(capture, policy) {
  const platform = platformPair();
  assert.equal(policy.platform, platform);

  const { subject, discovery, runId } = capture;
  const providerDigest = artifact("./provider.mjs");
  const { targets, productId, component } = policy;
  assert.equal(capture.productId, productId);
  assert.equal(discovery.component, component);
  assert.equal(subject.stable, true);
  assert.equal(subject.omissionsCount, 0);
  assert.equal(policy.enabled, true);
  assert.equal(policy.revoked, false);
  assert.equal(policy.providerDigest, providerDigest);
  assert.equal(policy.profileDigest, impl.implementationDigest);

  const factContract = {
    inputType: "org.example/input.inventory",
    inputVersion: "1",
    factType: "org.example/fact.component-observation",
    factVersion: "1",
    unit: "component",
  };
  const auth = {
    lockDigest: canonicalDigest({
      providerDigest,
      profile: impl.implementationDigest,
      source: discovery.catalog,
      host: artifact("./factory.mjs"),
    }),
    policyDigest: canonicalDigest(policy),
    authorizationRef: "auth:ext:1",
    revoked: false,
  };
  const method = {
    libraryPath: "org.example/methods",
    localId: "inventory-scan",
    revision: "1.0.0",
    contract: factContract,
    supportedConditions: ["complete-survey"],
    limitations: [],
    platforms: [platform],
    requiredCapabilities: ["read-inventory"],
  };
  const provider = {
    identity: { providerId: "org.example/provider.scanner", revision: "1.0.0" },
    artifactDigest: providerDigest,
    declaredMethods: ["org.example/methods/inventory-scan@1.0.0"],
    declaredContracts: [factContract],
    declaredPlatforms: [platform],
    declaredCapabilities: ["read-inventory"],
    declaredRights: ["read"],
    declaredTool: { kind: "none" },
  };
  const binding = {
    bindingRef: "binding:ext:1",
    methodCanonicalRef: "org.example/methods/inventory-scan@1.0.0",
    provider: provider.identity,
    expectedArtifactDigest: provider.artifactDigest,
    allowedPlatforms: [platform],
    allowedCapabilities: ["read-inventory"],
    allowedRights: ["read"],
    authorizedBy: "factory-operator",
    lockDigest: auth.lockDigest,
    policyDigest: auth.policyDigest,
    authorizationRef: auth.authorizationRef,
    revoked: false,
  };
  const sel = selectMethodAndProvider(
    {
      libraryPath: "org.example/methods",
      localId: "inventory-scan",
      revision: "1.0.0",
      requiredContract: factContract,
      platform: platform,
      requiredCapabilities: ["read-inventory"],
      requiredRights: ["read"],
      toolConstraint: { kind: "none" },
      authorization: auth,
    },
    [method],
    [binding],
    [provider],
  );
  assert.equal(sel.ok, true);

  const rule = {
    ruleId: "org.example/rule.all-components-observed",
    revision: "1",
    semantics: "Every expected target must have a confirmed observation",
    criterion: "org.example/criterion.inventory-complete",
    factContract,
  };
  const planRes = buildExpectedWorkPlan({
    productId,
    subject,
    requirementId: "req:ext-1",
    rule,
    policyDigest: auth.policyDigest,
    scope: productId + "/" + component,
    expectedTargets: targets,
    expectedOutputs: ["component-facts"],
    context: { discovery, runId, platform },
    selection: sel,
    authorization: auth,
  });
  assert.equal(planRes.ok, true);
  const plan = planRes.plan;
  const assignRes = createWorkAssignment(plan, {
    assignmentId: "assignment:" + runId,
    runId: runId,
    attempt: 1,
    freshRunRequired: true,
    issuedAtMs: Date.now(),
  });
  assert.equal(assignRes.ok, true);
  const assignment = assignRes.assignment;

  const { profile } = impl;
  const triple = {
    domain: { id: "org.example/domain.inventory", revision: "1" },
    criterion: {
      id: "org.example/criterion.inventory-complete",
      revision: "1",
    },
    evidence: { id: "org.example/evidence.component-list", revision: "1" },
  };
  const registry = createEvaluationProfileRegistry({
    registryId: "reg:ext:1",
    registryRevision: "1",
    authorizations: [
      {
        authorizationId: "auth:prof:ext:1",
        triple,
        profile,
        expectedImplementationDigest: impl.implementationDigest,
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
    parameters: { expectedTargets: targets },
  };
  const makeResponse = (targets, raw) => ({
    responseId: "resp:ext:1",
    messageId: "msg:ext:1",
    origin: "direct",
    assignmentId: assignment.assignmentId,
    runId: assignment.runId,
    attempt: assignment.attempt,
    planDigest: plan.planDigest,
    methodCanonicalRef: plan.methodCanonicalRef,
    methodDigest: plan.methodDigest,
    provider: plan.provider,
    subjectDigest: subject.subjectDigest,
    lockDigest: auth.lockDigest,
    authorizationRef: auth.authorizationRef,
    observedTool: { kind: "none" },
    started: true,
    exitCode: 0,
    completed: true,
    targets,
    rawDigest: canonicalDigest(raw),
    sourceRef: "inventory:" + runId,
    adapterVersion: "1.0.0",
    knownLosses: [],
  });

  return {
    rule,
    criterion,
    plan,
    assignment,
    impl,
    triple,
    registry,
    makeResponse,
  };
}

export function execute(
  fx,
  capture,
  survey,
  { partial = false, conflict = false } = {},
) {
  const raw = scan(capture.entries, capture.discovery.component);
  const facts = raw.map((e) => ({ target: e.path, status: "observed" }));
  // Compare the independent directory listing with the inventory before accepting absence.
  if (survey) assert.deepEqual(raw, survey.files);
  const missing = fx.plan.expectedTargets.filter(
    (t) => !raw.some((e) => e.path === t),
  );
  for (const target of missing) facts.push({ target, status: "missing" });
  if (partial) facts.pop(); // simulate an interrupted delivery
  const response = fx.makeResponse(facts, raw);
  const responses = [response];
  if (conflict)
    responses.push({
      ...response,
      responseId: "other",
      targets: [{ target: facts[0].target, status: "missing" }],
    });
  const handoff = verifyAndReconcileResponses(
    fx.assignment,
    fx.plan,
    responses,
  );
  const profileInput = { handoff };
  const prof = resolveAndInvokeEvaluationProfile(
    fx.registry,
    { triple: fx.triple, planDigest: fx.plan.planDigest },
    profileInput,
  );
  assert.ok(prof.ok);
  const proofs = [];
  if (survey && missing.length && !partial && !conflict) {
    assert.equal(survey.subjectDigest, fx.plan.subject.subjectDigest);
    assert.deepEqual(survey.absent, missing);
    proofs.push(
      createCompletenessAttestation({
        attestationId: canonicalDigest(survey),
        planDigest: fx.plan.planDigest,
        assignmentId: fx.assignment.assignmentId,
        runId: fx.assignment.runId,
        attempt: fx.assignment.attempt,
        subjectDigest: survey.subjectDigest,
        scope: fx.plan.scope,
        coveredTargets: fx.plan.expectedTargets,
        absentTargets: survey.absent,
        evidenceResponseId: response.responseId,
        evidenceMessageId: response.messageId,
        evidencePayloadDigest: handoff.responses[0].payloadDigest,
        evidenceRawDigest: response.rawDigest,
        sourceRef: response.sourceRef,
        attestedBy: "lab-host:git-tree-and-directory",
        attestedAt: survey.at,
        complete: true,
      }),
    );
  }
  const input = {
    rule: fx.rule,
    criterion: fx.criterion,
    applicability: { status: "Applicable" },
    authorization: { authorized: true },
    plan: fx.plan,
    assignment: fx.assignment,
    responses,
    completenessAttestations: proofs,
    profileSelection: prof.selection,
    profileSnapshot: fx.registry.snapshot,
  };
  const trustedAttestationDigests = proofs.map((p) => p.attestationDigest);
  const report = evaluateCoreCriterion({
    ...input,
    profileOutput: prof.output,
    trustedAttestationDigests,
  });
  const bundle = { capture, raw, survey, input, profileInput, report };
  const anchor = {
    bundleDigest: canonicalDigest(bundle),
    trustedAttestationDigests,
    expectedCompletenessAttestationsDigest: canonicalDigest(
      trustedAttestationDigests,
    ),
    expectedProfileInputDigest: canonicalDigest(profileInput),
    expectedProfileOutputDigest: canonicalDigest(prof.output),
    expectedPlanDigest: fx.plan.planDigest,
    expectedCriterionDigest: computeCoreCriterionDigest(fx.criterion),
    expectedAuthorizationDigest: canonicalDigest({
      authorized: true,
      revoked: false,
      reason: null,
    }),
    expectedApplicabilityDigest: canonicalDigest({
      status: "Applicable",
      reason: null,
    }),
    expectedReportDigest: report.reportDigest,
  };
  return { bundle, anchor };
}
