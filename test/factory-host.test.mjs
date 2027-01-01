import assert from "node:assert/strict";
import test from "node:test";
import {
  canonicalDigest,
  createEvaluationProfileRegistry,
  FACTORY_HOST_API_SCHEMA,
  FACTORY_HOST_CONTRACT_VERSION,
  replayRecordedEvaluationProfile,
  resolveAndInvokeEvaluationProfile,
} from "../dist/factory-host/index.js";

test("factory-host exposes versioned contract, clones input, and binds replay to expectedInputDigest (F01)", () => {
  assert.equal(FACTORY_HOST_API_SCHEMA, "sqf.factory-host/1");
  assert.equal(FACTORY_HOST_CONTRACT_VERSION, "1.0.0");

  const triple = {
    domain: { id: "org.example/inventory", revision: "1" },
    criterion: { id: "org.example/completeness", revision: "1" },
    evidence: { id: "org.example/component-list", revision: "1" },
  };
  const profile = { profileId: "org.example/inventory-profile", revision: "1" };
  const implDigest = canonicalDigest({ impl: "inventory-completeness", rev: "1" });
  const planDigest = canonicalDigest({ plan: "fixture-1" });

  let calls = 0;
  const impl = {
    profile,
    implementationDigest: implDigest,
    evaluate(input) {
      calls += 1;
      input.nested.targets.push("mutated-by-evaluator");
      input.nested.extra = true;
      return {
        observedCount: input.nested.targets.length - 1,
        complete: true,
      };
    },
  };

  const registry = createEvaluationProfileRegistry({
    registryId: "org.example/registry",
    registryRevision: "1",
    authorizations: [
      {
        authorizationId: "auth:inv:1",
        triple,
        profile,
        expectedImplementationDigest: implDigest,
        authorizedBy: "trusted-operator",
        authorizedAt: "2027-01-02T00:00:00Z",
        revoked: false,
      },
    ],
    implementations: [impl],
  });

  const coreInput = { nested: { targets: ["a", "b"] } };
  const expectedInputDigest = canonicalDigest(coreInput);

  const res = resolveAndInvokeEvaluationProfile(registry, { triple, planDigest }, coreInput);
  assert.equal(res.ok, true);
  assert.equal(res.invocationCount, 1);
  assert.equal(res.normativeOutcome, null);
  assert.equal(res.coreDecisionRequired, true);
  assert.equal(calls, 1);
  assert.equal(canonicalDigest(coreInput), expectedInputDigest);
  assert.deepEqual(coreInput, { nested: { targets: ["a", "b"] } });

  const expectedOutputDigest = canonicalDigest(res.output);

  const replayOk = replayRecordedEvaluationProfile({
    selection: res.selection,
    expectedPlanDigest: planDigest,
    snapshot: registry.snapshot,
    implementations: [impl],
    input: coreInput,
    expectedInputDigest,
    expectedOutputDigest,
  });
  assert.equal(replayOk.ok, true);
  assert.equal(replayOk.invocationCount, 1);
  assert.equal(replayOk.inputDigest, expectedInputDigest);
  assert.equal(replayOk.outputDigest, expectedOutputDigest);
  assert.equal(replayOk.normativeOutcome, null);
  assert.equal(replayOk.coreDecisionRequired, true);
  assert.equal(calls, 2);
  assert.equal(canonicalDigest(coreInput), expectedInputDigest);

  // F01: tampered input (even with locally recomputed digest if caller keeps independent anchor)
  // is rejected BEFORE invocation with invocationCount: 0.
  const tamperedInput = { nested: { targets: ["a", "b", "tampered"] } };
  const replayBadInput = replayRecordedEvaluationProfile({
    selection: res.selection,
    expectedPlanDigest: planDigest,
    snapshot: registry.snapshot,
    implementations: [impl],
    input: tamperedInput,
    expectedInputDigest,
    expectedOutputDigest,
  });
  assert.equal(replayBadInput.ok, false);
  assert.equal(replayBadInput.reason, "replay_input_digest_mismatch");
  assert.equal(replayBadInput.invocationCount, 0);
  assert.equal(calls, 2);

  // F01: missing expectedInputDigest is rejected BEFORE invocation.
  const replayMissingInputDigest = replayRecordedEvaluationProfile({
    selection: res.selection,
    expectedPlanDigest: planDigest,
    snapshot: registry.snapshot,
    implementations: [impl],
    input: coreInput,
    expectedInputDigest: "",
    expectedOutputDigest,
  });
  assert.equal(replayMissingInputDigest.ok, false);
  assert.equal(replayMissingInputDigest.reason, "replay_input_digest_mismatch");
  assert.equal(replayMissingInputDigest.invocationCount, 0);
  assert.equal(calls, 2);

  const replayMissing = replayRecordedEvaluationProfile({
    selection: res.selection,
    expectedPlanDigest: planDigest,
    snapshot: registry.snapshot,
    implementations: [],
    input: coreInput,
    expectedInputDigest,
    expectedOutputDigest,
  });
  assert.equal(replayMissing.ok, false);
  assert.equal(replayMissing.reason, "missing_implementation");
  assert.equal(replayMissing.invocationCount, 0);
  assert.equal(calls, 2);

  // Real output mismatch after valid bound input fails with invocationCount: 1.
  const replayMismatch = replayRecordedEvaluationProfile({
    selection: res.selection,
    expectedPlanDigest: planDigest,
    snapshot: registry.snapshot,
    implementations: [impl],
    input: coreInput,
    expectedInputDigest,
    expectedOutputDigest: canonicalDigest({ observedCount: 999, complete: false }),
  });
  assert.equal(replayMismatch.ok, false);
  assert.equal(replayMismatch.reason, "replay_output_digest_mismatch");
  assert.equal(replayMismatch.invocationCount, 1);
  assert.equal(calls, 3);
});
