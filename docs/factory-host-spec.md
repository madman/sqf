# SQF Public Factory Host API (`sqf/factory-host`)

Contract: `sqf.factory-host/1`, version `1.0.0`.
Introduced for **B-EXT-07.5.6** on base `a35d21a43dea0ea3f141785a5ed965fc5cdcc5ee1fb34f29c0be3cba569adda6`.

## Purpose

Exposes a narrow, versioned, technology-neutral public subpath (`sqf/factory-host`) for an explicitly managed factory host to combine:
- Verification-method selection, work planning, assignment, and response reconciliation (`src/verification-method`).
- Authorized evaluation-profile registry construction, exact-triple resolution, guarded invocation, and snapshot verification (`src/evaluation-profile`).
- Pure offline replay verification (`replayRecordedEvaluationProfile`).

`sqf/ext-sdk` remains unchanged at `1.0.0` (`declarative-only`).

## Trust Boundary & Non-Goals

- The host/operator explicitly supplies authorized bindings, snapshots, and implementation functions.
- Packages and product repositories cannot grant themselves trust, rights, or normative outcomes.
- No dynamic `import()`, `eval`, manifest-driven code loading, filesystem stores, internal codecs, or `dist/*` wildcard exports are exposed.
- Both `resolveAndInvokeEvaluationProfile` and `replayRecordedEvaluationProfile` clone input via `structuredClone` prior to invoking the implementation so nested mutations cannot alter Core data.
- `replayRecordedEvaluationProfile` requires an independently anchored `expectedInputDigest` and verifies it against the cloned `input` **before** invocation (`replay_input_digest_mismatch`, `invocationCount: 0`). Output digest mismatches after valid input still fail with `replay_output_digest_mismatch` and `invocationCount: 1`.
- Normative outcomes (`Pass`/`Fail`/`Gate`/`Decision`) remain exclusively under Core control (`normativeOutcome: null`, `coreDecisionRequired: true`).

## Exported Surface

- Metadata: `FACTORY_HOST_API_SCHEMA`, `FACTORY_HOST_CONTRACT_VERSION`
- Canonical helpers: `canonicalDigest`, `canonicalJson`, `compareAscii`, `isSha256Digest`
- Method & reconciliation: `canonicalMethodRef`, `computeRuleDefinitionDigest`, `computeMethodRevisionDigest`, `computeToolConstraintDigest`, `selectMethodAndProvider`, `computeExpectedWorkPlanDigest`, `verifyExpectedWorkPlanIntegrity`, `buildExpectedWorkPlan`, `createWorkAssignment`, `validateAssignmentContinuity`, `verifyObservedTool`, `verifyAndReconcileResponses`
- Evaluation profiles: `EVALUATION_PROFILE_REGISTRY_SCHEMA`, `EVALUATION_PROFILE_SELECTION_SCHEMA`, `EVALUATION_PROFILE_SNAPSHOT_SCHEMA`, `createEvaluationProfileRegistry`, `resolveEvaluationProfile`, `resolveAndInvokeEvaluationProfile`, `verifyRecordedEvaluationProfileSelection`, plus canonical digest/key/validation helpers
- Replay helper: `replayRecordedEvaluationProfile`
- Associated TypeScript types for all exported functions.
