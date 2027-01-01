# SQF Core Criterion Evaluation Contract (`sqf.core-evaluation-report/1`)

Status: local patch specification for **B-EXT-07.5.7** on base `63d7e52c42dc8a561a97b8d863c3d2b3b0756d49dddde2e18b45a965999c83ab` (tree `a3598545ceb16749fedd1ee803e9af6550d98d62d322e8a5960f9d682172117d`).
Exposed exclusively through the existing public host entrypoint `sqf/factory-host` (`FACTORY_HOST_API_SCHEMA = "sqf.factory-host/1"`, `FACTORY_HOST_CONTRACT_VERSION = "1.0.0"`).

## 1. Gap on Base

On `63d7e52c...`:
- `src/verification-method` reconciles plan/assignment/responses into `NeutralEvaluationHandoff` with `normativeOutcome: null` and `coreDecisionRequired: true`.
- `src/evaluation-profile` resolves and invokes authorized profiles and performs offline replay with `normativeOutcome: null` and `coreDecisionRequired: true`.
- Only legacy `src/build-success/evaluate.ts` (`scoreBuildEvidenceItems`) produces a normative report (`lab.build.report/1`), and it is specific to `build.success`.
- There was **no** generic, technology-neutral Core evaluation contract for external rules, and **no** explicit structure to represent certified full-scope survey completeness for negative findings (`Fail` vs `Inconclusive`).

## 2. Preserved Invariants

- `sqf/ext-sdk` remains unchanged (`1.0.0`, `declarative-only`).
- `verifyAndReconcileResponses`, `resolveAndInvokeEvaluationProfile`, and `replayRecordedEvaluationProfile` continue to return `normativeOutcome: null` and `coreDecisionRequired: true`.
- No existing record schema (`sqf.evaluation-profile-selection/1`, `sqf.evaluation-profile-snapshot/1`, `build-import` v1/v2, `lab.build.report/1`) is altered.
- No `Gate`, `Decision`, `Waiver`, `acceptedRisk`, or automatic `Policy` mutation is emitted.
- Zero dynamic `import()`, `eval`, manifest-driven code loading, filesystem I/O, or network access.

## 3. Minimal Compatible Schemas

| Schema | Version | Purpose |
| --- | --- | --- |
| `sqf.core-criterion/1` | `1.0.0` | Declarative criterion using generic set operator `all-expected-targets-observed` and trusted `parameters.expectedTargets` |
| `sqf.completeness-attestation/1` | `1.0.0` | Explicit integrity-hashed (SHA-256 canonical digest) proof that a complete survey covered the exact `plan.scope` and `expectedTargets` and observed required target(s) as `missing`. Authority comes strictly from exact host-approved digest pinning (`trustedAttestationDigests`); if `trustedCompletenessAttesters` is also supplied, both must match (AND semantics, never OR) |
| `sqf.core-evaluation-report/1` | `1.0.0` | Normative Core report separating `evaluationState`, `outcome`, `reasons`, `warnings`, `bindings`, `evidenceRefs`, `contradictions`, and `completenessProofs` |

## 4. Trust Boundary & Admissibility Rules

1. **Trusted parameters vs provider claims**: `criterion.parameters.expectedTargets` must be non-empty and match `plan.expectedTargets` as a set. Narrowing `plan.expectedTargets` relative to trusted rule parameters is rejected with `Not Evaluated` (`plan_scope_narrowed`).
2. **Independent reconciliation**: `evaluateCoreCriterion` re-runs `verifyExpectedWorkPlanIntegrity` and `verifyAndReconcileResponses` directly on raw `plan`, `assignment`, and `responses`. Profile output target lists or hints are never trusted or copied into the normative outcome.
3. **Evaluation states and outcomes**:
   - `Not Evaluated` (`outcome: null`): missing/revoked/invalid authorization (strict boolean check), `Not Applicable` or `Unknown`/invalid applicability, missing required parameter, empty scope, unknown operator, unsupported schema/version, forbidden authority field, plan integrity/scope mismatch, or invalid profile binding.
   - `Completed` + `Inconclusive`: unresolved same-`messageId` payload conflict or cross-source target contradiction (`observed` vs `missing`/`error`) with all conflicting variants preserved in ASCII order (order-independent `reportDigest`); OR unobserved required target(s) without an admissible, host-trusted completeness proof.
   - `Completed` + `Fail`: at least one required target explicitly reported `status: "missing"` in an accepted response **and** backed by a structurally valid, host-trusted `sqf.completeness-attestation/1` (`trustedCompletenessAttesters` or `trustedAttestationDigests`) matching the exact `planDigest`, `assignmentId`, `runId`, `attempt`, `subjectDigest`, `scope`, full `expectedTargets`, and verified accepted delivery digests (checked across all accepted duplicate copies sharing the payload digest).
   - `Completed` + `Pass`: no unresolved contradictions and every expected target has at least one admissible `status: "observed"` fact.
4. **Delivery admissibility**:
   - Each response is paired 1:1 with its `verifyAndReconcileResponses` record by index (never concatenated string keys).
   - Duplicate deliveries sharing a `payloadDigest` are sorted deterministically by `(responseId, messageId, rawDigest, sourceRef)` before choosing the canonical representative for `evidenceRefs`.
   - Accepted responses must carry a valid `sha256:<64 hex>` `rawDigest`; `direct` responses must have `started === true && completed === true` (and `exitCode`, if non-null, must be a safe integer — non-zero `exitCode` does not universally force `Fail`).
5. **Forbidden authority fields**: any occurrence of `gate`, `decision`, `verdict`, `acceptedRisk`, `riskAcceptance`, `policyChange`, `policyMutation`, `autoPolicy`, `trusted`, `selfTrusted`, `trustAnchor`, `authorized`, `authorizedBy`, `authorization`, `authorizationRef`, `grantedRights`, `permissions`, `outcome`, `pass`, `fail`, `waiver`, or non-null `normativeOutcome` inside `profileOutput` or `untrustedEnvelope` is rejected with `Not Evaluated` (`forbidden_authority_field`).
6. **Descriptive hints**: opaque string `hint` and `claimedPass` / `providerClaimedPass` values are recorded only as ignored claims and never interpreted by Core (no example-specific hint literals exist in Core).
7. **Extra targets & duplicates**: extra targets are preserved in `unexpectedTargets` and never substitute for missing expected targets; duplicate deliveries are deduplicated by `payloadDigest` and never inflate target coverage.

## 5. Offline Replay (`replayCoreEvaluationReport`)

Pre-invocation verification (`invocationCount: 0`, `report: null` on refusal):
- **Explicit host replay authorization (B-EXT-07.5.8, breaking change)**: `ReplayCoreEvaluationRequest` requires `readonly replayAuthorized: boolean`. Only an **own** primitive boolean `true` (checked with `Object.hasOwn(request, "replayAuthorized")` and read exactly once) authorizes execution for the current call:
  - Own `true` -> proceed with all pre-invocation checks.
  - Own `false`, omitted field, or `true` inherited from a prototype -> `replay_not_authorized` (`invocationCount: 0`, `report: null`).
  - Own non-boolean value (`undefined`, `null`, `"true"`, `"false"`, `1`, `0`, `{}`, `[]`, `new Boolean(true)`) -> `invalid_replay_authorization` (`invocationCount: 0`, `report: null`).
  - Historical evaluation `authorization` and per-call host `replayAuthorized` are distinct and neither substitutes for the other.
  - The host constructs the request from explicitly trusted state and must **never** copy `replayAuthorized` from a package, manifest, profile output, report, or product file.
  - `replayAuthorized` is never persisted into reports, historical snapshots, plans, or their digests.
  - **Migration for callers omitting `replayAuthorized`**:
    ```ts
    // Before (rejected after B-EXT-07.5.8 with replay_not_authorized):
    const res = replayCoreEvaluationReport(requestWithoutFlag);

    // After (host supplies its own explicit per-call decision):
    const hostAllowsReplay = hostPolicy.isReplayPermitted(currentRequestContext);
    const res = replayCoreEvaluationReport({
      ...requestWithoutFlag,
      replayAuthorized: hostAllowsReplay, // primitive boolean (true or false)
    });
    ```
  - **Versioning decision**: `package.json` remains `0.1.0` (`private: true`, unpublished), `CORE_EVALUATION_REPORT_VERSION` remains `1.0.0` (report format and digests are unchanged), and `FACTORY_HOST_CONTRACT_VERSION` remains `1.0.0` as the pre-publication contract hardening recommended prior to first publication. Callers omitting `replayAuthorized` must migrate before upgrading.
- Requires non-null `plan`, `assignment`, and array `responses` (checked after `replayAuthorized`, preserving `missing_plan`, `missing_assignment`, and `missing_responses` when `replayAuthorized: true`).
- Validates every entry in `completenessAttestations` (shape, fields, timestamp, digest) and recomputes its canonical digest from actual content **before** invoking the profile, comparing against `expectedCompletenessAttestationsDigest`.
- Strictly validates `authorization` (boolean `authorized === true`, `revoked !== true`), `applicability`, and optional independent anchor digests (`expectedAuthorizationDigest`, `expectedApplicabilityDigest`, `expectedCompletenessAttestationsDigest`).
- Verifies recorded `profileSelection` against `expectedPlanDigest` and `profileSnapshot`.
- Verifies `plan` canonical integrity and `planDigest === expectedPlanDigest`.
- Verifies `criterion` schema/version/operator, optional `expectedCriterionDigest`, `rule` definition binding, and scope match.
- Re-runs `verifyAndReconcileResponses(assignment, plan, responses)`.
- Matches static host implementation and verifies `implementationDigest`.
- Clones `profileInput` via `structuredClone` and verifies canonical digest against `expectedProfileInputDigest`.
- When `profileInput.handoff` is present, verifies `canonicalDigest(profileInput.handoff) === canonicalDigest(recomputedHandoff)` before invoking the profile.

Post-invocation verification (`invocationCount: 1`):
- Verifies profile output digest against `expectedProfileOutputDigest` (`replay_output_digest_mismatch`).
- Recomputes `CoreEvaluationReport` via `evaluateCoreCriterion` and compares canonical `reportDigest` against `expectedReportDigest` (`replay_report_digest_mismatch`).

## 6. Public Surface Added to `sqf/factory-host`

- Constants: `CORE_CRITERION_SCHEMA`, `CORE_CRITERION_VERSION`, `CORE_EVALUATION_REPORT_SCHEMA`, `CORE_EVALUATION_REPORT_VERSION`, `COMPLETENESS_ATTESTATION_SCHEMA`, `OPERATOR_ALL_EXPECTED_TARGETS_OBSERVED`
- Functions: `computeCoreCriterionDigest`, `computeCompletenessAttestationDigest`, `createCompletenessAttestation`, `verifyCompletenessAttestation`, `computeCoreReportDigest`, `findForbiddenAuthorityFields`, `evaluateCoreCriterion`, `replayCoreEvaluationReport`
- Associated TypeScript types.
