import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BUILD_IMPORT_MANIFEST_SCHEMA,
  computeImportClaimDigest,
  evaluateBuildImport,
} from "../dist/build-import/index.js";
import {
  BuildContractError,
  encodeBuildContextBytes,
  encodeBuildMethod,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
  evaluateBuildSuccess,
  projectToBuildSubjectV1,
  sha256PrefixedBytes,
  toBuildSubjectV2,
  utf8Encode,
  verifyBuildPlanBindings,
} from "../dist/build-success/index.js";
import {
  canonicalDigest,
  canonicalJsonBytes,
  resolveLocalLock,
  sha256Digest,
  verifyAndPrepareBootstrap,
} from "../dist/ext/index.js";
import { captureLocalSubject } from "../dist/local-subject/index.js";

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

function makeTempGitRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b07553-"));
  git(dir, ["init", "--object-format=sha256"]);
  fs.writeFileSync(path.join(dir, "go.mod"), "module example.invalid/b07553\n\ngo 1.24\n");
  fs.mkdirSync(path.join(dir, "cmd", "app"), { recursive: true });
  fs.writeFileSync(path.join(dir, "cmd", "app", "main.go"), "package main\nfunc main() {}\n");
  git(dir, ["add", "."]);
  git(dir, ["commit", "-m", "init"]);
  return dir;
}

function makeRule(overrides = {}) {
  return {
    schema: "lab.build.rule/1",
    ruleId: "build.success",
    revision: "0.1.0-draft",
    semantics: "lab/1",
    criterion: "all-prescribed-targets-with-required-output",
    ...overrides,
  };
}

function makeMethod(overrides = {}) {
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
    limitations: ["synthetic"],
    ...overrides,
  };
}

function makeContext(overrides = {}) {
  return {
    platform: "linux/amd64",
    cgo: 0,
    tags: ["prod", "netgo"],
    flags: ["-mod=readonly", "-trimpath"],
    toolchain: "go1.24.0",
    moduleDigest: sha256PrefixedBytes(utf8Encode("go.mod-b07553")),
    network: "none",
    cache: "isolated",
    boundary: "sandbox",
    path: "./cmd/app",
    output: "dist/app",
    requires: "regular-executable",
    limitSeconds: 60,
    ...overrides,
  };
}

function makeBootstrapFor({ localSubject, rule, method, context, target = "app", obligationId = "ob-build-app", providerBinding = "synth.local/go", schema = "policy-bundle/2", obligationsOverride }) {
  const obligations =
    obligationsOverride !== undefined
      ? obligationsOverride
      : schema === "policy-bundle/2"
        ? [
            {
              id: obligationId,
              rule: rule.ruleId,
              ruleRevision: rule.revision,
              method: method.methodId,
              methodRevision: method.revision,
              providerBinding,
              target,
              platform: context.platform,
              cgo: context.cgo,
              tags: [...context.tags],
              flags: [...context.flags],
              toolchain: context.toolchain,
              moduleDigest: context.moduleDigest,
              network: context.network,
              cache: context.cache,
              boundary: context.boundary,
              path: context.path,
              output: context.output,
              requires: context.requires,
              limitSeconds: context.limitSeconds,
            },
          ]
        : [
            {
              id: obligationId,
              rule: "ci.required",
              method: "ci.check",
              target,
            },
          ];

  const policyBundle = {
    schema,
    bundleId: "bundle-b07553",
    obligations,
  };
  const policyBundleBytes = canonicalJsonBytes(policyBundle);
  const policyBundleDigest = sha256Digest(policyBundleBytes);

  const lock = {
    schema: "sqf-lock/1",
    product: localSubject.product.id,
    context: localSubject.manifestDigest,
    policyBundleDigest,
    entries: [],
  };
  const lockBytes = canonicalJsonBytes(lock);
  const lockDigest = sha256Digest(lockBytes);

  const effective = {
    schema: "sqf-effective/1",
    product: localSubject.product.id,
    context: localSubject.manifestDigest,
    policyBundleDigest,
    lockDigest,
  };
  const effectiveBytes = canonicalJsonBytes(effective);
  const effectiveDigest = sha256Digest(effectiveBytes);

  return {
    ok: true,
    effective,
    effectiveDigest,
    policyBundle,
    policyBundleDigest,
    lock,
    lockDigest,
  };
}

function makeDirectPlan(repoDir, opts = {}) {
  const cap = captureLocalSubject({ startDir: repoDir, productId: "example-app" });
  assert.equal(cap.ok, true);
  const localSubject = cap.subject;
  const projected = projectToBuildSubjectV1(localSubject);
  assert.equal(projected.ok, true);
  const subject = opts.subject ?? projected.subject;
  const rule = opts.rule ?? makeRule();
  const method = opts.method ?? makeMethod();
  const context = opts.context ?? makeContext();
  const target = opts.target ?? "app";
  const targets = opts.targets ?? [target];
  const obligationId = opts.obligationId ?? "ob-build-app";
  const providerBinding = opts.providerBinding ?? "synth.local/go";
  const bootstrap = opts.withBootstrap === false
    ? undefined
    : makeBootstrapFor({
        localSubject,
        rule,
        method,
        context,
        target: opts.obTarget ?? target,
        obligationId: opts.obId ?? obligationId,
        providerBinding: opts.obProviderBinding ?? providerBinding,
        schema: opts.policySchema ?? "policy-bundle/2",
        obligationsOverride: opts.obligationsOverride,
      });

  const policyDigest = opts.policyDigest ?? (bootstrap ? bootstrap.policyBundleDigest : sha256PrefixedBytes(utf8Encode("policy-no-bs")));
  const lockDigest = opts.lockDigest ?? (bootstrap ? bootstrap.lockDigest : sha256PrefixedBytes(utf8Encode("lock-no-bs")));
  const definitionDigest = opts.definitionDigest ?? sha256PrefixedBytes(encodeBuildRule(rule));

  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-build-app",
    definitionDigest,
    policyDigest,
    scope: "repo",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets,
  };

  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(subject));
  const inventoryDigest = sha256PrefixedBytes(utf8Encode(JSON.stringify(targets)));
  const methodRef = sha256PrefixedBytes(encodeBuildMethod(method));
  const requirementRef = sha256PrefixedBytes(encodeBuildRequirement(requirement));

  const req = {
    schema: "lab.build.request/1",
    binding: {
      run: "run-b07553",
      requestId: "req-1",
      attempt: 1,
      pointVersion: "p1",
      obligationId,
      target,
      subjectDigest,
      expectedInventoryDigest: inventoryDigest,
      contextDigest: sha256PrefixedBytes(encodeBuildContextBytes(context)),
      methodRef,
      requirementRef,
      providerBinding,
      lockDigest,
      authorizationRef: opts.authorizationRef ?? "auth-grant-1",
    },
    context,
  };

  const requests = opts.requests ?? [req];
  return {
    localSubject,
    bootstrap,
    plan: {
      rule,
      method,
      requirement,
      subject,
      stop: null,
      requests,
    },
    req,
  };
}

function makeImportInput(repoDir, opts = {}) {
  const cap = captureLocalSubject({ startDir: repoDir, productId: "example-app" });
  assert.equal(cap.ok, true);
  const localSubject = cap.subject;
  const subjV2 = toBuildSubjectV2(localSubject);
  const projected = projectToBuildSubjectV1(localSubject);
  assert.equal(projected.ok, true);
  const subjV1 = projected.subject;
  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(subjV1));

  const rule = opts.rule ?? makeRule();
  const method = opts.method ?? makeMethod();
  const context = opts.context ?? makeContext();
  const actualContext = opts.actualContext ?? context;
  const target = opts.target ?? "app";
  const targets = opts.targets ?? [target];
  const obligationId = opts.obligationId ?? "ob-build-app";

  const bootstrap = opts.withBootstrap === false
    ? undefined
    : makeBootstrapFor({
        localSubject,
        rule,
        method,
        context,
        target: opts.obTarget ?? target,
        obligationId: opts.obId ?? obligationId,
        schema: opts.policySchema ?? "policy-bundle/2",
        obligationsOverride: opts.obligationsOverride,
      });

  const policyDigest = opts.policyDigest ?? (bootstrap ? bootstrap.policyBundleDigest : sha256PrefixedBytes(utf8Encode("policy-no-bs")));
  const lockDigest = opts.lockDigest ?? (bootstrap ? bootstrap.lockDigest : sha256PrefixedBytes(utf8Encode("lock-no-bs")));
  const definitionDigest = opts.definitionDigest ?? sha256PrefixedBytes(encodeBuildRule(rule));

  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-build-app",
    definitionDigest,
    policyDigest,
    scope: "repo",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    targets,
  };

  const artifactBytes = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
  const artifactDigest = sha256PrefixedBytes(artifactBytes);
  const factsBytes = utf8Encode(JSON.stringify({ tool: "go", version: "1.24.0", target }));
  const factsDigest = sha256PrefixedBytes(factsBytes);

  const files = [
    { role: "facts", name: "facts.json", mediaType: "application/json", size: factsBytes.byteLength, sha256: factsDigest },
    { role: "artifact", name: "app.bin", mediaType: "application/octet-stream", size: artifactBytes.byteLength, sha256: artifactDigest },
  ];
  const roleBytes = { "facts.json": factsBytes, "app.bin": artifactBytes };

  const baseClaim = {
    claimId: "c1",
    messageId: "m1",
    obligationId: opts.claimObligationId ?? obligationId,
    target: opts.claimTarget ?? target,
    actualSubject: opts.actualSubject ?? subjectDigest,
    actualTarget: opts.actualTarget ?? target,
    actualContext,
    host: method.host,
    methodRevision: opts.claimMethodRevision ?? method.revision,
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
  const claims = opts.claims ? opts.claims(baseClaim) : [baseClaim];

  const manifest = {
    schema: BUILD_IMPORT_MANIFEST_SCHEMA,
    importId: "imp-b07553",
    importedAt: "2026-01-02T00:00:00Z",
    purpose: "historical-review",
    origin: {
      originId: "orig-1",
      originDigest: sha256PrefixedBytes(utf8Encode("orig-1")),
      tool: "ext-builder",
      toolVersion: "1.0.0",
      host: method.host,
      provenanceRefs: [factsDigest],
      observedAt: "2026-01-01T12:00:00Z",
      redactions: [],
      losses: [],
      originBindings: { run: null, requestId: null, attempt: null, provider: null },
    },
    scope: {
      productId: opts.scopeProductId ?? subjV2.product.id,
      objectFormat: subjV2.objectFormat,
      headState: subjV2.headState,
      headOid: subjV2.headOid,
      manifestDigest: opts.scopeManifestDigest ?? subjV2.manifestDigest,
      baseOid: subjV2.headOid,
      target: opts.scopeTarget ?? target,
      scope: opts.scopeName ?? "repo",
      ruleId: rule.ruleId,
      ruleRevision: opts.scopeRuleRevision ?? rule.revision,
      methodId: method.methodId,
      methodRevision: opts.scopeMethodRevision ?? method.revision,
      policyDigest: opts.scopePolicyDigest ?? policyDigest,
      lockDigest: opts.scopeLockDigest ?? lockDigest,
    },
    files,
    claims,
  };

  const manifestBytes = utf8Encode(JSON.stringify(manifest));
  const rawManifestDigest = sha256PrefixedBytes(manifestBytes);

  const inspections = claims.map((c) => ({
    schema: "lab.build.inspection/1",
    payloadDigest: computeImportClaimDigest(c),
    before: [],
    after: [
      {
        path: actualContext.output,
        kind: "regular",
        mode: "0755",
        size: artifactBytes.byteLength,
        digest: artifactDigest,
        fresh: true,
        format: "ELF64",
        arch: "amd64",
        goMetadata: "synthetic",
      },
    ],
    complete: true,
    beforeCleanup: true,
    cause: null,
  }));

  return {
    task: {
      importId: "imp-b07553",
      importedAt: "2026-01-02T00:00:00Z",
      evaluatedAt: "2026-01-02T01:00:00Z",
      allowedPurposes: ["historical-review"],
      freshRunRequired: false,
      maxAgeSeconds: 86400,
      providerAvailable: false,
      independentAnchor: { manifestRawDigest: rawManifestDigest },
      plan: { rule, method, requirement, subject: subjV1, stop: null, requests: [] },
      expectedTargets: targets,
      ...(opts.withBootstrap === false ? { expectedObligations: [{ obligationId, target }] } : {}),
      expectedBaseOid: subjV2.headOid,
      expectedScope: "repo",
      expectedPolicyDigest: policyDigest,
      expectedLockDigest: lockDigest,
      expectedSubjectV2: opts.expectedSubjectV2 ?? subjV2,
      expectedContext: context,
      ...(bootstrap ? { bootstrap } : {}),
    },
    manifestBytes,
    roleBytes,
    review: { inspections },
  };
}

function captureDirectError(fn) {
  try {
    fn();
    return null;
  } catch (err) {
    assert.ok(err instanceof BuildContractError);
    return { code: err.code, message: err.message };
  }
}

test("direct and import succeed with valid bootstrap and without bootstrap", () => {
  const repo = makeTempGitRepo();
  try {
    const dWith = makeDirectPlan(repo, { withBootstrap: true });
    assert.equal(captureDirectError(() => verifyBuildPlanBindings(dWith.plan, dWith.bootstrap)), null);

    const dWithout = makeDirectPlan(repo, { withBootstrap: false });
    assert.equal(captureDirectError(() => verifyBuildPlanBindings(dWithout.plan)), null);

    const iWith = makeImportInput(repo, { withBootstrap: true });
    const resWith = evaluateBuildImport(iWith);
    assert.equal(resWith.ok, true);
    assert.equal(resWith.bindingChecks.bootstrap, true);
    assert.equal(resWith.historicalOnly, true);
    assert.equal(resWith.uses[0].assurance, "recorded");
    assert.equal(resWith.report.outcome, "Pass");

    const iWithout = makeImportInput(repo, { withBootstrap: false });
    const resWithout = evaluateBuildImport(iWithout);
    assert.equal(resWithout.ok, true);
    assert.equal(resWithout.bindingChecks.bootstrap, null);
    assert.equal(resWithout.report.outcome, "Pass");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("single-field mutations produce exact baseline errors in both routes", () => {
  const repo = makeTempGitRepo();
  try {
    const badDigest = sha256PrefixedBytes(utf8Encode("bad"));

    // definitionDigest
    {
      const d = makeDirectPlan(repo, { definitionDigest: badDigest });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BINDING_MISMATCH",
        message: "requirement.definitionDigest does not match rule",
      });
      const i = makeImportInput(repo, { definitionDigest: badDigest });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BINDING_MISMATCH");
      assert.equal(r.error.reason, "rule-definition-digest-mismatch");
    }

    // productId
    {
      const dBase = makeDirectPlan(repo);
      const d = makeDirectPlan(repo, {
        subject: { ...dBase.plan.subject, productId: "other-product" },
      });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: "subject.productId does not match bootstrap effective.product",
      });
      const i = makeImportInput(repo, { scopeProductId: "other-product" });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BINDING_MISMATCH");
      assert.equal(r.error.reason, "product-mismatch");
    }

    // manifestDigest
    {
      const dBase = makeDirectPlan(repo);
      const d = makeDirectPlan(repo, {
        subject: { ...dBase.plan.subject, manifestDigest: badDigest },
      });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: "subject.manifestDigest does not match bootstrap effective.context",
      });
      const i = makeImportInput(repo, { scopeManifestDigest: badDigest });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "SUBJECT_MISMATCH");
      assert.equal(r.error.reason, "worktree-manifest-digest-mismatch");
    }

    // policyDigest
    {
      const d = makeDirectPlan(repo, { policyDigest: badDigest });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: "requirement.policyDigest does not match bootstrap policyBundleDigest",
      });
      const i = makeImportInput(repo, { scopePolicyDigest: badDigest });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BINDING_MISMATCH");
      assert.equal(r.error.reason, "policy-mismatch");
    }

    // lockDigest
    {
      const d = makeDirectPlan(repo, { lockDigest: badDigest });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: "requests[0].binding.lockDigest does not match bootstrap lockDigest",
      });
      const i = makeImportInput(repo, { scopeLockDigest: badDigest });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BINDING_MISMATCH");
      assert.equal(r.error.reason, "lock-mismatch");
    }

    // ruleRevision mismatch against activated obligation
    {
      const d = makeDirectPlan(repo);
      const mutatedPlan = {
        ...d.plan,
        rule: { ...d.plan.rule, revision: "9.9.9" },
        requirement: {
          ...d.plan.requirement,
          definitionDigest: sha256PrefixedBytes(encodeBuildRule({ ...d.plan.rule, revision: "9.9.9" })),
        },
      };
      // Update requirementRef so obligation check is reached (not shadowed by requirementRef).
      const reqRef = sha256PrefixedBytes(encodeBuildRequirement(mutatedPlan.requirement));
      mutatedPlan.requests = [{
        ...d.req,
        binding: { ...d.req.binding, requirementRef: reqRef },
      }];
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(mutatedPlan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: 'requests[0] does not match activated policy-bundle/2 obligation "ob-build-app"',
      });

      const iBase = makeImportInput(repo);
      const revRule = { ...iBase.task.plan.rule, revision: "9.9.9" };
      const i = makeImportInput(repo, {
        rule: revRule,
        obId: "ob-build-app",
        obligationsOverride: [{
          ...iBase.task.bootstrap.policyBundle.obligations[0],
          ruleRevision: "0.1.0-draft",
        }],
      });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BOOTSTRAP_MISMATCH");
      assert.equal(r.error.reason, "obligation-binding-mismatch");
    }

    // methodRevision mismatch against activated obligation
    {
      const d = makeDirectPlan(repo);
      const revMethod = { ...d.plan.method, revision: "2.0.0" };
      const methodRef = sha256PrefixedBytes(encodeBuildMethod(revMethod));
      const mutatedPlan = {
        ...d.plan,
        method: revMethod,
        requests: [{ ...d.req, binding: { ...d.req.binding, methodRef } }],
      };
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(mutatedPlan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: 'requests[0] does not match activated policy-bundle/2 obligation "ob-build-app"',
      });

      const iBase = makeImportInput(repo);
      const i = makeImportInput(repo, {
        method: { ...iBase.task.plan.method, revision: "2.0.0" },
        obligationsOverride: [{
          ...iBase.task.bootstrap.policyBundle.obligations[0],
          methodRevision: "1.0.0",
        }],
      });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BOOTSTRAP_MISMATCH");
      assert.equal(r.error.reason, "obligation-binding-mismatch");
    }

    // target mismatch against activated obligation
    {
      const d = makeDirectPlan(repo, { obTarget: "other-app" });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: 'requests[0] does not match activated policy-bundle/2 obligation "ob-build-app"',
      });
      const i = makeImportInput(repo, { obTarget: "other-app" });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BOOTSTRAP_MISMATCH");
      assert.equal(r.error.reason, "obligation-binding-mismatch");
    }

    // unknown obligationId
    {
      const d = makeDirectPlan(repo, { obId: "ob-different" });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: 'requests[0].binding.obligationId "ob-build-app" is not an activated build.success obligation in policy-bundle/2',
      });
      const i = makeImportInput(repo, { obId: "ob-different" });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BOOTSTRAP_MISMATCH");
      assert.equal(r.error.reason, "unknown-obligation");
    }

    // wrong policy bundle version (policy-bundle/1)
    {
      const d = makeDirectPlan(repo, { policySchema: "policy-bundle/1" });
      assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
        code: "BOOTSTRAP_MISMATCH",
        message: "build.success requires policy-bundle/2 (cannot activate via policy-bundle/1)",
      });
      const i = makeImportInput(repo, { policySchema: "policy-bundle/1" });
      const r = evaluateBuildImport(i);
      assert.equal(r.ok, false);
      assert.equal(r.error.code, "BOOTSTRAP_MISMATCH");
      assert.equal(r.error.reason, "unsupported-policy-bundle");
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("context order-sensitivity: tags, flags, and toolchain are NOT normalized", () => {
  const repo = makeTempGitRepo();
  try {
    const baseCtx = makeContext();
    const cases = [
      { name: "reordered tags", ctx: makeContext({ tags: ["netgo", "prod"] }) },
      { name: "reordered flags", ctx: makeContext({ flags: ["-trimpath", "-mod=readonly"] }) },
      { name: "different toolchain", ctx: makeContext({ toolchain: "go1.23.0" }) },
    ];
    for (const tc of cases) {
      // Direct: obligation has baseCtx, request has tc.ctx
      const d = makeDirectPlan(repo, { context: baseCtx });
      const mutatedReq = {
        ...d.req,
        context: tc.ctx,
        binding: {
          ...d.req.binding,
          contextDigest: sha256PrefixedBytes(encodeBuildContextBytes(tc.ctx)),
        },
      };
      const mutatedPlan = { ...d.plan, requests: [mutatedReq] };
      const dErr = captureDirectError(() => verifyBuildPlanBindings(mutatedPlan, d.bootstrap));
      assert.equal(dErr?.code, "BOOTSTRAP_MISMATCH", tc.name);

      // Import: obligation has baseCtx, claim.actualContext has tc.ctx (expectedContext matches tc.ctx to isolate obligation check)
      const i = makeImportInput(repo, { context: tc.ctx, actualContext: tc.ctx });
      const obBase = i.task.bootstrap.policyBundle.obligations[0];
      const iOblMismatch = makeImportInput(repo, {
        context: tc.ctx,
        actualContext: tc.ctx,
        obligationsOverride: [{ ...obBase, tags: baseCtx.tags, flags: baseCtx.flags, toolchain: baseCtx.toolchain }],
      });
      const rObl = evaluateBuildImport(iOblMismatch);
      assert.equal(rObl.ok, false, tc.name);
      assert.equal(rObl.error.code, "BOOTSTRAP_MISMATCH", tc.name);
      assert.equal(rObl.error.reason, "obligation-binding-mismatch", tc.name);

      // Import: expectedContext has baseCtx, claim.actualContext has tc.ctx
      const iCtxMismatch = makeImportInput(repo, { context: baseCtx, actualContext: tc.ctx });
      const rCtx = evaluateBuildImport(iCtxMismatch);
      assert.equal(rCtx.ok, false, tc.name);
      assert.equal(rCtx.error.code, "BOOTSTRAP_MISMATCH", tc.name);
      assert.equal(rCtx.error.reason, "obligation-binding-mismatch", tc.name);
    }
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("direct-only checks: duplicate request, missing authorizationRef, wrong providerBinding", () => {
  const repo = makeTempGitRepo();
  try {
    const dDup = makeDirectPlan(repo);
    assert.deepEqual(
      captureDirectError(() =>
        verifyBuildPlanBindings({ ...dDup.plan, requests: [dDup.req, dDup.req] }, dDup.bootstrap),
      ),
      { code: "DUPLICATE_REQUEST", message: "Duplicate request identity at requests[1]" },
    );

    const dAuth = makeDirectPlan(repo, { authorizationRef: "" });
    assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(dAuth.plan, dAuth.bootstrap)), {
      code: "BINDING_MISMATCH",
      message: "requests[0].binding.authorizationRef must be non-empty",
    });

    const dProv = makeDirectPlan(repo, { obProviderBinding: "other.provider/go" });
    assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(dProv.plan, dProv.bootstrap)), {
      code: "BOOTSTRAP_MISMATCH",
      message: 'requests[0] does not match activated policy-bundle/2 obligation "ob-build-app"',
    });
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("import-only checks: claim.target, actualTarget, scope, foreign subject, duplicate & conflict order independence", () => {
  const repo = makeTempGitRepo();
  try {
    const iTarget = makeImportInput(repo, { claimTarget: "other" });
    const rTarget = evaluateBuildImport(iTarget);
    assert.equal(rTarget.ok, false);
    assert.equal(rTarget.error.reason, "claim-target-mismatch");

    const iActual = makeImportInput(repo, { actualTarget: "other" });
    const rActual = evaluateBuildImport(iActual);
    assert.equal(rActual.ok, false);
    assert.equal(rActual.error.reason, "claim-target-mismatch");

    const iScope = makeImportInput(repo, { scopeName: "other-scope" });
    const rScope = evaluateBuildImport(iScope);
    assert.equal(rScope.ok, false);
    assert.equal(rScope.error.reason, "scope-mismatch");

    // Foreign subject
    const foreignDigest = sha256PrefixedBytes(utf8Encode("foreign-subject"));
    const iForeign = makeImportInput(repo, { actualSubject: foreignDigest });
    const rForeign = evaluateBuildImport(iForeign);
    assert.equal(rForeign.ok, true);
    assert.equal(rForeign.foreignSubjects.length, 1);
    assert.equal(rForeign.uses[0].state, "rejected");
    assert.equal(rForeign.uses[0].reason, "subject-mismatch");
    assert.equal(rForeign.report.outcome, "Inconclusive");

    // Duplicate claim
    const iDup = makeImportInput(repo, { claims: (c) => [c, c] });
    const rDup = evaluateBuildImport(iDup);
    assert.equal(rDup.ok, true);
    assert.deepEqual(rDup.duplicates, ["m1"]);
    assert.deepEqual(rDup.conflicts, []);
    assert.equal(rDup.report.outcome, "Pass");

    // Conflicting claims in both orders [A, B] and [B, A]
    const makePair = (first) => (c) => {
      const a = { ...c, claimId: "cA", exitCode: 0, output: "present" };
      const b = { ...c, claimId: "cB", exitCode: 1, output: "not-inspected", diagnostic: "compile error" };
      return first === "A" ? [a, b] : [b, a];
    };
    const rAB = evaluateBuildImport(makeImportInput(repo, { claims: makePair("A") }));
    const rBA = evaluateBuildImport(makeImportInput(repo, { claims: makePair("B") }));
    assert.equal(rAB.ok, true);
    assert.equal(rBA.ok, true);
    assert.deepEqual(rAB.conflicts, ["m1"]);
    assert.deepEqual(rBA.conflicts, ["m1"]);
    assert.equal(rAB.conflictRecords[0].variants.length, 2);
    assert.equal(rBA.conflictRecords[0].variants.length, 2);
    assert.deepEqual(
      rAB.conflictRecords[0].variants.map((v) => v.claimDigest),
      rBA.conflictRecords[0].variants.map((v) => v.claimDigest),
    );
    assert.equal(rAB.report.outcome, "Inconclusive");
    assert.equal(rBA.report.outcome, "Inconclusive");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});

test("two simultaneous errors preserve exact baseline failure precedence per route", () => {
  const repo = makeTempGitRepo();
  try {
    const badDigest = sha256PrefixedBytes(utf8Encode("bad"));

    // Direct: productId mismatch AND policy-bundle/1 -> productId wins (checked before schema).
    const dBase = makeDirectPlan(repo);
    const d = makeDirectPlan(repo, {
      policySchema: "policy-bundle/1",
      subject: { ...dBase.plan.subject, productId: "other-product" },
    });
    assert.deepEqual(captureDirectError(() => verifyBuildPlanBindings(d.plan, d.bootstrap)), {
      code: "BOOTSTRAP_MISMATCH",
      message: "subject.productId does not match bootstrap effective.product",
    });

    // Import: policy-bundle/1 AND lockDigest mismatch against bootstrap -> schema wins (checked before product/context/policy/lock).
    const i = makeImportInput(repo, {
      policySchema: "policy-bundle/1",
      lockDigest: badDigest,
    });
    const r = evaluateBuildImport(i);
    assert.equal(r.ok, false);
    assert.equal(r.error.code, "BOOTSTRAP_MISMATCH");
    assert.equal(r.error.reason, "unsupported-policy-bundle");
  } finally {
    fs.rmSync(repo, { recursive: true, force: true });
  }
});
