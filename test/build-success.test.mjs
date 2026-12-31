import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  BuildContractError,
  compareByteAndStructuralDigest,
  decodeBuildDeliveryBytes,
  decodeBuildReportBytes,
  decodeBuildSubjectV2Bytes,
  encodeBuildContextBytes,
  encodeBuildFact,
  encodeBuildMethod,
  encodeBuildReport,
  encodeBuildRequirement,
  encodeBuildRule,
  encodeBuildSubject,
  encodeBuildSubjectV2,
  evaluateAndPublishBuildSuccess,
  evaluateBuildSuccess,
  projectToBuildSubjectV1,
  sha256PrefixedBytes,
  toBuildSubjectV2,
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
  readLatestPointer,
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

function makeTempGitRepo(objectFormat = "sha256", { commit = true, unicodeFile = false } = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b042-repo-"));
  git(dir, ["init", `--object-format=${objectFormat}`]);
  fs.writeFileSync(path.join(dir, "go.mod"), "module example.invalid/synth\n\ngo 1.24\n");
  fs.mkdirSync(path.join(dir, "cmd", "app"), { recursive: true });
  fs.writeFileSync(path.join(dir, "cmd", "app", "main.go"), "package main\nfunc main() {}\n");
  if (unicodeFile) {
    fs.writeFileSync(path.join(dir, "нотатки збірки.txt"), "привіт світ\n");
  }
  if (commit) {
    git(dir, ["add", "."]);
    git(dir, ["commit", "-m", "init"]);
  }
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
    methodId: "G-BUILD",
    revision: "lab/1",
    input: "lab.build.request/1",
    output: "lab.build.fact/1",
    unit: "target",
    host: "darwin/amd64",
    platform: "linux/amd64",
    capabilities: ["compile", "inspect"],
    limitations: ["synthetic", "no-execution"],
  };
}

function makeContext(target = "app", overrides = {}) {
  return {
    platform: "linux/amd64",
    cgo: 0,
    tags: [],
    flags: ["-mod=readonly", "-trimpath"],
    toolchain: "go1.27.2",
    moduleDigest: `sha256:${"3".repeat(64)}`,
    network: "off",
    cache: "fresh",
    boundary: "simulated",
    path: `cmd/${target}`,
    output: `out/${target}`,
    requires: "regular-executable",
    limitSeconds: 120,
    ...overrides,
  };
}

function makeSubjectV1(overrides = {}) {
  return {
    schema: "lab.build.subject/1",
    productId: "synth-product",
    objectFormat: "sha256",
    fullOid: "a".repeat(64),
    manifestDigest: `sha256:${"7".repeat(64)}`,
    stable: true,
    omissions: [],
    exclusions: [],
    actualChanges: [],
    ...overrides,
  };
}

function makePlanAndHelpers({
  rule = makeRule(),
  method = makeMethod(),
  subject = makeSubjectV1(),
  targets = ["app"],
  applicability = "Applicable",
  activation = "Active",
  resolution = "Resolved",
  stop = null,
  policyDigest = `sha256:${"2".repeat(64)}`,
  lockDigest = `sha256:${"5".repeat(64)}`,
  run = "run-synth-1",
  providerBinding = "synth.local/go",
} = {}) {
  const requirement = {
    schema: "lab.build.requirement/1",
    requirementId: "req-synth",
    definitionDigest: sha256PrefixedBytes(encodeBuildRule(rule)),
    policyDigest,
    scope: "module",
    applicability,
    activation,
    resolution,
    targets,
  };
  const subjectDigest = sha256PrefixedBytes(encodeBuildSubject(subject));
  const inventoryDigest = sha256PrefixedBytes(utf8Encode(JSON.stringify(targets)));
  const methodRef = sha256PrefixedBytes(encodeBuildMethod(method));
  const requirementRef = sha256PrefixedBytes(encodeBuildRequirement(requirement));

  const makeRequest = (target, attempt = 1, reqId = `req-${target}-${attempt}`, ctxOverrides = {}) => {
    const context = makeContext(target, ctxOverrides);
    const binding = {
      run,
      requestId: reqId,
      attempt,
      pointVersion: "p1",
      obligationId: `o-${target}`,
      target,
      subjectDigest,
      expectedInventoryDigest: inventoryDigest,
      contextDigest: sha256PrefixedBytes(encodeBuildContextBytes(context)),
      methodRef,
      requirementRef,
      providerBinding,
      lockDigest,
      authorizationRef: "synth-allow",
    };
    return {
      schema: "lab.build.request/1",
      binding,
      context,
    };
  };

  const makeDelivery = (req, {
    messageId = `msg-${req.binding.target}-${req.binding.attempt}`,
    materialText = "mock executable",
    actualSubject = req.binding.subjectDigest,
    actualTarget = req.binding.target,
    actualContext = req.context,
    terminalState = "exit",
    exitCode = 0,
    signal = null,
    timeout = false,
    wrapperExit = 0,
    diagnostic = null,
    output = "present",
    cause = null,
    inspComplete = true,
    beforeCleanup = true,
    after = undefined,
    producer = req.binding.providerBinding,
    sourceAttempt = req.binding.attempt,
  } = {}) => {
    const matBytes = Buffer.from(materialText, "utf8");
    const matDigest = sha256PrefixedBytes(matBytes);
    const fact = {
      schema: "lab.build.fact/1",
      binding: req.binding,
      messageId,
      origin: "synthetic",
      actualSubject,
      actualTarget,
      actualContext,
      host: method.host,
      methodRevision: method.revision,
      started: true,
      terminalState,
      exitCode,
      signal,
      timeout,
      wrapperExit,
      diagnostic,
      output,
      materialRef: matDigest,
    };
    const payloadDigest = sha256PrefixedBytes(encodeBuildFact(fact));
    const material = {
      schema: "lab.build.material/1",
      digest: matDigest,
      size: matBytes.byteLength,
      mediaType: "application/octet-stream",
      producer,
      sourceAttempt,
      complete: output === "present",
      redactions: [],
      derivedFrom: [],
      retention: "fixture",
      storageRef: "inline",
      base64: matBytes.toString("base64"),
    };
    const computedAfter =
      after !== undefined
        ? after
        : output === "present"
          ? [
              {
                path: req.context.output,
                kind: "regular",
                mode: "0755",
                size: matBytes.byteLength,
                digest: matDigest,
                fresh: true,
                format: "ELF64",
                arch: "amd64",
                goMetadata: "mock",
              },
            ]
          : output === "absent"
            ? []
            : null;
    const inspection = {
      schema: "lab.build.inspection/1",
      payloadDigest,
      before: [],
      after: computedAfter,
      complete: inspComplete,
      beforeCleanup,
      cause,
    };
    return {
      delivery: { fact, payloadDigest, material },
      inspection,
    };
  };

  return { rule, method, subject, requirement, stop, makeRequest, makeDelivery, policyDigest, lockDigest };
}

function makeBootstrapForSubject(localSubject, { scope = "local-build", product = localSubject.product.id } = {}) {
  const ctx = makeContext("app");
  const policyBundle = {
    schema: "policy-bundle/2",
    path: "example.invalid/policy/build",
    revision: "1.0.0",
    obligations: [
      {
        id: "o-app",
        target: "app",
        method: "G-BUILD",
        methodRevision: "lab/1",
        rule: "build.success",
        ruleRevision: "0.1.0-draft",
        platform: ctx.platform,
        cgo: ctx.cgo,
        tags: ctx.tags,
        flags: ctx.flags,
        toolchain: ctx.toolchain,
        moduleDigest: ctx.moduleDigest,
        network: ctx.network,
        cache: ctx.cache,
        boundary: ctx.boundary,
        path: ctx.path,
        output: ctx.output,
        requires: ctx.requires,
        limitSeconds: ctx.limitSeconds,
        providerBinding: "synth.local/go",
      },
    ],
  };

  const artifactBytes = new TextEncoder().encode("synth-artifact");
  const artifactDigest = sha256Digest(artifactBytes);
  const manifest = {
    schema: "manifest/1",
    path: "example.invalid/ext/build",
    revision: "1.0.0",
    authority: "owner-build",
    variants: [{ platform: "darwin-amd64", digest: artifactDigest }],
    capabilities: [
      {
        id: "cap-build",
        point: "verification",
        contract: "1.0.0",
        method: "build-check",
        methodRevision: "1.0.0",
      },
    ],
    dependencies: [],
    requested: ["readSnapshot"],
  };
  const manifestBytes = enc(manifest);
  const manifestDigest = sha256Digest(manifestBytes);
  const desired = {
    schema: "desired/1",
    scope,
    platform: "darwin-amd64",
    roots: [{ path: manifest.path, revision: manifest.revision, capability: manifest.capabilities[0] }],
  };
  const resPolicy = {
    schema: "policy/1",
    owners: [{ path: manifest.path, authority: "owner-build" }],
    sources: ["local:factory"],
    maxNodes: 8,
  };
  const catalog = {
    schema: "catalog/1",
    entries: [{ path: manifest.path, revision: manifest.revision, locator: "local:factory", manifestDigest }],
  };
  const blobs = new Map([
    [manifestDigest, manifestBytes],
    [artifactDigest, artifactBytes],
  ]);
  const resolved = resolveLocalLock({
    desiredBytes: enc(desired),
    policyBytes: enc(resPolicy),
    catalogBytes: enc(catalog),
    blobs,
  });
  assert.equal(resolved.ok, true);

  const marker = {
    schema: "marker/1",
    type: "example.invalid/marker/go",
    revision: "1.0.0",
    filename: "go.mod",
    label: "go-module",
    operator: "regular-file-name",
  };
  const policyDigest = canonicalDigest(policyBundle);
  const pack = {
    schema: "factory-pack/1",
    path: "example.invalid/packs/build",
    revision: "1.0.0",
    desired: resolved.desiredDigest,
    lock: resolved.lockDigest,
    markers: [{ type: marker.type, revision: marker.revision, digest: canonicalDigest(marker) }],
    policy: policyDigest,
  };
  const packDigest = canonicalDigest(pack);
  const adoption = {
    schema: "adoption/1",
    id: "adopt-1",
    issuer: "req-owner-1",
    policy: policyDigest,
    pack: packDigest,
    scope,
    state: "adopted",
  };
  const adoptionDigest = canonicalDigest(adoption);
  const activation = {
    schema: "activation/1",
    id: "act-1",
    adoption: adoptionDigest,
    product,
    scope,
    state: "active",
  };
  const bootstrap = {
    schema: "bootstrap/1",
    factory: "synth-factory",
    pack: packDigest,
    adoption: adoptionDigest,
    scope,
    mode: "locked",
    acquisition: "offline",
    execution: "core-only",
    language: "uk",
    allowLocal: ["language"],
  };
  const trust = {
    trustedBootstrapDigest: canonicalDigest(bootstrap),
    authorizedAdopters: ["req-owner-1"],
    expectedProduct: product,
    expectedScope: scope,
    expectedActivationId: activation.id,
  };

  const boot = verifyAndPrepareBootstrap({
    trust,
    bootstrapBytes: enc(bootstrap),
    packBytes: enc(pack),
    policyBundleBytes: enc(policyBundle),
    markersBytes: enc([marker]),
    adoptionBytes: enc(adoption),
    activationBytes: enc(activation),
    desiredBytes: enc(desired),
    resolutionPolicyBytes: enc(resPolicy),
    catalogBytes: enc(catalog),
    blobs,
    contextDigest: localSubject.manifestDigest,
  });
  assert.equal(boot.ok, true);
  return boot;
}

test("source hygiene: src/build-success has no scenario IDs, oracle, or expected references", () => {
  const srcDir = path.resolve("src/build-success");
  const files = fs.readdirSync(srcDir).filter((f) => f.endsWith(".ts"));
  assert.ok(files.length >= 6);
  const forbidden = /\b(B0[1-9]|B1[0-2]|Q1[3-8]|oracle\.json)\b/;
  for (const file of files) {
    const text = fs.readFileSync(path.join(srcDir, file), "utf8");
    assert.equal(forbidden.test(text), false, `Forbidden reference found in ${file}`);
  }
});

test("strict decoding: rejects BOM, invalid UTF-8, duplicate keys, unknown version, metric fields, budget overflow, and outcome hint", () => {
  const h = makePlanAndHelpers();
  const req = h.makeRequest("app");
  const { delivery } = h.makeDelivery(req);
  const rawDel = JSON.stringify(delivery);

  // BOM
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...utf8Encode(rawDel)]);
  assert.throws(() => decodeBuildDeliveryBytes(bom), (e) => e instanceof BuildContractError && e.code === "BOM_FORBIDDEN");

  // Invalid UTF-8
  assert.throws(() => decodeBuildDeliveryBytes(new Uint8Array([0xff, 0xfe])), (e) => e instanceof BuildContractError && e.code === "INVALID_UTF8");

  // Duplicate key
  assert.throws(() => decodeBuildDeliveryBytes(utf8Encode('{"a":1,"a":2}')), (e) => e instanceof BuildContractError && e.code === "DUPLICATE_KEY");

  // Budget exceeded
  assert.throws(() => decodeBuildDeliveryBytes(utf8Encode(rawDel), { maxBytes: 10 }), (e) => e instanceof BuildContractError && e.code === "SIZE_LIMIT");
  assert.throws(() => decodeBuildDeliveryBytes(utf8Encode('{"a":{"b":{"c":{}}}}'), { maxDepth: 2 }), (e) => e instanceof BuildContractError && e.code === "DEPTH_LIMIT");

  // Unknown schema version
  const badSchema = JSON.stringify({ ...delivery, fact: { ...delivery.fact, schema: "lab.build.fact/99" } });
  assert.throws(() => decodeBuildDeliveryBytes(utf8Encode(badSchema)), (e) => e instanceof BuildContractError && e.code === "SCHEMA_VERSION");

  // Forbidden metric fields
  for (const metric of ["rps", "limitMs", "p95"]) {
    const bad = JSON.stringify({ ...delivery, fact: { ...delivery.fact, [metric]: "1" } });
    assert.throws(() => decodeBuildDeliveryBytes(utf8Encode(bad)), (e) => e instanceof BuildContractError && e.code === "FORBIDDEN_METRIC_FIELD");
  }

  // Provider outcome hint rejected
  const hint = JSON.stringify({ ...delivery, fact: { ...delivery.fact, outcome: "Pass" } });
  assert.throws(() => decodeBuildDeliveryBytes(utf8Encode(hint)), (e) => e instanceof BuildContractError && e.code === "UNKNOWN_FIELD");

  // Not Evaluated report must not have outcome
  const badReport = JSON.stringify({
    schema: "lab.build.report/1",
    applicability: "Applicable",
    activation: "Active",
    resolution: "Resolved",
    expected: ["app"],
    observed: [],
    missing: ["app"],
    unexpected: [],
    duplicates: [],
    conflicts: [],
    useRefs: [],
    productCompleteness: "undetermined",
    reconciliation: "tool-unavailable",
    evaluationState: "Not Evaluated",
    outcome: "Fail",
  });
  assert.throws(() => decodeBuildReportBytes(utf8Encode(badReport)), (e) => e instanceof BuildContractError && e.code === "OUTCOME_RULE");
});

test("evaluation matrix: Pass, Fail, Inconclusive, Not Evaluated with distinct axes", () => {
  // Pass
  {
    const h = makePlanAndHelpers();
    const req = h.makeRequest("app");
    const d = h.makeDelivery(req);
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [req] },
      deliveries: [d.delivery],
      review: { inspections: [d.inspection] },
    });
    assert.equal(out.report.evaluationState, "Completed");
    assert.equal(out.report.outcome, "Pass");
    assert.equal(out.report.reconciliation, "matched");
    assert.equal(out.report.productCompleteness, "undetermined");
  }

  // Fail on first target while second target is missing
  {
    const h = makePlanAndHelpers({ targets: ["app", "worker"] });
    const r1 = h.makeRequest("app", 1, "req-1");
    const r2 = h.makeRequest("app", 2, "req-2");
    const d1 = h.makeDelivery(r1, { exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "main.go:2:23 syntax", cause: "source", inspComplete: false, beforeCleanup: false });
    const d2 = h.makeDelivery(r2, { exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "main.go:2:23 syntax", cause: "source", inspComplete: false, beforeCleanup: false });
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r1, r2] },
      deliveries: [d1.delivery, d2.delivery],
      review: { inspections: [d1.inspection, d2.inspection] },
    });
    assert.equal(out.report.outcome, "Fail");
    assert.deepEqual(out.report.observed, ["app"]);
    assert.deepEqual(out.report.missing, ["worker"]);
  }

  // Fail on confirmed absent output after complete inspection before cleanup
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const d = h.makeDelivery(r, { output: "absent", cause: "required-output-missing", inspComplete: true, beforeCleanup: true });
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [d.delivery],
      review: { inspections: [d.inspection] },
    });
    assert.equal(out.report.outcome, "Fail");
    assert.equal(out.uses[0].state, "usable");
    assert.equal(out.uses[0].reason, "required-output-missing");
  }

  // Inconclusive on lost output (NOT treated as proven absence!)
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const d = h.makeDelivery(r, { output: "lost", inspComplete: false, beforeCleanup: false });
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [d.delivery],
      review: { inspections: [d.inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
    assert.equal(out.uses[0].state, "insufficient");
    assert.equal(out.uses[0].reason, "lost");
  }

  // Inconclusive on foreign subject revision (rejected use)
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const d = h.makeDelivery(r, { actualSubject: `sha256:${"f".repeat(64)}` });
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [d.delivery],
      review: { inspections: [d.inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
    assert.deepEqual(out.report.observed, []);
    assert.deepEqual(out.report.missing, ["app"]);
    assert.equal(out.uses[0].state, "rejected");
    assert.equal(out.uses[0].bindingChecks.subject, false);
  }

  // Not Evaluated variants preserve axes and omit outcome
  const notEvalCases = [
    { applicability: "Applicable", activation: "Active", resolution: "Resolved", stop: "tool-unavailable", targets: ["app"] },
    { applicability: "Not Applicable", activation: "Active", resolution: "Resolved", stop: "no-obligation", targets: [] },
    { applicability: "Unknown", activation: "Active", resolution: "Resolved", stop: "unknown-target", targets: null },
    { applicability: "Applicable", activation: "Active", resolution: "Unresolved", stop: "inventory-unbound", targets: null },
    { applicability: "Applicable", activation: "Inactive", resolution: "Resolved", stop: "inactive", targets: ["app"] },
    { applicability: "Applicable", activation: "Active", resolution: "Resolved", stop: "authorization-denied", targets: ["app"] },
  ];
  for (const c of notEvalCases) {
    const h = makePlanAndHelpers(c);
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: c.stop, requests: [] },
      deliveries: [],
      review: { inspections: [] },
    });
    assert.equal(out.report.evaluationState, "Not Evaluated");
    assert.equal("outcome" in out.report, false);
    assert.equal(out.report.applicability, c.applicability);
    assert.equal(out.report.activation, c.activation);
    assert.equal(out.report.resolution, c.resolution);
    const encoded = new TextDecoder().decode(encodeBuildReport(out.report));
    assert.equal(encoded.includes('"outcome"'), false);
  }
});

test("out-of-matrix: two targets with independent attempt numbering, permuted arrays, A/B/B and B/A/A conflicts", () => {
  const h = makePlanAndHelpers({ targets: ["cli", "daemon"] });
  // Both targets have attempt: 1 (independent numbering per target)
  const rCli = h.makeRequest("cli", 1, "req-cli-alpha");
  const rDaemon = h.makeRequest("daemon", 1, "req-daemon-beta");
  const dCli = h.makeDelivery(rCli, { messageId: "m-cli", materialText: "cli-bin" });
  const dDaemon = h.makeDelivery(rDaemon, { messageId: "m-daemon", materialText: "daemon-bin" });

  // Permute requests and inspections relative to deliveries
  const outPermuted = evaluateBuildSuccess({
    plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [rDaemon, rCli] },
    deliveries: [dCli.delivery, dDaemon.delivery],
    review: { inspections: [dDaemon.inspection, dCli.inspection] },
  });
  assert.equal(outPermuted.report.outcome, "Pass");
  assert.deepEqual(outPermuted.report.observed, ["cli", "daemon"]);
  assert.deepEqual(outPermuted.report.missing, []);

  // Conflict sequences A/B/B and B/A/A preserve both variants and record duplicate
  const ch = makePlanAndHelpers();
  const cr = ch.makeRequest("app", 1, "req-c");
  const a = ch.makeDelivery(cr, { messageId: "msg-dup", materialText: "ok-bin" });
  const b = ch.makeDelivery(cr, { messageId: "msg-dup", exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "dep err", inspComplete: false, beforeCleanup: false });

  for (const seq of [
    [a, b, b],
    [b, a, a],
  ]) {
    const out = evaluateBuildSuccess({
      plan: { rule: ch.rule, method: ch.method, requirement: ch.requirement, subject: ch.subject, stop: null, requests: [cr] },
      deliveries: seq.map((x) => x.delivery),
      review: { inspections: [b.inspection, a.inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
    assert.equal(out.report.reconciliation, "conflict");
    assert.deepEqual(out.conflicts, ["msg-dup"]);
    assert.deepEqual(out.duplicates, ["msg-dup"]);
    assert.equal(out.uniquePayloadDigests.length, 2);
    assert.equal(out.uses.length, 2);
    assert.ok(out.uses.every((u) => u.state === "conflict"));
  }
});

test("subject adapter: unborn HEAD refuses v1 fabrication; v2 preserves unborn and Unicode paths across sha1 and sha256", () => {
  const unbornDir = makeTempGitRepo("sha256", { commit: false, unicodeFile: true });
  const sha1Dir = makeTempGitRepo("sha1", { commit: true, unicodeFile: true });
  try {
    const capUnborn = captureLocalSubject({ startDir: unbornDir, productId: "example.invalid/unborn" });
    assert.equal(capUnborn.ok, true);
    assert.equal(capUnborn.subject.headState, "unborn");
    const v1Refused = projectToBuildSubjectV1(capUnborn.subject);
    assert.equal(v1Refused.ok, false);
    assert.equal(v1Refused.reason, "unborn_head_not_representable");

    const v2Unborn = toBuildSubjectV2(capUnborn.subject);
    const decoded = decodeBuildSubjectV2Bytes(encodeBuildSubjectV2(v2Unborn));
    assert.equal(decoded.value.headState, "unborn");
    assert.equal(decoded.value.headOid, null);
    assert.ok(decoded.value.entries.some((e) => e.path === "нотатки збірки.txt"));

    const capSha1 = captureLocalSubject({ startDir: sha1Dir, productId: "example.invalid/sha1" });
    assert.equal(capSha1.ok, true);
    assert.equal(capSha1.subject.objectFormat, "sha1");
    const v1Ok = projectToBuildSubjectV1(capSha1.subject);
    assert.equal(v1Ok.ok, true);
    assert.equal(v1Ok.subject.objectFormat, "sha1");
    assert.equal(v1Ok.subject.fullOid.length, 40);
  } finally {
    fs.rmSync(unbornDir, { recursive: true, force: true });
    fs.rmSync(sha1Dir, { recursive: true, force: true });
  }
});

test("binding mutations with recomputed payloadDigest are rejected", () => {
  const h = makePlanAndHelpers();
  const r = h.makeRequest("app");
  const base = h.makeDelivery(r);
  const plan = { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] };

  const mutateFact = (patch) => {
    const fact = { ...base.delivery.fact, ...patch };
    const payloadDigest = sha256PrefixedBytes(encodeBuildFact(fact));
    const insp = { ...base.inspection, payloadDigest };
    return { delivery: { ...base.delivery, fact, payloadDigest }, inspection: insp };
  };

  const cases = [
    mutateFact({ actualTarget: "other" }),
    mutateFact({ methodRevision: "lab/99" }),
    mutateFact({ actualContext: makeContext("app", { limitSeconds: 999 }) }),
    mutateFact({ binding: { ...r.binding, lockDigest: `sha256:${"9".repeat(64)}` } }),
    mutateFact({ binding: { ...r.binding, providerBinding: "rogue/provider" } }),
    mutateFact({ binding: { ...r.binding, attempt: 9 } }),
    mutateFact({ binding: { ...r.binding, contextDigest: `sha256:${"8".repeat(64)}` } }),
  ];

  for (const mutated of cases) {
    assert.throws(
      () => evaluateBuildSuccess({ plan, deliveries: [mutated.delivery], review: { inspections: [mutated.inspection] } }),
      (e) => e instanceof BuildContractError && e.code === "BINDING_MISMATCH",
    );
  }

  // Tampered material bytes with matching size
  const badMat = {
    ...base.delivery,
    material: { ...base.delivery.material, base64: Buffer.from("Xock executable", "utf8").toString("base64") },
  };
  assert.throws(
    () => evaluateBuildSuccess({ plan, deliveries: [badMat], review: { inspections: [base.inspection] } }),
    (e) => e instanceof BuildContractError && e.code === "MATERIAL_DIGEST",
  );
});

test("E2E integration: bootstrap(policy-bundle/2) -> LocalSubject -> evaluate -> B-EXT-01 store, preserving latest on failure", () => {
  const repoDir = makeTempGitRepo("sha256", { commit: true, unicodeFile: true });
  try {
    const cap = captureLocalSubject({ startDir: repoDir, productId: "synth-product" });
    assert.equal(cap.ok, true);
    const v1Proj = projectToBuildSubjectV1(cap.subject);
    assert.equal(v1Proj.ok, true);

    const boot = makeBootstrapForSubject(cap.subject);
    const h = makePlanAndHelpers({
      subject: v1Proj.subject,
      policyDigest: boot.policyBundleDigest,
      lockDigest: boot.lockDigest,
      run: "b042-run-1",
    });
    const req = h.makeRequest("app");
    const d = h.makeDelivery(req);
    const plan = { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [req] };

    // First valid publish
    const pub1 = evaluateAndPublishBuildSuccess({
      worktreeRoot: repoDir,
      capturedGitRoot: cap.gitRoot,
      runId: "b042-run-1",
      bootstrap: boot,
      localSubject: cap.subject,
      plan,
      deliveries: [d.delivery],
      review: { inspections: [d.inspection] },
      expectedAuthorizationRef: "synth-allow",
      expectedPointVersion: "p1",
    });
    assert.equal(pub1.ok, true);
    assert.equal(pub1.historicalOnly, true);
    assert.equal(pub1.evaluation.report.outcome, "Pass");
    assert.equal(pub1.evaluation.report.productCompleteness, "undetermined");

    const latest1 = readAndVerifyLatestRun(repoDir);
    assert.equal(latest1.ok, true);
    assert.equal(latest1.pointer.runId, "b042-run-1");

    const planRef = JSON.parse(fs.readFileSync(path.join(pub1.published.runDir, "build-plan-ref.json"), "utf8"));
    assert.equal(planRef.lockDigest, boot.lockDigest);
    assert.equal(planRef.policyDigest, boot.policyBundleDigest);
    assert.equal(planRef.historicalOnly, true);

    // Failed evaluation before publish MUST preserve previous latest
    const h2 = makePlanAndHelpers({
      subject: v1Proj.subject,
      policyDigest: boot.policyBundleDigest,
      lockDigest: boot.lockDigest,
      run: "b042-run-2",
    });
    const req2 = h2.makeRequest("app");
    const d2 = h2.makeDelivery(req2);
    const plan2 = { rule: h2.rule, method: h2.method, requirement: h2.requirement, subject: h2.subject, stop: null, requests: [req2] };
    const badRes = evaluateAndPublishBuildSuccess({
      worktreeRoot: repoDir,
      capturedGitRoot: cap.gitRoot,
      runId: "b042-run-2",
      bootstrap: boot,
      localSubject: cap.subject,
      plan: plan2,
      deliveries: [{ ...d2.delivery, payloadDigest: `sha256:${"0".repeat(64)}` }],
      review: { inspections: [d2.inspection] },
      expectedAuthorizationRef: "synth-allow",
      expectedPointVersion: "p1",
    });
    assert.equal(badRes.ok, false);
    assert.equal(badRes.reason, "PAYLOAD_DIGEST");

    const latestAfter = readLatestPointer(repoDir);
    assert.equal(latestAfter.ok, true);
    assert.equal(latestAfter.pointer.runId, "b042-run-1");
  } finally {
    fs.rmSync(repoDir, { recursive: true, force: true });
  }
});

test("B-EXT-04.3 regressions: strict Pass/Fail preconditions, policy/worktree binding, macOS alias, and raw vs structural identity", () => {
  // 1. Strict Pass preconditions: each gap yields Inconclusive (never false Pass)
  const passMutations = [
    ["after=null", (d, i) => { i.after = null; }],
    ["fresh=false", (d, i) => { i.after[0].fresh = false; }],
    ["material.complete=false", (d) => { d.material.complete = false; }],
    ["arch mismatch", (d, i) => { i.after[0].arch = "arm64"; }],
    ["non-executable mode", (d, i) => { i.after[0].mode = "0644"; }],
    ["non-regular kind", (d, i) => { i.after[0].kind = "symlink"; }],
    ["started=false", (d, i) => {
      d.fact.started = false;
      d.payloadDigest = sha256PrefixedBytes(encodeBuildFact(d.fact));
      i.payloadDigest = d.payloadDigest;
    }],
    ["host mismatch", (d, i) => {
      d.fact.host = "linux/arm64";
      d.payloadDigest = sha256PrefixedBytes(encodeBuildFact(d.fact));
      i.payloadDigest = d.payloadDigest;
    }],
  ];
  for (const [label, mutate] of passMutations) {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const { delivery, inspection } = h.makeDelivery(r);
    mutate(delivery, inspection);
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [delivery],
      review: { inspections: [inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive", `${label} must be Inconclusive`);
  }

  // 2. Strict Fail preconditions: unproven absence, infrastructure cause, single attempt, partial subject
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const { delivery, inspection } = h.makeDelivery(r, {
      output: "absent",
      cause: "required-output-missing",
      inspComplete: true,
      beforeCleanup: true,
    });
    inspection.after = null;
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [delivery],
      review: { inspections: [inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
  }
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const { delivery, inspection } = h.makeDelivery(r, {
      exitCode: 1,
      wrapperExit: 1,
      output: "not-inspected",
      diagnostic: "network hiccup",
      cause: "infrastructure",
      inspComplete: false,
      beforeCleanup: false,
    });
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [delivery],
      review: { inspections: [inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
  }
  {
    // Single attempt + duplicate delivery replay does NOT satisfy required-path-no-generator reproduction
    const h = makePlanAndHelpers();
    const r1 = h.makeRequest("app", 1, "req-1");
    const d1 = h.makeDelivery(r1, {
      exitCode: 1,
      wrapperExit: 1,
      output: "not-inspected",
      diagnostic: "cmd/app missing",
      cause: "required-path-no-generator",
      inspComplete: false,
      beforeCleanup: false,
    });
    const outSingle = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r1] },
      deliveries: [d1.delivery, d1.delivery],
      review: { inspections: [d1.inspection, d1.inspection] },
    });
    assert.equal(outSingle.report.outcome, "Inconclusive");

    // Two distinct attempts on full subject DO satisfy reproduction -> Fail
    const r2 = h.makeRequest("app", 2, "req-2");
    const d2 = h.makeDelivery(r2, {
      exitCode: 1,
      wrapperExit: 1,
      output: "not-inspected",
      diagnostic: "cmd/app missing",
      cause: "required-path-no-generator",
      inspComplete: false,
      beforeCleanup: false,
    });
    const outTwo = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r1, r2] },
      deliveries: [d1.delivery, d2.delivery],
      review: { inspections: [d1.inspection, d2.inspection] },
    });
    assert.equal(outTwo.report.outcome, "Fail");

    // Partial subject (non-empty omissions) with 2 attempts -> Inconclusive
    const hPartial = makePlanAndHelpers({ subject: makeSubjectV1({ omissions: ["unreadable:cmd/app"] }) });
    const pr1 = hPartial.makeRequest("app", 1, "req-1");
    const pr2 = hPartial.makeRequest("app", 2, "req-2");
    const pd1 = hPartial.makeDelivery(pr1, { exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "cmd/app missing", cause: "required-path-no-generator", inspComplete: false, beforeCleanup: false });
    const pd2 = hPartial.makeDelivery(pr2, { exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "cmd/app missing", cause: "required-path-no-generator", inspComplete: false, beforeCleanup: false });
    const outPartial = evaluateBuildSuccess({
      plan: { rule: hPartial.rule, method: hPartial.method, requirement: hPartial.requirement, subject: hPartial.subject, stop: null, requests: [pr1, pr2] },
      deliveries: [pd1.delivery, pd2.delivery],
      review: { inspections: [pd1.inspection, pd2.inspection] },
    });
    assert.equal(outPartial.report.outcome, "Inconclusive");
  }

  // 3. Worktree binding, macOS symlink alias, foreign root, stale worktree, policy obligation mismatch, existing latest preserved
  const repo = makeTempGitRepo("sha256");
  const other = makeTempGitRepo("sha1");
  const aliasParent = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b043-alias-"));
  const aliasPath = path.join(aliasParent, "repo-link");
  fs.symlinkSync(repo, aliasPath);
  try {
    const capRepo = captureLocalSubject({ startDir: repo, productId: "synth-product" });
    const localSubject = capRepo.subject;
    const bootstrap = makeBootstrapForSubject(localSubject);
    const subject = projectToBuildSubjectV1(localSubject).subject;

    // Positive via macOS symlink alias
    const hOk = makePlanAndHelpers({
      subject,
      run: "run-alias-ok",
      policyDigest: bootstrap.policyBundleDigest,
      lockDigest: bootstrap.lockDigest,
    });
    const rOk = hOk.makeRequest("app", 1, "req-app");
    const dOk = hOk.makeDelivery(rOk);
    const okRes = evaluateAndPublishBuildSuccess({
      worktreeRoot: aliasPath,
      capturedGitRoot: capRepo.gitRoot,
      runId: "run-alias-ok",
      bootstrap,
      localSubject,
      plan: { subject, method: hOk.method, rule: hOk.rule, requirement: hOk.requirement, requests: [rOk], stop: null },
      deliveries: [dOk.delivery],
      review: { inspections: [dOk.inspection] },
      expectedAuthorizationRef: "synth-allow",
      expectedPointVersion: "p1",
    });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.evaluation.report.outcome, "Pass");

    // Reject missing required bindings while preserving previous latest
    for (const [label, omit] of [
      ["missing_captured_git_root", { capturedGitRoot: "" }],
      ["missing_expected_authorization_ref", { expectedAuthorizationRef: "" }],
      ["missing_expected_point_version", { expectedPointVersion: "" }],
    ]) {
      const miss = evaluateAndPublishBuildSuccess({
        worktreeRoot: repo,
        capturedGitRoot: capRepo.gitRoot,
        runId: "run-alias-ok",
        bootstrap,
        localSubject,
        plan: { subject, method: hOk.method, rule: hOk.rule, requirement: hOk.requirement, requests: [rOk], stop: null },
        deliveries: [dOk.delivery],
        review: { inspections: [dOk.inspection] },
        expectedAuthorizationRef: "synth-allow",
        expectedPointVersion: "p1",
        ...omit,
      });
      assert.equal(miss.ok, false, label);
      assert.equal(miss.reason, label);
      assert.equal(readLatestPointer(repo).pointer.runId, "run-alias-ok");
    }

    // Reject identical clone in a different directory
    const cloneDir = fs.mkdtempSync(path.join(os.tmpdir(), "sqf-b044-clone-"));
    try {
      fs.cpSync(repo, cloneDir, { recursive: true, force: true });
      const cloneRes = evaluateAndPublishBuildSuccess({
        worktreeRoot: cloneDir,
        capturedGitRoot: capRepo.gitRoot,
        runId: "run-alias-ok",
        bootstrap,
        localSubject,
        plan: { subject, method: hOk.method, rule: hOk.rule, requirement: hOk.requirement, requests: [rOk], stop: null },
        deliveries: [dOk.delivery],
        review: { inspections: [dOk.inspection] },
        expectedAuthorizationRef: "synth-allow",
        expectedPointVersion: "p1",
      });
      assert.equal(cloneRes.ok, false);
      assert.equal(cloneRes.reason, "worktree_root_mismatch");
    } finally {
      fs.rmSync(cloneDir, { recursive: true, force: true });
    }

    // Reject authorizationRef mismatch while preserving previous latest
    const badAuth = evaluateAndPublishBuildSuccess({
      worktreeRoot: repo,
      capturedGitRoot: capRepo.gitRoot,
      runId: "run-alias-ok",
      bootstrap,
      localSubject,
      plan: { subject, method: hOk.method, rule: hOk.rule, requirement: hOk.requirement, requests: [rOk], stop: null },
      deliveries: [dOk.delivery],
      review: { inspections: [dOk.inspection] },
      expectedAuthorizationRef: "different-auth",
      expectedPointVersion: "p1",
    });
    assert.equal(badAuth.ok, false);
    assert.equal(badAuth.reason, "authorization_ref_mismatch");
    assert.equal(readLatestPointer(repo).pointer.runId, "run-alias-ok");

    // Reject foreign root (no latest created in other repo!)
    const foreignRoot = evaluateAndPublishBuildSuccess({
      worktreeRoot: other,
      capturedGitRoot: capRepo.gitRoot,
      runId: "run-alias-ok",
      bootstrap,
      localSubject,
      plan: { subject, method: hOk.method, rule: hOk.rule, requirement: hOk.requirement, requests: [rOk], stop: null },
      deliveries: [dOk.delivery],
      review: { inspections: [dOk.inspection] },
      expectedAuthorizationRef: "synth-allow",
      expectedPointVersion: "p1",
    });
    assert.equal(foreignRoot.ok, false);
    assert.equal(readLatestPointer(other).ok, false);

    // Reject foreign provider, obligation, flags, runId, fullOid, unstable projection
    const badCases = [
      () => {
        const h = makePlanAndHelpers({ subject, run: "run-x", policyDigest: bootstrap.policyBundleDigest, lockDigest: bootstrap.lockDigest, providerBinding: "other/go" });
        const r = h.makeRequest("app", 1, "req-app");
        const d = h.makeDelivery(r);
        return evaluateAndPublishBuildSuccess({ worktreeRoot: repo, capturedGitRoot: capRepo.gitRoot, expectedAuthorizationRef: "synth-allow", expectedPointVersion: "p1", runId: "run-x", bootstrap, localSubject, plan: { subject, method: h.method, rule: h.rule, requirement: h.requirement, requests: [r], stop: null }, deliveries: [d.delivery], review: { inspections: [d.inspection] } });
      },
      () => {
        const h = makePlanAndHelpers({ subject, run: "run-x", policyDigest: bootstrap.policyBundleDigest, lockDigest: bootstrap.lockDigest });
        const r = h.makeRequest("app", 1, "req-app", { flags: ["-v"] });
        const d = h.makeDelivery(r);
        return evaluateAndPublishBuildSuccess({ worktreeRoot: repo, capturedGitRoot: capRepo.gitRoot, expectedAuthorizationRef: "synth-allow", expectedPointVersion: "p1", runId: "run-x", bootstrap, localSubject, plan: { subject, method: h.method, rule: h.rule, requirement: h.requirement, requests: [r], stop: null }, deliveries: [d.delivery], review: { inspections: [d.inspection] } });
      },
      () => {
        const h = makePlanAndHelpers({ subject, run: "run-x", policyDigest: bootstrap.policyBundleDigest, lockDigest: bootstrap.lockDigest });
        const r = h.makeRequest("app", 1, "req-app");
        r.binding.obligationId = "o-other";
        const d = h.makeDelivery(r);
        return evaluateAndPublishBuildSuccess({ worktreeRoot: repo, capturedGitRoot: capRepo.gitRoot, expectedAuthorizationRef: "synth-allow", expectedPointVersion: "p1", runId: "run-x", bootstrap, localSubject, plan: { subject, method: h.method, rule: h.rule, requirement: h.requirement, requests: [r], stop: null }, deliveries: [d.delivery], review: { inspections: [d.inspection] } });
      },
      () => {
        const h = makePlanAndHelpers({ subject, run: "run-mismatch", policyDigest: bootstrap.policyBundleDigest, lockDigest: bootstrap.lockDigest });
        const r = h.makeRequest("app", 1, "req-app");
        const d = h.makeDelivery(r);
        return evaluateAndPublishBuildSuccess({ worktreeRoot: repo, capturedGitRoot: capRepo.gitRoot, expectedAuthorizationRef: "synth-allow", expectedPointVersion: "p1", runId: "run-x", bootstrap, localSubject, plan: { subject, method: h.method, rule: h.rule, requirement: h.requirement, requests: [r], stop: null }, deliveries: [d.delivery], review: { inspections: [d.inspection] } });
      },
      () => {
        const badSubj = { ...subject, fullOid: "b".repeat(64) };
        const h = makePlanAndHelpers({ subject: badSubj, run: "run-x", policyDigest: bootstrap.policyBundleDigest, lockDigest: bootstrap.lockDigest });
        const r = h.makeRequest("app", 1, "req-app");
        const d = h.makeDelivery(r);
        return evaluateAndPublishBuildSuccess({ worktreeRoot: repo, capturedGitRoot: capRepo.gitRoot, expectedAuthorizationRef: "synth-allow", expectedPointVersion: "p1", runId: "run-x", bootstrap, localSubject, plan: { subject: badSubj, method: h.method, rule: h.rule, requirement: h.requirement, requests: [r], stop: null }, deliveries: [d.delivery], review: { inspections: [d.inspection] } });
      },
      () => {
        const unstableSubj = { ...subject, stable: false };
        const h = makePlanAndHelpers({ subject: unstableSubj, run: "run-x", policyDigest: bootstrap.policyBundleDigest, lockDigest: bootstrap.lockDigest });
        const r = h.makeRequest("app", 1, "req-app");
        const d = h.makeDelivery(r);
        return evaluateAndPublishBuildSuccess({ worktreeRoot: repo, capturedGitRoot: capRepo.gitRoot, expectedAuthorizationRef: "synth-allow", expectedPointVersion: "p1", runId: "run-x", bootstrap, localSubject, plan: { subject: unstableSubj, method: h.method, rule: h.rule, requirement: h.requirement, requests: [r], stop: null }, deliveries: [d.delivery], review: { inspections: [d.inspection] } });
      },
    ];
    for (const runBad of badCases) {
      const res = runBad();
      assert.equal(res.ok, false);
      assert.equal(readLatestPointer(repo).pointer.runId, "run-alias-ok");
    }

    // Mutate go.mod after capture -> stale worktree rejected, previous latest preserved
    fs.appendFileSync(path.join(repo, "go.mod"), "// drifted\n");
    const staleRes = evaluateAndPublishBuildSuccess({
      worktreeRoot: repo,
      capturedGitRoot: capRepo.gitRoot,
      expectedAuthorizationRef: "synth-allow",
      expectedPointVersion: "p1",
      runId: "run-stale",
      bootstrap,
      localSubject,
      plan: { subject, method: hOk.method, rule: hOk.rule, requirement: hOk.requirement, requests: [rOk], stop: null },
      deliveries: [dOk.delivery],
      review: { inspections: [dOk.inspection] },
    });
    assert.equal(staleRes.ok, false);
    assert.equal(staleRes.reason, "stale_worktree_subject");
    assert.equal(readLatestPointer(repo).pointer.runId, "run-alias-ok");
  } finally {
    fs.rmSync(aliasParent, { recursive: true, force: true });
    fs.rmSync(repo, { recursive: true, force: true });
    fs.rmSync(other, { recursive: true, force: true });
  }

  // 4. Byte vs structural identity boundary (same fields, different key order/whitespace)
  const rawA = utf8Encode('{"a":1,"b":"x"}');
  const rawB = utf8Encode('{ "b": "x", "a": 1 }');
  const cmp = compareByteAndStructuralDigest(rawA, rawB);
  assert.equal(cmp.sameRawBytes, false);
  assert.equal(cmp.sameStructure, true);

  // 5. B-EXT-04.4 evaluation regressions: PE on Linux, same attempt Q17, unstarted B02
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const { delivery, inspection } = h.makeDelivery(r);
    inspection.after[0].format = "PE32+";
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [delivery],
      review: { inspections: [inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
    assert.equal(out.uses[0].reason, "format-mismatch");
  }
  {
    const h = makePlanAndHelpers();
    const r1 = h.makeRequest("app", 1, "req-1");
    const r2 = h.makeRequest("app", 1, "req-2");
    const d1 = h.makeDelivery(r1, { messageId: "msg-1", exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "cmd/app missing", cause: "required-path-no-generator", inspComplete: false, beforeCleanup: false });
    const d2 = h.makeDelivery(r2, { messageId: "msg-2", exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "cmd/app missing", cause: "required-path-no-generator", inspComplete: false, beforeCleanup: false });
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r1, r2] },
      deliveries: [d1.delivery, d2.delivery],
      review: { inspections: [d1.inspection, d2.inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
    assert.equal(out.uses[0].reason, "unreproduced-missing-path");
  }
  {
    const h = makePlanAndHelpers();
    const r = h.makeRequest("app");
    const d = h.makeDelivery(r, { exitCode: 1, wrapperExit: 1, output: "not-inspected", diagnostic: "main.go:2:23 syntax", cause: "source", inspComplete: false, beforeCleanup: false });
    d.delivery.fact.started = false;
    d.delivery.payloadDigest = sha256PrefixedBytes(encodeBuildFact(d.delivery.fact));
    d.inspection.payloadDigest = d.delivery.payloadDigest;
    const out = evaluateBuildSuccess({
      plan: { rule: h.rule, method: h.method, requirement: h.requirement, subject: h.subject, stop: null, requests: [r] },
      deliveries: [d.delivery],
      review: { inspections: [d.inspection] },
    });
    assert.equal(out.report.outcome, "Inconclusive");
    assert.equal(out.uses[0].reason, "not-started");
  }
});
