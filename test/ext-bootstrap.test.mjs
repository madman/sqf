import test from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  canonicalDigest,
  canonicalJsonBytes,
  resolveLocalLock,
  sha256Digest,
  verifyAndPrepareBootstrap,
} from "../dist/ext/index.js";

function enc(value) {
  return new TextEncoder().encode(JSON.stringify(value, null, 2));
}

function makeFactory({
  prefix = "acme.lab",
  authority = "acme-auth",
  scope = "staging",
  adopter = "req-owner",
  products = ["svc-one", "svc-two"],
  allowLocal = ["language"],
  language = "uk",
} = {}) {
  const blobs = new Map();
  const entries = [];
  const cap = { id: "check", point: "verification", contract: "1.0.0", method: "perf", methodRevision: "1.0.0" };
  const art = new TextEncoder().encode("inert-acme-artifact\n");
  const ad = sha256Digest(art);
  blobs.set(ad, art);
  const man = enc({
    schema: "manifest/1",
    path: `${prefix}/verifier`,
    revision: "1.0.0",
    authority,
    variants: [{ platform: "linux", digest: ad }],
    capabilities: [cap],
    dependencies: [],
    requested: [],
  });
  const md = sha256Digest(man);
  blobs.set(md, man);
  entries.push({ path: `${prefix}/verifier`, revision: "1.0.0", locator: "local:primary", manifestDigest: md });

  const desired = {
    schema: "desired/1",
    scope,
    platform: "linux",
    roots: [{ path: `${prefix}/verifier`, revision: "1.0.0", capability: cap }],
  };
  const resolutionPolicy = {
    schema: "policy/1",
    owners: [{ path: `${prefix}/verifier`, authority }],
    sources: ["local:primary"],
    maxNodes: 8,
  };
  const catalog = { schema: "catalog/1", entries };

  const desiredBytes = enc(desired);
  const resolutionPolicyBytes = enc(resolutionPolicy);
  const catalogBytes = enc(catalog);

  const lockRes = resolveLocalLock({
    desiredBytes,
    policyBytes: resolutionPolicyBytes,
    catalogBytes,
    blobs,
  });
  assert.equal(lockRes.ok, true);

  const markers = [
    { schema: "marker/1", type: `${prefix}/go-marker`, revision: "1.0.0", filename: "go.mod", label: "Go", operator: "regular-file-name" },
    { schema: "marker/1", type: `${prefix}/node-marker`, revision: "1.0.0", filename: "package.json", label: "Node", operator: "regular-file-name" },
  ];
  const policyBundle = {
    schema: "policy-bundle/1",
    path: `${prefix}/policy`,
    revision: "1.0.0",
    obligations: [
      { id: "ob-1", target: "api", rps: "50", limitMs: "250", method: "perf", methodRevision: "1.0.0", rule: "demo.p95", ruleRevision: "1" },
    ],
  };
  const pack = {
    schema: "factory-pack/1",
    path: `${prefix}/pack`,
    revision: "1.0.0",
    desired: lockRes.desiredDigest,
    lock: lockRes.lockDigest,
    markers: markers.map((m) => ({ type: m.type, revision: m.revision, digest: canonicalDigest(m) })),
    policy: canonicalDigest(policyBundle),
  };
  const adoption = {
    schema: "adoption/1",
    id: "adopt-1",
    issuer: adopter,
    policy: canonicalDigest(policyBundle),
    pack: canonicalDigest(pack),
    scope,
    state: "adopted",
  };
  const bootstrap = {
    schema: "bootstrap/1",
    factory: "acme-factory",
    pack: canonicalDigest(pack),
    adoption: canonicalDigest(adoption),
    scope,
    mode: "locked",
    acquisition: "offline",
    execution: "core-only",
    language,
    allowLocal,
  };
  const activations = new Map();
  for (const prod of products) {
    activations.set(prod, {
      schema: "activation/1",
      id: `act-${prod}`,
      adoption: canonicalDigest(adoption),
      product: prod,
      scope,
      state: "active",
    });
  }

  return {
    scope,
    adopter,
    lockRes,
    bootstrap,
    trustedBootstrapDigest: canonicalDigest(bootstrap),
    pack,
    policyBundle,
    markers,
    adoption,
    activations,
    desiredBytes,
    resolutionPolicyBytes,
    catalogBytes,
    blobs,
    contextDigest: `sha256:${"1".repeat(64)}`,
  };
}

function callBootstrap(f, product, overrides = {}) {
  const act = f.activations.get(product);
  return verifyAndPrepareBootstrap({
    trust: {
      trustedBootstrapDigest: f.trustedBootstrapDigest,
      authorizedAdopters: [f.adopter],
      expectedProduct: product,
      expectedActivationId: act?.id ?? null,
      expectedScope: f.scope,
      ...overrides.trust,
    },
    bootstrapBytes: overrides.bootstrapBytes ?? enc(f.bootstrap),
    packBytes: overrides.packBytes ?? enc(f.pack),
    policyBundleBytes: overrides.policyBundleBytes ?? enc(f.policyBundle),
    markersBytes: overrides.markersBytes ?? enc(f.markers),
    adoptionBytes: overrides.adoptionBytes ?? enc(f.adoption),
    activationBytes: "activationBytes" in overrides ? overrides.activationBytes : (act ? enc(act) : null),
    desiredBytes: overrides.desiredBytes ?? f.desiredBytes,
    resolutionPolicyBytes: overrides.resolutionPolicyBytes ?? f.resolutionPolicyBytes,
    catalogBytes: overrides.catalogBytes ?? f.catalogBytes,
    blobs: overrides.blobs ?? f.blobs,
    contextDigest: f.contextDigest,
    ...(overrides.worktreeRoot !== undefined ? { worktreeRoot: overrides.worktreeRoot } : {}),
  });
}

test("A01: two products share one pack with separate activations and zero local config", () => {
  const f = makeFactory();
  const r1 = callBootstrap(f, "svc-one");
  const r2 = callBootstrap(f, "svc-two");
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.equal(r1.packDigest, r2.packDigest);
  assert.equal(r1.lockDigest, r2.lockDigest);
  assert.notEqual(r1.activationDigest, r2.activationDigest);
  assert.equal(r1.effective.languageSource, "factory");
  assert.equal(r1.effective.criticality, "Unknown");
  assert.equal(r1.effective.baseline, null);
  assert.equal(r1.effective.decision, null);
  assert.equal(r1.assessmentStatus, "not-assessed");
});

test("A02: third product without activation fails with missing-activation", () => {
  const f = makeFactory();
  const r3 = callBootstrap(f, "svc-three");
  assert.equal(r3.ok, false);
  assert.equal(r3.reason, "missing-activation");
});

test("A03: rejects wrong product, wrong scope, inactive activation, withdrawn adoption, and unauthorized adopter", () => {
  const f = makeFactory();

  // Wrong product (trying to reuse svc-one's activation for svc-two)
  const rProd = callBootstrap(f, "svc-two", { activationBytes: enc(f.activations.get("svc-one")) });
  assert.equal(rProd.ok, false);
  assert.equal(rProd.reason, "activation");

  // Wrong scope
  const rScope = callBootstrap(f, "svc-one", {
    activationBytes: enc({ ...f.activations.get("svc-one"), scope: "other-scope" }),
  });
  assert.equal(rScope.ok, false);
  assert.equal(rScope.reason, "scope");

  // Inactive activation
  const rInact = callBootstrap(f, "svc-one", {
    activationBytes: enc({ ...f.activations.get("svc-one"), state: "inactive" }),
  });
  assert.equal(rInact.ok, false);
  assert.equal(rInact.reason, "activation");

  // Withdrawn adoption (even if bootstrap digest anchor matches a withdrawn one, state must be adopted)
  const fWithdrawn = makeFactory();
  fWithdrawn.adoption.state = "withdrawn";
  fWithdrawn.bootstrap.adoption = canonicalDigest(fWithdrawn.adoption);
  fWithdrawn.trustedBootstrapDigest = canonicalDigest(fWithdrawn.bootstrap);
  const rWith = callBootstrap(fWithdrawn, "svc-one");
  assert.equal(rWith.ok, false);
  assert.equal(rWith.reason, "adoption");

  // Unauthorized adopter
  const rUnauth = callBootstrap(f, "svc-one", { trust: { authorizedAdopters: ["someone-else"] } });
  assert.equal(rUnauth.ok, false);
  assert.equal(rUnauth.reason, "adoption");
});

test("A04: rejects tampered bootstrap, pack, policy, adoption, and marker pin even when internal digests are recalculated", () => {
  const f = makeFactory();

  // Tamper policy-bundle and recalculate pack + adoption + bootstrap while keeping external anchor unchanged!
  const tamperedPolicy = { ...f.policyBundle, obligations: [{ ...f.policyBundle.obligations[0], limitMs: "99999" }] };
  const tamperedPack = { ...f.pack, policy: canonicalDigest(tamperedPolicy) };
  const tamperedAdoption = { ...f.adoption, pack: canonicalDigest(tamperedPack), policy: canonicalDigest(tamperedPolicy) };
  const tamperedBootstrap = { ...f.bootstrap, pack: canonicalDigest(tamperedPack), adoption: canonicalDigest(tamperedAdoption) };

  const rChain = callBootstrap(f, "svc-one", {
    policyBundleBytes: enc(tamperedPolicy),
    packBytes: enc(tamperedPack),
    adoptionBytes: enc(tamperedAdoption),
    bootstrapBytes: enc(tamperedBootstrap),
  });
  assert.equal(rChain.ok, false);
  assert.equal(rChain.reason, "untrusted-bootstrap");

  // Tamper pack without changing bootstrap
  const rPack = callBootstrap(f, "svc-one", {
    packBytes: enc({ ...f.pack, revision: "1.0.1" }),
  });
  assert.equal(rPack.ok, false);
  assert.equal(rPack.reason, "pack-pin");

  // Tamper policy without changing pack
  const rPol = callBootstrap(f, "svc-one", {
    policyBundleBytes: enc(tamperedPolicy),
  });
  assert.equal(rPol.ok, false);
  assert.equal(rPol.reason, "policy-pin");

  // Tamper marker pin
  const rMark = callBootstrap(f, "svc-one", {
    markersBytes: enc([{ ...f.markers[0], filename: "other.mod" }, f.markers[1]]),
  });
  assert.equal(rMark.ok, false);
  assert.equal(rMark.reason, "marker-pin");
});

test("A05: matching local lock pin succeeds unchanged; foreign lock pin and .sqf.yaml are rejected", () => {
  const f = makeFactory();
  const dir = mkdtempSync(join(tmpdir(), "sqf-ext-a05-"));
  try {
    mkdirSync(join(dir, ".sqf"), { recursive: true });
    const lockBytes = canonicalJsonBytes(f.lockRes.lock);
    writeFileSync(join(dir, ".sqf", "lock.json"), lockBytes);

    const okRes = callBootstrap(f, "svc-one", { worktreeRoot: dir });
    assert.equal(okRes.ok, true);

    // Foreign lock pin rejected
    writeFileSync(join(dir, ".sqf", "lock.json"), enc({ ...f.lockRes.lock, scope: "foreign" }));
    const badPin = callBootstrap(f, "svc-one", { worktreeRoot: dir });
    assert.equal(badPin.ok, false);
    assert.equal(badPin.reason, "local-lock");

    // Unsupported root .sqf.yaml rejected
    writeFileSync(join(dir, ".sqf", "lock.json"), lockBytes);
    writeFileSync(join(dir, ".sqf.yaml"), "language: en\n");
    const badLoc = callBootstrap(f, "svc-one", { worktreeRoot: dir });
    assert.equal(badLoc.ok, false);
    assert.equal(badLoc.reason, "unsupported-location");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("A06: allows permitted language profile override and rejects weakening attempts or forbidden override", () => {
  const f = makeFactory({ allowLocal: ["language"], language: "uk" });
  const dir = mkdtempSync(join(tmpdir(), "sqf-ext-a06-"));
  try {
    mkdirSync(join(dir, ".sqf"), { recursive: true });
    writeFileSync(join(dir, ".sqf", "config.yaml"), "schema: local-options/1\nlanguage: en\n");
    const okRes = callBootstrap(f, "svc-one", { worktreeRoot: dir });
    assert.equal(okRes.ok, true);
    assert.equal(okRes.language, "en");
    assert.equal(okRes.languageSource, "project");

    // Attempt to weaken policy or expand execution rights
    writeFileSync(join(dir, ".sqf", "config.yaml"), "schema: local-options/1\nlanguage: en\nexecution: external\n");
    const weakRes = callBootstrap(f, "svc-one", { worktreeRoot: dir });
    assert.equal(weakRes.ok, false);
    assert.equal(weakRes.reason, "local-field");

    // Forbidden when allowLocal is empty
    const fNoLocal = makeFactory({ allowLocal: [], language: "uk" });
    writeFileSync(join(dir, ".sqf", "config.yaml"), "schema: local-options/1\nlanguage: en\n");
    const forbRes = callBootstrap(fNoLocal, "svc-one", { worktreeRoot: dir });
    assert.equal(forbRes.ok, false);
    assert.equal(forbRes.reason, "local-forbidden");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("A07: requires independent expectedActivationId and validates contextDigest and planDigest format", () => {
  const f = makeFactory();

  // Null expectedActivationId (no mandate) must fail even with matching product/scope/adoption.
  const rNull = callBootstrap(f, "svc-one", { trust: { expectedActivationId: null } });
  assert.equal(rNull.ok, false);
  assert.equal(rNull.reason, "activation");

  // Missing (undefined) expectedActivationId must fail.
  const rUndef = callBootstrap(f, "svc-one", { trust: { expectedActivationId: undefined } });
  assert.equal(rUndef.ok, false);
  assert.equal(rUndef.reason, "activation");

  // Different activation ID with identical product/scope/adoption must fail.
  const altActivation = { ...f.activations.get("svc-one"), id: "act-impostor" };
  const rDiff = callBootstrap(f, "svc-one", { activationBytes: enc(altActivation) });
  assert.equal(rDiff.ok, false);
  assert.equal(rDiff.reason, "activation");

  // Invalid contextDigest format rejected up front.
  const rBadCtx = verifyAndPrepareBootstrap({
    trust: {
      trustedBootstrapDigest: f.trustedBootstrapDigest,
      authorizedAdopters: [f.adopter],
      expectedProduct: "svc-one",
      expectedActivationId: "act-svc-one",
      expectedScope: f.scope,
    },
    bootstrapBytes: enc(f.bootstrap),
    packBytes: enc(f.pack),
    policyBundleBytes: enc(f.policyBundle),
    markersBytes: enc(f.markers),
    adoptionBytes: enc(f.adoption),
    activationBytes: enc(f.activations.get("svc-one")),
    desiredBytes: f.desiredBytes,
    resolutionPolicyBytes: f.resolutionPolicyBytes,
    catalogBytes: f.catalogBytes,
    blobs: f.blobs,
    contextDigest: "not-a-digest",
  });
  assert.equal(rBadCtx.ok, false);
  assert.equal(rBadCtx.reason, "invalid-context");

  // Invalid planDigest format rejected up front.
  const rBadPlan = verifyAndPrepareBootstrap({
    trust: {
      trustedBootstrapDigest: f.trustedBootstrapDigest,
      authorizedAdopters: [f.adopter],
      expectedProduct: "svc-one",
      expectedActivationId: "act-svc-one",
      expectedScope: f.scope,
    },
    bootstrapBytes: enc(f.bootstrap),
    packBytes: enc(f.pack),
    policyBundleBytes: enc(f.policyBundle),
    markersBytes: enc(f.markers),
    adoptionBytes: enc(f.adoption),
    activationBytes: enc(f.activations.get("svc-one")),
    desiredBytes: f.desiredBytes,
    resolutionPolicyBytes: f.resolutionPolicyBytes,
    catalogBytes: f.catalogBytes,
    blobs: f.blobs,
    contextDigest: f.contextDigest,
    planDigest: "invalid",
  });
  assert.equal(rBadPlan.ok, false);
  assert.equal(rBadPlan.reason, "invalid-plan");
});

