import assert from "node:assert/strict";
import test from "node:test";
import {
  canonicalDigest,
  canonicalJsonBytes,
  createLockEvent,
  parseStrictExtJsonBytes,
  resolveLocalLock,
  sha256Digest,
  validatePolicyBundle,
  validatePolicyBundleV1,
  validatePolicyBundleV2,
  verifyAndPrepareBootstrap,
} from "../dist/ext/index.js";

const enc = (obj) => canonicalJsonBytes(obj);

function makeBuildObligation(overrides = {}) {
  return {
    id: "ob-build-app",
    target: "app",
    method: "G-BUILD",
    methodRevision: "lab/1",
    rule: "build.success",
    ruleRevision: "0.1.0-draft",
    platform: "linux/amd64",
    cgo: 0,
    tags: [],
    flags: ["-mod=readonly", "-trimpath"],
    toolchain: "go1.27.2",
    moduleDigest: `sha256:${"1".repeat(64)}`,
    network: "off",
    cache: "fresh",
    boundary: "simulated",
    path: "cmd/app",
    output: "out/app",
    requires: "regular-executable",
    limitSeconds: 120,
    providerBinding: "lab.local/go",
    ...overrides,
  };
}

function makeDemoObligation(overrides = {}) {
  return {
    id: "ob-demo-p95",
    target: "api",
    rps: "10",
    limitMs: "200",
    method: "synthetic",
    methodRevision: "1.0.0",
    rule: "demo.p95",
    ruleRevision: "1",
    ...overrides,
  };
}

function makeSyntheticChain(policyBundle, { product = "synth-product", scope = "local-build" } = {}) {
  const artifactBytes = new TextEncoder().encode("synthetic-ext-artifact");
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
    roots: [
      {
        path: manifest.path,
        revision: manifest.revision,
        capability: manifest.capabilities[0],
      },
    ],
  };
  const resPolicy = {
    schema: "policy/1",
    owners: [{ path: manifest.path, authority: "owner-build" }],
    sources: ["local:factory"],
    maxNodes: 8,
  };
  const catalog = {
    schema: "catalog/1",
    entries: [
      {
        path: manifest.path,
        revision: manifest.revision,
        locator: "local:factory",
        manifestDigest,
      },
    ],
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
  const markers = [marker];
  const policyBundleDigest = canonicalDigest(policyBundle);
  const pack = {
    schema: "factory-pack/1",
    path: "example.invalid/packs/build",
    revision: "1.0.0",
    desired: resolved.desiredDigest,
    lock: resolved.lockDigest,
    markers: [{ type: marker.type, revision: marker.revision, digest: canonicalDigest(marker) }],
    policy: policyBundleDigest,
  };
  const packDigest = canonicalDigest(pack);
  const adoption = {
    schema: "adoption/1",
    id: "adopt-build-1",
    issuer: "req-owner-1",
    policy: policyBundleDigest,
    pack: packDigest,
    scope,
    state: "adopted",
  };
  const adoptionDigest = canonicalDigest(adoption);
  const activation = {
    schema: "activation/1",
    id: "act-build-1",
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
  const bootstrapDigest = canonicalDigest(bootstrap);
  const trust = {
    trustedBootstrapDigest: bootstrapDigest,
    authorizedAdopters: ["req-owner-1"],
    expectedProduct: product,
    expectedScope: scope,
    expectedActivationId: activation.id,
  };
  const ev = createLockEvent({
    action: "create",
    previous: null,
    lock: resolved.lockDigest,
    actor: "synth-op",
    reason: "init",
  });
  assert.equal(ev.ok, true);

  return {
    trust,
    bootstrap,
    pack,
    policyBundle,
    markers,
    adoption,
    activation,
    desired,
    resPolicy,
    catalog,
    blobs,
    resolved,
    event: ev,
  };
}

test("policy-bundle/1 preserves exact demo.p95 semantics and rejects build.success fields", () => {
  const v1 = {
    schema: "policy-bundle/1",
    path: "example.invalid/policy/demo",
    revision: "1.0.0",
    obligations: [makeDemoObligation()],
  };
  const parsed = parseStrictExtJsonBytes(enc(v1));
  assert.equal(parsed.ok, true);
  const r1 = validatePolicyBundleV1(parsed.value);
  assert.equal(r1.ok, true);
  assert.equal(validatePolicyBundle(parsed.value).ok, true);

  // Reject build.success obligation inside policy-bundle/1
  const badV1 = { ...v1, obligations: [makeBuildObligation()] };
  const pBad = parseStrictExtJsonBytes(enc(badV1));
  assert.equal(pBad.ok, true);
  assert.equal(validatePolicyBundleV1(pBad.value).ok, false);
  assert.equal(validatePolicyBundle(pBad.value).ok, false);

  // Reject optional p95/rps/limitMs mixed into build.success in policy-bundle/2
  for (const forbidden of [{ rps: "10" }, { limitMs: "100" }, { p95: "50" }]) {
    const mixed = {
      schema: "policy-bundle/2",
      path: "example.invalid/policy/build",
      revision: "1.0.0",
      obligations: [makeBuildObligation(forbidden)],
    };
    const pm = parseStrictExtJsonBytes(enc(mixed));
    assert.equal(pm.ok, true);
    assert.equal(validatePolicyBundleV2(pm.value).ok, false);
    assert.equal(validatePolicyBundle(pm.value).ok, false);
  }
});

test("policy-bundle/2 accepts build.success, demo.p95, and mixed obligations with unique IDs", () => {
  const v2Mixed = {
    schema: "policy-bundle/2",
    path: "example.invalid/policy/mixed",
    revision: "1.0.0",
    obligations: [makeBuildObligation(), makeDemoObligation()],
  };
  const parsed = parseStrictExtJsonBytes(enc(v2Mixed));
  assert.equal(parsed.ok, true);
  const res = validatePolicyBundleV2(parsed.value);
  assert.equal(res.ok, true);
  assert.equal(res.value.obligations.length, 2);

  // Reject duplicate obligation id
  const dupId = {
    ...v2Mixed,
    obligations: [makeBuildObligation({ id: "same-id" }), makeDemoObligation({ id: "same-id" })],
  };
  const pDup = parseStrictExtJsonBytes(enc(dupId));
  assert.equal(pDup.ok, true);
  assert.equal(validatePolicyBundleV2(pDup.value).ok, false);

  // Reject demo.p95 polluted with build fields
  const pollutedDemo = {
    ...v2Mixed,
    obligations: [makeDemoObligation({ cgo: 0 })],
  };
  const pPol = parseStrictExtJsonBytes(enc(pollutedDemo));
  assert.equal(pPol.ok, true);
  assert.equal(validatePolicyBundleV2(pPol.value).ok, false);
});

test("verifyAndPrepareBootstrap wires policy-bundle/2 and rejects tampered policy with unchanged trust anchor", () => {
  const policyBundle = {
    schema: "policy-bundle/2",
    path: "example.invalid/policy/build",
    revision: "1.0.0",
    obligations: [makeBuildObligation()],
  };
  const chain = makeSyntheticChain(policyBundle);
  const contextDigest = `sha256:${"a".repeat(64)}`;

  const ok = verifyAndPrepareBootstrap({
    trust: chain.trust,
    bootstrapBytes: enc(chain.bootstrap),
    packBytes: enc(chain.pack),
    policyBundleBytes: enc(chain.policyBundle),
    markersBytes: enc(chain.markers),
    adoptionBytes: enc(chain.adoption),
    activationBytes: enc(chain.activation),
    desiredBytes: enc(chain.desired),
    resolutionPolicyBytes: enc(chain.resPolicy),
    catalogBytes: enc(chain.catalog),
    blobs: chain.blobs,
    contextDigest,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.policyBundle.schema, "policy-bundle/2");
  assert.equal(ok.effective.context, contextDigest);
  assert.equal(ok.effective.policy, canonicalDigest(policyBundle));
  assert.equal(ok.assessmentStatus, "not-assessed");

  // Tamper policy while keeping external trust anchor unchanged
  const tamperedPolicy = {
    ...policyBundle,
    obligations: [makeBuildObligation({ limitSeconds: 999 })],
  };
  const tampered = verifyAndPrepareBootstrap({
    trust: chain.trust,
    bootstrapBytes: enc(chain.bootstrap),
    packBytes: enc(chain.pack),
    policyBundleBytes: enc(tamperedPolicy),
    markersBytes: enc(chain.markers),
    adoptionBytes: enc(chain.adoption),
    activationBytes: enc(chain.activation),
    desiredBytes: enc(chain.desired),
    resolutionPolicyBytes: enc(chain.resPolicy),
    catalogBytes: enc(chain.catalog),
    blobs: chain.blobs,
    contextDigest,
  });
  assert.equal(tampered.ok, false);
  assert.equal(tampered.reason, "policy-pin");
});
