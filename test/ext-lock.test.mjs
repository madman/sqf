import test from "node:test";
import assert from "node:assert/strict";
import { canonicalJsonBytes, replayLocalLock, resolveLocalLock, sha256Digest } from "../dist/ext/index.js";

function encJson(value) {
  return new TextEncoder().encode(JSON.stringify(value));
}

function makeFixture({
  prefix = "org.synth",
  authority = "auth-one",
  scope = "trial",
  platform = "linux",
  maxNodes = 16,
  perfRev = "1.0.0",
  withPerfV2 = true,
  locators = ["local:primary", "local:mirror"],
} = {}) {
  const blobs = new Map();
  const entries = [];

  function putBlob(bytes) {
    const d = sha256Digest(bytes);
    blobs.set(d, bytes);
    return d;
  }

  function addPkg(name, revision, deps, capabilities, pkgPlatform = platform) {
    const path = `${prefix}/${name}`;
    const artifact = new TextEncoder().encode(`inert fixture ${name} ${revision} ${pkgPlatform}\n`);
    const ad = putBlob(artifact);
    const manifest = {
      schema: "manifest/1",
      path,
      revision,
      authority,
      variants: [{ platform: pkgPlatform, digest: ad }],
      capabilities,
      dependencies: deps.map(([dName, dRev]) => ({ path: `${prefix}/${dName}`, revision: dRev })),
      requested: [],
    };
    // Preserve raw formatted bytes distinctly from canonical JSON.
    const rawManifest = new TextEncoder().encode(JSON.stringify(manifest, null, 2) + "\n");
    const md = putBlob(rawManifest);
    for (const locator of locators) {
      entries.push({ path, revision, locator, manifestDigest: md });
    }
    return { path, md, ad, rawManifest, artifact };
  }

  const scanCap = { id: "scan", point: "discovery", contract: "1.0.0", method: "marker", methodRevision: "1.0.0" };
  const perfCap = { id: "perf", point: "verification", contract: "1.0.0", method: "perf", methodRevision: "1.0.0" };
  const libCap = { id: "lib", point: "discovery", contract: "1.0.0", method: "helper", methodRevision: "1.0.0" };

  const common = addPkg("common", "1.0.0", [], [libCap]);
  const bridge = addPkg("bridge", "1.0.0", [["common", "1.0.0"]], [libCap]);
  const scan = addPkg("scan", "1.0.0", [["bridge", "1.0.0"]], [scanCap]);
  const perf = addPkg("perf", "1.0.0", [["bridge", "1.0.0"], ["common", "1.0.0"]], [perfCap]);
  let perfV2 = null;
  if (withPerfV2) {
    perfV2 = addPkg("perf", "2.0.0", [["bridge", "1.0.0"], ["common", "1.0.0"]], [
      { id: "perf", point: "verification", contract: "1.0.0", method: "perf", methodRevision: "2.0.0" },
    ]);
  }

  const desired = {
    schema: "desired/1",
    scope,
    platform,
    roots: [
      { path: `${prefix}/scan`, revision: "1.0.0", capability: scanCap },
      { path: `${prefix}/perf`, revision: perfRev, capability: perfRev === "2.0.0" ? { ...perfCap, methodRevision: "2.0.0" } : perfCap },
    ],
  };

  const policy = {
    schema: "policy/1",
    owners: ["scan", "perf", "bridge", "common"].map((n) => ({ path: `${prefix}/${n}`, authority })),
    sources: ["local:primary", "local:mirror"],
    maxNodes,
  };

  const catalog = { schema: "catalog/1", entries };
  return { prefix, authority, desired, policy, catalog, blobs, pkgs: { common, bridge, scan, perf, perfV2 }, scanCap, perfCap, libCap };
}

test("L01: deterministic 4-node/4-edge graph/1 and lock/1 preserve original manifest bytes", () => {
  const f = makeFixture();
  const res = resolveLocalLock({
    desiredBytes: encJson(f.desired),
    policyBytes: encJson(f.policy),
    catalogBytes: encJson(f.catalog),
    blobs: f.blobs,
  });
  assert.equal(res.ok, true);
  assert.equal(res.graph.nodes.length, 4);
  const edges = res.graph.nodes.reduce((sum, n) => sum + n.dependencies.length, 0);
  assert.equal(edges, 4);
  // Original formatted manifest bytes preserved verbatim inside objects map.
  assert.deepEqual(res.objects.get(f.pkgs.common.md), f.pkgs.common.rawManifest);
  assert.notEqual(
    Buffer.from(res.objects.get(f.pkgs.common.md)).toString("utf8"),
    Buffer.from(canonicalJsonBytes(JSON.parse(Buffer.from(f.pkgs.common.rawManifest).toString("utf8")))).toString("utf8"),
  );
  // Offline replay matches lockDigest exactly.
  const rep = replayLocalLock(res.lockDigest, res.objects);
  assert.equal(rep.ok, true);
  assert.equal(rep.lockDigest, res.lockDigest);
  assert.equal(rep.historicalOnly, true);
});

test("L02: permuting catalog, roots, and owners yields identical graph/lock digests with shared transitive dep", () => {
  const f = makeFixture();
  const base = resolveLocalLock({
    desiredBytes: encJson(f.desired),
    policyBytes: encJson(f.policy),
    catalogBytes: encJson(f.catalog),
    blobs: f.blobs,
  });
  assert.equal(base.ok, true);

  const permutedDesired = { ...f.desired, roots: [...f.desired.roots].reverse() };
  const permutedPolicy = { ...f.policy, owners: [...f.policy.owners].reverse() };
  const permutedCatalog = { schema: "catalog/1", entries: [...f.catalog.entries].reverse() };

  const alt = resolveLocalLock({
    desiredBytes: encJson(permutedDesired),
    policyBytes: encJson(permutedPolicy),
    catalogBytes: encJson(permutedCatalog),
    blobs: f.blobs,
  });
  assert.equal(alt.ok, true);
  assert.equal(alt.graphDigest, base.graphDigest);
  assert.equal(alt.lockDigest, base.lockDigest);
  // Shared transitive dependency `common` appears exactly once.
  const commonNodes = alt.graph.nodes.filter((n) => n.path.endsWith("/common"));
  assert.equal(commonNodes.length, 1);
  // Exact version pinning ignores perf 2.0.0 present in catalog.
  const perfNode = alt.graph.nodes.find((n) => n.path.endsWith("/perf"));
  assert.equal(perfNode.revision, "1.0.0");
});

test("L03: switching to allowed mirror preserves graph/graphDigest while changing provenance and lockDigest", () => {
  const fPrimary = makeFixture({ locators: ["local:primary", "local:mirror"] });
  const r1 = resolveLocalLock({
    desiredBytes: encJson(fPrimary.desired),
    policyBytes: encJson(fPrimary.policy),
    catalogBytes: encJson(fPrimary.catalog),
    blobs: fPrimary.blobs,
  });
  assert.equal(r1.ok, true);

  const fMirror = makeFixture({ locators: ["local:mirror"] });
  const r2 = resolveLocalLock({
    desiredBytes: encJson(fMirror.desired),
    policyBytes: encJson(fMirror.policy),
    catalogBytes: encJson(fMirror.catalog),
    blobs: fMirror.blobs,
  });
  assert.equal(r2.ok, true);
  assert.equal(r2.graphDigest, r1.graphDigest);
  assert.notEqual(r2.lockDigest, r1.lockDigest);
  assert.ok(r1.lock.sources.every((s) => s.record.locator === "local:primary"));
  assert.ok(r2.lock.sources.every((s) => s.record.locator === "local:mirror"));
});

test("L04: rejects unknown owner, ambiguous owner, forbidden source, and collision", () => {
  // Unknown / mismatched owner
  const fOwner = makeFixture();
  fOwner.policy.owners[0] = { ...fOwner.policy.owners[0], authority: "other-auth" };
  const rOwner = resolveLocalLock({
    desiredBytes: encJson(fOwner.desired),
    policyBytes: encJson(fOwner.policy),
    catalogBytes: encJson(fOwner.catalog),
    blobs: fOwner.blobs,
  });
  assert.equal(rOwner.ok, false);
  assert.equal(rOwner.reason, "authority");

  // Ambiguous owner
  const fAmb = makeFixture();
  fAmb.policy.owners.push({ path: fAmb.policy.owners[0].path, authority: "second-auth" });
  const rAmb = resolveLocalLock({
    desiredBytes: encJson(fAmb.desired),
    policyBytes: encJson(fAmb.policy),
    catalogBytes: encJson(fAmb.catalog),
    blobs: fAmb.blobs,
  });
  assert.equal(rAmb.ok, false);
  assert.equal(rAmb.reason, "ambiguous-owner");

  // Forbidden source
  const fForb = makeFixture({ locators: ["local:untrusted"] });
  const rForb = resolveLocalLock({
    desiredBytes: encJson(fForb.desired),
    policyBytes: encJson(fForb.policy),
    catalogBytes: encJson(fForb.catalog),
    blobs: fForb.blobs,
  });
  assert.equal(rForb.ok, false);
  assert.equal(rForb.reason, "forbidden-source");

  // Collision (two allowed sources disagree on manifestDigest)
  const fCol = makeFixture();
  const fakeDigest = `sha256:${"a".repeat(64)}`;
  fCol.catalog.entries.push({
    path: `${fCol.prefix}/common`,
    revision: "1.0.0",
    locator: "local:mirror",
    manifestDigest: fakeDigest,
  });
  const rCol = resolveLocalLock({
    desiredBytes: encJson(fCol.desired),
    policyBytes: encJson(fCol.policy),
    catalogBytes: encJson(fCol.catalog),
    blobs: fCol.blobs,
  });
  assert.equal(rCol.ok, false);
  assert.equal(rCol.reason, "collision");
});

test("L05: rejects tampered manifest bytes, tampered artifact bytes, missing bytes, and identity/capability mismatch", () => {
  // Tampered manifest bytes
  const fMan = makeFixture();
  fMan.blobs.set(fMan.pkgs.common.md, new TextEncoder().encode("{\"tampered\":true}"));
  const rMan = resolveLocalLock({
    desiredBytes: encJson(fMan.desired),
    policyBytes: encJson(fMan.policy),
    catalogBytes: encJson(fMan.catalog),
    blobs: fMan.blobs,
  });
  assert.equal(rMan.ok, false);
  assert.equal(rMan.reason, "integrity");

  // Tampered artifact bytes
  const fArt = makeFixture();
  fArt.blobs.set(fArt.pkgs.perf.ad, new TextEncoder().encode("evil bytes"));
  const rArt = resolveLocalLock({
    desiredBytes: encJson(fArt.desired),
    policyBytes: encJson(fArt.policy),
    catalogBytes: encJson(fArt.catalog),
    blobs: fArt.blobs,
  });
  assert.equal(rArt.ok, false);
  assert.equal(rArt.reason, "integrity");

  // Missing blob
  const fMiss = makeFixture();
  fMiss.blobs.delete(fMiss.pkgs.bridge.md);
  const rMiss = resolveLocalLock({
    desiredBytes: encJson(fMiss.desired),
    policyBytes: encJson(fMiss.policy),
    catalogBytes: encJson(fMiss.catalog),
    blobs: fMiss.blobs,
  });
  assert.equal(rMiss.ok, false);
  assert.equal(rMiss.reason, "missing-bytes");

  // Capability mismatch
  const fCap = makeFixture();
  fCap.desired.roots[0].capability = { ...fCap.desired.roots[0].capability, methodRevision: "9.9.9" };
  const rCap = resolveLocalLock({
    desiredBytes: encJson(fCap.desired),
    policyBytes: encJson(fCap.policy),
    catalogBytes: encJson(fCap.catalog),
    blobs: fCap.blobs,
  });
  assert.equal(rCap.ok, false);
  assert.equal(rCap.reason, "capability");
});

test("L06: rejects cycle, missing dependency, version conflict, budget exceeded, and incompatible platform", () => {
  // Cycle: a -> b -> a
  const prefix = "cyc.example";
  const cap = { id: "c", point: "discovery", contract: "1.0.0", method: "m", methodRevision: "1.0.0" };
  const blobs = new Map();
  const entries = [];
  const art = new TextEncoder().encode("inert\n");
  const ad = sha256Digest(art);
  blobs.set(ad, art);
  for (const [n, dep] of [["a", "b"], ["b", "a"]]) {
    const m = encJson({
      schema: "manifest/1",
      path: `${prefix}/${n}`,
      revision: "1.0.0",
      authority: "own",
      variants: [{ platform: "linux", digest: ad }],
      capabilities: [cap],
      dependencies: [{ path: `${prefix}/${dep}`, revision: "1.0.0" }],
      requested: [],
    });
    const md = sha256Digest(m);
    blobs.set(md, m);
    entries.push({ path: `${prefix}/${n}`, revision: "1.0.0", locator: "local:primary", manifestDigest: md });
  }
  const rCyc = resolveLocalLock({
    desiredBytes: encJson({ schema: "desired/1", scope: "s", platform: "linux", roots: [{ path: `${prefix}/a`, revision: "1.0.0", capability: cap }] }),
    policyBytes: encJson({ schema: "policy/1", owners: [{ path: `${prefix}/a`, authority: "own" }, { path: `${prefix}/b`, authority: "own" }], sources: ["local:primary"], maxNodes: 16 }),
    catalogBytes: encJson({ schema: "catalog/1", entries }),
    blobs,
  });
  assert.equal(rCyc.ok, false);
  assert.equal(rCyc.reason, "cycle");

  // Missing dependency
  const fNoDep = makeFixture();
  fNoDep.catalog.entries = fNoDep.catalog.entries.filter((e) => !e.path.endsWith("/common"));
  const rNoDep = resolveLocalLock({
    desiredBytes: encJson(fNoDep.desired),
    policyBytes: encJson(fNoDep.policy),
    catalogBytes: encJson(fNoDep.catalog),
    blobs: fNoDep.blobs,
  });
  assert.equal(rNoDep.ok, false);
  assert.equal(rNoDep.reason, "missing-dependency");

  // Version conflict: scan -> bridge 1.0.0 (needs common 1.0.0), perf -> common 2.0.0
  const fVer = makeFixture();
  const c2Art = new TextEncoder().encode("common 2\n");
  const c2Ad = sha256Digest(c2Art);
  fVer.blobs.set(c2Ad, c2Art);
  const c2Man = encJson({
    schema: "manifest/1",
    path: `${fVer.prefix}/common`,
    revision: "2.0.0",
    authority: fVer.authority,
    variants: [{ platform: "linux", digest: c2Ad }],
    capabilities: [fVer.libCap],
    dependencies: [],
    requested: [],
  });
  const c2Md = sha256Digest(c2Man);
  fVer.blobs.set(c2Md, c2Man);
  fVer.catalog.entries.push({ path: `${fVer.prefix}/common`, revision: "2.0.0", locator: "local:primary", manifestDigest: c2Md });
  const pConflictArt = new TextEncoder().encode("perf conflict\n");
  const pConflictAd = sha256Digest(pConflictArt);
  fVer.blobs.set(pConflictAd, pConflictArt);
  const pConflictMan = encJson({
    schema: "manifest/1",
    path: `${fVer.prefix}/perf`,
    revision: "3.0.0",
    authority: fVer.authority,
    variants: [{ platform: "linux", digest: pConflictAd }],
    capabilities: [fVer.perfCap],
    dependencies: [{ path: `${fVer.prefix}/common`, revision: "2.0.0" }],
    requested: [],
  });
  const pConflictMd = sha256Digest(pConflictMan);
  fVer.blobs.set(pConflictMd, pConflictMan);
  fVer.catalog.entries.push({ path: `${fVer.prefix}/perf`, revision: "3.0.0", locator: "local:primary", manifestDigest: pConflictMd });
  fVer.desired.roots[1].revision = "3.0.0";
  const rVer = resolveLocalLock({
    desiredBytes: encJson(fVer.desired),
    policyBytes: encJson(fVer.policy),
    catalogBytes: encJson(fVer.catalog),
    blobs: fVer.blobs,
  });
  assert.equal(rVer.ok, false);
  assert.equal(rVer.reason, "version-conflict");

  // Budget exceeded
  const fBudget = makeFixture({ maxNodes: 2 });
  const rBudget = resolveLocalLock({
    desiredBytes: encJson(fBudget.desired),
    policyBytes: encJson(fBudget.policy),
    catalogBytes: encJson(fBudget.catalog),
    blobs: fBudget.blobs,
  });
  assert.equal(rBudget.ok, false);
  assert.equal(rBudget.reason, "budget");

  // Incompatible platform
  const fPlat = makeFixture();
  fPlat.desired.platform = "darwin-arm64";
  const rPlat = resolveLocalLock({
    desiredBytes: encJson(fPlat.desired),
    policyBytes: encJson(fPlat.policy),
    catalogBytes: encJson(fPlat.catalog),
    blobs: fPlat.blobs,
  });
  assert.equal(rPlat.ok, false);
  assert.equal(rPlat.reason, "platform");
});
