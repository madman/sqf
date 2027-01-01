import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import {
  canonicalizeSdkJsonBytes,
  parseStrictSdkJsonBytes,
  computeSdkDigest,
  createMarkerDeclarationPackage,
  EXT_SDK_CONTRACT_VERSION,
  EXT_SDK_ENVELOPE_SCHEMA,
  EXT_SDK_PACKAGE_SCHEMA,
  validateExtensionPackage,
  validatePackageCollection,
  verifyExtensionPackageOffline,
} from "../dist/ext-sdk/index.js";

const utf8 = new TextEncoder();

/**
 * Independent non-SDK canonical serializer implementing docs/ext-sdk-spec.md §2
 * using only Node built-ins (no imports from sqf/ext-sdk).
 */
function independentCanonicalJson(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(independentCanonicalJson).join(",")}]`;
  const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${keys.map((k) => `${JSON.stringify(k)}:${independentCanonicalJson(value[k])}`).join(",")}}`;
}

function independentSha256(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

test("S02: SDK and independent non-SDK builder produce byte-identical canonical JSON and digests", () => {
  const matBytes = utf8.encode("Demo marker specification v1\n");
  const sdkPkg = createMarkerDeclarationPackage({
    path: "org.example/demo-marker-pack",
    packageRevision: "0.1.0",
    author: "example-author",
    platforms: ["linux/amd64"],
    capabilities: [
      {
        localId: "demo-marker",
        revision: "1.0.0",
        marker: {
          type: "org.example/demo-marker",
          revision: "1.0.0",
          filename: "demo.marker",
          label: "DemoMarker",
        },
      },
    ],
    materials: [
      {
        id: "marker-doc",
        role: "documentation",
        mediaType: "text/plain",
        path: "docs/marker.txt",
        bytes: matBytes,
      },
    ],
  });

  // Construct equivalent manifest independently without SDK
  const rawManifest = {
    schema: "ext-package/1",
    path: "org.example/demo-marker-pack",
    packageRevision: "0.1.0",
    contract: "1.0.0",
    author: "example-author",
    compatibility: {
      minContract: "1.0.0",
      maxContract: "1.0.0",
      runtime: "declarative-only",
      platforms: ["linux/amd64"],
    },
    capabilities: [
      {
        localId: "demo-marker",
        kind: "discovery-marker",
        contract: "1.0.0",
        revision: "1.0.0",
        marker: {
          schema: "marker/1",
          type: "org.example/demo-marker",
          revision: "1.0.0",
          filename: "demo.marker",
          label: "DemoMarker",
          operator: "regular-file-name",
        },
      },
    ],
    materials: [
      {
        id: "marker-doc",
        role: "documentation",
        mediaType: "text/plain",
        path: "docs/marker.txt",
        size: matBytes.byteLength,
        digest: independentSha256(matBytes),
      },
    ],
  };

  const nonSdkJson = independentCanonicalJson(rawManifest);
  const nonSdkBytes = utf8.encode(nonSdkJson);
  const nonSdkDigest = independentSha256(nonSdkBytes);

  assert.equal(sdkPkg.canonicalJson, nonSdkJson);
  assert.deepEqual(sdkPkg.canonicalBytes, nonSdkBytes);
  assert.equal(sdkPkg.manifestDigest, nonSdkDigest);
  assert.equal(sdkPkg.manifest.schema, EXT_SDK_PACKAGE_SCHEMA);
  assert.equal(sdkPkg.manifest.contract, EXT_SDK_CONTRACT_VERSION);
  assert.equal(sdkPkg.envelope.schema, EXT_SDK_ENVELOPE_SCHEMA);
  assert.equal("manifestDigest" in sdkPkg.manifest, false);

  // Both pass through the exact same public validator and offline verifier
  const vSdk = verifyExtensionPackageOffline(sdkPkg.canonicalBytes, sdkPkg.materials);
  const vRaw = verifyExtensionPackageOffline(nonSdkBytes, { "docs/marker.txt": matBytes });
  assert.equal(vSdk.ok, true);
  assert.equal(vRaw.ok, true);
  assert.equal(vSdk.manifestDigest, vRaw.manifestDigest);
  assert.deepEqual(vSdk.canonicalBytes, vRaw.canonicalBytes);
  assert.equal(vSdk.status, "accepted-structure");
  assert.equal(vSdk.executionAvailable, false);
  assert.equal(vSdk.codeExecuted, false);
  assert.equal(vSdk.networkUsed, false);
  assert.deepEqual(vSdk.authority, {
    trusted: false,
    executable: false,
    activated: false,
    grantedRights: [],
    assessmentStatus: "not-assessed",
    outcome: null,
  });

  // Envelope validation succeeds with matching digest
  const envCheck = validateExtensionPackage(canonicalizeSdkJsonBytes(sdkPkg.envelope));
  assert.equal(envCheck.ok, true);
  assert.equal(envCheck.manifestDigest, nonSdkDigest);
});

test("S03: Distinguishes different paths with same localId; rejects duplicate full identity and ambiguity", () => {
  const pkgA = createMarkerDeclarationPackage({
    path: "org.alpha/pack",
    packageRevision: "1.0.0",
    author: "alpha",
    platforms: ["linux/amd64"],
    capabilities: [
      {
        localId: "shared-marker",
        revision: "1.0.0",
        marker: {
          type: "org.alpha/shared-marker",
          revision: "1.0.0",
          filename: "alpha.marker",
          label: "AlphaMarker",
        },
      },
    ],
  });

  const pkgB = createMarkerDeclarationPackage({
    path: "org.beta/pack",
    packageRevision: "1.0.0",
    author: "beta",
    platforms: ["linux/amd64"],
    capabilities: [
      {
        localId: "shared-marker",
        revision: "1.0.0",
        marker: {
          type: "org.beta/shared-marker",
          revision: "1.0.0",
          filename: "beta.marker",
          label: "BetaMarker",
        },
      },
    ],
  });

  const okCol = validatePackageCollection([pkgA.canonicalBytes, pkgB.canonicalBytes]);
  assert.equal(okCol.ok, true);
  assert.equal(okCol.entries.length, 2);
  assert.notEqual(okCol.entries[0].canonicalRef, okCol.entries[1].canonicalRef);
  assert.equal(okCol.entries[0].localId, okCol.entries[1].localId);

  // Duplicate identical package is rejected
  const dupCol = validatePackageCollection([pkgA.canonicalBytes, pkgA.canonicalBytes]);
  assert.equal(dupCol.ok, false);
  assert.equal(dupCol.reason, "duplicate-identity");

  // Same path@packageRevision with different content is rejected as ambiguous
  const pkgAConflict = createMarkerDeclarationPackage({
    path: "org.alpha/pack",
    packageRevision: "1.0.0",
    author: "alpha-other",
    platforms: ["linux/amd64"],
    capabilities: [
      {
        localId: "shared-marker",
        revision: "1.0.0",
        marker: {
          type: "org.alpha/shared-marker",
          revision: "1.0.0",
          filename: "alpha.marker",
          label: "AlphaMarker",
        },
      },
    ],
  });
  const ambigCol = validatePackageCollection([pkgA.canonicalBytes, pkgAConflict.canonicalBytes]);
  assert.equal(ambigCol.ok, false);
  assert.equal(ambigCol.reason, "ambiguous-identity");
});

test("S04: Unsupported version, invalid structure, digest mismatch, and missing material fail reproducibly", () => {
  const matBytes = utf8.encode("material-body");
  const pkg = createMarkerDeclarationPackage({
    path: "org.example/s04-pack",
    packageRevision: "0.2.0",
    author: "tester",
    platforms: ["darwin/arm64"],
    capabilities: [
      {
        localId: "cap-one",
        revision: "1.0.0",
        marker: {
          type: "org.example/cap-one",
          revision: "1.0.0",
          filename: "cap.one",
          label: "CapOne",
        },
      },
    ],
    materials: [
      {
        id: "vec-1",
        role: "test-vector",
        mediaType: "application/json",
        path: "vectors/v1.json",
        bytes: matBytes,
      },
    ],
  });

  // Unsupported schema
  const badSchema = validateExtensionPackage(JSON.stringify({ ...pkg.manifest, schema: "ext-package/99" }));
  assert.equal(badSchema.ok, false);
  assert.equal(badSchema.reason, "unsupported-schema");

  // Unsupported contract
  const badContract = validateExtensionPackage(JSON.stringify({ ...pkg.manifest, contract: "2.0.0" }));
  assert.equal(badContract.ok, false);
  assert.equal(badContract.reason, "unsupported-contract");

  // Unsupported runtime
  const badRuntime = validateExtensionPackage(
    JSON.stringify({
      ...pkg.manifest,
      compatibility: { ...pkg.manifest.compatibility, runtime: "wasm" },
    }),
  );
  assert.equal(badRuntime.ok, false);
  assert.equal(badRuntime.reason, "unsupported-runtime");

  // Invalid UTF-8
  const badUtf8 = validateExtensionPackage(new Uint8Array([0xff, 0xfe, 0xfd]));
  assert.equal(badUtf8.ok, false);
  assert.equal(badUtf8.reason, "invalid-utf8");

  // UTF-8 BOM rejected
  const bom = new Uint8Array([0xef, 0xbb, 0xbf, ...pkg.canonicalBytes]);
  const badBom = validateExtensionPackage(bom);
  assert.equal(badBom.ok, false);
  assert.equal(badBom.reason, "invalid-json");

  // Duplicate JSON key rejected
  const dupKey = validateExtensionPackage('{"schema":"ext-package/1","schema":"ext-package/1"}');
  assert.equal(dupKey.ok, false);
  assert.equal(dupKey.reason, "duplicate-key");

  // Envelope manifestDigest mismatch
  const badEnv = validateExtensionPackage(
    JSON.stringify({
      schema: "ext-package-envelope/1",
      manifestDigest: `sha256:${"0".repeat(64)}`,
      manifest: pkg.manifest,
    }),
  );
  assert.equal(badEnv.ok, false);
  assert.equal(badEnv.reason, "manifest-digest-mismatch");

  // Missing material
  const missingMat = verifyExtensionPackageOffline(pkg.canonicalBytes, {});
  assert.equal(missingMat.ok, false);
  assert.equal(missingMat.reason, "missing-material");

  // Material size mismatch
  const badSize = verifyExtensionPackageOffline(pkg.canonicalBytes, {
    "vectors/v1.json": utf8.encode("short"),
  });
  assert.equal(badSize.ok, false);
  assert.equal(badSize.reason, "material-size-mismatch");

  // Material digest mismatch (same size, altered byte)
  const altered = new Uint8Array(matBytes);
  altered[0] = altered[0] ^ 0x01;
  const badDigest = verifyExtensionPackageOffline(pkg.canonicalBytes, {
    "vectors/v1.json": altered,
  });
  assert.equal(badDigest.ok, false);
  assert.equal(badDigest.reason, "material-digest-mismatch");

  // Unsafe material path traversal
  const badMatPath = validateExtensionPackage(
    JSON.stringify({
      ...pkg.manifest,
      materials: [{ ...pkg.manifest.materials[0], path: "../escape.json" }],
    }),
  );
  assert.equal(badMatPath.ok, false);
  assert.equal(badMatPath.reason, "invalid-path");
});

test("S05: Package cannot self-trust, modify lock, grant rights, activate policy, or emit Pass", () => {
  const base = createMarkerDeclarationPackage({
    path: "org.example/untrusted-pack",
    packageRevision: "0.1.0",
    author: "untrusted",
    platforms: ["linux/amd64"],
    capabilities: [
      {
        localId: "m1",
        revision: "1.0.0",
        marker: {
          type: "org.example/m1",
          revision: "1.0.0",
          filename: "m1.txt",
          label: "M1",
        },
      },
    ],
  });

  const forbiddenCases = [
    ["trusted", true],
    ["selfTrusted", true],
    ["trustAnchor", "sha256:" + "a".repeat(64)],
    ["authorized", true],
    ["lock", "sha256:" + "b".repeat(64)],
    ["lockDigest", "sha256:" + "b".repeat(64)],
    ["policy", "sha256:" + "c".repeat(64)],
    ["policyDigest", "sha256:" + "c".repeat(64)],
    ["activate", true],
    ["activated", true],
    ["grantedRights", ["readSnapshot", "network"]],
    ["outcome", "Pass"],
    ["decision", "Pass"],
    ["verdict", "Pass"],
    ["pass", true],
    ["manifestDigest", base.manifestDigest],
  ];

  for (const [key, value] of forbiddenCases) {
    const tampered = JSON.stringify({ ...base.manifest, [key]: value });
    const res = validateExtensionPackage(tampered);
    assert.equal(res.ok, false, `Expected '${key}' to be rejected`);
    assert.equal(res.reason, "authority-field-forbidden", `Expected authority-field-forbidden for '${key}'`);
  }
});

test("S06: Third-party and standard-library style declarations share identical surface with no author branching", () => {
  const thirdParty = createMarkerDeclarationPackage({
    path: "org.community/custom-pack",
    packageRevision: "1.0.0",
    author: "community",
    platforms: ["linux/amd64", "darwin/arm64"],
    capabilities: [
      {
        localId: "custom-marker",
        revision: "1.0.0",
        marker: {
          type: "org.community/custom-marker",
          revision: "1.0.0",
          filename: "custom.marker",
          label: "CustomMarker",
        },
      },
    ],
  });

  const stdlibStyle = createMarkerDeclarationPackage({
    path: "sqf.stdlib/go",
    packageRevision: "1.0.0",
    author: "sqf",
    platforms: ["linux/amd64", "darwin/arm64"],
    capabilities: [
      {
        localId: "go-mod-marker",
        revision: "1.0.0",
        marker: {
          type: "sqf.stdlib/go-mod-marker",
          revision: "1.0.0",
          filename: "go.mod",
          label: "GoModMarker",
        },
      },
    ],
  });

  const r1 = verifyExtensionPackageOffline(thirdParty.canonicalBytes);
  const r2 = verifyExtensionPackageOffline(stdlibStyle.canonicalBytes);
  assert.equal(r1.ok, true);
  assert.equal(r2.ok, true);
  assert.deepEqual(r1.authority, r2.authority);
  assert.deepEqual(r1.limitations, r2.limitations);
  assert.equal(r1.executionAvailable, r2.executionAvailable);
  assert.equal(r1.status, r2.status);
  assert.equal(computeSdkDigest(thirdParty.canonicalBytes), thirdParty.manifestDigest);
  assert.equal(computeSdkDigest(stdlibStyle.canonicalBytes), stdlibStyle.manifestDigest);
});

test("S07 & Boundary: src/ext-sdk has zero filesystem, network, process, or internal SQF imports", () => {
  const sdkDir = resolve(process.cwd(), "src/ext-sdk");
  const files = readdirSync(sdkDir).filter((f) => f.endsWith(".ts")).sort();
  assert.ok(files.includes("index.ts"));

  const forbiddenPatterns = [
    /node:fs/,
    /node:child_process/,
    /node:http/,
    /node:https/,
    /node:net/,
    /local-subject/,
    /build-success/,
    /standard-library/,
    /verification-method/,
    /\.\.\/ext\//,
    /collect-ci/,
    /replay-ci/,
    /publisher-receiver/,
  ];

  for (const file of files) {
    const content = readFileSync(resolve(sdkDir, file), "utf8");
    for (const pat of forbiddenPatterns) {
      assert.equal(
        pat.test(content),
        false,
        `src/ext-sdk/${file} must not match forbidden dependency pattern ${pat}`,
      );
    }
  }
});

function isolatedSdkFixture(path = "org.alpha/pack", materials = []) {
  return createMarkerDeclarationPackage({
    path, packageRevision: "1.0.0", author: "alpha", platforms: ["linux/amd64"],
    capabilities: [{
      localId: "demo", revision: "1.0.0",
      marker: {type: "org.alpha/demo", revision: "1.0.0", filename: "demo.marker", label: "Demo"},
    }],
    materials,
  });
}

test("SDK: authority and limitations cannot leak mutations across validations", () => {
  const a = isolatedSdkFixture().canonicalBytes;
  const b = isolatedSdkFixture("org.beta/pack").canonicalBytes;
  const first = validateExtensionPackage(a);
  assert.equal(first.ok, true);
  assert.equal(Reflect.set(first.authority, "trusted", true), false);
  assert.equal(Reflect.set(first.authority.grantedRights, 0, "example"), false);
  assert.equal(Reflect.set(first.limitations, "length", 0), false);
  const collection = validatePackageCollection([a,b]);
  const offline = verifyExtensionPackageOffline(b);
  assert.equal(collection.ok && offline.ok, true);
  for (const r of [collection, ...collection.packages, offline]) {
    assert.equal(r.authority.trusted, false);
    assert.deepEqual(r.authority.grantedRights, []);
    assert.equal(r.authority.outcome, null);
  }
  assert.ok(offline.limitations.includes("no-trust-grant"));
});

test("SDK: controls are rejected after decoding, including in marker filenames", () => {
  const {manifest} = isolatedSdkFixture();
  for (const control of ["\n","\t","\x01","\x7f"]) {
    manifest.capabilities[0].marker.filename = "demo" + control;
    assert.equal(validateExtensionPackage(JSON.stringify(manifest)).ok, false);
    assert.throws(() => canonicalizeSdkJsonBytes({[control]:1}));
  }
});

test("SDK: integer bounds are identical in parsing and serialization", () => {
  const max = 9007199254740991n;
  assert.equal(parseStrictSdkJsonBytes(utf8.encode(String(max))).ok, true);
  assert.deepEqual(canonicalizeSdkJsonBytes(max),utf8.encode(String(max)));
  assert.equal(parseStrictSdkJsonBytes(utf8.encode(String(max+1n))).ok, false);
  assert.throws(() => canonicalizeSdkJsonBytes(max+1n));
});

test("SDK: all legal material keys survive an offline round trip", () => {
  const p = isolatedSdkFixture("org.alpha/pack", ["__proto__", "constructor"].map((path,i) =>
    ({id:"doc"+i, path, role:"documentation", mediaType:"text/plain", bytes:utf8.encode(path)})));
  const result = verifyExtensionPackageOffline(p.canonicalBytes,p.materials);
  assert.equal(result.ok,true);
  assert.equal(result.materials.length,2);
});
