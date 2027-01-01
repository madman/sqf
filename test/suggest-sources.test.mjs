import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import {
  canonicalizeSdkJsonBytes,
  computeSdkDigest,
  createMarkerDeclarationPackage,
} from "../dist/ext-sdk/index.js";
import { readAndVerifyLatestRun } from "../dist/local-subject/publish.js";
import { captureLocalSubject } from "../dist/local-subject/snapshot.js";
import {
  buildMarkerCatalog,
  BUILTIN_DESCRIPTIVE_MARKERS,
  loadSourceIndex,
  loadUserSourcesConfig,
  loadVerifiedPackage,
  runSuggest,
  selectAndLoadPackagesForSubject,
} from "../dist/suggest/index.js";
import {
  classifySubjectIdentity,
  verifyIdentityAgainstBootstrap,
} from "../dist/suggest/identity.js";

const CLI = resolve(process.cwd(), "dist/cli.js");
const enc = (str) => new TextEncoder().encode(str);

function git(cwd, ...args) {
  const res = spawnSync(
    "git",
    ["-C", cwd, "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", ...args],
    { encoding: "utf8" },
  );
  assert.equal(res.status, 0, `git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout.trim();
}

function makeTempRepo(files, opts = {}) {
  const root = mkdtempSync(join(tmpdir(), "sqf-src-repo-"));
  git(root, "init", "-q", "-b", "main", `--object-format=${opts.format ?? "sha256"}`);
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  const toAdd = Object.keys(files).filter((k) => !opts.skipAdd?.includes(k));
  if (toAdd.length > 0) {
    git(root, "add", "-f", "--", ...toAdd);
  }
  git(
    root,
    "-c",
    "user.name=SQF Test",
    "-c",
    "user.email=test@example.invalid",
    "commit",
    "--allow-empty",
    "--no-gpg-sign",
    "-qm",
    "init",
  );
  return root;
}

function writePackageDir(baseDir, relLocation, spec) {
  const pkg = createMarkerDeclarationPackage(spec);
  const pkgDir = join(baseDir, ...relLocation.split("/"));
  mkdirSync(pkgDir, { recursive: true });
  writeFileSync(join(pkgDir, "manifest.canonical.json"), pkg.canonicalBytes);
  writeFileSync(join(pkgDir, "manifest.sha256"), `${pkg.manifestDigest}\n`);
  writeFileSync(join(pkgDir, "envelope.canonical.json"), canonicalizeSdkJsonBytes(pkg.envelope));
  for (const [matPath, matBytes] of Object.entries(pkg.materials)) {
    const absMat = join(pkgDir, ...matPath.split("/"));
    mkdirSync(dirname(absMat), { recursive: true });
    writeFileSync(absMat, matBytes);
  }
  const markers = pkg.manifest.capabilities.map((cap) => ({
    capabilityRef: `${pkg.manifest.path}/${cap.localId}@${cap.revision}`,
    filename: cap.marker.filename,
    label: cap.marker.label,
    operator: cap.marker.operator,
    revision: cap.marker.revision,
    type: cap.marker.type,
  }));
  return { pkg, pkgDir, markers };
}

function writeSourceIndex(sourceRoot, sourceId, packages, opts = {}) {
  mkdirSync(sourceRoot, { recursive: true });
  const indexObj = {
    packages,
    schema: "ext-source-index/1",
    sourceId,
  };
  const bytes = canonicalizeSdkJsonBytes(indexObj);
  const digest = computeSdkDigest(bytes);
  const indexPath = join(sourceRoot, "index.canonical.json");
  writeFileSync(indexPath, bytes);
  if (opts.writeDetachedSha256) {
    writeFileSync(join(sourceRoot, "index.sha256"), `${digest}\n`);
  }
  return { indexPath, digest };
}

function writeSourcesConfig(xdgDir, sources) {
  const cfgDir = join(xdgDir, "sqf");
  mkdirSync(cfgDir, { recursive: true });
  const cfgPath = join(cfgDir, "sources.json");
  writeFileSync(cfgPath, JSON.stringify({ schema: "ext-sources/1", sources }, null, 2));
  return cfgPath;
}

function runCli(cwd, args, env = {}) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    env: { ...process.env, ...env },
  });
}

test("G04/G06 universal loadVerifiedPackage supports zero materials and custom nested materials", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-univ-pack-"));
  try {
    // 1. Package with zero materials (no materials/ directory required).
    const p0 = writePackageDir(tmp, "pkg-zero", {
      path: "org.example/rust",
      packageRevision: "0.1.0",
      author: "example-author",
      platforms: ["linux/amd64", "darwin/arm64"],
      capabilities: [
        {
          localId: "cargo-toml",
          revision: "0.1.0",
          marker: {
            type: "org.example/cargo-toml",
            revision: "0.1.0",
            filename: "Cargo.toml",
            label: "Rust",
          },
        },
      ],
      materials: [],
    });
    const res0 = loadVerifiedPackage(p0.pkgDir, {
      expectedPath: "org.example/rust",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p0.pkg.manifestDigest,
      expectedMarkers: p0.markers,
    });
    assert.equal(res0.ok, true);
    assert.equal(res0.materialsCount, 0);
    assert.equal(res0.authority.trusted, false);
    assert.equal(res0.authority.activated, false);
    assert.equal(res0.executionAvailable, false);
    assert.deepEqual(res0.authority.grantedRights, []);
    assert.equal(res0.authority.outcome, null);

    // 2. Package with custom nested materials.
    const p1 = writePackageDir(tmp, "pkg-mats", {
      path: "org.example/rust",
      packageRevision: "0.2.0",
      author: "example-author",
      platforms: ["linux/amd64", "darwin/arm64"],
      capabilities: [
        {
          localId: "cargo-toml",
          revision: "0.2.0",
          marker: {
            type: "org.example/cargo-toml",
            revision: "0.2.0",
            filename: "Cargo.toml",
            label: "Rust",
          },
        },
        {
          localId: "rust-toolchain",
          revision: "0.1.0",
          marker: {
            type: "org.example/rust-toolchain",
            revision: "0.1.0",
            filename: "rust-toolchain.toml",
            label: "RustToolchain",
          },
        },
      ],
      materials: [
        {
          id: "spec",
          role: "marker-spec",
          mediaType: "text/plain",
          path: "docs/nested/spec.txt",
          bytes: enc("custom spec\n"),
        },
        {
          id: "vectors",
          role: "test-vector",
          mediaType: "application/json",
          path: "vectors/cases.json",
          bytes: enc('{"cases":[]}\n'),
        },
      ],
    });
    const res1 = loadVerifiedPackage(p1.pkgDir, {
      expectedPath: "org.example/rust",
      expectedRevision: "0.2.0",
      expectedManifestDigest: p1.pkg.manifestDigest,
      expectedMarkers: p1.markers,
    });
    assert.equal(res1.ok, true);
    assert.equal(res1.materialsCount, 2);
    assert.equal(res1.capabilities.length, 2);

    // I04/G06: directory mutation in nested material dir invalidates snapshot.
    const raceNested = loadVerifiedPackage(p1.pkgDir, {
      expectedPath: "org.example/rust",
      expectedRevision: "0.2.0",
      expectedManifestDigest: p1.pkg.manifestDigest,
      beforeFileReadHook(rel) {
        if (rel === "vectors/cases.json") {
          writeFileSync(join(p1.pkgDir, "docs", "nested", "extra.tmp"), "x");
        }
      },
    });
    assert.equal(raceNested.ok, false);
    assert.equal(raceNested.reason, "pack_changed_during_read");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("G06 I04 regressions: root symlink suffixes and directory changes during read", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-i04-root-"));
  try {
    mkdirSync(join(tmp, "target"));
    const link = join(tmp, "link");
    symlinkSync(join(tmp, "target"), link, "dir");
    for (const suffix of ["", "/", "/.", "//./"]) {
      const res = loadVerifiedPackage(link + suffix, {
        expectedPath: "org.example/demo",
        expectedRevision: "0.1.0",
        expectedManifestDigest: `sha256:${"0".repeat(64)}`,
      });
      assert.equal(res.ok, false);
      assert.equal(res.reason, "pack_symlink_rejected", suffix);
    }
    const trav = loadVerifiedPackage(link + "/../target", {
      expectedPath: "org.example/demo",
      expectedRevision: "0.1.0",
      expectedManifestDigest: `sha256:${"0".repeat(64)}`,
    });
    assert.equal(trav.ok, false);
    assert.equal(trav.reason, "pack_invalid_path");

    // Mutation of root directory during read invalidates snapshot.
    const p = writePackageDir(tmp, "pkg-race", {
      path: "org.example/race",
      packageRevision: "0.1.0",
      author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [
        {
          localId: "demo",
          revision: "0.1.0",
          marker: {
            type: "org.example/demo",
            revision: "0.1.0",
            filename: "demo.marker",
            label: "Demo",
          },
        },
      ],
      materials: [
        {
          id: "doc",
          role: "documentation",
          mediaType: "text/plain",
          path: "materials/doc.txt",
          bytes: enc("hello\n"),
        },
      ],
    });
    const resRootRace = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/race",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
      beforeFileReadHook(rel) {
        if (rel === "materials/doc.txt") {
          writeFileSync(join(p.pkgDir, "extra.txt"), "x");
        }
      },
    });
    assert.equal(resRootRace.ok, false);
    assert.equal(resRootRace.reason, "pack_changed_during_read");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("G05/G06 tampered manifest+envelope+sha256, extra/missing/tampered materials, index mismatch, limits", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-g05-g06-"));
  try {
    const p = writePackageDir(tmp, "pkg", {
      path: "org.example/sample",
      packageRevision: "0.1.0",
      author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [
        {
          localId: "sample",
          revision: "0.1.0",
          marker: {
            type: "org.example/sample",
            revision: "0.1.0",
            filename: "sample.toml",
            label: "Sample",
          },
        },
      ],
      materials: [
        {
          id: "spec",
          role: "marker-spec",
          mediaType: "text/plain",
          path: "materials/spec.txt",
          bytes: enc("original\n"),
        },
      ],
    });

    // 1. Tampered manifest with recomputed envelope & manifest.sha256 fails independent pin.
    const tamperedDir = join(tmp, "pkg-tampered");
    mkdirSync(join(tamperedDir, "materials"), { recursive: true });
    const manifestObj = JSON.parse(readFileSync(join(p.pkgDir, "manifest.canonical.json"), "utf8"));
    manifestObj.packageRevision = "0.1.1";
    const newManifestBytes = canonicalizeSdkJsonBytes(manifestObj);
    const newDigest = computeSdkDigest(newManifestBytes);
    writeFileSync(join(tamperedDir, "manifest.canonical.json"), newManifestBytes);
    writeFileSync(join(tamperedDir, "manifest.sha256"), `${newDigest}\n`);
    writeFileSync(
      join(tamperedDir, "envelope.canonical.json"),
      canonicalizeSdkJsonBytes({
        schema: "ext-package-envelope/1",
        manifestDigest: newDigest,
        manifest: manifestObj,
      }),
    );
    writeFileSync(join(tamperedDir, "materials/spec.txt"), "original\n");
    const pinFail = loadVerifiedPackage(tamperedDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
    });
    assert.equal(pinFail.ok, false);
    assert.equal(pinFail.reason, "pack_manifest_invalid");

    // 2. Index descriptor mismatch.
    const badMarkers = [{ ...p.markers[0], filename: "other.toml" }];
    const idxMismatch = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
      expectedMarkers: badMarkers,
    });
    assert.equal(idxMismatch.ok, false);
    assert.equal(idxMismatch.reason, "package_index_mismatch");

    // 3. Size budget exceeded.
    const overBudget = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
      maxTotalBytes: 100,
    });
    assert.equal(overBudget.ok, false);
    assert.equal(overBudget.reason, "pack_size_limit_exceeded");

    // 4. Extra file in materials/.
    writeFileSync(join(p.pkgDir, "materials/extra.txt"), "unexpected\n");
    const extraRes = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
    });
    assert.equal(extraRes.ok, false);
    assert.equal(extraRes.reason, "pack_unexpected_entry");
    unlinkSync(join(p.pkgDir, "materials/extra.txt"));

    // 5. Symlinked material.
    unlinkSync(join(p.pkgDir, "materials/spec.txt"));
    symlinkSync(join(p.pkgDir, "manifest.sha256"), join(p.pkgDir, "materials/spec.txt"));
    const symRes = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
    });
    assert.equal(symRes.ok, false);
    assert.equal(symRes.reason, "pack_symlink_rejected");
    unlinkSync(join(p.pkgDir, "materials/spec.txt"));

    // 6. Missing material.
    const missRes = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
    });
    assert.equal(missRes.ok, false);
    assert.equal(missRes.reason, "pack_missing_entry");

    // 7. Modified material.
    writeFileSync(join(p.pkgDir, "materials/spec.txt"), "tampered\n");
    const modRes = loadVerifiedPackage(p.pkgDir, {
      expectedPath: "org.example/sample",
      expectedRevision: "0.1.0",
      expectedManifestDigest: p.pkg.manifestDigest,
    });
    assert.equal(modRes.ok, false);
    assert.equal(modRes.reason, "pack_material_invalid");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("G07 generic catalog replacement rules, unauthorized shadowing, conflicts, and neutral guidance", () => {
  const baseRef = {
    packagePath: "org.example/alt",
    packageRevision: "0.1.0",
    capabilityRef: "org.example/alt/node-alt@0.1.0",
    manifestDigest: `sha256:${"a".repeat(64)}`,
    sourceId: "org-local",
    executionAvailable: false,
    trusted: false,
    activated: false,
    grantedRights: [],
    outcome: null,
  };
  const altNodeRule = {
    schema: "marker/1",
    type: "org.example/node-alt",
    revision: "0.1.0",
    filename: "package.json",
    label: "AltNode",
    operator: "regular-file-name",
  };

  // Authorized replacement succeeds.
  const ok = buildMarkerCatalog({
    includeBuiltin: true,
    externalPackages: [
      {
        rule: altNodeRule,
        sourceRef: baseRef,
        replacesBuiltin: { type: "sqf.builtin/node-marker", revision: "1.0.0" },
      },
    ],
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.origin, "builtin+external-declarative");
  assert.equal(ok.entries.some((e) => e.rule.type === "sqf.builtin/node-marker"), false);
  const altPin = ok.pins.find((p) => p.type === "org.example/node-alt");
  assert.ok(altPin);
  assert.equal(altPin.source, "external-declarative");
  assert.deepEqual(altPin.externalPackage.replacedBuiltin, {
    type: "sqf.builtin/node-marker",
    revision: "1.0.0",
  });

  // Unauthorized shadowing rejected.
  const unauth = buildMarkerCatalog({
    includeBuiltin: true,
    externalPackages: [{ rule: altNodeRule, sourceRef: baseRef }],
  });
  assert.equal(unauth.ok, false);
  assert.equal(unauth.reason, "catalog_unauthorized_replacement");

  // Missing target rejected.
  const missingTarget = buildMarkerCatalog({
    includeBuiltin: true,
    externalPackages: [
      {
        rule: altNodeRule,
        sourceRef: baseRef,
        replacesBuiltin: { type: "sqf.builtin/missing", revision: "1.0.0" },
      },
    ],
  });
  assert.equal(missingTarget.ok, false);
  assert.equal(missingTarget.reason, "catalog_replacement_target_missing");

  // Filename mismatch rejected.
  const mismatchTarget = buildMarkerCatalog({
    includeBuiltin: true,
    externalPackages: [
      {
        rule: altNodeRule,
        sourceRef: baseRef,
        replacesBuiltin: { type: "sqf.builtin/python-marker", revision: "1.0.0" },
      },
    ],
  });
  assert.equal(mismatchTarget.ok, false);
  assert.equal(mismatchTarget.reason, "catalog_replacement_mismatch");

  // Conflict between two external rules claiming same target.
  const twoClaim = buildMarkerCatalog({
    includeBuiltin: true,
    externalPackages: [
      {
        rule: altNodeRule,
        sourceRef: baseRef,
        replacesBuiltin: { type: "sqf.builtin/node-marker", revision: "1.0.0" },
      },
      {
        rule: { ...altNodeRule, type: "org.example/node-alt-2" },
        sourceRef: { ...baseRef, capabilityRef: "org.example/alt2/node-alt-2@0.1.0" },
        replacesBuiltin: { type: "sqf.builtin/node-marker", revision: "1.0.0" },
      },
    ],
  });
  assert.equal(twoClaim.ok, false);
  assert.equal(twoClaim.reason, "catalog_replacement_conflict");

  // Conflict with bootstrapMarkers.
  const bootConflict = buildMarkerCatalog({
    includeBuiltin: true,
    bootstrapMarkers: BUILTIN_DESCRIPTIVE_MARKERS,
    externalPackages: [{ rule: altNodeRule, sourceRef: baseRef }],
  });
  assert.equal(bootConflict.ok, false);
  assert.equal(bootConflict.reason, "external_source_conflict");
});

test("G11/G12/G13/G15 automatic selection: mirrors, digest conflict, disabled source, irrelevant pack skipped, dynamic add/remove", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-select-"));
  const repo = makeTempRepo({
    "Cargo.toml": "[package]\nname = \"demo\"\n",
  });
  try {
    const emptyStdlib = join(tmp, "stdlib");
    writeSourceIndex(emptyStdlib, "sqf-stdlib", [], { writeDetachedSha256: true });

    const srcA = join(tmp, "src-a");
    const srcB = join(tmp, "src-b");
    const pkgSpec = {
      path: "org.example/rust",
      packageRevision: "0.1.0",
      author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [
        {
          localId: "cargo-toml",
          revision: "0.1.0",
          marker: {
            type: "org.example/cargo-toml",
            revision: "0.1.0",
            filename: "Cargo.toml",
            label: "Rust",
          },
        },
      ],
      materials: [
        {
          id: "doc",
          role: "documentation",
          mediaType: "text/plain",
          path: "materials/doc.txt",
          bytes: enc("rust doc\n"),
        },
      ],
    };
    const irrelevantSpec = {
      path: "org.example/zig",
      packageRevision: "0.1.0",
      author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [
        {
          localId: "build-zig",
          revision: "0.1.0",
          marker: {
            type: "org.example/build-zig",
            revision: "0.1.0",
            filename: "build.zig",
            label: "Zig",
          },
        },
      ],
      materials: [
        {
          id: "doc",
          role: "documentation",
          mediaType: "text/plain",
          path: "materials/doc.txt",
          bytes: enc("zig doc\n"),
        },
      ],
    };

    const aRust = writePackageDir(srcA, "packages/rust/0.1.0", pkgSpec);
    const aZig = writePackageDir(srcA, "packages/zig/0.1.0", irrelevantSpec);
    const bRust = writePackageDir(srcB, "packages/rust/0.1.0", pkgSpec);

    // G15: remove read permission on irrelevant package material to prove it is never opened!
    chmodSync(join(aZig.pkgDir, "materials/doc.txt"), 0o000);

    const idxA = writeSourceIndex(srcA, "src-a", [
      {
        autoSelect: true,
        location: "packages/rust/0.1.0",
        manifestDigest: aRust.pkg.manifestDigest,
        markers: aRust.markers,
        path: aRust.pkg.manifest.path,
        packageRevision: aRust.pkg.manifest.packageRevision,
        replaces: [],
      },
      {
        autoSelect: true,
        location: "packages/zig/0.1.0",
        manifestDigest: aZig.pkg.manifestDigest,
        markers: aZig.markers,
        path: aZig.pkg.manifest.path,
        packageRevision: aZig.pkg.manifest.packageRevision,
        replaces: [],
      },
    ]);
    const idxB = writeSourceIndex(srcB, "src-b", [
      {
        autoSelect: true,
        location: "packages/rust/0.1.0",
        manifestDigest: bRust.pkg.manifestDigest,
        markers: bRust.markers,
        path: bRust.pkg.manifest.path,
        packageRevision: bRust.pkg.manifest.packageRevision,
        replaces: [],
      },
    ]);

    const xdg1 = join(tmp, "xdg1");
    const cfg1 = writeSourcesConfig(xdg1, [
      { sourceId: "src-b", indexPath: idxB.indexPath, enabled: true },
      { sourceId: "src-a", indexPath: idxA.indexPath, enabled: true },
      { sourceId: "disabled-bad", indexPath: join(tmp, "nonexistent/index.canonical.json"), enabled: false },
    ]);

    const captured = captureLocalSubject({ startDir: repo });
    assert.equal(captured.ok, true);

    // G12: mirrors deduplicate to one result, smallest sourceId ("src-a") wins regardless of config order.
    const sel1 = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: join(emptyStdlib, "index.canonical.json"),
      userSourcesConfigPath: cfg1,
    });
    assert.equal(sel1.ok, true);
    assert.equal(sel1.selectedPackages.length, 1);
    assert.equal(sel1.selectedPackages[0].selectedSourceId, "src-a");
    assert.deepEqual(sel1.selectedPackages[0].mirrorSourceIds, ["src-a", "src-b"]);
    assert.equal(sel1.checkedSources.find((s) => s.sourceId === "disabled-bad").enabled, false);

    // Order permutation yields identical selection.
    const xdg2 = join(tmp, "xdg2");
    const cfg2 = writeSourcesConfig(xdg2, [
      { sourceId: "src-a", indexPath: idxA.indexPath, enabled: true },
      { sourceId: "src-b", indexPath: idxB.indexPath, enabled: true },
    ]);
    const sel2 = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: join(emptyStdlib, "index.canonical.json"),
      userSourcesConfigPath: cfg2,
    });
    assert.equal(sel2.ok, true);
    assert.deepEqual(sel2.selectedPackages, sel1.selectedPackages);

    // G12: digest conflict between src-a and src-b stops selection.
    const srcC = join(tmp, "src-c");
    const cRust = writePackageDir(srcC, "packages/rust/0.1.0", {
      ...pkgSpec,
      author: "different-author",
    });
    const idxC = writeSourceIndex(srcC, "src-c", [
      {
        autoSelect: true,
        location: "packages/rust/0.1.0",
        manifestDigest: cRust.pkg.manifestDigest,
        markers: cRust.markers,
        path: cRust.pkg.manifest.path,
        packageRevision: cRust.pkg.manifest.packageRevision,
        replaces: [],
      },
    ]);
    const xdgConflict = join(tmp, "xdg-conflict");
    const cfgConflict = writeSourcesConfig(xdgConflict, [
      { sourceId: "src-a", indexPath: idxA.indexPath, enabled: true },
      { sourceId: "src-c", indexPath: idxC.indexPath, enabled: true },
    ]);
    const selConflict = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: join(emptyStdlib, "index.canonical.json"),
      userSourcesConfigPath: cfgConflict,
    });
    assert.equal(selConflict.ok, false);
    assert.equal(selConflict.reason, "package_digest_conflict");

    // A match establishes the identity. Every enabled index must agree on it.
    const entry = JSON.parse(readFileSync(idxC.indexPath, "utf8")).packages[0];
    const differentMarkers = entry.markers.map(m => ({ ...m, filename: "other.toml" }));
    for (const [props, reason] of [
      [{ markers: differentMarkers }, "package_digest_conflict"],
      [{ autoSelect: false }, "package_digest_conflict"],
      [{ markers: differentMarkers, manifestDigest: aRust.pkg.manifestDigest }, "package_index_mismatch"],
    ]) {
      writeSourceIndex(srcC, "src-c", [{ ...entry, ...props }]);
      const result = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(emptyStdlib, "index.canonical.json"),
        userSourcesConfigPath: cfgConflict,
      });
      assert.equal(result.reason, reason);
    }

    const replacement = {
      capabilityRef: entry.markers[0].capabilityRef,
      builtinType: "sqf.builtin/node-marker",
      builtinRevision: "1.0.0",
    };
    const choose = (approval, replaces) => {
      const index = writeSourceIndex(srcC, "src-c", [{ ...entry, replaces }]);
      const config = writeSourcesConfig(xdgConflict, [{
        sourceId: "src-c", indexPath: index.indexPath, enabled: true,
        approvedReplacementIndexDigest: approval === "exact" ? index.digest : approval,
      }]);
      return selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(emptyStdlib, "index.canonical.json"),
        userSourcesConfigPath: config,
      });
    };
    // Selection checks operator approval. Catalog construction separately
    // verifies the actual target and filename match.
    assert.equal(choose(undefined, [replacement]).reason, "catalog_unauthorized_replacement");
    assert.equal(choose(entry.manifestDigest, [replacement]).reason, "catalog_unauthorized_replacement");
    assert.equal(choose("exact", [replacement]).ok, true);
    assert.equal(choose("exact", [replacement, replacement]).reason, "source_index_invalid");

    // Restore permission before cleanup.
    chmodSync(join(aZig.pkgDir, "materials/doc.txt"), 0o644);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  }
});

test("G14 CLI rejects legacy --go-pack, --pack-catalog, and extra args; ignores product-local sources.json", () => {
  const repo = makeTempRepo({
    ".sqf/sources.json": JSON.stringify({
      schema: "ext-sources/1",
      sources: [{ sourceId: "evil", indexPath: "/nonexistent/index.canonical.json", enabled: true }],
    }),
    "package.json": '{"name":"demo","private":true}\n',
  });
  const xdg = mkdtempSync(join(tmpdir(), "sqf-xdg-empty-"));
  try {
    for (const args of [
      ["suggest", "--go-pack", "/abs/path"],
      ["suggest", "--pack-catalog", "/abs/path"],
      ["suggest", "--unknown"],
      ["suggest", "extra"],
    ]) {
      const res = runCli(repo, args, { XDG_CONFIG_HOME: xdg });
      assert.equal(res.status, 2, `args=${JSON.stringify(args)}`);
      assert.equal(res.stdout, "");
      assert.match(res.stderr, /usage: sqf suggest/);
    }

    // Product-local .sqf/sources.json must NOT be loaded or cause failure!
    const okRes = runCli(repo, ["suggest"], { XDG_CONFIG_HOME: xdg });
    assert.equal(okRes.status, 0, okRes.stderr);
    const latest = readAndVerifyLatestRun(repo);
    assert.equal(latest.ok, true);
    const report = JSON.parse(readFileSync(join(latest.runDir, "report.json"), "utf8"));
    assert.equal(
      report.selection.checkedSources.some((s) => s.sourceId === "evil"),
      false,
    );
  } finally {
    rmSync(repo, { recursive: true, force: true });
    rmSync(xdg, { recursive: true, force: true });
  }
});

test("G08 F01 preserves unbound-hint-identity without worktreeRoot binding", () => {
  const hint = classifySubjectIdentity({ id: "example.invalid/demo", source: "go-mod" });
  assert.equal(hint.kind, "hint");
  const rejected = verifyIdentityAgainstBootstrap(hint, "example.invalid/demo", false);
  assert.equal(rejected.kind, "rejected");
  assert.equal(rejected.reason, "unbound-hint-identity");

  const bound = verifyIdentityAgainstBootstrap(hint, "example.invalid/demo", true);
  assert.equal(bound.kind, "verified");
});

test("G05 sources.json and index validation reject duplicate/reserved sourceId, relative path, traversal, unknown keys", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-src-neg-"));
  try {
    const cfg = join(tmp, "sources.json");

    // Reserved sourceId
    writeFileSync(
      cfg,
      JSON.stringify({
        schema: "ext-sources/1",
        sources: [{ sourceId: "sqf-stdlib", indexPath: "/tmp/index.json", enabled: true }],
      }),
    );
    const r1 = loadUserSourcesConfig(cfg);
    assert.equal(r1.ok, false);
    assert.equal(r1.reason, "source_duplicate_id");

    // Unknown key
    writeFileSync(cfg, JSON.stringify({ schema: "ext-sources/1", sources: [], extra: 1 }));
    const r2 = loadUserSourcesConfig(cfg);
    assert.equal(r2.ok, false);
    assert.equal(r2.reason, "source_schema_invalid");

    // Traversal in index path
    writeFileSync(
      cfg,
      JSON.stringify({
        schema: "ext-sources/1",
        sources: [{ sourceId: "org", indexPath: "/tmp/../evil/index.json", enabled: true }],
      }),
    );
    const r3 = loadUserSourcesConfig(cfg);
    assert.equal(r3.ok, false);
    assert.equal(r3.reason, "source_invalid_path");

    // Duplicate entries in index
    const idxDir = join(tmp, "idx");
    mkdirSync(idxDir, { recursive: true });
    const entry = {
      autoSelect: true,
      location: "pkg/0.1.0",
      manifestDigest: `sha256:${"a".repeat(64)}`,
      markers: [
        {
          capabilityRef: "org.example/p/m@0.1.0",
          filename: "m.toml",
          label: "M",
          operator: "regular-file-name",
          revision: "0.1.0",
          type: "org.example/m",
        },
      ],
      packageRevision: "0.1.0",
      path: "org.example/p",
      replaces: [],
    };
    const idxPath = join(idxDir, "index.canonical.json");
    writeFileSync(
      idxPath,
      JSON.stringify({ schema: "ext-source-index/1", sourceId: "org", packages: [entry, entry] }),
    );
    const r4 = loadSourceIndex({ sourceId: "org", indexPath: idxPath, kind: "user-config" });
    assert.equal(r4.ok, false);
    assert.equal(r4.reason, "source_index_duplicate_entry");

    // Absent user sources file is valid empty list.
    const r5 = loadUserSourcesConfig(join(tmp, "missing-dir", "sources.json"));
    assert.equal(r5.ok, true);
    assert.deepEqual(r5.sources, []);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("G10 runtime src/ contains zero Go-specific pilot constants or flags", () => {
  const forbidden = [
    "GO_PACK_PILOT_PIN",
    "goPackPath",
    "externalGoMarker",
    "--go-pack",
    "--pack-catalog",
    "sqf.stdlib/go",
    "9cacb0e277763aa883b72aea25c5050d3fa763da3eeca579da345f970496577c",
  ];
  const srcSuggest = resolve(process.cwd(), "src/suggest");
  const files = ["types.ts", "catalog.ts", "discover.ts", "format.ts", "run.ts", "sources.ts", "pack-loader.ts", "select.ts", "index.ts"];
  for (const f of files) {
    const content = readFileSync(join(srcSuggest, f), "utf8");
    for (const token of forbidden) {
      assert.equal(content.includes(token), false, `Found forbidden token '${token}' in src/suggest/${f}`);
    }
  }
  const cli = readFileSync(resolve(process.cwd(), "src/cli.ts"), "utf8");
  for (const token of forbidden) {
    assert.equal(cli.includes(token), false, `Found forbidden token '${token}' in src/cli.ts`);
  }
});
