import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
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
  BUNDLED_STDLIB_APPROVED_REPLACEMENT_INDEX_DIGEST,
  BUNDLED_STDLIB_SOURCE_ID,
  loadUserSourcesConfig,
  selectAndLoadPackagesForSubject,
} from "../dist/suggest/index.js";

const CLI = resolve(process.cwd(), "dist/cli.js");
const BUNDLED_STDLIB_DIR = resolve(process.cwd(), "packs/stdlib");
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

function makeTempRepo(files) {
  const root = mkdtempSync(join(tmpdir(), "sqf-parity-repo-"));
  git(root, "init", "-q", "-b", "main", "--object-format=sha256");
  for (const [rel, content] of Object.entries(files)) {
    const abs = join(root, rel);
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, content);
  }
  git(root, "add", "-f", "--", ...Object.keys(files));
  git(
    root,
    "-c",
    "user.name=SQF Test",
    "-c",
    "user.email=test@example.invalid",
    "commit",
    "--no-gpg-sign",
    "-qm",
    "init",
  );
  return root;
}

function makeIsolatedEnv(baseDir) {
  const home = join(baseDir, "home");
  const xdg = join(baseDir, "xdg");
  mkdirSync(home, { recursive: true });
  mkdirSync(xdg, { recursive: true });
  return { home, xdg, env: { ...process.env, HOME: home, XDG_CONFIG_HOME: xdg } };
}

function runCli(cwd, args, env) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
    env,
  });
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
  const bytes = canonicalizeSdkJsonBytes({
    packages,
    schema: "ext-source-index/1",
    sourceId,
  });
  const digest = computeSdkDigest(bytes);
  const indexPath = join(sourceRoot, "index.canonical.json");
  writeFileSync(indexPath, bytes);
  if (opts.writeDetachedSha256) {
    writeFileSync(join(sourceRoot, "index.sha256"), `${digest}\n`);
  }
  return { indexPath, digest };
}

function writeSourcesConfig(xdgDir, payload) {
  const cfgDir = join(xdgDir, "sqf");
  mkdirSync(cfgDir, { recursive: true });
  const cfgPath = join(cfgDir, "sources.json");
  writeFileSync(cfgPath, JSON.stringify(payload, null, 2));
  return cfgPath;
}

function makeCustomGoSpec(path = "org.custom/go-tools", revision = "1.0.0", author = "custom-pub") {
  return {
    path,
    packageRevision: revision,
    author,
    platforms: ["linux/amd64", "darwin/arm64"],
    capabilities: [
      {
        localId: "go-mod",
        revision,
        marker: {
          type: `${path.split("/")[0]}/go-mod`,
          revision,
          filename: "go.mod",
          label: "GoCustom",
        },
      },
    ],
    materials: [
      {
        id: "note",
        role: "documentation",
        mediaType: "text/plain",
        path: "materials/note.txt",
        bytes: enc("custom go marker\n"),
      },
    ],
  };
}

function makeIndexEntry(pkgInfo, relLocation, replaces = []) {
  return {
    autoSelect: true,
    location: relLocation,
    manifestDigest: pkgInfo.pkg.manifestDigest,
    markers: pkgInfo.markers,
    packageRevision: pkgInfo.pkg.manifest.packageRevision,
    path: pkgInfo.pkg.manifest.path,
    replaces,
  };
}

test("parity: pinned bundled approval matches current packs/stdlib index digest", () => {
  const bytes = readFileSync(join(BUNDLED_STDLIB_DIR, "index.canonical.json"));
  const actualDigest = computeSdkDigest(bytes);
  assert.equal(actualDigest, BUNDLED_STDLIB_APPROVED_REPLACEMENT_INDEX_DIGEST);
});

test("parity: zero-config CLI with go.mod keeps expected suggestion with no trust/activation/execution", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-parity-zero-"));
  const repo = makeTempRepo({ "go.mod": "module example.invalid/demo\n\ngo 1.24\n" });
  try {
    const { env } = makeIsolatedEnv(tmp);
    const res = runCli(repo, ["suggest"], env);
    assert.equal(res.status, 0, res.stderr);

    const latest = readAndVerifyLatestRun(repo);
    assert.equal(latest.ok, true);
    const report = JSON.parse(readFileSync(join(latest.runDir, "report.json"), "utf8"));

    assert.equal(report.catalog.origin, "builtin+external-declarative");
    assert.equal(report.suggestions.length, 1);
    const sug = report.suggestions[0];
    assert.equal(sug.filename, "go.mod");
    assert.equal(sug.origin, "external-declarative");
    assert.equal(sug.externalPackage.sourceId, BUNDLED_STDLIB_SOURCE_ID);
    assert.equal(sug.externalPackage.trusted, false);
    assert.equal(sug.externalPackage.activated, false);
    assert.equal(sug.externalPackage.executionAvailable, false);
    assert.deepEqual(sug.externalPackage.grantedRights, []);
    assert.equal(sug.externalPackage.outcome, null);
    assert.equal(report.productCodeExecuted, false);
    assert.equal(report.networkUsed, false);
    assert.equal(report.lockModified, false);
    assert.deepEqual(report.executedActions, []);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  }
});

test("parity: replacement approval is symmetric across bundled and user-config channels", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-parity-sym-"));
  const repo = makeTempRepo({ "go.mod": "module example.invalid/demo\n\ngo 1.24\n" });
  try {
    const captured = captureLocalSubject({ startDir: repo });
    assert.equal(captured.ok, true);

    const bundledCopy = join(tmp, "bundled");
    const userCopy = join(tmp, "user");
    cpSync(BUNDLED_STDLIB_DIR, bundledCopy, { recursive: true });
    cpSync(BUNDLED_STDLIB_DIR, userCopy, { recursive: true });

    const orig = JSON.parse(readFileSync(join(BUNDLED_STDLIB_DIR, "index.canonical.json"), "utf8"));
    const userIndexBytes = canonicalizeSdkJsonBytes({ ...orig, sourceId: "aaa-local" });
    const userIndexDigest = computeSdkDigest(userIndexBytes);
    writeFileSync(join(userCopy, "index.canonical.json"), userIndexBytes);
    writeFileSync(join(userCopy, "index.sha256"), `${userIndexDigest}\n`);

    const bundledIndexBytes = readFileSync(join(bundledCopy, "index.canonical.json"));
    const bundledIndexDigest = computeSdkDigest(bundledIndexBytes);

    const emptyBundled = join(tmp, "empty-bundled");
    writeSourceIndex(emptyBundled, BUNDLED_STDLIB_SOURCE_ID, [], { writeDetachedSha256: true });

    const wrongDigest = `sha256:${"0".repeat(64)}`;

    // 1. Missing approval -> rejected in both channels.
    {
      const b = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(bundledCopy, "index.canonical.json"),
        bundledStdlibApprovedReplacementIndexDigest: null,
        userSourcesConfigPath: null,
      });
      const cfg = writeSourcesConfig(join(tmp, "xdg-none"), {
        schema: "ext-sources/1",
        includeBundledStdlib: false,
        sources: [{ sourceId: "aaa-local", indexPath: join(userCopy, "index.canonical.json"), enabled: true }],
      });
      const u = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(emptyBundled, "index.canonical.json"),
        userSourcesConfigPath: cfg,
      });
      assert.equal(b.ok, false);
      assert.equal(b.reason, "catalog_unauthorized_replacement");
      assert.equal(u.ok, false);
      assert.equal(u.reason, "catalog_unauthorized_replacement");
    }

    // 2. Wrong approval -> rejected in both channels.
    {
      const b = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(bundledCopy, "index.canonical.json"),
        bundledStdlibApprovedReplacementIndexDigest: wrongDigest,
        userSourcesConfigPath: null,
      });
      const cfg = writeSourcesConfig(join(tmp, "xdg-wrong"), {
        schema: "ext-sources/1",
        includeBundledStdlib: false,
        sources: [{
          sourceId: "aaa-local",
          indexPath: join(userCopy, "index.canonical.json"),
          enabled: true,
          approvedReplacementIndexDigest: wrongDigest,
        }],
      });
      const u = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(emptyBundled, "index.canonical.json"),
        userSourcesConfigPath: cfg,
      });
      assert.equal(b.ok, false);
      assert.equal(b.reason, "catalog_unauthorized_replacement");
      assert.equal(u.ok, false);
      assert.equal(u.reason, "catalog_unauthorized_replacement");
    }

    // 3. Valid exact approval -> accepted in both channels, zero authority granted.
    {
      const b = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(bundledCopy, "index.canonical.json"),
        bundledStdlibApprovedReplacementIndexDigest: bundledIndexDigest,
        userSourcesConfigPath: null,
      });
      const cfg = writeSourcesConfig(join(tmp, "xdg-ok"), {
        schema: "ext-sources/1",
        includeBundledStdlib: false,
        sources: [{
          sourceId: "aaa-local",
          indexPath: join(userCopy, "index.canonical.json"),
          enabled: true,
          approvedReplacementIndexDigest: userIndexDigest,
        }],
      });
      const u = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(emptyBundled, "index.canonical.json"),
        userSourcesConfigPath: cfg,
      });
      assert.equal(b.ok, true);
      assert.equal(u.ok, true);
      const bCat = buildMarkerCatalog({ includeBuiltin: true, externalPackages: b.catalogInputs });
      const uCat = buildMarkerCatalog({ includeBuiltin: true, externalPackages: u.catalogInputs });
      assert.equal(bCat.ok, true);
      assert.equal(uCat.ok, true);
      for (const ref of [b.catalogInputs[0].sourceRef, u.catalogInputs[0].sourceRef]) {
        assert.equal(ref.trusted, false);
        assert.equal(ref.activated, false);
        assert.equal(ref.executionAvailable, false);
        assert.deepEqual(ref.grantedRights, []);
        assert.equal(ref.outcome, null);
      }
    }

    // 4. Updating index + detached index.sha256 does NOT renew stale approval in either channel.
    {
      const updatedPkgs = orig.packages.map((p) => ({
        ...p,
        markers: p.markers.map((m) => ({ ...m, label: "GoUpdated" })),
      }));
      const bNew = writeSourceIndex(bundledCopy, BUNDLED_STDLIB_SOURCE_ID, updatedPkgs, { writeDetachedSha256: true });
      const uNew = writeSourceIndex(userCopy, "aaa-local", updatedPkgs, { writeDetachedSha256: true });
      assert.notEqual(bNew.digest, bundledIndexDigest);
      assert.notEqual(uNew.digest, userIndexDigest);

      const b = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: bNew.indexPath,
        bundledStdlibApprovedReplacementIndexDigest: bundledIndexDigest,
        userSourcesConfigPath: null,
      });
      const cfg = writeSourcesConfig(join(tmp, "xdg-stale"), {
        schema: "ext-sources/1",
        includeBundledStdlib: false,
        sources: [{
          sourceId: "aaa-local",
          indexPath: uNew.indexPath,
          enabled: true,
          approvedReplacementIndexDigest: userIndexDigest,
        }],
      });
      const u = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(emptyBundled, "index.canonical.json"),
        userSourcesConfigPath: cfg,
      });
      assert.equal(b.ok, false);
      assert.equal(b.reason, "catalog_unauthorized_replacement");
      assert.equal(u.ok, false);
      assert.equal(u.reason, "catalog_unauthorized_replacement");
    }

    // 5. Sources without replacements require NO approval in either channel.
    {
      const noRepBundled = join(tmp, "norep-bundled");
      const noRepUser = join(tmp, "norep-user");
      const spec = {
        path: "org.example/rust-check",
        packageRevision: "0.1.0",
        author: "example",
        platforms: ["linux/amd64"],
        capabilities: [{
          localId: "cargo",
          revision: "0.1.0",
          marker: { type: "org.example/cargo", revision: "0.1.0", filename: "Cargo.toml", label: "Rust" },
        }],
        materials: [],
      };
      const pB = writePackageDir(noRepBundled, "packages/rust/0.1.0", spec);
      const pU = writePackageDir(noRepUser, "packages/rust/0.1.0", spec);
      const iB = writeSourceIndex(noRepBundled, BUNDLED_STDLIB_SOURCE_ID, [makeIndexEntry(pB, "packages/rust/0.1.0")], { writeDetachedSha256: true });
      const iU = writeSourceIndex(noRepUser, "rust-src", [makeIndexEntry(pU, "packages/rust/0.1.0")]);
      const rustRepo = makeTempRepo({ "Cargo.toml": "[package]\nname = \"demo\"\n" });
      try {
        const rustSubject = captureLocalSubject({ startDir: rustRepo }).subject;
        const b = selectAndLoadPackagesForSubject({
          subject: rustSubject,
          bundledStdlibIndexPath: iB.indexPath,
          bundledStdlibApprovedReplacementIndexDigest: null,
          userSourcesConfigPath: null,
        });
        const cfg = writeSourcesConfig(join(tmp, "xdg-norep"), {
          schema: "ext-sources/1",
          includeBundledStdlib: false,
          sources: [{ sourceId: "rust-src", indexPath: iU.indexPath, enabled: true }],
        });
        const u = selectAndLoadPackagesForSubject({
          subject: rustSubject,
          bundledStdlibIndexPath: join(tmp, "absent/index.canonical.json"),
          userSourcesConfigPath: cfg,
        });
        assert.equal(b.ok, true);
        assert.equal(u.ok, true);
      } finally {
        rmSync(rustRepo, { recursive: true, force: true });
      }
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  }
});

test("parity: includeBundledStdlib=false skips filesystem access, allows custom namespace replacement, and keeps strict validation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-parity-optout-"));
  const repo = makeTempRepo({ "go.mod": "module example.invalid/demo\n\ngo 1.24\n" });
  try {
    const captured = captureLocalSubject({ startDir: repo });
    assert.equal(captured.ok, true);

    // 1. Physically absent bundled directory + custom publisher package replacing builtin Go marker.
    const customSrc = join(tmp, "custom-src");
    const customPkg = writePackageDir(customSrc, "packages/go-tools/1.0.0", makeCustomGoSpec());
    const customIdx = writeSourceIndex(customSrc, "custom-org", [
      makeIndexEntry(customPkg, "packages/go-tools/1.0.0", [
        {
          capabilityRef: customPkg.markers[0].capabilityRef,
          builtinType: "sqf.builtin/go-marker",
          builtinRevision: "1.0.0",
        },
      ]),
    ]);

    const { xdg, env } = makeIsolatedEnv(tmp);
    writeSourcesConfig(xdg, {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [{
        sourceId: "custom-org",
        indexPath: customIdx.indexPath,
        enabled: true,
        approvedReplacementIndexDigest: customIdx.digest,
      }],
    });

    const absentBundled = join(tmp, "does-not-exist", "index.canonical.json");
    const sel = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absentBundled,
      env,
    });
    assert.equal(sel.ok, true);
    assert.deepEqual(
      sel.checkedSources.find((s) => s.sourceId === BUNDLED_STDLIB_SOURCE_ID),
      { sourceId: BUNDLED_STDLIB_SOURCE_ID, kind: "bundled-stdlib", enabled: false },
    );
    assert.equal(sel.selectedPackages[0].selectedSourceId, "custom-org");
    assert.equal(sel.selectedPackages[0].path, "org.custom/go-tools");

    // Same scenario via real CLI (uses bundled source in package, disabled by user sources.json).
    const cliRes = runCli(repo, ["suggest"], env);
    assert.equal(cliRes.status, 0, cliRes.stderr);
    const latest = readAndVerifyLatestRun(repo);
    assert.equal(latest.ok, true);
    const report = JSON.parse(readFileSync(join(latest.runDir, "report.json"), "utf8"));
    assert.equal(report.suggestions.length, 1);
    assert.equal(report.suggestions[0].externalPackage.sourceId, "custom-org");
    assert.equal(report.suggestions[0].externalPackage.packagePath, "org.custom/go-tools");
    assert.equal(report.suggestions[0].externalPackage.trusted, false);
    assert.equal(
      report.selection.checkedSources.find((s) => s.sourceId === BUNDLED_STDLIB_SOURCE_ID).enabled,
      false,
    );

    // 2. Unreadable (chmod 0o000) bundled dir is never read when disabled.
    const lockedDir = join(tmp, "locked-bundled");
    mkdirSync(lockedDir, { recursive: true });
    writeFileSync(join(lockedDir, "index.canonical.json"), "{corrupted");
    chmodSync(lockedDir, 0o000);
    try {
      const selLocked = selectAndLoadPackagesForSubject({
        subject: captured.subject,
        bundledStdlibIndexPath: join(lockedDir, "index.canonical.json"),
        env,
      });
      assert.equal(selLocked.ok, true);
    } finally {
      chmodSync(lockedDir, 0o755);
    }

    // 3. Enabled missing or corrupted bundled source gives explicit error.
    const missingEnabled = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absentBundled,
      bundledStdlibEnabled: true,
      userSourcesConfigPath: null,
    });
    assert.equal(missingEnabled.ok, false);
    assert.equal(missingEnabled.reason, "source_index_unavailable");

    const corruptDir = join(tmp, "corrupt-bundled");
    mkdirSync(corruptDir, { recursive: true });
    writeFileSync(join(corruptDir, "index.canonical.json"), "{not-json");
    writeFileSync(join(corruptDir, "index.sha256"), `${computeSdkDigest(enc("{not-json"))}\n`);
    const corruptEnabled = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: join(corruptDir, "index.canonical.json"),
      bundledStdlibEnabled: true,
      userSourcesConfigPath: null,
    });
    assert.equal(corruptEnabled.ok, false);
    assert.equal(corruptEnabled.reason, "source_index_invalid");

    // 4. Empty sources with includeBundledStdlib=false keeps builtin descriptive markers.
    const emptyIso = makeIsolatedEnv(join(tmp, "empty-cli"));
    writeSourcesConfig(emptyIso.xdg, {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [],
    });
    const emptyRes = runCli(repo, ["suggest"], emptyIso.env);
    assert.equal(emptyRes.status, 0, emptyRes.stderr);
    const emptyLatest = readAndVerifyLatestRun(repo);
    const emptyReport = JSON.parse(readFileSync(join(emptyLatest.runDir, "report.json"), "utf8"));
    assert.equal(emptyReport.catalog.origin, "builtin-descriptive");
    assert.equal(emptyReport.suggestions.length, 1);
    assert.equal(emptyReport.suggestions[0].origin, "builtin-descriptive");
    assert.equal(emptyReport.suggestions[0].type, "sqf.builtin/go-marker");

    // 5. Invalid type for includeBundledStdlib rejected strictly.
    for (const badVal of ["false", 0, null, []]) {
      const cfg = writeSourcesConfig(join(tmp, "bad-type"), {
        schema: "ext-sources/1",
        includeBundledStdlib: badVal,
        sources: [],
      });
      const parsed = loadUserSourcesConfig(cfg);
      assert.equal(parsed.ok, false);
      assert.equal(parsed.reason, "source_schema_invalid");
    }
    const badIso = makeIsolatedEnv(join(tmp, "bad-cli"));
    writeSourcesConfig(badIso.xdg, {
      schema: "ext-sources/1",
      includeBundledStdlib: "false",
      sources: [],
    });
    const badCli = runCli(repo, ["suggest"], badIso.env);
    assert.equal(badCli.status, 1);

    // 6. Product-local .sqf/sources.json setting includeBundledStdlib=false is ignored.
    const spoofRepo = makeTempRepo({
      "go.mod": "module example.invalid/demo\n\ngo 1.24\n",
      ".sqf/sources.json": JSON.stringify({
        schema: "ext-sources/1",
        includeBundledStdlib: false,
        sources: [],
      }),
    });
    try {
      const cleanIso = makeIsolatedEnv(join(tmp, "spoof-cli"));
      const spoofRes = runCli(spoofRepo, ["suggest"], cleanIso.env);
      assert.equal(spoofRes.status, 0, spoofRes.stderr);
      const spoofLatest = readAndVerifyLatestRun(spoofRepo);
      const spoofReport = JSON.parse(readFileSync(join(spoofLatest.runDir, "report.json"), "utf8"));
      assert.equal(spoofReport.catalog.origin, "builtin+external-declarative");
      assert.equal(spoofReport.suggestions[0].externalPackage.sourceId, BUNDLED_STDLIB_SOURCE_ID);
    } finally {
      rmSync(spoofRepo, { recursive: true, force: true });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  }
});

test("parity: mirrors, order permutation, disabling sole approved source, and conflict detection", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-parity-mirrors-"));
  const repo = makeTempRepo({ "go.mod": "module example.invalid/demo\n\ngo 1.24\n" });
  try {
    const captured = captureLocalSubject({ startDir: repo });
    assert.equal(captured.ok, true);

    const spec = makeCustomGoSpec("org.mirror/go-tools", "1.0.0", "mirror-pub");
    const srcA = join(tmp, "src-a");
    const srcB = join(tmp, "src-b");
    const pA = writePackageDir(srcA, "packages/go/1.0.0", spec);
    const pB = writePackageDir(srcB, "packages/go/1.0.0", spec);
    const rep = [{
      capabilityRef: pA.markers[0].capabilityRef,
      builtinType: "sqf.builtin/go-marker",
      builtinRevision: "1.0.0",
    }];
    const iA = writeSourceIndex(srcA, "alpha", [makeIndexEntry(pA, "packages/go/1.0.0", rep)]);
    const iB = writeSourceIndex(srcB, "zeta", [makeIndexEntry(pB, "packages/go/1.0.0", rep)]);
    const absent = join(tmp, "absent/index.canonical.json");

    // Identical mirrors where ONLY zeta is approved; order permutation produces identical selection.
    const cfgAB = writeSourcesConfig(join(tmp, "ab"), {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [
        { sourceId: "alpha", indexPath: iA.indexPath, enabled: true },
        { sourceId: "zeta", indexPath: iB.indexPath, enabled: true, approvedReplacementIndexDigest: iB.digest },
      ],
    });
    const cfgBA = writeSourcesConfig(join(tmp, "ba"), {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [
        { sourceId: "zeta", indexPath: iB.indexPath, enabled: true, approvedReplacementIndexDigest: iB.digest },
        { sourceId: "alpha", indexPath: iA.indexPath, enabled: true },
      ],
    });
    const resAB = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absent,
      userSourcesConfigPath: cfgAB,
    });
    const resBA = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absent,
      userSourcesConfigPath: cfgBA,
    });
    assert.equal(resAB.ok, true);
    assert.equal(resBA.ok, true);
    assert.deepEqual(resAB.selectedPackages, resBA.selectedPackages);
    assert.equal(resAB.selectedPackages[0].selectedSourceId, "alpha");
    assert.deepEqual(resAB.selectedPackages[0].mirrorSourceIds, ["alpha", "zeta"]);

    // Disabling the sole approved source (zeta) revokes approval immediately.
    const cfgZetaOff = writeSourcesConfig(join(tmp, "zeta-off"), {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [
        { sourceId: "alpha", indexPath: iA.indexPath, enabled: true },
        { sourceId: "zeta", indexPath: iB.indexPath, enabled: false, approvedReplacementIndexDigest: iB.digest },
      ],
    });
    const resOff = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absent,
      userSourcesConfigPath: cfgZetaOff,
    });
    assert.equal(resOff.ok, false);
    assert.equal(resOff.reason, "catalog_unauthorized_replacement");

    // Conflicting replaces between mirrors -> package_replacement_conflict.
    const srcNoRep = join(tmp, "src-norep");
    const pNoRep = writePackageDir(srcNoRep, "packages/go/1.0.0", spec);
    const iNoRep = writeSourceIndex(srcNoRep, "beta", [makeIndexEntry(pNoRep, "packages/go/1.0.0", [])]);
    const cfgRepConflict = writeSourcesConfig(join(tmp, "rep-conflict"), {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [
        { sourceId: "alpha", indexPath: iA.indexPath, enabled: true, approvedReplacementIndexDigest: iA.digest },
        { sourceId: "beta", indexPath: iNoRep.indexPath, enabled: true },
      ],
    });
    const resRepConflict = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absent,
      userSourcesConfigPath: cfgRepConflict,
    });
    assert.equal(resRepConflict.ok, false);
    assert.equal(resRepConflict.reason, "package_replacement_conflict");

    // Two distinct claimants replacing the same builtin -> catalog_replacement_conflict.
    const srcClaim2 = join(tmp, "src-claim2");
    const pClaim2 = writePackageDir(srcClaim2, "packages/go2/1.0.0", makeCustomGoSpec("org.other/go-tools", "1.0.0", "other-pub"));
    const iClaim2 = writeSourceIndex(srcClaim2, "gamma", [
      makeIndexEntry(pClaim2, "packages/go2/1.0.0", [{
        capabilityRef: pClaim2.markers[0].capabilityRef,
        builtinType: "sqf.builtin/go-marker",
        builtinRevision: "1.0.0",
      }]),
    ]);
    const cfgTwoClaim = writeSourcesConfig(join(tmp, "two-claim"), {
      schema: "ext-sources/1",
      includeBundledStdlib: false,
      sources: [
        { sourceId: "alpha", indexPath: iA.indexPath, enabled: true, approvedReplacementIndexDigest: iA.digest },
        { sourceId: "gamma", indexPath: iClaim2.indexPath, enabled: true, approvedReplacementIndexDigest: iClaim2.digest },
      ],
    });
    const resTwoClaim = selectAndLoadPackagesForSubject({
      subject: captured.subject,
      bundledStdlibIndexPath: absent,
      userSourcesConfigPath: cfgTwoClaim,
    });
    assert.equal(resTwoClaim.ok, true);
    const catTwoClaim = buildMarkerCatalog({ includeBuiltin: true, externalPackages: resTwoClaim.catalogInputs });
    assert.equal(catTwoClaim.ok, false);
    assert.equal(catTwoClaim.reason, "catalog_replacement_conflict");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
    rmSync(repo, { recursive: true, force: true });
  }
});
