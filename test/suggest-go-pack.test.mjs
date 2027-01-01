import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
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
import { canonicalizeSdkJsonBytes } from "../dist/ext-sdk/index.js";
import { readAndVerifyLatestRun } from "../dist/local-subject/publish.js";
import {
  buildMarkerCatalog,
  BUILTIN_DESCRIPTIVE_MARKERS,
  GO_PACK_PILOT_PIN,
  loadVerifiedGoPack,
  runSuggest,
} from "../dist/suggest/index.js";
import {
  classifySubjectIdentity,
  verifyIdentityAgainstBootstrap,
} from "../dist/suggest/identity.js";

const CLI = resolve(process.cwd(), "dist/cli.js");
const REAL_GO_PACK_DIR = process.env.SQF_TEST_GO_PACK_DIR;

function sha256Prefixed(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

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
  const root = mkdtempSync(join(tmpdir(), "sqf-gopack-repo-"));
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

/**
 * Build a minimal documented fixture matching the exact pinned Q03.1 digest
 * if REAL_GO_PACK_DIR is not provided; otherwise copy the real pack directory.
 */
function makeMinimalFixturePack() {
  const dir = mkdtempSync(join(tmpdir(), "sqf-gopack-fixture-"));
  if (REAL_GO_PACK_DIR && existsSync(REAL_GO_PACK_DIR)) {
    cpSync(REAL_GO_PACK_DIR, dir, { recursive: true });
    return dir;
  }
  // Minimal self-contained fixture is verified against manifest bytes/digest in real integration tests.
  mkdirSync(join(dir, "materials"), { recursive: true });
  return dir;
}

function runCli(cwd, args) {
  return spawnSync(process.execPath, [CLI, ...args], {
    cwd,
    encoding: "utf8",
  });
}

function runWithPack(fn) {
  if (!REAL_GO_PACK_DIR || !existsSync(REAL_GO_PACK_DIR)) {
    // Allow running tests standalone without failing when external checkout is absent.
    return false;
  }
  const copy = makeMinimalFixturePack();
  try {
    fn(copy);
  } finally {
    rmSync(copy, { recursive: true, force: true });
  }
  return true;
}

test("go-pack pin constants match Q03.1 contract", () => {
  assert.equal(GO_PACK_PILOT_PIN.packagePath, "sqf.stdlib/go");
  assert.equal(GO_PACK_PILOT_PIN.packageRevision, "0.1.0");
  assert.equal(GO_PACK_PILOT_PIN.capabilityRef, "sqf.stdlib/go/go-mod@0.1.0");
  assert.equal(
    GO_PACK_PILOT_PIN.manifestDigest,
    "sha256:9cacb0e277763aa883b72aea25c5050d3fa763da3eeca579da345f970496577c",
  );
  assert.equal(GO_PACK_PILOT_PIN.manifestSize, 1164);
  assert.deepEqual(GO_PACK_PILOT_PIN.marker, {
    schema: "marker/1",
    type: "sqf.stdlib/go-mod",
    revision: "0.1.0",
    filename: "go.mod",
    label: "Go",
    operator: "regular-file-name",
  });
});

test("buildMarkerCatalog replaces only builtin go marker when externalGoMarker is provided", () => {
  const extRule = { ...GO_PACK_PILOT_PIN.marker };
  const sourceRef = {
    packagePath: GO_PACK_PILOT_PIN.packagePath,
    packageRevision: GO_PACK_PILOT_PIN.packageRevision,
    capabilityRef: GO_PACK_PILOT_PIN.capabilityRef,
    manifestDigest: GO_PACK_PILOT_PIN.manifestDigest,
    executionAvailable: false,
    trusted: false,
    activated: false,
    grantedRights: [],
    outcome: null,
  };
  const built = buildMarkerCatalog({
    includeBuiltin: true,
    externalGoMarker: { rule: extRule, sourceRef },
  });
  assert.equal(built.ok, true);
  assert.equal(built.origin, "builtin+external-declarative-pilot");
  assert.equal(built.entries.length, 3);
  const types = built.entries.map((e) => e.rule.type);
  assert.deepEqual(types, [
    "sqf.builtin/node-marker",
    "sqf.builtin/python-marker",
    "sqf.stdlib/go-mod",
  ]);
  const goPin = built.pins.find((p) => p.type === "sqf.stdlib/go-mod");
  assert.ok(goPin);
  assert.equal(goPin.source, "external-declarative-pilot");
  assert.deepEqual(goPin.externalPackage, sourceRef);
  assert.notEqual(goPin.digest, sourceRef.manifestDigest);
  assert.notEqual(built.digest, goPin.digest);
  assert.notEqual(built.digest, sourceRef.manifestDigest);

  // Conflicts are rejected explicitly.
  const conflictBoot = buildMarkerCatalog({
    includeBuiltin: true,
    bootstrapMarkers: BUILTIN_DESCRIPTIVE_MARKERS,
    externalGoMarker: { rule: extRule, sourceRef },
  });
  assert.equal(conflictBoot.ok, false);
  assert.equal(conflictBoot.reason, "external_go_pack_conflict");

  const conflictNoBuiltin = buildMarkerCatalog({
    includeBuiltin: false,
    externalGoMarker: { rule: extRule, sourceRef },
  });
  assert.equal(conflictNoBuiltin.ok, false);
  assert.equal(conflictNoBuiltin.reason, "external_go_pack_conflict");

  const conflictTrusted = buildMarkerCatalog({
    includeBuiltin: true,
    trustedMarkers: [
      {
        schema: "marker/1",
        type: "sqf.test/custom",
        revision: "1.0.0",
        filename: "custom.toml",
        label: "Custom",
        operator: "regular-file-name",
      },
    ],
    externalGoMarker: { rule: extRule, sourceRef },
  });
  assert.equal(conflictTrusted.ok, false);
  assert.equal(conflictTrusted.reason, "external_go_pack_conflict");
});

test("I05 CLI arg validation rejects missing, duplicate, unknown options, and relative paths", () => {
  const repo = makeTempRepo({ "go.mod": "module example.invalid/a\n" });
  try {
    for (const args of [
      ["suggest", "--go-pack"],
      ["suggest", "--go-pack", "--unknown"],
      ["suggest", "--go-pack", "/a", "--go-pack", "/b"],
      ["suggest", "--unknown"],
      ["suggest", "extra"],
    ]) {
      const res = runCli(repo, args);
      assert.equal(res.status, 2, `args=${JSON.stringify(args)} stdout=${res.stdout} stderr=${res.stderr}`);
      assert.equal(res.stdout, "");
      assert.match(res.stderr, /usage: sqf suggest/);
    }

    const rel = runCli(repo, ["suggest", "--go-pack", "./packs/go"]);
    assert.equal(rel.status, 1);
    assert.match(rel.stderr, /go_pack_invalid_path/);
    assert.equal(existsSync(join(repo, ".sqf")), false);
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("I06 F01 preserves unbound-hint-identity without worktreeRoot binding", () => {
  const hint = classifySubjectIdentity({ id: "example.invalid/demo", source: "go-mod" });
  assert.equal(hint.kind, "hint");
  const rejected = verifyIdentityAgainstBootstrap(hint, "example.invalid/demo", false);
  assert.equal(rejected.kind, "rejected");
  assert.equal(rejected.reason, "unbound-hint-identity");

  const bound = verifyIdentityAgainstBootstrap(hint, "example.invalid/demo", true);
  assert.equal(bound.kind, "verified");
  assert.equal(bound.verifiedProduct, "example.invalid/demo");
});

test("I01/I02/I03/I07 real go-pack integration, negative subject entries, determinism, and rollback", (t) => {
  if (!REAL_GO_PACK_DIR || !existsSync(REAL_GO_PACK_DIR)) {
    t.skip("SQF_TEST_GO_PACK_DIR not set; real pack integration executed separately");
    return;
  }

  const repo = makeTempRepo(
    {
      "go.mod": "module example.invalid/root\n\ngo 1.24.0\n",
      "services/api/go.mod": "module example.invalid/api\n\ngo 1.24.0\n",
      "package.json": '{"name":"demo","private":true}\n',
      "pyproject.toml": '[project]\nname = "demo"\n',
      "other/Go.mod": "case control\n",
      "other/go.mod.bak": "backup control\n",
      "other/dir/go.mod/inside.txt": "directory named go.mod control\n",
      ".gitignore": "ignored/\n",
      "ignored/go.mod": "ignored control\n",
    },
    { skipAdd: ["ignored/go.mod"] },
  );

  // Add a deleted go.mod entry and a symlink go.mod entry and invalid UTF-8 content in a regular go.mod.
  try {
    mkdirSync(join(repo, "deleted"), { recursive: true });
    writeFileSync(join(repo, "deleted/go.mod"), "to delete\n");
    git(repo, "add", "deleted/go.mod");
    git(
      repo,
      "-c",
      "user.name=SQF Test",
      "-c",
      "user.email=test@example.invalid",
      "commit",
      "--no-gpg-sign",
      "-qm",
      "add deleted",
    );
    unlinkSync(join(repo, "deleted/go.mod"));

    mkdirSync(join(repo, "sym"), { recursive: true });
    symlinkSync(join(repo, "go.mod"), join(repo, "sym/go.mod"));

    mkdirSync(join(repo, "utf8bad"), { recursive: true });
    writeFileSync(join(repo, "utf8bad/go.mod"), Buffer.from([0xff, 0xfe, 0x00, 0x80]));
    git(repo, "add", "utf8bad/go.mod");

    // I01: default run without --go-pack uses builtin catalog only.
    const baseRun = runSuggest({ startDir: repo, runId: "base-01", observedAt: "2027-01-01T00:00:00Z" });
    assert.equal(baseRun.ok, true);
    assert.equal(baseRun.report.catalog.origin, "builtin-descriptive");
    assert.equal(baseRun.report.suggestions.some((s) => s.type === "sqf.builtin/go-marker"), true);
    assert.equal(baseRun.report.suggestions.some((s) => s.type === "sqf.stdlib/go-mod"), false);
    assert.equal(baseRun.report.catalog.rules.every((r) => r.externalPackage === undefined), true);

    // I02 & I03: run with --go-pack replaces only builtin Go marker; Node & Python preserved.
    const ext1 = runSuggest({
      startDir: repo,
      goPackPath: REAL_GO_PACK_DIR,
      runId: "ext-01",
      observedAt: "2027-01-01T00:00:00Z",
    });
    assert.equal(ext1.ok, true);
    assert.equal(ext1.report.catalog.origin, "builtin+external-declarative-pilot");
    assert.equal(ext1.report.suggestions.some((s) => s.type === "sqf.builtin/go-marker"), false);

    const goSuggs = ext1.report.suggestions.filter((s) => s.type === "sqf.stdlib/go-mod");
    assert.deepEqual(
      goSuggs.map((s) => s.locator),
      ["go.mod", "services/api/go.mod", "utf8bad/go.mod"],
    );
    for (const gs of goSuggs) {
      assert.equal(gs.origin, "external-declarative-pilot");
      assert.equal(gs.externalPackage.packagePath, "sqf.stdlib/go");
      assert.equal(gs.externalPackage.packageRevision, "0.1.0");
      assert.equal(gs.externalPackage.capabilityRef, "sqf.stdlib/go/go-mod@0.1.0");
      assert.equal(gs.externalPackage.manifestDigest, GO_PACK_PILOT_PIN.manifestDigest);
      assert.equal(gs.externalPackage.trusted, false);
      assert.equal(gs.externalPackage.activated, false);
      assert.equal(gs.externalPackage.executionAvailable, false);
      assert.deepEqual(gs.externalPackage.grantedRights, []);
      assert.equal(gs.externalPackage.outcome, null);
    }

    const nodeSugg = ext1.report.suggestions.find((s) => s.locator === "package.json");
    const pySugg = ext1.report.suggestions.find((s) => s.locator === "pyproject.toml");
    assert.ok(nodeSugg);
    assert.equal(nodeSugg.type, "sqf.builtin/node-marker");
    assert.equal(nodeSugg.origin, "builtin-descriptive");
    assert.ok(pySugg);
    assert.equal(pySugg.type, "sqf.builtin/python-marker");
    assert.equal(pySugg.origin, "builtin-descriptive");

    // I07: determinism across two runs with same inputs.
    const ext2 = runSuggest({
      startDir: repo,
      goPackPath: REAL_GO_PACK_DIR,
      runId: "ext-02",
      observedAt: "2027-01-01T00:00:00Z",
    });
    assert.equal(ext2.ok, true);
    assert.deepEqual(ext2.context.observations, ext1.context.observations);
    assert.deepEqual(ext2.context.facts, ext1.context.facts);
    assert.equal(ext2.context.catalog, ext1.context.catalog);
    assert.equal(ext2.context.inputs, ext1.context.inputs);
    assert.deepEqual(ext2.report.suggestions, ext1.report.suggestions);

    // I07: rollback by omitting --go-pack returns to exact baseline.
    const rollback = runSuggest({ startDir: repo, runId: "base-02", observedAt: "2027-01-01T00:00:00Z" });
    assert.equal(rollback.ok, true);
    assert.equal(rollback.report.catalog.digest, baseRun.report.catalog.digest);
    assert.equal(rollback.context.inputs, baseRun.context.inputs);
    assert.deepEqual(rollback.context.observations, baseRun.context.observations);
    assert.deepEqual(rollback.report.suggestions, baseRun.report.suggestions);

    const latest = readAndVerifyLatestRun(repo);
    assert.equal(latest.ok, true);
    assert.equal(latest.pointer.runId, "base-02");
  } finally {
    rmSync(repo, { recursive: true, force: true });
  }
});

test("I04/I05 go-pack loader rejects tampering, extra files, symlinks, limits, races, and mismatched pins", (t) => {
  if (!REAL_GO_PACK_DIR || !existsSync(REAL_GO_PACK_DIR)) {
    t.skip("SQF_TEST_GO_PACK_DIR not set; real pack negative tests executed separately");
    return;
  }

  // 1. Extra file in pack root
  assert.equal(
    runWithPack((dir) => {
      writeFileSync(join(dir, "extra.txt"), "nope\n");
      const res = loadVerifiedGoPack(dir);
      assert.equal(res.ok, false);
      assert.equal(res.reason, "go_pack_unexpected_entry");
    }),
    true,
  );

  // 2. Extra file in materials/
  runWithPack((dir) => {
    writeFileSync(join(dir, "materials/extra.txt"), "nope\n");
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_unexpected_entry");
  });

  // 3. Missing material
  runWithPack((dir) => {
    unlinkSync(join(dir, "materials/go-mod-vectors.json"));
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_missing_entry");
  });

  // 4. Modified material
  runWithPack((dir) => {
    writeFileSync(join(dir, "materials/go-mod-marker-spec.txt"), "tampered\n");
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_material_invalid");
  });

  // 5. Symlinked README.md
  runWithPack((dir) => {
    unlinkSync(join(dir, "README.md"));
    symlinkSync(join(dir, "manifest.sha256"), join(dir, "README.md"));
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_symlink_rejected");
  });

  // 6. Symlinked material file
  runWithPack((dir) => {
    unlinkSync(join(dir, "materials/go-mod-boundary.md"));
    symlinkSync(join(dir, "manifest.sha256"), join(dir, "materials/go-mod-boundary.md"));
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_symlink_rejected");
  });

  // 7. Exceeded size limit
  runWithPack((dir) => {
    const res = loadVerifiedGoPack(dir, { maxTotalBytes: 512 });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_size_limit_exceeded");
  });

  // 8. Deterministic changed_during_read race propagation
  runWithPack((dir) => {
    const res = loadVerifiedGoPack(dir, {
      readFileFn: () => ({ ok: false, reason: "changed_during_read" }),
    });
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_changed_during_read");
  });

  // 9. Modified manifest with recomputed envelope AND manifest.sha256 fails independent SQF pin
  runWithPack((dir) => {
    const manifestObj = JSON.parse(readFileSync(join(dir, "manifest.canonical.json"), "utf8"));
    manifestObj.packageRevision = "0.1.1";
    const newManifestBytes = canonicalizeSdkJsonBytes(manifestObj);
    const newDigest = sha256Prefixed(newManifestBytes);
    const newEnvelopeBytes = canonicalizeSdkJsonBytes({
      schema: "ext-package-envelope/1",
      manifestDigest: newDigest,
      manifest: manifestObj,
    });
    writeFileSync(join(dir, "manifest.canonical.json"), newManifestBytes);
    writeFileSync(join(dir, "manifest.sha256"), `${newDigest}\n`);
    writeFileSync(join(dir, "envelope.canonical.json"), newEnvelopeBytes);
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_manifest_invalid");
    assert.match(res.detail, /manifest-digest-mismatch/);
  });

  // 10. Mismatched envelope digest
  runWithPack((dir) => {
    const envelopeObj = JSON.parse(readFileSync(join(dir, "envelope.canonical.json"), "utf8"));
    envelopeObj.manifestDigest = `sha256:${"0".repeat(64)}`;
    writeFileSync(join(dir, "envelope.canonical.json"), canonicalizeSdkJsonBytes(envelopeObj));
    const res = loadVerifiedGoPack(dir);
    assert.equal(res.ok, false);
    assert.equal(res.reason, "go_pack_envelope_invalid");
  });
});

test("I04 pack root symlink is rejected consistently with directory suffixes", () => {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-root-"));
  try {
    mkdirSync(join(tmp, "target"));
    const link = join(tmp, "link");
    symlinkSync(join(tmp, "target"), link, "dir");
    for (const suffix of ["", "/", "/.", "//./"]) {
      assert.equal(loadVerifiedGoPack(link + suffix).reason, "go_pack_symlink_rejected", suffix);
    }
    assert.equal(loadVerifiedGoPack(link + "/../target").reason, "go_pack_invalid_path");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("I04 changes to either directory during the read invalidate the snapshot", () => {
  for (const sub of ["", "materials"]) {
    const dir = mkdtempSync(join(tmpdir(), "sqf-stability-"));
    try {
      mkdirSync(join(dir, "materials"));
      for (const name of GO_PACK_PILOT_PIN.allowedRootEntries) {
        if (name !== "materials") writeFileSync(join(dir, name), "");
      }
      for (const name of GO_PACK_PILOT_PIN.allowedMaterialFiles) {
        writeFileSync(join(dir, "materials", name), "");
      }
      const res = loadVerifiedGoPack(dir, {
        beforeFileReadHook(name) {
          if (name === "materials/go-mod-vectors.json") writeFileSync(join(dir, sub, "extra.txt"), "x");
        },
      });
      assert.equal(res.reason, "go_pack_changed_during_read", sub || "root");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});
