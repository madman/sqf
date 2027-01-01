import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { canonicalizeSdkJsonBytes, createMarkerDeclarationPackage } from "../dist/ext-sdk/index.js";
import { importStdlibPack } from "../scripts/import-stdlib-pack.mjs";

const REPO_ROOT = resolve(process.cwd());
const BUNDLED_STDLIB = join(REPO_ROOT, "packs", "stdlib");
const Q03_DIGEST = "sha256:9cacb0e277763aa883b72aea25c5050d3fa763da3eeca579da345f970496577c";
const Q03_REPLACES = [
  {
    capabilityRef: "sqf.stdlib/go/go-mod@0.1.0",
    builtinType: "sqf.builtin/go-marker",
    builtinRevision: "1.0.0",
  },
];

function snapshotTree(root) {
  const out = new Map();
  const walk = (dir, relBase) => {
    for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const abs = join(dir, ent.name);
      const rel = relBase ? `${relBase}/${ent.name}` : ent.name;
      if (ent.isDirectory()) {
        walk(abs, rel);
      } else {
        const hash = createHash("sha256").update(readFileSync(abs)).digest("hex");
        out.set(rel, hash);
      }
    }
  };
  if (existsSync(root)) walk(root, "");
  return Object.fromEntries(out.entries());
}

function makeWorkspace() {
  const tmp = mkdtempSync(join(tmpdir(), "sqf-import-test-"));
  const stdlib = join(tmp, "stdlib");
  const input = join(tmp, "input");
  cpSync(BUNDLED_STDLIB, stdlib, { recursive: true });
  cpSync(join(BUNDLED_STDLIB, "packages", "sqf.stdlib__go", "0.1.0"), input, { recursive: true });
  return { tmp, stdlib, input };
}

function makeExternalPack(baseDir, spec) {
  const pkg = createMarkerDeclarationPackage(spec);
  mkdirSync(baseDir, { recursive: true });
  writeFileSync(join(baseDir, "manifest.canonical.json"), pkg.canonicalBytes);
  writeFileSync(join(baseDir, "manifest.sha256"), `${pkg.manifestDigest}\n`);
  writeFileSync(join(baseDir, "envelope.canonical.json"), canonicalizeSdkJsonBytes(pkg.envelope));
  for (const [mPath, mBytes] of Object.entries(pkg.materials)) {
    const abs = join(baseDir, ...mPath.split("/"));
    mkdirSync(dirname(abs), { recursive: true });
    writeFileSync(abs, mBytes);
  }
  return pkg;
}

test("R01 failed re-import preserves working stdlib byte-for-byte (size, byte-flip, missing material, bad envelope)", () => {
  const mutations = [
    ["size-change", (dir) => writeFileSync(join(dir, "materials/go-mod-boundary.md"), Buffer.concat([readFileSync(join(dir, "materials/go-mod-boundary.md")), Buffer.from("x")]))],
    ["same-size-byte-flip", (dir) => {
      const p = join(dir, "materials/go-mod-boundary.md");
      const b = Buffer.from(readFileSync(p));
      b[0] = b[0] ^ 0x01;
      writeFileSync(p, b);
    }],
    ["missing-last-material", (dir) => unlinkSync(join(dir, "materials/go-mod-vectors.json"))],
    ["bad-envelope", (dir) => writeFileSync(join(dir, "envelope.canonical.json"), '{"schema":"ext-package-envelope/1"}\n')],
  ];

  for (const [label, mutate] of mutations) {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      const before = snapshotTree(stdlib);
      mutate(input);
      assert.throws(() =>
        importStdlibPack({
          packDir: input,
          expectedDigest: Q03_DIGEST,
          replaces: Q03_REPLACES,
          stdlibRoot: stdlib,
        }),
      );
      const after = snapshotTree(stdlib);
      assert.deepEqual(after, before, `stdlib mutated on failure case '${label}'`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("R02 corrupted index, digest/replacement conflicts, and symlinks fail without data loss", () => {
  // 1. Corrupted existing index
  {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      writeFileSync(join(stdlib, "index.canonical.json"), "{broken");
      const before = snapshotTree(stdlib);
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
          }),
        /existing_index_invalid/,
      );
      assert.deepEqual(snapshotTree(stdlib), before);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 2. Replacement mismatch / conflict / duplicate
  {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      const before = snapshotTree(stdlib);
      // Different replaces for existing same package@revision
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: [],
            stdlibRoot: stdlib,
          }),
        /package_replacement_conflict/,
      );
      // Duplicate replaces entry
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: [...Q03_REPLACES, ...Q03_REPLACES],
            stdlibRoot: stdlib,
          }),
        /replacement_duplicate/,
      );
      // Symlinked material
      unlinkSync(join(input, "materials/go-mod-vectors.json"));
      symlinkSync(join(input, "manifest.sha256"), join(input, "materials/go-mod-vectors.json"));
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
          }),
        /pack_symlink_rejected/,
      );
      assert.deepEqual(snapshotTree(stdlib), before);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 3. Same (path, packageRevision) with different digest
  {
    const { tmp, stdlib } = makeWorkspace();
    try {
      const before = snapshotTree(stdlib);
      const otherDir = join(tmp, "other-go");
      const otherPkg = makeExternalPack(otherDir, {
        path: "sqf.stdlib/go",
        packageRevision: "0.1.0",
        author: "other-author",
        platforms: ["linux/amd64"],
        capabilities: [
          {
            localId: "go-mod",
            revision: "0.1.0",
            marker: { type: "sqf.stdlib/go-mod", revision: "0.1.0", filename: "go.mod", label: "Go" },
          },
        ],
        materials: [],
      });
      assert.throws(
        () =>
          importStdlibPack({
            packDir: otherDir,
            expectedDigest: otherPkg.manifestDigest,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
          }),
        /package_digest_conflict/,
      );
      assert.deepEqual(snapshotTree(stdlib), before);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("R03 deterministic rename rollback, stage verification failure, interrupted import detection, and lock", () => {
  // 1. Rename failure rolls back backup to stdlibRoot
  {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      const before = snapshotTree(stdlib);
      let calls = 0;
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
            renameFn(from, to) {
              calls += 1;
              if (calls === 2) throw new Error("simulated rename failure");
              renameSync(from, to);
            },
          }),
        /simulated rename failure/,
      );
      assert.deepEqual(snapshotTree(stdlib), before);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 2. Stage corruption detected before publishing
  {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      const before = snapshotTree(stdlib);
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
            afterStageHook(stageDir) {
              writeFileSync(join(stageDir, "index.sha256"), `sha256:${"0".repeat(64)}\n`);
            },
          }),
        /candidate_index_invalid/,
      );
      assert.deepEqual(snapshotTree(stdlib), before);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 3. Interrupted prior import (target missing, backup exists)
  {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      const backup = join(tmp, ".stdlib-backup-123-abcd");
      renameSync(stdlib, backup);
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
          }),
        /interrupted_import_detected/,
      );
      assert.equal(existsSync(backup), true);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }

  // 4. Concurrent import lock rejection
  {
    const { tmp, stdlib, input } = makeWorkspace();
    try {
      const lockPath = join(tmp, ".stdlib-import.lock");
      writeFileSync(lockPath, "99999\n");
      const before = snapshotTree(stdlib);
      assert.throws(
        () =>
          importStdlibPack({
            packDir: input,
            expectedDigest: Q03_DIGEST,
            replaces: Q03_REPLACES,
            stdlibRoot: stdlib,
          }),
        /import_lock_held/,
      );
      assert.deepEqual(snapshotTree(stdlib), before);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});

test("R04 idempotent re-import, adding second package preserves Go, competing autoSelect revision rejected", () => {
  const { tmp, stdlib, input } = makeWorkspace();
  try {
    const before = snapshotTree(stdlib);
    const r1 = importStdlibPack({
      packDir: input,
      expectedDigest: Q03_DIGEST,
      replaces: Q03_REPLACES,
      stdlibRoot: stdlib,
    });
    const r2 = importStdlibPack({
      packDir: input,
      expectedDigest: Q03_DIGEST,
      replaces: Q03_REPLACES,
      stdlibRoot: stdlib,
    });
    assert.equal(r1.indexDigest, r2.indexDigest);
    assert.deepEqual(snapshotTree(stdlib), before);

    // Import a second package (Rust); Go must be preserved.
    const rustDir = join(tmp, "rust-pack");
    const rustPkg = makeExternalPack(rustDir, {
      path: "org.example/rust",
      packageRevision: "0.1.0",
      author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [
        {
          localId: "cargo-toml",
          revision: "0.1.0",
          marker: { type: "org.example/cargo-toml", revision: "0.1.0", filename: "Cargo.toml", label: "Rust" },
        },
      ],
      materials: [],
    });
    importStdlibPack({
      packDir: rustDir,
      expectedDigest: rustPkg.manifestDigest,
      replaces: [],
      stdlibRoot: stdlib,
    });
    const idx = JSON.parse(readFileSync(join(stdlib, "index.canonical.json"), "utf8"));
    assert.deepEqual(
      idx.packages.map((p) => `${p.path}@${p.packageRevision}`),
      ["org.example/rust@0.1.0", "sqf.stdlib/go@0.1.0"],
    );

    // Importing a competing autoSelect revision for the same path must be rejected.
    const rustV2Dir = join(tmp, "rust-pack-v2");
    const rustV2 = makeExternalPack(rustV2Dir, {
      path: "org.example/rust",
      packageRevision: "0.2.0",
      author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [
        {
          localId: "cargo-toml",
          revision: "0.2.0",
          marker: { type: "org.example/cargo-toml", revision: "0.2.0", filename: "Cargo.toml", label: "Rust" },
        },
      ],
      materials: [],
    });
    const snapBeforeV2 = snapshotTree(stdlib);
    assert.throws(
      () =>
        importStdlibPack({
          packDir: rustV2Dir,
          expectedDigest: rustV2.manifestDigest,
          replaces: [],
          stdlibRoot: stdlib,
        }),
      /package_revision_conflict/,
    );
    assert.deepEqual(snapshotTree(stdlib), snapBeforeV2);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("R05 CLI repro failure keeps packs/stdlib intact and sqf suggest still reports 1 Go finding", () => {
  const { tmp, input } = makeWorkspace();
  try {
    // Run the exact CLI command from the bug report against a modified copy (never mutates repo!).
    writeFileSync(
      join(input, "materials/go-mod-boundary.md"),
      Buffer.concat([readFileSync(join(input, "materials/go-mod-boundary.md")), Buffer.from("x")]),
    );
    const before = snapshotTree(BUNDLED_STDLIB);
    const res = spawnSync(
      process.execPath,
      [
        join(REPO_ROOT, "scripts/import-stdlib-pack.mjs"),
        "--pack-dir",
        input,
        "--expected-digest",
        Q03_DIGEST,
        "--replaces",
        "sqf.stdlib/go/go-mod@0.1.0:sqf.builtin/go-marker@1.0.0",
      ],
      { cwd: REPO_ROOT, encoding: "utf8" },
    );
    assert.notEqual(res.status, 0);
    assert.deepEqual(snapshotTree(BUNDLED_STDLIB), before);

    // Run `sqf suggest` on a fresh Go project with empty XDG config.
    const repo = mkdtempSync(join(tmpdir(), "sqf-r05-go-"));
    const xdg = mkdtempSync(join(tmpdir(), "sqf-r05-xdg-"));
    try {
      spawnSync("git", ["-C", repo, "init", "-q", "-b", "main", "--object-format=sha256"]);
      writeFileSync(join(repo, "go.mod"), "module example.invalid/demo\n");
      spawnSync("git", ["-C", repo, "add", "go.mod"]);
      spawnSync("git", ["-C", repo, "-c", "user.name=T", "-c", "user.email=t@example.invalid", "commit", "--no-gpg-sign", "-qm", "init"]);
      const suggestRes = spawnSync(process.execPath, [join(REPO_ROOT, "dist/cli.js"), "suggest"], {
        cwd: repo,
        encoding: "utf8",
        env: { ...process.env, XDG_CONFIG_HOME: xdg },
      });
      assert.equal(suggestRes.status, 0, suggestRes.stderr);
      const matches = suggestRes.stdout.match(/sqf\.stdlib\/go-mod@0\.1\.0/g) ?? [];
      assert.equal(matches.length, 1);
      assert.match(suggestRes.stdout, new RegExp(Q03_DIGEST));
    } finally {
      rmSync(repo, { recursive: true, force: true });
      rmSync(xdg, { recursive: true, force: true });
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("R02 reject builtin shadowing before publication and accept an explicit replacement", () => {
  const { tmp, stdlib } = makeWorkspace();
  try {
    const before = snapshotTree(stdlib);
    const packDir = join(tmp, "node-pack");
    const pkg = makeExternalPack(packDir, {
      path: "org.example/node", packageRevision: "0.1.0", author: "example-author",
      platforms: ["linux/amd64"],
      capabilities: [{
        localId: "package-json", revision: "0.1.0",
        marker: { type: "org.example/package-json", revision: "0.1.0", filename: "package.json", label: "Node" },
      }],
      materials: [],
    });
    const input = { packDir, expectedDigest: pkg.manifestDigest, stdlibRoot: stdlib };
    assert.throws(() => importStdlibPack(input), /catalog_unauthorized_replacement/);
    assert.deepEqual(snapshotTree(stdlib), before);
    const result = importStdlibPack({
      ...input,
      replaces: [{
        capabilityRef: "org.example/node/package-json@0.1.0",
        builtinType: "sqf.builtin/node-marker", builtinRevision: "1.0.0",
      }],
    });
    assert.equal(result.manifestDigest, pkg.manifestDigest);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
