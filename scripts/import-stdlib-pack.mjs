#!/usr/bin/env node
/**
 * Reproducible, crash-safe maintainer script to import a verified declarative
 * extension package from a local checkout into packs/stdlib/.
 *
 * Guarantees (EXT-D119):
 * - Validates incoming package completely in memory via SQF's universal pack loader
 *   and SDK before writing a single byte to the library.
 * - Writes only the exact verified in-memory bytes (zero second read of unverified files).
 * - Stages the full candidate (all packages + index.canonical.json + index.sha256)
 *   in a temporary directory on the same filesystem and verifies the entire candidate
 *   before replacing packs/stdlib.
 * - Protects against concurrent imports with an exclusive lock file (O_CREAT | O_EXCL).
 * - Preserves the previous working packs/stdlib via backup + rollback on rename or
 *   post-publish verification failure. (POSIX rename is not a single atomic directory swap;
 *   never deletes the only good copy during cleanup.)
 * - Pure offline tool. Never invoked by `sqf suggest`. Never copies provider code.
 *
 * Usage:
 *   node scripts/import-stdlib-pack.mjs \
 *     --pack-dir /abs/path/to/quality-packs/packs/go \
 *     --expected-digest sha256:<64-hex> \
 *     [--replaces capabilityRef:builtinType@builtinRevision]
 */

import { randomBytes } from "node:crypto";
import {
  closeSync,
  cpSync,
  existsSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readdirSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { canonicalizeSdkJsonBytes, computeSdkDigest } from "../dist/ext-sdk/index.js";
import { readRegularFileStable } from "../dist/local-subject/file-read.js";
import { buildMarkerCatalog, BUILTIN_DESCRIPTIVE_MARKERS } from "../dist/suggest/catalog.js";
import { loadVerifiedPackage } from "../dist/suggest/pack-loader.js";
import { BUNDLED_STDLIB_SOURCE_ID, loadSourceIndex } from "../dist/suggest/sources.js";

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const DEFAULT_STDLIB_ROOT = join(REPO_ROOT, "packs", "stdlib");
const MAX_README_BYTES = 256 * 1024;

function compareAscii(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function parseReplacesSpec(spec) {
  const colonIdx = spec.indexOf(":");
  const atIdx = spec.lastIndexOf("@");
  if (colonIdx <= 0 || atIdx <= colonIdx + 1 || atIdx === spec.length - 1) {
    throw new Error(`Invalid --replaces format: ${spec}`);
  }
  return {
    capabilityRef: spec.slice(0, colonIdx),
    builtinType: spec.slice(colonIdx + 1, atIdx),
    builtinRevision: spec.slice(atIdx + 1),
  };
}

function parseArgs(argv) {
  let packDir = null;
  let expectedDigest = null;
  const replaces = [];
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === "--pack-dir") {
      packDir = argv[++i] ?? null;
    } else if (a === "--expected-digest") {
      expectedDigest = argv[++i] ?? null;
    } else if (a === "--replaces") {
      replaces.push(parseReplacesSpec(argv[++i] ?? ""));
    } else {
      throw new Error(`Unknown argument: ${a}`);
    }
  }
  if (!packDir || !isAbsolute(packDir)) {
    throw new Error("--pack-dir must be an absolute path");
  }
  if (!expectedDigest || !/^sha256:[0-9a-f]{64}$/.test(expectedDigest)) {
    throw new Error("--expected-digest must be sha256:<64-hex>");
  }
  return { packDir, expectedDigest, replaces };
}

function sameReplacements(a, b) {
  if (a.length !== b.length) return false;
  const key = (r) => `${r.capabilityRef}\0${r.builtinType}@${r.builtinRevision}`;
  const sa = [...a].sort((x, y) => compareAscii(key(x), key(y)));
  const sb = [...b].sort((x, y) => compareAscii(key(x), key(y)));
  return sa.every((item, idx) => key(item) === key(sb[idx]));
}

function locationsOverlap(locA, locB) {
  return locA === locB || locA.startsWith(`${locB}/`) || locB.startsWith(`${locA}/`);
}

function listExistingBackupDirs(parentDir, baseName) {
  try {
    return readdirSync(parentDir)
      .filter((name) => name.startsWith(`.${baseName}-backup-`))
      .sort(compareAscii);
  } catch {
    return [];
  }
}

function readOptionalReadme(packDir) {
  const readmePath = join(packDir, "README.md");
  let st;
  try {
    st = lstatSync(readmePath, { bigint: true });
  } catch (err) {
    if (err && err.code === "ENOENT") return null;
    throw new Error(`Cannot inspect README.md: ${err.message ?? String(err)}`);
  }
  if (st.isSymbolicLink()) {
    throw new Error("pack_symlink_rejected: README.md must not be a symlink");
  }
  if (!st.isFile()) {
    throw new Error("pack_non_regular_file: README.md must be a regular file");
  }
  const res = readRegularFileStable(readmePath, MAX_README_BYTES);
  if (!res.ok) {
    throw new Error(`pack_read_error: README.md (${res.reason})`);
  }
  return res.bytes;
}

/**
 * Verify a package directory completely in memory without touching packs/stdlib,
 * returning exact verified bytes for staging.
 */
function verifyAndCaptureIncomingPackage(packDir, expectedDigest) {
  if (!isAbsolute(packDir)) {
    throw new Error(`pack_invalid_path: pack directory must be absolute: '${packDir}'`);
  }
  // Peek manifest.canonical.json solely to extract (path, packageRevision) for loadVerifiedPackage;
  // loadVerifiedPackage then performs full manifest-first SDK validation and pin verification.
  const manifestPath = join(resolve(packDir), "manifest.canonical.json");
  let manifestSt;
  try {
    manifestSt = lstatSync(manifestPath, { bigint: true });
  } catch {
    throw new Error("pack_missing_entry: missing manifest.canonical.json");
  }
  if (manifestSt.isSymbolicLink()) {
    throw new Error("pack_symlink_rejected: manifest.canonical.json must not be a symlink");
  }
  if (!manifestSt.isFile()) {
    throw new Error("pack_non_regular_file: manifest.canonical.json must be a regular file");
  }
  const peekRead = readRegularFileStable(manifestPath, 1024 * 1024);
  if (!peekRead.ok) {
    throw new Error(`pack_read_error: manifest.canonical.json (${peekRead.reason})`);
  }
  let peekObj;
  try {
    peekObj = JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(peekRead.bytes));
  } catch {
    throw new Error("pack_manifest_invalid: manifest.canonical.json is not valid UTF-8 JSON");
  }
  if (
    !peekObj ||
    typeof peekObj !== "object" ||
    typeof peekObj.path !== "string" ||
    typeof peekObj.packageRevision !== "string"
  ) {
    throw new Error("pack_manifest_invalid: manifest.canonical.json missing path or packageRevision");
  }

  const normalizedRoot = resolve(packDir);
  const capturedFiles = new Map();
  const capturingReader = (absPath, maxBytes) => {
    const res = readRegularFileStable(absPath, maxBytes);
    if (res.ok) {
      const rel = absPath.slice(normalizedRoot.length + 1).replaceAll("\\", "/");
      capturedFiles.set(rel, res.bytes);
    }
    return res;
  };

  const verified = loadVerifiedPackage(packDir, {
    expectedPath: peekObj.path,
    expectedRevision: peekObj.packageRevision,
    expectedManifestDigest: expectedDigest,
    readFileFn: capturingReader,
  });
  if (!verified.ok) {
    throw new Error(`${verified.reason}: ${verified.detail}`);
  }

  const readmeBytes = existsSync(join(normalizedRoot, "README.md"))
    ? readOptionalReadme(normalizedRoot)
    : null;
  if (readmeBytes !== null) {
    capturedFiles.set("README.md", readmeBytes);
  }

  return { verified, capturedFiles };
}

function validateAndVerifyCandidateLibrary(stageDir) {
  const indexPath = join(stageDir, "index.canonical.json");
  const idxRes = loadSourceIndex({
    sourceId: BUNDLED_STDLIB_SOURCE_ID,
    indexPath,
    kind: "bundled-stdlib",
    requireDetachedSha256: true,
  });
  if (!idxRes.ok) {
    throw new Error(`candidate_index_invalid: ${idxRes.reason}: ${idxRes.detail}`);
  }
  const activeTypes = new Set();
  const activeReplacements = new Set();
  for (const pkg of idxRes.index.packages) {
    const pkgDir = join(stageDir, ...pkg.location.split("/"));
    const pkgRes = loadVerifiedPackage(pkgDir, {
      expectedPath: pkg.path,
      expectedRevision: pkg.packageRevision,
      expectedManifestDigest: pkg.manifestDigest,
      sourceRoot: stageDir,
      relativeLocation: pkg.location,
      expectedMarkers: pkg.markers,
    });
    if (!pkgRes.ok) {
      throw new Error(`candidate_package_invalid: ${pkg.path}@${pkg.packageRevision}: ${pkgRes.reason}: ${pkgRes.detail}`);
    }
    if (!pkg.autoSelect) continue;

    // Every selectable package must work on its own. Do not apply the
    // per-subject catalog size limit to the entire standard library.
    const externalPackages = pkgRes.capabilities.map(({ canonicalRef, rule }) => {
      const rep = pkg.replaces.find(r => r.capabilityRef === canonicalRef);
      if (activeTypes.has(rule.type)) {
        throw new Error(`catalog_duplicate_type: ${rule.type}`);
      }
      activeTypes.add(rule.type);
      if (rep) {
        const key = `${rep.builtinType}@${rep.builtinRevision}`;
        if (activeReplacements.has(key)) {
          throw new Error(`catalog_replacement_conflict: ${key}`);
        }
        activeReplacements.add(key);
      }
      return {
        rule,
        sourceRef: {
          packagePath: pkgRes.path,
          packageRevision: pkgRes.packageRevision,
          capabilityRef: canonicalRef,
          manifestDigest: pkgRes.manifestDigest,
          sourceId: idxRes.index.sourceId,
          executionAvailable: pkgRes.executionAvailable,
          ...pkgRes.authority,
        },
        ...(rep ? { replacesBuiltin: { type: rep.builtinType, revision: rep.builtinRevision } } : {}),
      };
    });
    const catalog = buildMarkerCatalog({ includeBuiltin: true, externalPackages });
    if (!catalog.ok) {
      throw new Error(`candidate_catalog_invalid: ${catalog.reason}: ${catalog.detail ?? pkg.path}`);
    }
  }
  return idxRes.index;
}

/**
 * Import a verified declarative package into a stdlib root safely with
 * staging, lock protection, backup, and rollback.
 */
export function importStdlibPack(options) {
  const packDir = options.packDir;
  const expectedDigest = options.expectedDigest;
  const replaces = options.replaces ?? [];
  const stdlibRoot = resolve(options.stdlibRoot ?? DEFAULT_STDLIB_ROOT);
  const parentDir = dirname(stdlibRoot);
  const baseName = stdlibRoot.slice(parentDir.length + 1);
  const renameFn = options.renameFn ?? renameSync;
  const afterStageHook = options.afterStageHook;

  if (!isAbsolute(packDir)) {
    throw new Error("pack_invalid_path: --pack-dir must be an absolute path");
  }
  if (!/^sha256:[0-9a-f]{64}$/.test(expectedDigest)) {
    throw new Error("invalid_expected_digest: expected sha256:<64-hex>");
  }

  mkdirSync(parentDir, { recursive: true });

  // Acquire exclusive lock on the same filesystem to prevent concurrent imports.
  const lockPath = join(parentDir, `.${baseName}-import.lock`);
  let lockFd = null;
  try {
    lockFd = openSync(lockPath, "wx");
    writeFileSync(lockFd, `${process.pid}\n`, "utf8");
  } catch (err) {
    if (err && err.code === "EEXIST") {
      throw new Error(`import_lock_held: another import is running or left '${lockPath}'`);
    }
    throw err;
  }

  let stageDir = null;
  let backupDir = null;
  let movedOldToBackup = false;
  let movedNewToTarget = false;
  let keepStageOnFailure = false;

  try {
    // Check for interrupted prior import before doing anything else.
    const existingBackups = listExistingBackupDirs(parentDir, baseName);
    if (!existsSync(stdlibRoot) && existingBackups.length > 0) {
      throw new Error(
        `interrupted_import_detected: '${stdlibRoot}' is missing while backup '${join(parentDir, existingBackups[0])}' exists; restore backup manually before retrying`,
      );
    }

    // 1. Verify incoming package completely in memory BEFORE touching anything.
    const { verified, capturedFiles } = verifyAndCaptureIncomingPackage(packDir, expectedDigest);

    // 2. Validate requested replacement rules against verified capabilities and builtin targets.
    const builtinByKey = new Map(
      BUILTIN_DESCRIPTIVE_MARKERS.map((r) => [`${r.type}@${r.revision}`, r]),
    );
    const capByRef = new Map(verified.capabilities.map((c) => [c.canonicalRef, c.rule]));
    const seenReplaceCap = new Set();
    const normalizedReplaces = [...replaces].sort((a, b) =>
      compareAscii(a.capabilityRef, b.capabilityRef),
    );
    for (const rep of normalizedReplaces) {
      if (seenReplaceCap.has(rep.capabilityRef)) {
        throw new Error(`replacement_duplicate: duplicate replacement for '${rep.capabilityRef}'`);
      }
      seenReplaceCap.add(rep.capabilityRef);
      const rule = capByRef.get(rep.capabilityRef);
      if (!rule) {
        throw new Error(`replacement_unknown_capability: '${rep.capabilityRef}' not in manifest`);
      }
      const target = builtinByKey.get(`${rep.builtinType}@${rep.builtinRevision}`);
      if (!target) {
        throw new Error(`replacement_target_missing: '${rep.builtinType}@${rep.builtinRevision}'`);
      }
      if (rule.operator !== target.operator || rule.filename !== target.filename) {
        throw new Error(
          `replacement_mismatch: '${rep.capabilityRef}' does not match target '${target.type}@${target.revision}'`,
        );
      }
    }

    // 3. Load and verify existing stdlib index if present.
    let existingPackages = [];
    if (existsSync(stdlibRoot)) {
      const existingIdx = loadSourceIndex({
        sourceId: BUNDLED_STDLIB_SOURCE_ID,
        indexPath: join(stdlibRoot, "index.canonical.json"),
        kind: "bundled-stdlib",
        requireDetachedSha256: true,
      });
      if (!existingIdx.ok) {
        throw new Error(`existing_index_invalid: ${existingIdx.reason}: ${existingIdx.detail}`);
      }
      existingPackages = [...existingIdx.index.packages];
    }

    // 4. Enforce idempotency, digest/replacement consistency, no competing autoSelect revisions,
    //    no overlapping locations, and no duplicate builtin replacement targets across packages.
    const safePkgDir = verified.path.replaceAll("/", "__");
    const relLocation = `packages/${safePkgDir}/${verified.packageRevision}`;
    const otherPackages = [];

    for (const pkg of existingPackages) {
      if (pkg.path === verified.path && pkg.packageRevision === verified.packageRevision) {
        if (pkg.manifestDigest !== verified.manifestDigest) {
          throw new Error(
            `package_digest_conflict: '${pkg.path}@${pkg.packageRevision}' already exists with different digest`,
          );
        }
        if (!sameReplacements(pkg.replaces, normalizedReplaces)) {
          throw new Error(
            `package_replacement_conflict: '${pkg.path}@${pkg.packageRevision}' already exists with different replaces`,
          );
        }
        continue;
      }
      if (pkg.path === verified.path && pkg.autoSelect) {
        throw new Error(
          `package_revision_conflict: '${pkg.path}' already has autoSelect revision '${pkg.packageRevision}'`,
        );
      }
      if (locationsOverlap(pkg.location, relLocation)) {
        throw new Error(`location_overlap: '${relLocation}' overlaps existing '${pkg.location}'`);
      }
      for (const existingRep of pkg.replaces) {
        for (const newRep of normalizedReplaces) {
          if (
            existingRep.builtinType === newRep.builtinType &&
            existingRep.builtinRevision === newRep.builtinRevision
          ) {
            throw new Error(
              `replacement_conflict: builtin target '${newRep.builtinType}@${newRep.builtinRevision}' is already replaced by '${pkg.path}@${pkg.packageRevision}'`,
            );
          }
        }
      }
      otherPackages.push(pkg);
    }

    // 5. Build complete candidate in a temp directory on the same filesystem.
    stageDir = mkdtempSync(join(parentDir, `.${baseName}-stage-`));
    if (existsSync(stdlibRoot)) {
      for (const pkg of otherPackages) {
        const srcPkg = join(stdlibRoot, ...pkg.location.split("/"));
        const dstPkg = join(stageDir, ...pkg.location.split("/"));
        mkdirSync(dirname(dstPkg), { recursive: true });
        cpSync(srcPkg, dstPkg, { recursive: true });
      }
    }

    const dstNewPkg = join(stageDir, ...relLocation.split("/"));
    for (const [relFile, bytes] of capturedFiles.entries()) {
      const absOut = join(dstNewPkg, ...relFile.split("/"));
      mkdirSync(dirname(absOut), { recursive: true });
      writeFileSync(absOut, bytes);
    }

    const markers = verified.capabilities
      .map((cap) => ({
        capabilityRef: cap.canonicalRef,
        filename: cap.rule.filename,
        label: cap.rule.label,
        operator: cap.rule.operator,
        revision: cap.rule.revision,
        type: cap.rule.type,
      }))
      .sort((a, b) => compareAscii(a.capabilityRef, b.capabilityRef));

    const newEntry = {
      autoSelect: true,
      location: relLocation,
      manifestDigest: verified.manifestDigest,
      markers,
      packageRevision: verified.packageRevision,
      path: verified.path,
      replaces: normalizedReplaces,
    };

    const allPackages = [...otherPackages, newEntry].sort((a, b) => {
      const byPath = compareAscii(a.path, b.path);
      return byPath !== 0 ? byPath : compareAscii(a.packageRevision, b.packageRevision);
    });

    const indexObj = {
      packages: allPackages,
      schema: "ext-source-index/1",
      sourceId: BUNDLED_STDLIB_SOURCE_ID,
    };
    const indexBytes = canonicalizeSdkJsonBytes(indexObj);
    const indexDigest = computeSdkDigest(indexBytes);
    writeFileSync(join(stageDir, "index.canonical.json"), indexBytes);
    writeFileSync(join(stageDir, "index.sha256"), `${indexDigest}\n`, "utf8");

    if (afterStageHook) {
      afterStageHook(stageDir);
    }

    // 6. Verify the entire staged candidate before publishing.
    validateAndVerifyCandidateLibrary(stageDir);

    // 7. Publish with backup + rollback (POSIX rename is not a single atomic directory swap).
    backupDir = join(parentDir, `.${baseName}-backup-${process.pid}-${randomBytes(4).toString("hex")}`);
    if (existsSync(stdlibRoot)) {
      renameFn(stdlibRoot, backupDir);
      movedOldToBackup = true;
    }
    try {
      renameFn(stageDir, stdlibRoot);
      movedNewToTarget = true;
    } catch (renameErr) {
      if (movedOldToBackup) {
        try {
          renameFn(backupDir, stdlibRoot);
          movedOldToBackup = false;
        } catch (rollbackErr) {
          keepStageOnFailure = true;
          throw new Error(
            `publish_and_rollback_failed: publish=${renameErr.message}; rollback=${rollbackErr.message}; backup preserved at '${backupDir}'`,
          );
        }
      }
      throw renameErr;
    }

    // Verify published library before removing backup.
    try {
      validateAndVerifyCandidateLibrary(stdlibRoot);
    } catch (verifyErr) {
      if (movedOldToBackup && movedNewToTarget) {
        const failedDir = join(parentDir, `.${baseName}-failed-${process.pid}-${randomBytes(4).toString("hex")}`);
        try {
          renameFn(stdlibRoot, failedDir);
          renameFn(backupDir, stdlibRoot);
          movedOldToBackup = false;
          movedNewToTarget = false;
          rmSync(failedDir, { recursive: true, force: true });
        } catch (rollbackErr) {
          throw new Error(
            `post_publish_verify_and_rollback_failed: verify=${verifyErr.message}; rollback=${rollbackErr.message}; backup preserved at '${backupDir}'`,
          );
        }
      }
      throw verifyErr;
    }

    // Only delete backup after verified publish succeeded.
    if (movedOldToBackup && backupDir !== null) {
      rmSync(backupDir, { recursive: true, force: true });
      movedOldToBackup = false;
    }

    return {
      path: verified.path,
      packageRevision: verified.packageRevision,
      manifestDigest: verified.manifestDigest,
      indexDigest,
      location: relLocation,
    };
  } finally {
    if (stageDir !== null && !movedNewToTarget && !keepStageOnFailure) {
      try {
        rmSync(stageDir, { recursive: true, force: true });
      } catch {
        // Best-effort cleanup of unused staging dir.
      }
    }
    if (lockFd !== null) {
      try {
        closeSync(lockFd);
      } catch {
        // ignore
      }
      try {
        unlinkSync(lockPath);
      } catch {
        // ignore
      }
    }
  }
}

const isMain =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isMain) {
  try {
    const parsed = parseArgs(process.argv.slice(2));
    const res = importStdlibPack(parsed);
    console.log(
      `[import-stdlib-pack] OK ${res.path}@${res.packageRevision} digest=${res.manifestDigest} indexDigest=${res.indexDigest}`,
    );
  } catch (err) {
    console.error(`[import-stdlib-pack] FAIL ${err instanceof Error ? err.message : String(err)}`);
    process.exitCode = 1;
  }
}
