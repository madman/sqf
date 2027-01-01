import { readdirSync, type BigIntStats } from "node:fs";
import { dirname, isAbsolute, join, resolve } from "node:path";
import {
  canonicalizeSdkJsonBytes,
  EXT_SDK_ENVELOPE_SCHEMA,
  EXT_SDK_MAX_PACKAGE_BYTES,
  validateExtensionPackage,
  verifyExtensionPackageOffline,
  type ExtSdkAuthorityState,
} from "../ext-sdk/index.js";
import type { MarkerRule } from "../ext/types.js";
import { readRegularFileStable } from "../local-subject/file-read.js";
import {
  directoryUnchanged,
  hasParentTraversal,
  isSafeRelativeLocation,
  MAX_DIGEST_FILE_BYTES,
  statNoFollow,
  type IndexMarkerDescriptor,
} from "./sources.js";

const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const MANIFEST_FILE = "manifest.canonical.json";
const DIGEST_FILE = "manifest.sha256";
const ENVELOPE_FILE = "envelope.canonical.json";
const README_FILE = "README.md";
const CONTROL_FILES = new Set<string>([MANIFEST_FILE, DIGEST_FILE, ENVELOPE_FILE, README_FILE]);

const MAX_MATERIAL_FILE_BYTES = 1024 * 1024;
const MAX_TOTAL_PACK_BYTES = 4 * 1024 * 1024;

export interface VerifiedPackageCapability {
  readonly canonicalRef: string;
  readonly rule: MarkerRule;
}

export interface VerifiedExtensionPackage {
  readonly ok: true;
  readonly path: string;
  readonly packageRevision: string;
  readonly manifestDigest: string;
  readonly capabilities: readonly VerifiedPackageCapability[];
  readonly authority: ExtSdkAuthorityState;
  readonly executionAvailable: false;
  readonly networkUsed: false;
  readonly codeExecuted: false;
  readonly limitations: readonly string[];
  readonly materialsCount: number;
}

export interface PackageLoadFailure {
  readonly ok: false;
  readonly reason: string;
  readonly detail: string;
}

export type PackageLoadResult = VerifiedExtensionPackage | PackageLoadFailure;

export interface LoadPackageOptions {
  /** Expected package identity and independent manifest digest pin. */
  readonly expectedPath: string;
  readonly expectedRevision: string;
  readonly expectedManifestDigest: string;
  /** Optional source root boundary; every segment between sourceRoot and packDir is checked for symlinks. */
  readonly sourceRoot?: string;
  /** Optional relative location from sourceRoot (used to walk and verify intermediate directories). */
  readonly relativeLocation?: string;
  /** Optional index marker descriptors to cross-check against the verified manifest. */
  readonly expectedMarkers?: readonly IndexMarkerDescriptor[];
  /** Deterministic test hook invoked immediately before reading each allowlisted file. */
  readonly beforeFileReadHook?: (relPath: string) => void;
  /** Optional replacement reader for deterministic race/error unit tests. */
  readonly readFileFn?: typeof readRegularFileStable;
  /** Override max total bytes for negative budget tests. */
  readonly maxTotalBytes?: number;
}

function fail(reason: string, detail: string): PackageLoadFailure {
  return { ok: false, reason, detail };
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i += 1) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function parseDetachedDigest(bytes: Uint8Array): string | null {
  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    return null;
  }
  if (text.endsWith("\r\n")) text = text.slice(0, -2);
  else if (text.endsWith("\n")) text = text.slice(0, -1);
  if (text.includes("\n") || text.includes("\r") || text.trim() !== text) return null;
  return /^sha256:[0-9a-f]{64}$/.test(text) ? text : null;
}

function mapReadError(relPath: string, reason: string, effectiveMax: number): PackageLoadFailure {
  if (reason === "symlink_not_followed") {
    return fail("pack_symlink_rejected", `${relPath}: symlink is not permitted`);
  }
  if (reason === "non_regular_file") {
    return fail("pack_non_regular_file", `${relPath}: expected regular file`);
  }
  if (reason === "size_limit_exceeded") {
    return fail("pack_size_limit_exceeded", `${relPath}: exceeds max bytes (${effectiveMax})`);
  }
  if (reason === "changed_during_read") {
    return fail("pack_changed_during_read", `${relPath}: file changed during read`);
  }
  return fail("pack_read_error", `${relPath}: ${reason}`);
}

/**
 * Universal offline verifier and loader for a declarative `ext-package/1` delivery directory.
 *
 * Security invariants:
 * - Zero knowledge of any concrete package path, revision, digest, or material name.
 * - Rejects relative paths, `..` traversal, symlinks (including root trailing `/` and `/.`),
 *   non-regular files, directory mutations during read, unexpected entries, and budget overflow.
 * - Manifest-first: reads and validates `manifest.canonical.json` against the independent pin
 *   before constructing the allowlisted material path set from the verified manifest.
 * - `materials/` is optional when the manifest declares zero materials.
 * - Preserves closed SDK authority state: accepted-structure, executionAvailable=false,
 *   trusted=false, activated=false, grantedRights=[], outcome=null.
 */
export function loadVerifiedPackage(
  rawPackDir: string,
  options: LoadPackageOptions,
): PackageLoadResult {
  if (typeof rawPackDir !== "string" || rawPackDir.length === 0) {
    return fail("pack_invalid_path", "pack directory path must be a non-empty string");
  }
  if (rawPackDir.includes("\0")) {
    return fail("pack_invalid_path", "pack directory path contains NUL byte");
  }
  if (!isAbsolute(rawPackDir)) {
    return fail("pack_invalid_path", `pack directory path must be absolute: '${rawPackDir}'`);
  }
  // Never collapse ".." across a potential symlink; strip trailing slashes/"." before lstat.
  if (hasParentTraversal(rawPackDir)) {
    return fail("pack_invalid_path", "pack directory must not contain parent references");
  }

  const watchedDirs = new Map<string, BigIntStats>();
  const watchDir = (absDir: string): BigIntStats | PackageLoadFailure => {
    const existing = watchedDirs.get(absDir);
    if (existing !== undefined) return existing;
    const st = statNoFollow(absDir);
    if (st === null) {
      return fail("pack_missing_dir", `directory not accessible: '${absDir}'`);
    }
    if (st.isSymbolicLink()) {
      return fail("pack_symlink_rejected", `directory must not be a symlink: '${absDir}'`);
    }
    if (!st.isDirectory()) {
      return fail("pack_not_directory", `path must be a regular directory: '${absDir}'`);
    }
    watchedDirs.set(absDir, st);
    return st;
  };

  if (options.sourceRoot !== undefined && options.relativeLocation !== undefined) {
    if (!isSafeRelativeLocation(options.relativeLocation)) {
      return fail("pack_invalid_path", `invalid package relative location: '${options.relativeLocation}'`);
    }
    const rootAbs = resolve(options.sourceRoot);
    const rootSt = watchDir(rootAbs);
    if ("ok" in rootSt) return rootSt;
    let cursor = rootAbs;
    for (const seg of options.relativeLocation.split("/")) {
      cursor = join(cursor, seg);
      const segSt = watchDir(cursor);
      if ("ok" in segSt) return segSt;
    }
  }

  const packDir = resolve(rawPackDir);
  if (options.sourceRoot !== undefined) {
    const rootAbs = resolve(options.sourceRoot);
    if (packDir !== rootAbs && !packDir.startsWith(`${rootAbs}/`)) {
      return fail("pack_invalid_path", "pack directory escapes source root");
    }
  }

  const packRootStat = watchDir(packDir);
  if ("ok" in packRootStat) return packRootStat;

  const directoriesStable = (): boolean => {
    for (const [dirPath, before] of watchedDirs.entries()) {
      if (!directoryUnchanged(dirPath, before)) return false;
    }
    return true;
  };
  const directoryChanged = (): PackageLoadFailure =>
    fail("pack_changed_during_read", "pack directory changed during inspection");

  const readFileFn = options.readFileFn ?? readRegularFileStable;
  const maxTotalBytes = options.maxTotalBytes ?? MAX_TOTAL_PACK_BYTES;
  let totalBytesRead = 0;

  const readAllowlisted = (
    relPath: string,
    maxBytes: number,
  ): { readonly ok: true; readonly bytes: Uint8Array } | PackageLoadFailure => {
    options.beforeFileReadHook?.(relPath);
    if (!directoriesStable()) return directoryChanged();
    const remaining = maxTotalBytes - totalBytesRead;
    if (remaining < 0) {
      return fail("pack_size_limit_exceeded", `pack total byte limit exceeded (${maxTotalBytes})`);
    }
    const effectiveMax = Math.min(maxBytes, remaining);
    const res = readFileFn(join(packDir, ...relPath.split("/")), effectiveMax);
    if (!res.ok) return mapReadError(relPath, res.reason, effectiveMax);
    totalBytesRead += res.bytes.byteLength;
    return { ok: true, bytes: res.bytes };
  };

  // Stage 1: inspect root directory for required control files and read ONLY manifest.canonical.json first.
  let rootEntries;
  try {
    rootEntries = readdirSync(packDir, { withFileTypes: true });
  } catch (err: unknown) {
    const detail = err instanceof Error ? err.message : String(err);
    return fail("pack_read_error", `cannot list pack directory: ${detail}`);
  }
  const seenRoot = new Set(rootEntries.map((d) => d.name));
  for (const req of [MANIFEST_FILE, DIGEST_FILE, ENVELOPE_FILE]) {
    if (!seenRoot.has(req)) {
      return fail("pack_missing_entry", `missing required entry in pack directory: '${req}'`);
    }
  }
  if (seenRoot.has(README_FILE)) {
    const readmeStat = statNoFollow(join(packDir, README_FILE));
    if (readmeStat === null) {
      return fail("pack_missing_entry", `${README_FILE} disappeared during inspection`);
    }
    if (readmeStat.isSymbolicLink()) {
      return fail("pack_symlink_rejected", `${README_FILE} must not be a symlink`);
    }
    if (!readmeStat.isFile()) {
      return fail("pack_non_regular_file", `${README_FILE} must be a regular file`);
    }
  }

  const manifestRead = readAllowlisted(MANIFEST_FILE, EXT_SDK_MAX_PACKAGE_BYTES);
  if (!manifestRead.ok) return manifestRead;

  const manifestRes = validateExtensionPackage(manifestRead.bytes, {
    expectedManifestDigest: options.expectedManifestDigest,
  });
  if (!manifestRes.ok) {
    return fail("pack_manifest_invalid", `${manifestRes.reason}: ${manifestRes.detail}`);
  }
  if (!bytesEqual(manifestRead.bytes, manifestRes.canonicalBytes)) {
    return fail("pack_non_canonical", `${MANIFEST_FILE} bytes are not canonical E-03 UTF-8 JSON`);
  }
  const manifest = manifestRes.manifest;
  if (
    manifest.path !== options.expectedPath ||
    manifest.packageRevision !== options.expectedRevision
  ) {
    return fail(
      "pack_identity_mismatch",
      `manifest identity ${manifest.path}@${manifest.packageRevision} does not match expected ${options.expectedPath}@${options.expectedRevision}`,
    );
  }

  // Stage 2: build the allowlisted material set strictly from the verified manifest.
  const expectedFilesByDir = new Map<string, Set<string>>();
  const expectedDirsByDir = new Map<string, Set<string>>();
  const ensureDirSets = (relDir: string): { files: Set<string>; dirs: Set<string> } => {
    let files = expectedFilesByDir.get(relDir);
    if (!files) {
      files = new Set<string>();
      expectedFilesByDir.set(relDir, files);
    }
    let dirs = expectedDirsByDir.get(relDir);
    if (!dirs) {
      dirs = new Set<string>();
      expectedDirsByDir.set(relDir, dirs);
    }
    return { files, dirs };
  };

  const rootSets = ensureDirSets("");
  rootSets.files.add(MANIFEST_FILE);
  rootSets.files.add(DIGEST_FILE);
  rootSets.files.add(ENVELOPE_FILE);
  if (seenRoot.has(README_FILE)) {
    rootSets.files.add(README_FILE);
  }

  const materialPaths: string[] = [];
  for (const mat of manifest.materials) {
    if (!isSafeRelativeLocation(mat.path)) {
      return fail("pack_material_invalid", `unsafe material path: '${mat.path}'`);
    }
    if (CONTROL_FILES.has(mat.path)) {
      return fail("pack_material_collision", `material path collides with control file: '${mat.path}'`);
    }
    const parts = mat.path.split("/");
    let curRel = "";
    for (let i = 0; i < parts.length - 1; i += 1) {
      const seg = parts[i]!;
      ensureDirSets(curRel).dirs.add(seg);
      curRel = curRel === "" ? seg : `${curRel}/${seg}`;
      const absSub = join(packDir, ...curRel.split("/"));
      const subSt = watchDir(absSub);
      if ("ok" in subSt) return subSt;
      ensureDirSets(curRel);
    }
    const leaf = parts[parts.length - 1]!;
    ensureDirSets(curRel).files.add(leaf);
    materialPaths.push(mat.path);
  }

  // Verify exact directory contents for root and every parent directory of declared materials.
  // No unexpected files or directories are permitted.
  for (const [relDir, expectedFiles] of expectedFilesByDir.entries()) {
    const absDir = relDir === "" ? packDir : join(packDir, ...relDir.split("/"));
    const expectedSubDirs = expectedDirsByDir.get(relDir) ?? new Set<string>();
    let dirents;
    try {
      dirents = readdirSync(absDir, { withFileTypes: true });
    } catch (err: unknown) {
      const detail = err instanceof Error ? err.message : String(err);
      return fail("pack_read_error", `cannot list directory '${relDir || "."}': ${detail}`);
    }
    for (const d of dirents) {
      const entryRel = relDir === "" ? d.name : `${relDir}/${d.name}`;
      if (expectedFiles.has(d.name)) {
        const st = statNoFollow(join(absDir, d.name));
        if (st === null) return fail("pack_missing_entry", `entry disappeared: '${entryRel}'`);
        if (st.isSymbolicLink()) return fail("pack_symlink_rejected", `${entryRel}: symlink is not permitted`);
        if (!st.isFile()) return fail("pack_non_regular_file", `${entryRel}: expected regular file`);
      } else if (expectedSubDirs.has(d.name)) {
        const st = watchDir(join(absDir, d.name));
        if ("ok" in st) return st;
      } else {
        return fail("pack_unexpected_entry", `unexpected entry in pack directory: '${entryRel}'`);
      }
    }
    for (const reqFile of expectedFiles) {
      if (!dirents.some((d) => d.name === reqFile)) {
        const entryRel = relDir === "" ? reqFile : `${relDir}/${reqFile}`;
        return fail("pack_missing_entry", `missing required entry: '${entryRel}'`);
      }
    }
    for (const reqDir of expectedSubDirs) {
      if (!dirents.some((d) => d.name === reqDir)) {
        const entryRel = relDir === "" ? reqDir : `${relDir}/${reqDir}`;
        return fail("pack_missing_entry", `missing required directory: '${entryRel}'`);
      }
    }
  }

  // Stage 3: read digest file, envelope, and all declared materials once into memory.
  const digestRead = readAllowlisted(DIGEST_FILE, MAX_DIGEST_FILE_BYTES);
  if (!digestRead.ok) return digestRead;

  const detachedDigest = parseDetachedDigest(digestRead.bytes);
  if (detachedDigest === null) {
    return fail("pack_digest_file_invalid", `${DIGEST_FILE} must contain a single sha256:<64-hex> digest`);
  }
  if (detachedDigest !== manifestRes.manifestDigest || detachedDigest !== options.expectedManifestDigest) {
    return fail(
      "pack_digest_mismatch",
      `${DIGEST_FILE} (${detachedDigest}) does not match expected digest (${options.expectedManifestDigest})`,
    );
  }

  const envelopeRead = readAllowlisted(ENVELOPE_FILE, EXT_SDK_MAX_PACKAGE_BYTES);
  if (!envelopeRead.ok) return envelopeRead;

  const envelopeRes = validateExtensionPackage(envelopeRead.bytes, {
    expectedManifestDigest: options.expectedManifestDigest,
  });
  if (!envelopeRes.ok) {
    return fail("pack_envelope_invalid", `${envelopeRes.reason}: ${envelopeRes.detail}`);
  }
  if (!bytesEqual(envelopeRes.canonicalBytes, manifestRes.canonicalBytes)) {
    return fail("pack_envelope_mismatch", "envelope manifest does not match manifest.canonical.json");
  }
  const expectedEnvelopeBytes = canonicalizeSdkJsonBytes({
    schema: EXT_SDK_ENVELOPE_SCHEMA,
    manifestDigest: manifestRes.manifestDigest,
    manifest: manifestRes.manifest,
  });
  if (!bytesEqual(envelopeRead.bytes, expectedEnvelopeBytes)) {
    return fail("pack_non_canonical", `${ENVELOPE_FILE} bytes are not canonical E-03 UTF-8 JSON`);
  }

  const materialsMap = new Map<string, Uint8Array>();
  for (const relPath of materialPaths) {
    const matRead = readAllowlisted(relPath, MAX_MATERIAL_FILE_BYTES);
    if (!matRead.ok) return matRead;
    materialsMap.set(relPath, matRead.bytes);
  }

  if (!directoriesStable()) return directoryChanged();

  const offlineRes = verifyExtensionPackageOffline(manifestRead.bytes, materialsMap, {
    expectedManifestDigest: options.expectedManifestDigest,
  });
  if (!offlineRes.ok) {
    return fail("pack_material_invalid", `${offlineRes.reason}: ${offlineRes.detail}`);
  }

  // Stage 4: extract discovery-marker capabilities and cross-check index descriptors if provided.
  const capabilities: VerifiedPackageCapability[] = [];
  for (let i = 0; i < manifest.capabilities.length; i += 1) {
    const cap = manifest.capabilities[i]!;
    const canonicalRef = manifestRes.canonicalIds[i]!;
    capabilities.push({
      canonicalRef,
      rule: {
        schema: cap.marker.schema,
        type: cap.marker.type,
        revision: cap.marker.revision,
        filename: cap.marker.filename,
        label: cap.marker.label,
        operator: cap.marker.operator,
      },
    });
  }

  if (options.expectedMarkers !== undefined) {
    if (options.expectedMarkers.length !== capabilities.length) {
      return fail(
        "package_index_mismatch",
        `index marker count (${options.expectedMarkers.length}) does not match manifest (${capabilities.length})`,
      );
    }
    const byRef = new Map(capabilities.map((c) => [c.canonicalRef, c.rule]));
    for (const exp of options.expectedMarkers) {
      const actual = byRef.get(exp.capabilityRef);
      if (
        !actual ||
        actual.type !== exp.type ||
        actual.revision !== exp.revision ||
        actual.filename !== exp.filename ||
        actual.label !== exp.label ||
        actual.operator !== exp.operator
      ) {
        return fail(
          "package_index_mismatch",
          `index descriptor for '${exp.capabilityRef}' does not match verified manifest`,
        );
      }
    }
  }

  // Ensure dirname import isn't unused if refactored later.
  void dirname;

  return {
    ok: true,
    path: manifest.path,
    packageRevision: manifest.packageRevision,
    manifestDigest: offlineRes.manifestDigest,
    capabilities,
    authority: offlineRes.authority,
    executionAvailable: offlineRes.executionAvailable,
    networkUsed: offlineRes.networkUsed,
    codeExecuted: offlineRes.codeExecuted,
    limitations: offlineRes.limitations,
    materialsCount: offlineRes.materials.length,
  };
}
