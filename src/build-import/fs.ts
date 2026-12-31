/**
 * Safe local directory loader for B-EXT-05 build import.
 *
 * Enforces:
 * - No symlinks anywhere in rootDir or file paths (reuses checkNoSymlinkPath / readBoundedFileNoFollow)
 * - No path traversal outside rootDir
 * - Regular files only
 * - Single bounded read per file (exact verified bytes returned for evaluation — no TOCTOU re-read)
 * - File count, per-file byte budget, and cumulative total byte budget
 * - Never executes imported material
 */

import { lstatSync, realpathSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { checkNoSymlinkPath, readBoundedFileNoFollow } from "../collect-ci/storage.js";
import { decodeBuildImportManifestBytes } from "./codec.js";
import { BuildImportError, isSafeImportFileName } from "./json.js";
import {
  DEFAULT_BUILD_IMPORT_BUDGETS,
  type BuildImportBudgets,
} from "./types.js";

export interface LoadBuildImportDirectoryOptions {
  readonly rootDir: string;
  readonly manifestName?: string;
  readonly budgets?: Partial<BuildImportBudgets>;
}

export interface LoadedBuildImportDirectory {
  readonly manifestBytes: Uint8Array;
  readonly roleBytes: Readonly<Record<string, Uint8Array>>;
}

function assertInsideRoot(rootReal: string, candidatePath: string, label: string): void {
  const rel = relative(rootReal, candidatePath);
  if (rel.startsWith("..") || resolve(rootReal, rel) !== candidatePath) {
    throw new BuildImportError("PATH_TRAVERSAL", `${label} escapes import root directory`);
  }
}

export function loadBuildImportFromDirectory(
  options: LoadBuildImportDirectoryOptions,
): LoadedBuildImportDirectory {
  const manifestName = options.manifestName ?? "import-manifest.json";
  if (!isSafeImportFileName(manifestName)) {
    throw new BuildImportError("PATH_TRAVERSAL", `Unsafe manifest filename "${manifestName}"`);
  }

  const maxManifestBytes = options.budgets?.maxManifestBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxManifestBytes;
  const maxFileBytes = options.budgets?.maxFileBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxFileBytes;
  const maxTotalBytes = options.budgets?.maxTotalBytes ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxTotalBytes;
  const maxFileCount = options.budgets?.maxFileCount ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxFileCount;
  const maxDepth = options.budgets?.maxDepth ?? DEFAULT_BUILD_IMPORT_BUDGETS.maxDepth;

  const rootAbs = resolve(options.rootDir);
  const rootSym = checkNoSymlinkPath(rootAbs);
  if (!rootSym.ok) {
    throw new BuildImportError("SYMLINK_FORBIDDEN", `Import root rejected: ${rootSym.reason}`);
  }
  let rootReal: string;
  try {
    rootReal = realpathSync(rootAbs);
  } catch {
    throw new BuildImportError("MISSING_FILE", "Import root directory is not accessible");
  }

  const manifestPath = join(rootReal, manifestName);
  assertInsideRoot(rootReal, manifestPath, manifestName);

  const manifestSym = checkNoSymlinkPath(manifestPath);
  if (!manifestSym.ok) {
    throw new BuildImportError("SYMLINK_FORBIDDEN", `Manifest rejected: ${manifestSym.reason}`);
  }
  let manifestStat;
  try {
    manifestStat = lstatSync(manifestPath);
  } catch {
    throw new BuildImportError("MISSING_FILE", `Manifest file "${manifestName}" not found`);
  }
  if (manifestStat.isSymbolicLink()) {
    throw new BuildImportError("SYMLINK_FORBIDDEN", `Manifest "${manifestName}" must not be a symlink`);
  }
  if (!manifestStat.isFile()) {
    throw new BuildImportError("NON_REGULAR_FILE", `Manifest "${manifestName}" must be a regular file`);
  }

  const manifestRead = readBoundedFileNoFollow(manifestPath, maxManifestBytes, manifestName);
  if (!manifestRead.ok) {
    if (manifestRead.reason.includes("too_large") || manifestRead.reason.includes("exceeds")) {
      throw new BuildImportError("SIZE_LIMIT", `Manifest exceeds size limit ${maxManifestBytes}`);
    }
    if (manifestRead.reason.includes("symlink")) {
      throw new BuildImportError("SYMLINK_FORBIDDEN", `Manifest symlink forbidden`);
    }
    throw new BuildImportError("MISSING_FILE", `Failed to read manifest: ${manifestRead.reason}`);
  }

  const manifestBytes = new Uint8Array(manifestRead.bytes);
  // Decode once strictly to learn declared files & enforce count/schema/name safety.
  const decoded = decodeBuildImportManifestBytes(manifestBytes, {
    maxManifestBytes,
    maxFileCount,
    maxDepth,
  });

  const roleBytes: Record<string, Uint8Array> = {};
  let totalBytes = 0;

  for (const file of decoded.value.files) {
    if (!isSafeImportFileName(file.name)) {
      throw new BuildImportError("PATH_TRAVERSAL", `Unsafe file name "${file.name}"`);
    }
    const filePath = join(rootReal, file.name);
    assertInsideRoot(rootReal, filePath, file.name);

    const sym = checkNoSymlinkPath(filePath);
    if (!sym.ok) {
      throw new BuildImportError("SYMLINK_FORBIDDEN", `File "${file.name}" rejected: ${sym.reason}`);
    }

    let st;
    try {
      st = lstatSync(filePath);
    } catch {
      throw new BuildImportError("MISSING_FILE", `Declared file "${file.name}" not found`);
    }
    if (st.isSymbolicLink()) {
      throw new BuildImportError("SYMLINK_FORBIDDEN", `File "${file.name}" must not be a symlink`);
    }
    if (!st.isFile()) {
      throw new BuildImportError("NON_REGULAR_FILE", `File "${file.name}" must be a regular file`);
    }
    if (st.size > maxFileBytes) {
      throw new BuildImportError("SIZE_LIMIT", `File "${file.name}" size ${st.size} exceeds limit ${maxFileBytes}`);
    }
    if (totalBytes + st.size > maxTotalBytes) {
      throw new BuildImportError("SIZE_LIMIT", `Total import bytes exceed limit ${maxTotalBytes}`);
    }

    const read = readBoundedFileNoFollow(filePath, maxFileBytes, file.name);
    if (!read.ok) {
      if (read.reason.includes("symlink")) {
        throw new BuildImportError("SYMLINK_FORBIDDEN", `File "${file.name}" symlink forbidden`);
      }
      if (read.reason.includes("too_large") || read.reason.includes("exceeds")) {
        throw new BuildImportError("SIZE_LIMIT", `File "${file.name}" exceeds limit ${maxFileBytes}`);
      }
      throw new BuildImportError("MISSING_FILE", `Failed to read file "${file.name}": ${read.reason}`);
    }

    totalBytes += read.bytes.byteLength;
    if (totalBytes > maxTotalBytes) {
      throw new BuildImportError("SIZE_LIMIT", `Total import bytes exceed limit ${maxTotalBytes}`);
    }
    roleBytes[file.name] = new Uint8Array(read.bytes);
  }

  return {
    manifestBytes,
    roleBytes,
  };
}
