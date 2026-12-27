import { lstatSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { isSafeSnapshotPath } from "./schema.js";
import type { B13RawInput } from "./types.js";

function readRegularFileBytes(filePath: string): Uint8Array {
  const st = lstatSync(filePath);
  if (!st.isFile() || st.isSymbolicLink()) {
    throw new Error(`Expected regular non-symlink file: ${filePath}`);
  }
  return new Uint8Array(readFileSync(filePath));
}

export interface B13LoadPaths {
  readonly trustedDir: string;
  readonly snapshotDir: string;
  readonly indexedFileNames: readonly string[];
}

/**
 * Loads raw bytes from separate trusted and untrusted directories.
 * Never reads expected.json, index.json, or SHA256SUMS.
 * Refuses symlinks, non-regular files, unsafe relative paths, and duplicate entries.
 */
export function loadB13RawInput(paths: B13LoadPaths): B13RawInput {
  const c0 = readRegularFileBytes(resolve(paths.trustedDir, "c0.json"));
  const plan = readRegularFileBytes(resolve(paths.trustedDir, "plan.json"));
  const profile = readRegularFileBytes(resolve(paths.trustedDir, "profile.json"));
  const snapshot = readRegularFileBytes(resolve(paths.snapshotDir, "snapshot.json"));

  const files = new Map<string, Uint8Array>();
  const duplicateFilePaths: string[] = [];
  const unsafeFilePaths: string[] = [];

  for (const name of paths.indexedFileNames) {
    if (!isSafeSnapshotPath(name)) {
      unsafeFilePaths.push(name);
      continue;
    }
    if (files.has(name)) {
      duplicateFilePaths.push(name);
      continue;
    }
    files.set(name, readRegularFileBytes(resolve(paths.snapshotDir, name)));
  }

  return {
    trusted: { c0, plan, profile },
    untrusted: {
      snapshot,
      files,
      ...(duplicateFilePaths.length > 0 ? { duplicateFilePaths } : {}),
      ...(unsafeFilePaths.length > 0 ? { unsafeFilePaths } : {}),
    },
  };
}
