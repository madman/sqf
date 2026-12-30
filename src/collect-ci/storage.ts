import { spawnSync } from "node:child_process";
import {
  closeSync,
  constants,
  fsyncSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { sha256Hex } from "../replay-ci/checks.js";
import { encodeExactJsonBytes } from "./sanitize.js";
import {
  COLLECTION_COMPLETE_SCHEMA,
  COLLECTION_SCHEMA,
  type CollectionComplete,
  type CompleteFileEntry,
  type SourceOrigin,
} from "./types.js";
import type { ReplayStatus } from "../replay-ci/types.js";

export type StorageCheckResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string };

function fsyncDir(dirPath: string): void {
  let fd: number | null = null;
  try {
    fd = openSync(dirPath, constants.O_RDONLY);
    fsyncSync(fd);
  } catch {
    // Some filesystems do not support fsync on directories; best effort.
  } finally {
    if (fd !== null) {
      try {
        closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

export function checkNoSymlinkPath(targetPath: string): StorageCheckResult {
  const abs = resolve(targetPath);
  const parts = abs.split("/").filter((p) => p.length > 0);
  let current = "/";
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i]!;
    current = current === "/" ? `/${part}` : `${current}/${part}`;
    let st;
    try {
      st = lstatSync(current);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        // Remainder does not exist yet.
        return { ok: true };
      }
      return { ok: false, reason: "storage_unreadable" };
    }
    if (st.isSymbolicLink()) {
      const isDarwinSystemAlias =
        process.platform === "darwin" &&
        i === 0 &&
        (part === "tmp" || part === "var" || part === "etc");
      if (!isDarwinSystemAlias) {
        return { ok: false, reason: "storage_symlink_forbidden" };
      }
    }
  }
  return { ok: true };
}

export function checkNotGitTracked(worktreeRoot: string, relTarget: string): StorageCheckResult {
  const gitRes = spawnSync("git", ["-C", worktreeRoot, "ls-files", "--", relTarget, ".sqf"], {
    encoding: "utf8",
  });
  if (gitRes.status === 0 && gitRes.stdout.trim().length > 0) {
    return { ok: false, reason: "storage_git_tracked" };
  }
  return { ok: true };
}

export function prepareRunStorageDir(worktreeRoot: string, requestId: string): StorageCheckResult & { readonly runDir?: string } {
  const rootAbs = resolve(worktreeRoot);
  const rootSymCheck = checkNoSymlinkPath(rootAbs);
  if (!rootSymCheck.ok) return rootSymCheck;

  const sqfDir = join(rootAbs, ".sqf");
  const sqfSymCheck = checkNoSymlinkPath(sqfDir);
  if (!sqfSymCheck.ok) return sqfSymCheck;

  const runsDir = join(sqfDir, "runs");
  const runsSymCheck = checkNoSymlinkPath(runsDir);
  if (!runsSymCheck.ok) return runsSymCheck;

  const runDir = join(runsDir, requestId);
  const runSymCheck = checkNoSymlinkPath(runDir);
  if (!runSymCheck.ok) return runSymCheck;

  const relRun = relative(rootAbs, runDir);
  const trackCheck = checkNotGitTracked(rootAbs, relRun);
  if (!trackCheck.ok) return trackCheck;

  // Verify existing .sqf / runs / runDir are directories, not files.
  for (const p of [sqfDir, runsDir, runDir]) {
    try {
      const st = lstatSync(p);
      if (st.isSymbolicLink()) return { ok: false, reason: "storage_symlink_forbidden" };
      if (!st.isDirectory()) return { ok: false, reason: "storage_not_directory" };
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") return { ok: false, reason: "storage_unreadable" };
    }
  }

  // E-04.2: create local .sqf/.gitignore without touching root .gitignore or Git index.
  let sqfExisted = false;
  try {
    lstatSync(sqfDir);
    sqfExisted = true;
  } catch {
    sqfExisted = false;
  }

  mkdirSync(runDir, { recursive: true, mode: 0o700 });
  if (!sqfExisted) {
    const localIgnorePath = join(sqfDir, ".gitignore");
    writeFileAtomic(localIgnorePath, new TextEncoder().encode("*\n"));
  }
  return { ok: true, runDir };
}

export function writeFileAtomic(filePath: string, bytes: Uint8Array): void {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = join(dir, `.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`);
  const fd = openSync(tmpPath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  try {
    let offset = 0;
    while (offset < bytes.byteLength) {
      offset += writeSync(fd, bytes, offset, bytes.byteLength - offset);
    }
    fsyncSync(fd);
  } catch (err) {
    closeSync(fd);
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore
    }
    throw err;
  }
  closeSync(fd);
  renameSync(tmpPath, filePath);
  fsyncDir(dir);
}

/**
 * Exclusively create intent.json with O_CREAT | O_EXCL and fsync.
 * Returns false if the file already exists (another execution already claimed this plan).
 */
export function createIntentExclusive(filePath: string, bytes: Uint8Array): boolean {
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  let fd: number;
  try {
    fd = openSync(filePath, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "EEXIST") {
      return false;
    }
    throw err;
  }
  try {
    let offset = 0;
    while (offset < bytes.byteLength) {
      offset += writeSync(fd, bytes, offset, bytes.byteLength - offset);
    }
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  fsyncDir(dir);
  return true;
}

function collectFilesRecursive(rootDir: string, currentRel: string, out: CompleteFileEntry[]): void {
  const fullDir = currentRel === "" ? rootDir : join(rootDir, currentRel);
  const names = readdirSync(fullDir).sort();
  for (const name of names) {
    if (name.startsWith(".tmp-")) continue;
    const rel = currentRel === "" ? name : `${currentRel}/${name}`;
    if (rel === "complete.json") continue;
    const fullPath = join(rootDir, rel);
    const st = lstatSync(fullPath);
    if (st.isDirectory()) {
      collectFilesRecursive(rootDir, rel, out);
    } else if (st.isFile()) {
      const buf = readFileSync(fullPath);
      const bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
      out.push({
        path: rel,
        size: bytes.byteLength,
        sha256: sha256Hex(bytes),
      });
    }
  }
}

export function publishCompleteJson(
  runDir: string,
  meta: {
    readonly origin: SourceOrigin;
    readonly mode: "simulation" | "live";
    readonly request_id: string;
    readonly result: ReplayStatus;
  },
): CollectionComplete {
  const files: CompleteFileEntry[] = [];
  collectFilesRecursive(runDir, "", files);
  const complete: CollectionComplete = {
    schema: COLLECTION_COMPLETE_SCHEMA,
    collection_schema: COLLECTION_SCHEMA,
    origin: meta.origin,
    mode: meta.mode,
    request_id: meta.request_id,
    result: meta.result,
    files,
  };
  writeFileAtomic(join(runDir, "complete.json"), encodeExactJsonBytes(complete));
  return complete;
}
