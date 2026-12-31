import { spawnSync } from "node:child_process";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  readSync,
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

function fsyncDir(dirPath: string, strict = false): void {
  let fd: number | null = null;
  try {
    fd = openSync(dirPath, constants.O_RDONLY);
    fsyncSync(fd);
  } catch (err) {
    if (strict) {
      throw err;
    }
    // Some filesystems do not support fsync on directories; best effort when not strict.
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

export type BoundedReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: string };

/**
 * Read a regular file bounded to maxBytes via a verified file descriptor without following symlinks.
 */
export function readBoundedFileNoFollow(
  filePath: string,
  maxBytes: number,
  label: string,
): BoundedReadResult {
  let st;
  try {
    st = lstatSync(filePath);
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ENOENT") return { ok: false, reason: `${label}_missing` };
    return { ok: false, reason: `${label}_unreadable` };
  }
  if (st.isSymbolicLink()) return { ok: false, reason: "storage_symlink_forbidden" };
  if (!st.isFile()) return { ok: false, reason: `${label}_not_regular_file` };
  if (st.size > maxBytes) return { ok: false, reason: `${label}_size_exceeded` };

  const openFlags = constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = openSync(filePath, openFlags);
    const fst = fstatSync(fd);
    if (!fst.isFile()) return { ok: false, reason: `${label}_not_regular_file` };
    if (fst.size > maxBytes) return { ok: false, reason: `${label}_size_exceeded` };

    const chunks: Uint8Array[] = [];
    let total = 0;
    const chunkSize = Math.min(64 * 1024, Math.max(1024, maxBytes + 1));
    const buf = Buffer.allocUnsafe(chunkSize);
    while (true) {
      const remaining = maxBytes + 1 - total;
      const toRead = Math.min(chunkSize, remaining);
      if (toRead <= 0) break;
      const n = readSync(fd, buf, 0, toRead, null);
      if (n === 0) break;
      total += n;
      if (total > maxBytes) return { ok: false, reason: `${label}_size_exceeded` };
      const copy = new Uint8Array(n);
      copy.set(buf.subarray(0, n));
      chunks.push(copy);
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      out.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { ok: true, bytes: out };
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "ELOOP") return { ok: false, reason: "storage_symlink_forbidden" };
    if (code === "ENOENT") return { ok: false, reason: `${label}_missing` };
    return { ok: false, reason: `${label}_unreadable` };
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

// Storage checks must not invoke a repository-provided file monitor.
const STORAGE_GIT_ARGS = ["-c", "core.fsmonitor=false", "-c", "core.hooksPath=/dev/null"] as const;

function gitEnvironment(): NodeJS.ProcessEnv {
  const env = { ...process.env };
  for (const key of Object.keys(env)) {
    if (key.toUpperCase() === "SQF_GITHUB_TOKEN") delete env[key];
  }
  return env;
}

function isInsideGitWorktree(worktreeRoot: string): boolean | null {
  const res = spawnSync("git", [...STORAGE_GIT_ARGS, "-C", worktreeRoot, "rev-parse", "--is-inside-work-tree"], {
    env: gitEnvironment(),
    encoding: "utf8",
  });
  if (res.status === 0) {
    return res.stdout.trim() === "true";
  }
  if (res.status === 128 && res.stderr.includes("not a git repository")) {
    return false;
  }
  return null;
}

/**
 * E-04.2: check tracking ONLY for the specific service path under .sqf/runs/,
 * allowing user-versioned .sqf/config.yaml, .sqf/lock.json, .sqf/baselines/, .sqf/exports/.
 */
export function checkNotGitTracked(worktreeRoot: string, relTarget: string): StorageCheckResult {
  const inRepo = isInsideGitWorktree(worktreeRoot);
  if (inRepo === false) return { ok: true };
  if (inRepo === null) return { ok: false, reason: "storage_git_state_unknown" };

  const normalized = relTarget.replace(/\\/g, "/").replace(/^\/+/, "");
  const gitRes = spawnSync("git", [...STORAGE_GIT_ARGS, "-C", worktreeRoot, "ls-files", "--", normalized, ".sqf/runs"], {
    env: gitEnvironment(),
    encoding: "utf8",
  });
  if (gitRes.status !== 0) {
    return { ok: false, reason: "storage_git_state_unknown" };
  }
  if (gitRes.stdout.trim().length > 0) {
    return { ok: false, reason: "storage_git_tracked" };
  }
  return { ok: true };
}

/** Check every planned output, including exceptions to the parent's ignore rule. */
export function checkRecoveryOutputs(root: string, dir: string, names: readonly string[]): StorageCheckResult {
  const tracked = checkNotGitTracked(root, dir);
  if (!tracked.ok) return tracked;
  const inside = isInsideGitWorktree(root);
  if (inside === false) return { ok: true };
  if (inside === null) return { ok: false, reason: "storage_git_state_unknown" };
  const paths = names.map(name => dir.replace(/\\/g, "/") + "/" + name);
  const input = paths.join("\0") + "\0";
  const res = spawnSync("git", [...STORAGE_GIT_ARGS, "-C", root, "check-ignore", "--no-index", "-z", "--stdin"], {
    env: gitEnvironment(), encoding: "utf8", input,
  });
  if (res.status !== 0 && res.status !== 1) return { ok: false, reason: "storage_git_state_unknown" };
  if (res.status !== 0 || res.stdout !== input) return { ok: false, reason: "storage_not_git_ignored" };
  return { ok: true };
}

function isRunsPathGitIgnored(worktreeRoot: string): boolean | null {
  const res = spawnSync("git", [...STORAGE_GIT_ARGS, "-C", worktreeRoot, "check-ignore", "-q", "--no-index", ".sqf/runs/.sqf-ignore-probe"], {
    env: gitEnvironment(),
    encoding: "utf8",
  });
  if (res.status === 0) return true;
  if (res.status === 1) return false;
  return null;
}

export function ensureRunsGitIgnored(worktreeRoot: string): StorageCheckResult {
  const inRepo = isInsideGitWorktree(worktreeRoot);
  if (inRepo === false) return { ok: true };
  if (inRepo === null) return { ok: false, reason: "storage_git_state_unknown" };

  const alreadyIgnored = isRunsPathGitIgnored(worktreeRoot);
  if (alreadyIgnored === true) return { ok: true };
  if (alreadyIgnored === null) return { ok: false, reason: "storage_git_state_unknown" };

  const sqfDir = join(resolve(worktreeRoot), ".sqf");
  const localIgnorePath = join(sqfDir, ".gitignore");

  // Never overwrite an existing user .sqf/.gitignore!
  try {
    lstatSync(localIgnorePath);
    return { ok: false, reason: "storage_not_git_ignored" };
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code !== "ENOENT") {
      return { ok: false, reason: "storage_unreadable" };
    }
  }

  // E-04.2: ignore runs/ and this local .gitignore, preserving user-versioned config.yaml, lock.json, baselines/, exports/.
  writeFileAtomic(localIgnorePath, new TextEncoder().encode("runs/\n.gitignore\n"));

  const verified = isRunsPathGitIgnored(worktreeRoot);
  if (verified !== true) {
    return { ok: false, reason: "storage_not_git_ignored" };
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

  // Verify existing .sqf / runs are directories, not symlinks or regular files.
  for (const p of [sqfDir, runsDir]) {
    try {
      const st = lstatSync(p);
      if (st.isSymbolicLink()) return { ok: false, reason: "storage_symlink_forbidden" };
      if (!st.isDirectory()) return { ok: false, reason: "storage_not_directory" };
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code !== "ENOENT") return { ok: false, reason: "storage_unreadable" };
    }
  }

  // Ensure .sqf/ exists and .sqf/runs/ is effectively ignored BEFORE creating runDir.
  mkdirSync(sqfDir, { recursive: true, mode: 0o700 });
  const ignoreCheck = ensureRunsGitIgnored(rootAbs);
  if (!ignoreCheck.ok) return ignoreCheck;

  // Create only parent .sqf/runs/ recursively.
  mkdirSync(runsDir, { recursive: true, mode: 0o700 });

  // Finding 4: Create final <request_id> directory EXCLUSIVELY (never overwrite existing plan/run!).
  try {
    mkdirSync(runDir, { mode: 0o700 });
  } catch (err: unknown) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    if (code === "EEXIST") {
      return { ok: false, reason: "run_directory_already_exists" };
    }
    return { ok: false, reason: "storage_create_failed" };
  }
  fsyncDir(runsDir);
  return { ok: true, runDir };
}

export function writeFileAtomic(filePath: string, bytes: Uint8Array, strictFsync = false): void {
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
  fsyncDir(dir, strictFsync);
}

/**
 * Atomically publish a NEW file without ever replacing an existing destination (or symlink).
 * Uses a synced temp file + hard link (`linkSync`, fails with EEXIST) + unlink of temp name + dir fsync.
 * Checks parent directory components for symlinks before creating.
 */
export function writeFileExclusiveAtomic(filePath: string, bytes: Uint8Array, strictFsync = false): void {
  const dir = dirname(filePath);
  const symCheck = checkNoSymlinkPath(dir);
  if (!symCheck.ok) {
    throw new Error(symCheck.reason);
  }
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const symAfter = checkNoSymlinkPath(dir);
  if (!symAfter.ok) {
    throw new Error(symAfter.reason);
  }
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
  try {
    // linkSync fails atomically with EEXIST if filePath already exists (never overwrites).
    linkSync(tmpPath, filePath);
  } finally {
    try {
      unlinkSync(tmpPath);
    } catch {
      // ignore
    }
  }
  fsyncDir(dir, strictFsync);
}

/**
 * Exclusively create intent.json with O_CREAT | O_EXCL and fsync.
 * Returns false if the file already exists (another execution already claimed this plan).
 * When strictFsync is true, directory fsync failure throws explicitly.
 */
export function createIntentExclusive(filePath: string, bytes: Uint8Array, strictFsync = false): boolean {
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
  fsyncDir(dir, strictFsync);
  return true;
}

export function collectFilesRecursive(rootDir: string, currentRel: string, out: CompleteFileEntry[]): void {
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
  exclusive = false,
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
  const encoded = encodeExactJsonBytes(complete);
  if (exclusive) {
    writeFileExclusiveAtomic(join(runDir, "complete.json"), encoded, true);
  } else {
    writeFileAtomic(join(runDir, "complete.json"), encoded);
  }
  return complete;
}
