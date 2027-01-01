import { spawnSync } from "node:child_process";
import { lstatSync, type BigIntStats } from "node:fs";
import { checkNoSymlinkPath } from "../collect-ci/storage.js";
import { dirname, join, resolve } from "node:path";
import { sha256Hex } from "../replay-ci/checks.js";
import { formatMode, mapErrnoToOmission, readRegularFileStable } from "./file-read.js";
import type {
  CaptureResult, ExcludedEntry, FileChangeState, GitObjectFormat, HeadState,
  Inventory, InventoryOptions, ManifestEntry, OmittedEntry,
} from "./inventory-types.js";

export const DEFAULT_MAX_FILE_BYTES = 16 * 1024 * 1024;

const SERVICE_SQF_PREFIXES = [
  ".sqf/runs",
  ".sqf/context",
  ".sqf/work",
  ".sqf/cache",
  ".sqf/logs",
  ".sqf/reports",
  ".sqf/evidence",
] as const;

const USER_SQF_ALLOWED_EXACT = new Set([".sqf/config.yaml", ".sqf/lock.json"]);
const USER_SQF_ALLOWED_PREFIXES = [".sqf/baselines/", ".sqf/exports/"] as const;

const SHA1_RE = /^[0-9a-f]{40}$/;
const SHA256_RE = /^[0-9a-f]{64}$/;

const utf8StrictDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function gitEnv(): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  delete env.SQF_GITHUB_TOKEN;
  delete env.GIT_DIR;
  delete env.GIT_WORK_TREE;
  delete env.GIT_INDEX_FILE;
  env.LC_ALL = "C";
  env.GIT_CONFIG_NOSYSTEM = "1";
  env.GIT_ATTR_NOSYSTEM = "1";
  return env;
}

const BASE_SAFE_GIT_ARGS = [
  "-c", "core.fsmonitor=false",
  "-c", "core.hooksPath=/dev/null",
  "-c", "core.pager=cat",
  "-c", "core.quotepath=false",
  "-c", "diff.external=",
] as const;

function getSafeFilterOverrides(cwd: string): readonly string[] | null {
  const res = spawnSync(
    "git",
    [...BASE_SAFE_GIT_ARGS, "-C", cwd, "config", "--null", "--name-only", "--get-regexp", "^filter\\..*\\.(clean|smudge|process)$"],
    { env: gitEnv(), maxBuffer: 4 * 1024 * 1024 },
  );
  if (!res.error && res.status === 1 && res.stdout?.length === 0) return [];
  if (res.error || res.status !== 0 || !res.stdout?.length) return null;
  const keys = splitNullUtf8Strict(res.stdout);
  if (!keys.ok) return null;
  const overrides: string[] = [];
  for (const key of keys.paths) {
    if (!/^filter\..+\.(clean|smudge|process)$/.test(key) || key.includes("=")) return null;
    overrides.push("-c", `${key}=`);
  }
  return overrides;
}

function runGitBytes(cwd: string, args: readonly string[], extraSafeArgs: readonly string[] = []): {
  readonly status: number | null;
  readonly stdout: Buffer;
  readonly stderr: string;
} {
  const res = spawnSync("git", [...BASE_SAFE_GIT_ARGS, ...extraSafeArgs, "-C", cwd, ...args], {
    env: gitEnv(),
    maxBuffer: 32 * 1024 * 1024,
  });
  return {
    status: res.status,
    stdout: res.stdout ? Buffer.from(res.stdout) : Buffer.alloc(0),
    stderr: res.stderr ? res.stderr.toString("utf8") : "",
  };
}

function runGit(cwd: string, args: readonly string[], extraSafeArgs: readonly string[] = []): {
  readonly status: number | null;
  readonly stdout: string;
  readonly stderr: string;
} {
  const res = runGitBytes(cwd, args, extraSafeArgs);
  return {
    status: res.status,
    stdout: res.stdout.toString("utf8"),
    stderr: res.stderr,
  };
}

export function splitNullUtf8Strict(
  buf: Uint8Array,
): { readonly ok: true; readonly paths: string[] } | { readonly ok: false; readonly reason: "non_utf8_path" } {
  if (buf.byteLength === 0) return { ok: true, paths: [] };
  const paths: string[] = [];
  let start = 0;
  for (let i = 0; i < buf.byteLength; i += 1) {
    if (buf[i] === 0) {
      if (i > start || start < buf.byteLength - 1) {
        try {
          paths.push(utf8StrictDecoder.decode(buf.subarray(start, i)));
        } catch {
          return { ok: false, reason: "non_utf8_path" };
        }
      }
      start = i + 1;
    }
  }
  if (start < buf.byteLength) {
    try {
      paths.push(utf8StrictDecoder.decode(buf.subarray(start)));
    } catch {
      return { ok: false, reason: "non_utf8_path" };
    }
  }
  return { ok: true, paths };
}

function compareUtf8Bytes(a: string, b: string): number {
  return Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8"));
}

function toPosixPath(p: string): string {
  return p; // Git already emits slash separators. POSIX backslash is literal.
}

function isServiceSqfPath(rel: string): ExcludedEntry["reason"] | null {
  if (rel === ".sqf/.gitignore") {
    return "local_ignore_file";
  }
  for (const prefix of SERVICE_SQF_PREFIXES) {
    if (rel === prefix || rel.startsWith(`${prefix}/`)) {
      return "service_path";
    }
  }
  return null;
}

export function isUserVersionedSqfPath(rel: string): boolean {
  if (USER_SQF_ALLOWED_EXACT.has(rel)) return true;
  return USER_SQF_ALLOWED_PREFIXES.some((prefix) => rel.startsWith(prefix));
}

function splitNull(output: string): string[] {
  if (output.length === 0) return [];
  const parts = output.split("\0");
  if (parts[parts.length - 1] === "") parts.pop();
  return parts;
}

function detectGitRoot(startDir: string): string | null | "non_utf8_path" {
  const res = runGitBytes(resolve(startDir), ["rev-parse", "--show-toplevel"]);
  if (res.status !== 0) return null;
  let decoded: string;
  try {
    decoded = utf8StrictDecoder.decode(res.stdout);
  } catch {
    return "non_utf8_path";
  }
  const root = decoded.replace(/\n$/, "");
  return root.length > 0 ? root : null;
}

function detectObjectFormat(gitRoot: string): GitObjectFormat | null {
  const res = runGit(gitRoot, ["rev-parse", "--show-object-format"]);
  if (res.status !== 0) return null;
  const fmt = res.stdout.trim();
  if (fmt === "sha1" || fmt === "sha256") return fmt;
  return null;
}

function detectHead(gitRoot: string, objectFormat: GitObjectFormat): {
  readonly headState: HeadState;
  readonly headOid: string | null;
} | null {
  const res = runGit(gitRoot, ["rev-parse", "--verify", "HEAD"]);
  if (res.status !== 0) {
    const err = res.stderr.toLowerCase();
    if (err.includes("needed a single revision") || err.includes("ambiguous argument 'head'")) {
      return { headState: "unborn", headOid: null };
    }
    return null;
  }
  const oid = res.stdout.trim();
  const valid = objectFormat === "sha256" ? SHA256_RE.test(oid) : SHA1_RE.test(oid);
  if (!valid) return null;
  return { headState: "commit", headOid: oid };
}

export function computeManifestDigest(
  entries: readonly ManifestEntry[],
  omissions: readonly OmittedEntry[],
  exclusions: readonly ExcludedEntry[],
): string {
  const payload = JSON.stringify({
    entries,
    omissions,
    exclusions: exclusions.filter(e => isServiceSqfPath(e.path) === null),
  });
  return `sha256:${sha256Hex(new TextEncoder().encode(payload))}`;
}

/** Two independent scans, including any legacy projection in both fingerprints. */
export function captureProjected<T extends Inventory>(
  options: InventoryOptions,
  project: (data: Inventory, root: string, limit: number) => T,
): CaptureResult<T> {
  const pass = (input: InventoryOptions): CaptureResult<T> => {
    const result = scanOnce(input);
    if (!result.ok) return result;
    const subject = project(result.subject, result.gitRoot, input.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES);
    return { ok: true, gitRoot: result.gitRoot, subject };
  };
  const first = pass(options);
  if (!first.ok) return first;
  const { beforeFileReadHook: _hook, ...repeat } = options;
  const second = pass(repeat);
  if (!second.ok) return second;
  const fingerprint = ({ exclusions, ...rest }: T) => JSON.stringify(rest);
  if (first.gitRoot !== second.gitRoot || fingerprint(first.subject) !== fingerprint(second.subject)) {
    return { ...first, subject: { ...first.subject, stable: false, complete: false } };
  }
  return first;
}

export function captureInventory(options: InventoryOptions): CaptureResult<Inventory> {
  return captureProjected(options, data => data);
}

function scanOnce(options: InventoryOptions): CaptureResult<Inventory> {
  const maxBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  const gitRoot = detectGitRoot(options.startDir);
  if (gitRoot === "non_utf8_path") {
    return { ok: false, reason: "non_utf8_path" };
  }
  if (gitRoot === null) {
    return { ok: false, reason: "not_a_git_repository" };
  }

  const objectFormat = detectObjectFormat(gitRoot);
  if (objectFormat === null) {
    return { ok: false, reason: "unsupported_object_format" };
  }

  const head = detectHead(gitRoot, objectFormat);
  if (head === null) {
    return { ok: false, reason: "head_unreadable" };
  }

  const filterOverrides = getSafeFilterOverrides(gitRoot);
  if (filterOverrides === null) return { ok: false, reason: "git_filter_config_unreadable" };

  const trackedRes = runGitBytes(gitRoot, ["ls-files", "-z"], filterOverrides);
  if (trackedRes.status !== 0) {
    return { ok: false, reason: "git_ls_files_failed", detail: trackedRes.stderr.trim() };
  }
  const trackedParsed = splitNullUtf8Strict(trackedRes.stdout);
  if (!trackedParsed.ok) return { ok: false, reason: trackedParsed.reason };
  const trackedSet = new Set(trackedParsed.paths.map(toPosixPath));

  const stagedRes = runGitBytes(gitRoot, ["diff", "--no-ext-diff", "--no-textconv", "--cached", "--name-only", "-z"], filterOverrides);
  if (stagedRes.status !== 0) {
    return { ok: false, reason: "git_diff_cached_failed", detail: stagedRes.stderr.trim() };
  }
  const stagedParsed = splitNullUtf8Strict(stagedRes.stdout);
  if (!stagedParsed.ok) return { ok: false, reason: stagedParsed.reason };
  const stagedSet = new Set(stagedParsed.paths.map(toPosixPath));

  const unstagedRes = runGitBytes(gitRoot, ["diff", "--no-ext-diff", "--no-textconv", "--name-only", "-z"], filterOverrides);
  if (unstagedRes.status !== 0) {
    return { ok: false, reason: "git_diff_failed", detail: unstagedRes.stderr.trim() };
  }
  const unstagedParsed = splitNullUtf8Strict(unstagedRes.stdout);
  if (!unstagedParsed.ok) return { ok: false, reason: unstagedParsed.reason };
  const unstagedSet = new Set(unstagedParsed.paths.map(toPosixPath));

  const deletedRes = runGitBytes(gitRoot, ["ls-files", "--deleted", "-z"], filterOverrides);
  if (deletedRes.status !== 0) {
    return { ok: false, reason: "git_deleted_failed", detail: deletedRes.stderr.trim() };
  }
  const deletedParsed = splitNullUtf8Strict(deletedRes.stdout);
  if (!deletedParsed.ok) return { ok: false, reason: deletedParsed.reason };
  const deletedSet = new Set(deletedParsed.paths.map(toPosixPath));

  const untrackedRes = runGitBytes(gitRoot, ["ls-files", "--others", "--exclude-standard", "-z"], filterOverrides);
  if (untrackedRes.status !== 0) {
    return { ok: false, reason: "git_untracked_failed", detail: untrackedRes.stderr.trim() };
  }
  const untrackedParsed = splitNullUtf8Strict(untrackedRes.stdout);
  if (!untrackedParsed.ok) return { ok: false, reason: untrackedParsed.reason };
  const untrackedSet = new Set(untrackedParsed.paths.map(toPosixPath));

  const allPaths = new Set<string>([
    ...trackedSet,
    ...stagedSet,
    ...unstagedSet,
    ...deletedSet,
    ...untrackedSet,
  ]);
  const sortedPaths = [...allPaths].sort(compareUtf8Bytes);

  const entries: ManifestEntry[] = [];
  const omissions: OmittedEntry[] = [];
  const exclusions: ExcludedEntry[] = [];
  let stable = true;

  for (const rel of sortedPaths) {
    const excludedReason = isServiceSqfPath(rel);
    if (excludedReason !== null) {
      exclusions.push({ path: rel, reason: excludedReason });
      continue;
    }

    const absPath = join(gitRoot, rel);
    const state: FileChangeState = deletedSet.has(rel)
      ? "deleted"
      : untrackedSet.has(rel)
        ? "untracked"
        : unstagedSet.has(rel)
          ? "unstaged"
          : stagedSet.has(rel)
            ? "staged"
            : "tracked";

    if (options.beforeFileReadHook) {
      options.beforeFileReadHook(rel);
    }

    const parent = checkNoSymlinkPath(dirname(absPath));
    if (!parent.ok) {
      omissions.push({path: rel, reason: parent.reason === "storage_symlink_forbidden" ? "symlink_not_followed" : "unreadable"});
      continue;
    }
    let st: BigIntStats;
    try {
      st = lstatSync(absPath, { bigint: true });
    } catch (err) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") {
        if (!deletedSet.has(rel) && !(stagedSet.has(rel) && !trackedSet.has(rel))) {
          stable = false;
          omissions.push({path: rel, reason: "disappeared_during_read"});
        }
        entries.push({
          path: rel,
          state: "deleted",
          kind: "missing",
          mode: null,
          size: null,
          sha256: null,
        });
        continue;
      }
      omissions.push({ path: rel, reason: mapErrnoToOmission(err) });
      continue;
    }

    if (st.isSymbolicLink()) {
      entries.push({
        path: rel,
        state,
        kind: "symlink",
        mode: formatMode(st.mode),
        size: Number(st.size),
        sha256: null,
      });
      omissions.push({ path: rel, reason: "symlink_not_followed" });
      continue;
    }

    if (!st.isFile()) {
      entries.push({
        path: rel,
        state,
        kind: "other",
        mode: formatMode(st.mode),
        size: null,
        sha256: null,
      });
      omissions.push({ path: rel, reason: "non_regular_file" });
      continue;
    }

    const read = readRegularFileStable(absPath, maxBytes);
    if (!read.ok) {
      if (read.reason === "changed_during_read" || read.reason === "disappeared_during_read") {
        stable = false;
      }
      omissions.push({ path: rel, reason: read.reason });
      continue;
    }

    entries.push({
      path: rel,
      state,
      kind: "file",
      mode: read.mode,
      size: read.size,
      sha256: read.sha256,
    });
  }

  let configPresent = false;
  try {
    const cfg = join(gitRoot, ".sqf", "config.yaml");
    configPresent = checkNoSymlinkPath(cfg).ok && lstatSync(cfg).isFile();
  } catch {
    configPresent = false;
  }

  const clean =
    stagedSet.size === 0 &&
    unstagedSet.size === 0 &&
    deletedSet.size === 0 &&
    [...untrackedSet].every((p) => isServiceSqfPath(p) !== null);

  const complete = stable && omissions.length === 0;
  const manifestDigest = computeManifestDigest(entries, omissions, exclusions);

  const subject: Inventory = {
    objectFormat,
    headState: head.headState,
    headOid: head.headOid,
    configPresent,
    clean,
    stable,
    complete,
    manifestDigest,
    entries,
    omissions,
    exclusions,
  };

  return { ok: true, gitRoot, subject };
}
