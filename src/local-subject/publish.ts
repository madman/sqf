import { lstatSync, readdirSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import {
  checkNoSymlinkPath,
  checkNotGitTracked,
  ensureRunsGitIgnored,
  prepareRunStorageDir,
  readBoundedFileNoFollow,
  writeFileAtomic,
  writeFileExclusiveAtomic,
} from "../collect-ci/storage.js";
import { parseStrictJson } from "../json/parse.js";
import { computeManifestDigest } from "./inventory.js";
import { sha256Hex } from "../replay-ci/checks.js";
import {
  LOCAL_SUBJECT_SCHEMA,
  LOCAL_LATEST_SCHEMA,
  LOCAL_RUN_COMPLETE_SCHEMA,
  type LocalLatestPointer,
  type LocalRunComplete,
  type PublishRunOptions,
  type PublishRunResult,
  type RunCompleteFileEntry,
  type VerifyRunResult,
} from "./types.js";

const SAFE_RUN_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const MAX_VERIFY_FILE_BYTES = 64 * 1024 * 1024;
const MAX_META_JSON_BYTES = 4 * 1024 * 1024;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export function isValidRunId(runId: string): boolean {
  if (!SAFE_RUN_ID_RE.test(runId)) return false;
  if (runId.includes("..")) return false;
  if (runId === "latest" || runId === "complete.json") return false;
  return true;
}

function encodeCanonicalBytes(value: unknown): Uint8Array {
  return utf8Encoder.encode(JSON.stringify(value));
}

function collectRunFiles(runDir: string, currentRel: string, out: RunCompleteFileEntry[]): {
  readonly ok: true;
} | {
  readonly ok: false;
  readonly reason: string;
  readonly detail?: string;
} {
  const fullDir = currentRel === "" ? runDir : join(runDir, currentRel);
  const names = readdirSync(fullDir).sort((a, b) =>
    Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")),
  );
  for (const name of names) {
    if (name.startsWith(".tmp-")) return {ok: false, reason: "unexpected_temporary_file"};
    const rel = currentRel === "" ? name : `${currentRel}/${name}`;
    if (rel === "complete.json") continue;
    const fullPath = join(runDir, rel);
    const st = lstatSync(fullPath);
    if (st.isSymbolicLink()) {
      return { ok: false, reason: "storage_symlink_forbidden", detail: rel };
    }
    if (st.isDirectory()) {
      const nested = collectRunFiles(runDir, rel, out);
      if (!nested.ok) return nested;
    } else if (st.isFile()) {
      const read = readBoundedFileNoFollow(fullPath, MAX_VERIFY_FILE_BYTES, "run_file");
      if (!read.ok) {
        return { ok: false, reason: read.reason, detail: rel };
      }
      out.push({
        path: rel,
        size: read.bytes.byteLength,
        sha256: `sha256:${sha256Hex(read.bytes)}`,
      });
    } else {
      return { ok: false, reason: "non_regular_file", detail: rel };
    }
  }
  return { ok: true };
}

export function verifyPublishedRunDir(runDir: string): VerifyRunResult {
  const sym = checkNoSymlinkPath(runDir);
  if (!sym.ok) return sym;

  const completePath = join(runDir, "complete.json");
  const completeRead = readBoundedFileNoFollow(completePath, MAX_META_JSON_BYTES, "complete_json");
  if (!completeRead.ok) {
    return completeRead;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(utf8Decoder.decode(completeRead.bytes));
  } catch {
    return { ok: false, reason: "complete_json_invalid" };
  }
  if (typeof parsed !== "object" || parsed === null) {
    return { ok: false, reason: "complete_json_invalid" };
  }
  const c = parsed as Partial<LocalRunComplete>;
  if (
    Object.keys(c).length !== 7 ||
    JSON.stringify(c) !== utf8Decoder.decode(completeRead.bytes) ||
    c.schema !== LOCAL_RUN_COMPLETE_SCHEMA ||
    typeof c.runId !== "string" || !isValidRunId(c.runId) || c.runId !== basename(runDir) ||
    typeof c.subjectDigest !== "string" ||
    typeof c.manifestDigest !== "string" ||
    typeof c.complete !== "boolean" ||
    typeof c.stable !== "boolean" ||
    !Array.isArray(c.files)
  ) {
    return { ok: false, reason: "complete_json_invalid" };
  }

  const actualFiles: RunCompleteFileEntry[] = [];
  const collected = collectRunFiles(runDir, "", actualFiles);
  if (!collected.ok) {
    return collected;
  }

  if (actualFiles.length !== c.files.length) {
    return { ok: false, reason: "complete_file_list_mismatch" };
  }
  for (let i = 0; i < actualFiles.length; i += 1) {
    const a = actualFiles[i]!;
    const e = c.files[i];
    if (!e || a.path !== e.path || a.size !== e.size || a.sha256 !== e.sha256) {
      return { ok: false, reason: "complete_file_digest_mismatch", detail: a.path };
    }
  }

  const subjectFile = actualFiles.find(f => f.path === "subject.json");
  if (!subjectFile || subjectFile.sha256 !== c.subjectDigest) {
    return {ok: false, reason: "subject_digest_mismatch"};
  }
  const raw = readBoundedFileNoFollow(join(runDir, "subject.json"), MAX_VERIFY_FILE_BYTES, "subject");
  if (!raw.ok) return raw;
  try {
    const text = utf8Decoder.decode(raw.bytes);
    const subject = JSON.parse(text) as PublishRunOptions["subject"];
    if (JSON.stringify(subject) !== text || subject.schema !== LOCAL_SUBJECT_SCHEMA ||
        !Array.isArray(subject.entries) || !Array.isArray(subject.omissions) || !Array.isArray(subject.exclusions) ||
        subject.complete !== c.complete || subject.stable !== c.stable ||
        (subject.complete && (!subject.stable || subject.omissions.length !== 0)) ||
        subject.manifestDigest !== c.manifestDigest || c.manifestDigest !== computeManifestDigest(subject.entries, subject.omissions, subject.exclusions) ||
        c.subjectDigest !== "sha256:" + sha256Hex(raw.bytes)) {
      return {ok: false, reason: "subject_binding_mismatch"};
    }
  } catch {
    return {ok: false, reason: "invalid_subject"};
  }
  return {
    ok: true,
    complete: c as LocalRunComplete,
    completeDigest: `sha256:${sha256Hex(completeRead.bytes)}`,
  };
}

export function publishLocalRun(options: PublishRunOptions): PublishRunResult {
  const rootAbs = resolve(options.worktreeRoot);
  if (!isValidRunId(options.runId)) {
    return { ok: false, reason: "invalid_run_id" };
  }

  const rootSym = checkNoSymlinkPath(rootAbs);
  if (!rootSym.ok) return rootSym;

  const sqfSym = checkNoSymlinkPath(join(rootAbs, ".sqf"));
  if (!sqfSym.ok) return sqfSym;

  const runsSym = checkNoSymlinkPath(join(rootAbs, ".sqf", "runs"));
  if (!runsSym.ok) return runsSym;

  const latestPath = join(rootAbs, ".sqf", "runs", "latest");
  const latestSym = checkNoSymlinkPath(latestPath);
  if (!latestSym.ok) return latestSym;

  // Reject if latest itself is a tracked file.
  const latestTracked = checkNotGitTracked(rootAbs, ".sqf/runs/latest");
  if (!latestTracked.ok) return latestTracked;

  // Reserve .sqf/runs/<runId> exclusively (reuses existing storage helper).
  const prepared = prepareRunStorageDir(rootAbs, options.runId);
  if (!prepared.ok || !prepared.runDir) {
    return { ok: false, reason: prepared.ok ? "storage_create_failed" : prepared.reason };
  }
  const runDir = prepared.runDir;

  // Double-check ignore coverage for runs/ (no-op if already ignored; never overwrites existing .gitignore).
  const ignored = ensureRunsGitIgnored(rootAbs);
  if (!ignored.ok) {
    return ignored;
  }

  try {
    const subjectBytes = encodeCanonicalBytes(options.subject);
    const subjectDigest = `sha256:${sha256Hex(subjectBytes)}`;
    writeFileExclusiveAtomic(join(runDir, "subject.json"), subjectBytes, true);

    if (options.extraFiles) {
      const names = Object.keys(options.extraFiles).sort((a, b) =>
        Buffer.compare(Buffer.from(a, "utf8"), Buffer.from(b, "utf8")),
      );
      for (const name of names) {
        if (
          name.length === 0 ||
          name.includes("/") ||
          name.includes("\\") ||
          name === ".." ||
          name === "." ||
          name === "subject.json" ||
          name === "complete.json" ||
          name.startsWith(".tmp-")
        ) {
          return { ok: false, reason: "invalid_extra_file_name", detail: name };
        }
        const fileBytes = options.extraFiles[name]!;
        writeFileExclusiveAtomic(join(runDir, name), fileBytes, true);
      }
    }

    const files: RunCompleteFileEntry[] = [];
    const collected = collectRunFiles(runDir, "", files);
    if (!collected.ok) {
      return collected;
    }

    const complete: LocalRunComplete = {
      schema: LOCAL_RUN_COMPLETE_SCHEMA,
      runId: options.runId,
      subjectDigest,
      manifestDigest: options.subject.manifestDigest,
      complete: options.subject.complete,
      stable: options.subject.stable,
      files,
    };
    const completeBytes = encodeCanonicalBytes(complete);
    writeFileExclusiveAtomic(join(runDir, "complete.json"), completeBytes, true);

    if (options.beforeLatestUpdateHook) {
      options.beforeLatestUpdateHook(runDir);
    }

    // Verify composition, sizes, and digests of complete.json against actual disk files BEFORE replacing latest.
    const verified = verifyPublishedRunDir(runDir);
    if (!verified.ok) {
      return {
        ok: false,
        reason: verified.reason,
        ...(verified.detail !== undefined ? { detail: verified.detail } : {}),
      };
    }

    if (verified.completeDigest !== "sha256:" + sha256Hex(completeBytes)) {
      return {ok: false, reason: "complete_changed_before_publish"};
    }
    const pointer: LocalLatestPointer = {
      schema: LOCAL_LATEST_SCHEMA,
      runId: options.runId,
      completeDigest: verified.completeDigest,
      subjectDigest,
      manifestDigest: options.subject.manifestDigest,
    };
    writeFileAtomic(latestPath, encodeCanonicalBytes(pointer), true);

    return {
      ok: true,
      runDir,
      latestPath,
      complete: verified.complete,
      pointer,
    };
  } catch (err) {
    const code = (err as NodeJS.ErrnoException | null)?.code;
    return {
      ok: false,
      reason: code === "EACCES" || code === "EROFS" || code === "EPERM" ? "storage_read_only" : "publish_failed",
      detail: err instanceof Error ? err.message : String(err),
    };
  }
}

export function readLatestPointer(worktreeRoot: string):
  | { readonly ok: true; readonly pointer: LocalLatestPointer }
  | { readonly ok: false; readonly reason: string } {
  const latestPath = join(resolve(worktreeRoot), ".sqf", "runs", "latest");
  const sym = checkNoSymlinkPath(latestPath);
  if (!sym.ok) return sym;
  const read = readBoundedFileNoFollow(latestPath, MAX_META_JSON_BYTES, "latest");
  if (!read.ok) return read;
  try {
    const fields = parseStrictJson(utf8Decoder.decode(read.bytes));
    if (!(fields instanceof Map) || fields.size !== 5) {
      return { ok: false, reason: "latest_invalid" };
    }
    const parsed = Object.fromEntries(fields) as Partial<LocalLatestPointer>;
    const digest = /^sha256:[0-9a-f]{64}$/;
    if (
      parsed.schema !== LOCAL_LATEST_SCHEMA ||
      typeof parsed.runId !== "string" ||
      !isValidRunId(parsed.runId) ||
      typeof parsed.completeDigest !== "string" || !digest.test(parsed.completeDigest) ||
      typeof parsed.subjectDigest !== "string" || !digest.test(parsed.subjectDigest) ||
      typeof parsed.manifestDigest !== "string" || !digest.test(parsed.manifestDigest)
    ) {
      return { ok: false, reason: "latest_invalid" };
    }
    return { ok: true, pointer: parsed as LocalLatestPointer };
  } catch {
    return { ok: false, reason: "latest_invalid" };
  }
}

export function readAndVerifyLatestRun(worktreeRoot: string):
  | {
      readonly ok: true;
      readonly pointer: LocalLatestPointer;
      readonly complete: LocalRunComplete;
      readonly runDir: string;
    }
  | { readonly ok: false; readonly reason: string; readonly detail?: string } {
  const latest = readLatestPointer(worktreeRoot);
  if (!latest.ok) return latest;
  const runDir = join(resolve(worktreeRoot), ".sqf", "runs", latest.pointer.runId);
  const verified = verifyPublishedRunDir(runDir);
  if (!verified.ok) return verified;
  if (
    verified.complete.runId !== latest.pointer.runId ||
    verified.completeDigest !== latest.pointer.completeDigest ||
    verified.complete.subjectDigest !== latest.pointer.subjectDigest ||
    verified.complete.manifestDigest !== latest.pointer.manifestDigest
  ) {
    return { ok: false, reason: "latest_pointer_mismatch" };
  }
  return {
    ok: true,
    pointer: latest.pointer,
    complete: verified.complete,
    runDir,
  };
}
