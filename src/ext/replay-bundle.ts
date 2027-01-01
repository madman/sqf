import { join } from "node:path";
import { readBoundedFileNoFollow } from "../collect-ci/storage.js";
import { computeManifestDigest } from "../local-subject/inventory.js";
import type { LocalSubject } from "../local-subject/types.js";
import { sha256Hex } from "../replay-ci/checks.js";
import {
  canonicalDigest,
  canonicalJsonBytes,
  compareAscii,
  expectArrayField,
  expectStringField,
  hasExactKeys,
  isDigest,
  isPlainJsonObject,
  parseStrictExtJsonBytes,
  sha256Digest,
} from "./canonical.js";
import type { BootstrapSuccess } from "./bootstrap.js";
import { replayLocalLock, verifyWorkBinding } from "./lock.js";
import type {
  DependencyGraph,
  EffectiveContext,
  ExtFailure,
  ExtReplayManifest,
  LockEvent,
  LockRecord,
  WorkBinding,
} from "./types.js";
import { validateEffective, validateGraph, validateLock, validateWork } from "./validate.js";

const MAX_REPLAY_FILE_BYTES = 16 * 1024 * 1024;
const OBJECT_PREFIX = "obj-";

function fail(reason: string, detail?: string): ExtFailure {
  return detail !== undefined ? { ok: false, reason, detail } : { ok: false, reason };
}

function objectFileName(digest: string): string {
  return `${OBJECT_PREFIX}${digest.slice(7)}`;
}

// Local profile: context is the captured manifest. Historical consistency
// does not authorize the caller to perform a new assessment.
function matchesSubject(bytes: Uint8Array, digest: string, effective: EffectiveContext): boolean {
  const parsed = parseStrictExtJsonBytes(bytes, {asciiOnly: false, maxBytes: MAX_REPLAY_FILE_BYTES});
  if (!parsed.ok || !isPlainJsonObject(parsed.value)) return false;
  try {
    const s = JSON.parse(new TextDecoder().decode(bytes)) as LocalSubject;
    return s.schema === "sqf-local-subject/1" && s.product?.id === effective.product &&
      s.manifestDigest === digest && effective.context === digest &&
      Array.isArray(s.entries) && Array.isArray(s.omissions) && Array.isArray(s.exclusions) &&
      computeManifestDigest(s.entries, s.omissions, s.exclusions) === digest;
  } catch {
    return false;
  }
}

export interface BuiltReplayFiles {
  readonly manifest: ExtReplayManifest;
  /** Flat map of filename -> bytes compatible with publishLocalRun({ extraFiles }). */
  readonly extraFiles: Readonly<Record<string, Uint8Array>>;
}

/**
 * Serialize a minimal autonomous offline replay bundle compatible with
 * B-EXT-01's `publishLocalRun({ extraFiles })`.
 * Contains no secrets and no absolute private filesystem paths.
 */
export function buildReplayExtraFiles(params: {
  readonly subject: LocalSubject;
  readonly bootstrap: BootstrapSuccess;
  readonly eventDigest: string;
  readonly work: WorkBinding;
}): { readonly ok: true; readonly result: BuiltReplayFiles } | ExtFailure {
  const subjectBytes = new TextEncoder().encode(JSON.stringify(params.subject));
  const subjectDigest = sha256Digest(subjectBytes);

  if (!matchesSubject(subjectBytes, params.subject.manifestDigest, params.bootstrap.effective)) {
    return fail("subject-binding-mismatch");
  }
  if (params.eventDigest !== params.work.event) return fail("work-binding-mismatch");
  const objectMap = new Map<string, Uint8Array>(params.bootstrap.objects);
  if (!objectMap.has(params.eventDigest)) {
    return fail("missing-bytes", params.eventDigest);
  }
  const workCheck = verifyWorkBinding(params.work, objectMap);
  if (!workCheck.ok) return workCheck;
  if (params.work.lock !== params.bootstrap.lockDigest) {
    return fail("work-lock-mismatch", `${params.work.lock} !== ${params.bootstrap.lockDigest}`);
  }

  const objectDigests = Array.from(objectMap.keys()).sort(compareAscii);
  const manifest: ExtReplayManifest = {
    schema: "sqf-ext-replay/1",
    work: params.work,
    eventDigest: params.eventDigest,
    lockDigest: params.bootstrap.lockDigest,
    graphDigest: params.bootstrap.graphDigest,
    effectiveDigest: params.bootstrap.effectiveDigest,
    subjectDigest,
    manifestDigest: params.subject.manifestDigest,
    objectDigests,
    historicalOnly: true,
    assessmentStatus: "not-assessed",
  };

  const extraFiles: Record<string, Uint8Array> = {
    "ext-graph.json": canonicalJsonBytes(params.bootstrap.graph),
    "ext-lock.json": canonicalJsonBytes(params.bootstrap.lock),
    "ext-effective.json": canonicalJsonBytes(params.bootstrap.effective),
    "ext-work.json": canonicalJsonBytes(params.work),
    "ext-replay.json": canonicalJsonBytes(manifest),
  };

  for (const digest of objectDigests) {
    extraFiles[objectFileName(digest)] = objectMap.get(digest)!;
  }

  return { ok: true, result: { manifest, extraFiles } };
}

export interface OfflineReplaySuccess {
  readonly ok: true;
  readonly manifest: ExtReplayManifest;
  readonly lock: LockRecord;
  readonly graph: DependencyGraph;
  readonly effective: EffectiveContext;
  readonly event: LockEvent;
  readonly work: WorkBinding;
  /** Replaying stored materials is historical verification only; never grants current authorization. */
  readonly historicalOnly: true;
  readonly assessmentStatus: "not-assessed";
}

export type OfflineReplayResult = OfflineReplaySuccess | ExtFailure;

function validateReplayManifest(bytes: Uint8Array): { readonly ok: true; readonly value: ExtReplayManifest } | ExtFailure {
  const parsed = parseStrictExtJsonBytes(bytes);
  if (!parsed.ok) return parsed;
  const v = parsed.value;
  if (!isPlainJsonObject(v)) return fail("schema-replay");
  if (
    !hasExactKeys(v, [
      "schema",
      "work",
      "eventDigest",
      "lockDigest",
      "graphDigest",
      "effectiveDigest",
      "subjectDigest",
      "manifestDigest",
      "objectDigests",
      "historicalOnly",
      "assessmentStatus",
    ])
  ) {
    return fail("schema-replay");
  }
  if (expectStringField(v, "schema") !== "sqf-ext-replay/1") return fail("schema-replay");
  const rawWork = v.get("work");
  if (rawWork === undefined) return fail("schema-replay");
  const workVal = validateWork(rawWork);
  if (!workVal.ok) return fail("schema-replay");
  const eventDigest = expectStringField(v, "eventDigest");
  const lockDigest = expectStringField(v, "lockDigest");
  const graphDigest = expectStringField(v, "graphDigest");
  const effectiveDigest = expectStringField(v, "effectiveDigest");
  const subjectDigest = expectStringField(v, "subjectDigest");
  const manifestDigest = expectStringField(v, "manifestDigest");
  const rawObjDigests = expectArrayField(v, "objectDigests");
  const historicalOnly = v.get("historicalOnly");
  const assessmentStatus = expectStringField(v, "assessmentStatus");
  if (
    eventDigest === null || !isDigest(eventDigest) ||
    lockDigest === null || !isDigest(lockDigest) ||
    graphDigest === null || !isDigest(graphDigest) ||
    effectiveDigest === null || !isDigest(effectiveDigest) ||
    subjectDigest === null || !isDigest(subjectDigest) ||
    manifestDigest === null || !isDigest(manifestDigest) ||
    rawObjDigests === null ||
    historicalOnly !== true ||
    assessmentStatus !== "not-assessed"
  ) {
    return fail("schema-replay");
  }
  const objectDigests: string[] = [];
  for (const d of rawObjDigests) {
    if (typeof d !== "string" || !isDigest(d)) return fail("schema-replay");
    objectDigests.push(d);
  }
  return {
    ok: true,
    value: {
      schema: "sqf-ext-replay/1",
      work: workVal.value,
      eventDigest,
      lockDigest,
      graphDigest,
      effectiveDigest,
      subjectDigest,
      manifestDigest,
      objectDigests,
      historicalOnly: true,
      assessmentStatus: "not-assessed",
    },
  };
}

/**
 * Verify and replay an ext bundle from an in-memory map of files.
 * Works with zero working directory, zero network, and zero Provider execution.
 */
export function replayFromFiles(files: ReadonlyMap<string, Uint8Array>): OfflineReplayResult {
  const replayBytes = files.get("ext-replay.json");
  if (!replayBytes) return fail("missing-bytes", "ext-replay.json");
  const replayVal = validateReplayManifest(replayBytes);
  if (!replayVal.ok) return replayVal;
  const manifest = replayVal.value;

  const subjectBytes = files.get("subject.json");
  if (!subjectBytes) return fail("missing-bytes", "subject.json");
  if (`sha256:${sha256Hex(subjectBytes)}` !== manifest.subjectDigest) {
    return fail("subject-digest-mismatch");
  }

  const effBytes = files.get("ext-effective.json");
  if (!effBytes) return fail("missing-bytes", "ext-effective.json");
  const effParsed = parseStrictExtJsonBytes(effBytes);
  if (!effParsed.ok) return effParsed;
  const effVal = validateEffective(effParsed.value);
  if (!effVal.ok) return effVal;
  if (canonicalDigest(effVal.value) !== manifest.effectiveDigest) {
    return fail("effective-digest-mismatch");
  }
  if (!matchesSubject(subjectBytes, manifest.manifestDigest, effVal.value)) {
    return fail("subject-binding-mismatch");
  }
  if (effVal.value.lock !== manifest.lockDigest) {
    return fail("effective-lock-mismatch");
  }

  const graphBytes = files.get("ext-graph.json");
  if (!graphBytes) return fail("missing-bytes", "ext-graph.json");
  const graphParsed = parseStrictExtJsonBytes(graphBytes);
  if (!graphParsed.ok) return graphParsed;
  const graphVal = validateGraph(graphParsed.value);
  if (!graphVal.ok) return graphVal;
  if (canonicalDigest(graphVal.value) !== manifest.graphDigest) {
    return fail("graph-digest-mismatch");
  }

  const lockBytes = files.get("ext-lock.json");
  if (!lockBytes) return fail("missing-bytes", "ext-lock.json");
  const lockParsed = parseStrictExtJsonBytes(lockBytes);
  if (!lockParsed.ok) return lockParsed;
  const lockVal = validateLock(lockParsed.value);
  if (!lockVal.ok) return lockVal;
  if (canonicalDigest(lockVal.value) !== manifest.lockDigest) {
    return fail("lock-digest-mismatch");
  }

  const workBytes = files.get("ext-work.json");
  if (!workBytes) return fail("missing-bytes", "ext-work.json");
  const workParsed = parseStrictExtJsonBytes(workBytes);
  if (!workParsed.ok) return workParsed;
  const workVal = validateWork(workParsed.value);
  if (!workVal.ok) return workVal;
  if (canonicalDigest(workVal.value) !== canonicalDigest(manifest.work)) {
    return fail("work-digest-mismatch");
  }

  const objects = new Map<string, Uint8Array>();
  for (const digest of manifest.objectDigests) {
    const raw = files.get(objectFileName(digest));
    if (!raw) return fail("missing-bytes", digest);
    if (sha256Digest(raw) !== digest) return fail("integrity", digest);
    objects.set(digest, raw);
  }

  const workCheck = verifyWorkBinding(workVal.value, objects);
  if (!workCheck.ok) return workCheck;
  if (workVal.value.event !== manifest.eventDigest || workVal.value.lock !== manifest.lockDigest) {
    return fail("work-binding-mismatch");
  }

  const replayed = replayLocalLock(manifest.lockDigest, objects);
  if (!replayed.ok) return replayed;
  if (replayed.graphDigest !== manifest.graphDigest) {
    return fail("graph-digest-mismatch");
  }

  return {
    ok: true,
    manifest,
    lock: replayed.lock,
    graph: replayed.graph,
    effective: effVal.value,
    event: workCheck.event,
    work: workVal.value,
    historicalOnly: true,
    assessmentStatus: "not-assessed",
  };
}

/**
 * Load all replay files from a published B-EXT-01 run directory (without touching any worktree
 * or current working directory) and verify them offline.
 */
export function replayFromRunDir(runDir: string): OfflineReplayResult {
  const replayRead = readBoundedFileNoFollow(join(runDir, "ext-replay.json"), MAX_REPLAY_FILE_BYTES, "ext_replay");
  if (!replayRead.ok) return fail("missing-bytes", "ext-replay.json");
  const replayVal = validateReplayManifest(replayRead.bytes);
  if (!replayVal.ok) return replayVal;

  const files = new Map<string, Uint8Array>();
  files.set("ext-replay.json", replayRead.bytes);

  const requiredNames = [
    "subject.json",
    "ext-effective.json",
    "ext-graph.json",
    "ext-lock.json",
    "ext-work.json",
    ...replayVal.value.objectDigests.map(objectFileName),
  ];
  for (const name of requiredNames) {
    const read = readBoundedFileNoFollow(join(runDir, name), MAX_REPLAY_FILE_BYTES, name);
    if (!read.ok) {
      return fail(read.reason.endsWith("_missing") ? "missing-bytes" : read.reason, name);
    }
    files.set(name, read.bytes);
  }
  return replayFromFiles(files);
}
