import { createHash } from "node:crypto";
import { parseExtJsonBytes, type ExtJsonValue } from "../validate-external/json.js";
import {
  isSafeSnapshotPath,
  validateArtifacts,
  validateAttempt,
  validateC0,
  validateDispatch,
  validateJobs,
  validatePlan,
  validateProfile,
  validateReceipt,
  validateRoles,
  validateRuns,
  validateSnapshot,
} from "./schema.js";
import type {
  B13ArtifactItem,
  B13Attempt,
  B13C0,
  B13Dispatch,
  B13JobItem,
  B13Page,
  B13Plan,
  B13Profile,
  B13RawInput,
  B13Receipt,
  B13Roles,
  B13RunItem,
  B13Snapshot,
} from "./types.js";

export function sha256Hex(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

function tryParseStrictJson(bytes: Uint8Array): ExtJsonValue | null {
  try {
    return parseExtJsonBytes(bytes, { allowFloats: false, allowNegative: false });
  } catch {
    return null;
  }
}

export interface B13DecodedInput {
  readonly c0: B13C0;
  readonly c0Sha256: string;
  readonly plan: B13Plan;
  readonly planSha256: string;
  readonly profile: B13Profile;
  readonly profileSha256: string;
  readonly snapshot: B13Snapshot;
  readonly snapshotSha256: string;
  readonly fileBytes: ReadonlyMap<string, Uint8Array>;
  readonly dispatch: B13Dispatch | null;
  readonly receipt: B13Receipt | null;
  readonly roles: B13Roles | null;
  readonly runs: readonly B13Page<B13RunItem>[] | null;
  readonly attempt: B13Attempt | null;
  readonly jobs: readonly B13Page<B13JobItem>[] | null;
  readonly artifacts: readonly B13Page<B13ArtifactItem>[] | null;
  readonly workflowBytes: Uint8Array | null;
}

export type B13DecodeResult =
  | { readonly ok: true; readonly value: B13DecodedInput }
  | { readonly ok: false; readonly reason: "invalid_input" };

/**
 * Decodes raw bytes of trusted inputs and untrusted snapshot files into strictly
 * validated structures. Computes SHA-256 digests directly from raw bytes prior to
 * any parsing or normalization. Never reads from the filesystem or extracts ZIPs.
 */
export function decodeB13Input(raw: B13RawInput): B13DecodeResult {
  if (
    (raw.untrusted.duplicateFilePaths !== undefined &&
      raw.untrusted.duplicateFilePaths.length > 0) ||
    (raw.untrusted.unsafeFilePaths !== undefined &&
      raw.untrusted.unsafeFilePaths.length > 0)
  ) {
    return { ok: false, reason: "invalid_input" };
  }

  const c0Sha256 = sha256Hex(raw.trusted.c0);
  const planSha256 = sha256Hex(raw.trusted.plan);
  const profileSha256 = sha256Hex(raw.trusted.profile);
  const snapshotSha256 = sha256Hex(raw.untrusted.snapshot);

  const c0Json = tryParseStrictJson(raw.trusted.c0);
  const planJson = tryParseStrictJson(raw.trusted.plan);
  const profileJson = tryParseStrictJson(raw.trusted.profile);
  const snapshotJson = tryParseStrictJson(raw.untrusted.snapshot);

  if (c0Json === null || planJson === null || profileJson === null || snapshotJson === null) {
    return { ok: false, reason: "invalid_input" };
  }

  const c0 = validateC0(c0Json);
  const plan = validatePlan(planJson);
  const profile = validateProfile(profileJson);
  const snapshot = validateSnapshot(snapshotJson);

  if (c0 === null || plan === null || profile === null || snapshot === null) {
    return { ok: false, reason: "invalid_input" };
  }

  // Reject unsafe paths in the supplied files map or duplicate paths in snapshot.files.
  for (const key of raw.untrusted.files.keys()) {
    if (!isSafeSnapshotPath(key)) {
      return { ok: false, reason: "invalid_input" };
    }
  }
  const seenIndexed = new Set<string>();
  for (const entry of snapshot.files) {
    if (seenIndexed.has(entry.path)) {
      return { ok: false, reason: "invalid_input" };
    }
    seenIndexed.add(entry.path);
  }

  // Decode each provided JSON document strictly (if present in the untrusted files map).
  // Absence of a document is evaluated at its corresponding step in §4.
  function decodeOptional<T>(
    path: string,
    validator: (v: ExtJsonValue) => T | null,
  ): { readonly ok: true; readonly value: T | null } | { readonly ok: false } {
    const bytes = raw.untrusted.files.get(path);
    if (bytes === undefined) {
      return { ok: true, value: null };
    }
    const parsed = tryParseStrictJson(bytes);
    if (parsed === null) {
      return { ok: false };
    }
    const validated = validator(parsed);
    if (validated === null) {
      return { ok: false };
    }
    return { ok: true, value: validated };
  }

  const dispatchRes = decodeOptional("dispatch.json", validateDispatch);
  const receiptRes = decodeOptional("receipt.json", validateReceipt);
  const rolesRes = decodeOptional("roles.json", validateRoles);
  const runsRes = decodeOptional("runs.json", validateRuns);
  const attemptRes = decodeOptional("attempt.json", validateAttempt);
  const jobsRes = decodeOptional("jobs.json", validateJobs);
  const artifactsRes = decodeOptional("artifacts.json", validateArtifacts);

  if (
    !dispatchRes.ok ||
    !receiptRes.ok ||
    !rolesRes.ok ||
    !runsRes.ok ||
    !attemptRes.ok ||
    !jobsRes.ok ||
    !artifactsRes.ok
  ) {
    return { ok: false, reason: "invalid_input" };
  }

  const workflowBytes = raw.untrusted.files.get("workflow.txt") ?? null;

  return {
    ok: true,
    value: {
      c0,
      c0Sha256,
      plan,
      planSha256,
      profile,
      profileSha256,
      snapshot,
      snapshotSha256,
      fileBytes: raw.untrusted.files,
      dispatch: dispatchRes.value,
      receipt: receiptRes.value,
      roles: rolesRes.value,
      runs: runsRes.value,
      attempt: attemptRes.value,
      jobs: jobsRes.value,
      artifacts: artifactsRes.value,
      workflowBytes,
    },
  };
}
