import {
  JsonParseError,
  parseStrictJsonBytes,
  type JsonObject,
  type JsonValue,
} from "../json/parse.js";
import {
  IMPORT_CI_VERSION,
  type ArchiveRef,
  type DeliverySpec,
  type ImportCiCase,
  type ImportCiControl,
  type RunControl,
} from "./types.js";

const SHA256_RE = /^[0-9a-f]{64}$/;

const CONTROL_ROOT_KEYS = [
  "version",
  "repository",
  "mode",
  "input_set_version",
  "primary_ids",
  "runs",
  "run_order",
] as const;

const RUN_KEYS = ["candidate_sha", "attempt", "control_sha", "archives", "files"] as const;
const ARCHIVE_KEYS = ["id", "sha256"] as const;

const CASE_ROOT_KEYS = ["version", "task_id", "deliveries"] as const;
const DELIVERY_KEYS = ["delivery_id", "run_id", "attempt", "directory"] as const;

export class ImportCiDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ImportCiDecodeError";
  }
}

export function isSafeRelativePath(path: string): boolean {
  if (path.length === 0) return false;
  if (path.startsWith("/") || path.endsWith("/")) return false;
  if (path.includes("\\") || path.includes("\0")) return false;
  // Disallow Windows drive prefixes like C:
  if (/^[A-Za-z]:/.test(path)) return false;
  const segments = path.split("/");
  for (const seg of segments) {
    if (seg.length === 0 || seg === "." || seg === "..") {
      return false;
    }
  }
  return true;
}

function assertExactKeys(obj: JsonObject, required: readonly string[], path: string): void {
  const allowed = new Set<string>(required);
  const missing = required.filter((k) => !obj.has(k));
  const extra = [...obj.keys()].filter((k) => !allowed.has(k));
  if (missing.length > 0 || extra.length > 0) {
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(", ")}`);
    if (extra.length > 0) parts.push(`unexpected: ${extra.join(", ")}`);
    throw new ImportCiDecodeError(`${path}: invalid fields (${parts.join("; ")})`);
  }
}

function requireObject(value: JsonValue | undefined, path: string): JsonObject {
  if (!(value instanceof Map)) {
    throw new ImportCiDecodeError(`${path}: must be an object`);
  }
  return value;
}

function requireNonEmptyString(value: JsonValue | undefined, path: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new ImportCiDecodeError(`${path}: must be a non-empty string`);
  }
  return value;
}

function requireSha256(value: JsonValue | undefined, path: string): string {
  const str = requireNonEmptyString(value, path);
  if (!SHA256_RE.test(str)) {
    throw new ImportCiDecodeError(`${path}: must be a 64-character lowercase hex SHA-256`);
  }
  return str;
}

function requireUniqueStringArray(value: JsonValue | undefined, path: string): readonly string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new ImportCiDecodeError(`${path}: must be a non-empty array`);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i += 1) {
    const item = requireNonEmptyString(value[i], `${path}[${i}]`);
    if (seen.has(item)) {
      throw new ImportCiDecodeError(`${path}[${i}]: duplicate value '${item}'`);
    }
    seen.add(item);
    out.push(item);
  }
  return out;
}

export function decodeControlBytes(bytes: Uint8Array): ImportCiControl {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new ImportCiDecodeError(`control: ${err.message}`);
    }
    throw err;
  }

  const rootObj = requireObject(root, "control");
  assertExactKeys(rootObj, CONTROL_ROOT_KEYS, "control");

  const version = requireNonEmptyString(rootObj.get("version"), "control.version");
  if (version !== IMPORT_CI_VERSION) {
    throw new ImportCiDecodeError(
      `control.version: expected '${IMPORT_CI_VERSION}', got '${version}'`,
    );
  }

  const repository = requireNonEmptyString(rootObj.get("repository"), "control.repository");
  const mode = requireNonEmptyString(rootObj.get("mode"), "control.mode");
  const input_set_version = requireNonEmptyString(
    rootObj.get("input_set_version"),
    "control.input_set_version",
  );
  const primary_ids = requireUniqueStringArray(rootObj.get("primary_ids"), "control.primary_ids");
  const run_order = requireUniqueStringArray(rootObj.get("run_order"), "control.run_order");

  const runsObj = requireObject(rootObj.get("runs"), "control.runs");
  if (runsObj.size === 0) {
    throw new ImportCiDecodeError("control.runs: must be a non-empty object");
  }

  const runs = new Map<string, RunControl>();
  for (const [runId, runVal] of runsObj.entries()) {
    if (runId.length === 0) {
      throw new ImportCiDecodeError("control.runs: run_id key must be non-empty");
    }
    const rPath = `control.runs.${runId}`;
    const rObj = requireObject(runVal, rPath);
    assertExactKeys(rObj, RUN_KEYS, rPath);

    const candidate_sha = requireNonEmptyString(
      rObj.get("candidate_sha"),
      `${rPath}.candidate_sha`,
    );
    const attempt = requireNonEmptyString(rObj.get("attempt"), `${rPath}.attempt`);
    const control_sha = requireNonEmptyString(rObj.get("control_sha"), `${rPath}.control_sha`);

    const archivesObj = requireObject(rObj.get("archives"), `${rPath}.archives`);
    const archives = new Map<string, ArchiveRef>();
    for (const [archName, archVal] of archivesObj.entries()) {
      if (archName.length === 0) {
        throw new ImportCiDecodeError(`${rPath}.archives: archive name must be non-empty`);
      }
      const aPath = `${rPath}.archives.${archName}`;
      const aObj = requireObject(archVal, aPath);
      assertExactKeys(aObj, ARCHIVE_KEYS, aPath);
      archives.set(archName, {
        id: requireNonEmptyString(aObj.get("id"), `${aPath}.id`),
        sha256: requireSha256(aObj.get("sha256"), `${aPath}.sha256`),
      });
    }

    const filesObj = requireObject(rObj.get("files"), `${rPath}.files`);
    if (filesObj.size === 0) {
      throw new ImportCiDecodeError(`${rPath}.files: must be a non-empty object`);
    }
    const files = new Map<string, string>();
    for (const [relPath, shaVal] of filesObj.entries()) {
      if (!isSafeRelativePath(relPath)) {
        throw new ImportCiDecodeError(`${rPath}.files: unsafe path '${relPath}'`);
      }
      files.set(relPath, requireSha256(shaVal, `${rPath}.files.${relPath}`));
    }

    runs.set(runId, {
      candidate_sha,
      attempt,
      control_sha,
      archives,
      files,
    });
  }

  const orderSet = new Set<string>(run_order);
  for (const runId of run_order) {
    if (!runs.has(runId)) {
      throw new ImportCiDecodeError(`control.run_order: unknown run_id '${runId}'`);
    }
  }
  for (const runId of runs.keys()) {
    if (!orderSet.has(runId)) {
      throw new ImportCiDecodeError(`control.run_order: missing run_id '${runId}'`);
    }
  }

  return {
    version: IMPORT_CI_VERSION,
    repository,
    mode,
    input_set_version,
    primary_ids,
    runs,
    run_order,
  };
}

export function decodeCaseBytes(bytes: Uint8Array, control: ImportCiControl): ImportCiCase {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new ImportCiDecodeError(`case: ${err.message}`);
    }
    throw err;
  }

  const rootObj = requireObject(root, "case");
  assertExactKeys(rootObj, CASE_ROOT_KEYS, "case");

  const version = requireNonEmptyString(rootObj.get("version"), "case.version");
  if (version !== IMPORT_CI_VERSION) {
    throw new ImportCiDecodeError(
      `case.version: expected '${IMPORT_CI_VERSION}', got '${version}'`,
    );
  }

  const task_id = requireNonEmptyString(rootObj.get("task_id"), "case.task_id");
  const deliveriesRaw = rootObj.get("deliveries");
  if (!Array.isArray(deliveriesRaw) || deliveriesRaw.length === 0) {
    throw new ImportCiDecodeError("case.deliveries: must be a non-empty array");
  }

  const deliveries: DeliverySpec[] = [];
  const seenIds = new Set<string>();
  for (let i = 0; i < deliveriesRaw.length; i += 1) {
    const dPath = `case.deliveries[${i}]`;
    const dObj = requireObject(deliveriesRaw[i], dPath);
    assertExactKeys(dObj, DELIVERY_KEYS, dPath);

    const delivery_id = requireNonEmptyString(dObj.get("delivery_id"), `${dPath}.delivery_id`);
    if (seenIds.has(delivery_id)) {
      throw new ImportCiDecodeError(`${dPath}.delivery_id: duplicate delivery_id '${delivery_id}'`);
    }
    seenIds.add(delivery_id);

    const run_id = requireNonEmptyString(dObj.get("run_id"), `${dPath}.run_id`);
    const runControl = control.runs.get(run_id);
    if (runControl === undefined) {
      throw new ImportCiDecodeError(`${dPath}.run_id: unknown run_id '${run_id}'`);
    }

    const attempt = requireNonEmptyString(dObj.get("attempt"), `${dPath}.attempt`);
    if (attempt !== runControl.attempt) {
      throw new ImportCiDecodeError(
        `${dPath}.attempt: expected '${runControl.attempt}' for run_id '${run_id}', got '${attempt}'`,
      );
    }

    const directory = requireNonEmptyString(dObj.get("directory"), `${dPath}.directory`);
    if (!isSafeRelativePath(directory)) {
      throw new ImportCiDecodeError(`${dPath}.directory: unsafe path '${directory}'`);
    }

    deliveries.push({
      delivery_id,
      run_id,
      attempt,
      directory,
    });
  }

  return {
    version: IMPORT_CI_VERSION,
    task_id,
    deliveries,
  };
}
