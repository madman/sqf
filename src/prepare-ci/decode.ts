import {
  JsonParseError,
  parseStrictJsonBytes,
  type JsonObject,
  type JsonValue,
} from "../json/parse.js";
import {
  PREPARE_CI_VERSION,
  type Expectation,
  type Inventory,
  type InventoryArtifact,
  type InventoryRun,
  type InventorySource,
  type ParsedTimestamp,
} from "./types.js";

const SHA256_RE = /^[0-9a-f]{64}$/;
const POSITIVE_DECIMAL_RE = /^[1-9][0-9]*$/;
const RFC3339_UTC_RE =
  /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?Z$/;

export const PILOT_INPUT_SET_VERSION = "b1.2-pilot-v1" as const;

export const APPROVED_PILOT_PRIMARY_IDS: readonly string[] = [
  "B01",
  "B02",
  "B03",
  "B04",
  "B05",
  "B06",
  "B07",
  "B08",
  "B09",
  "REC-BASE",
  "REC-CONFLICT",
  "REC-INT64",
  "ACC-CI04-OMIT-ARTICLE",
  "ACC-CI05-STALE-R156",
];

export const APPROVED_PILOT_REPEAT_IDS: readonly string[] = [
  "B01",
  "B02",
  "B03",
  "B04",
  "B05",
  "B06",
  "B07",
  "B08",
  "B09",
];

const EXPECTATION_ROOT_KEYS = [
  "version",
  "expectation_id",
  "repository",
  "workflow",
  "ref",
  "event",
  "mode",
  "control_sha",
  "candidate_sha",
  "input_set_version",
  "primary_ids",
  "repeat_ids",
  "recorded_at",
  "start",
  "end",
] as const;

const INVENTORY_ROOT_KEYS = ["version", "source", "captured_at", "complete", "runs"] as const;

const RUN_KEYS = [
  "repository",
  "workflow",
  "ref",
  "event",
  "mode",
  "control_sha",
  "candidate_sha",
  "run_id",
  "attempt",
  "created_at",
  "workflow_sha",
  "artifacts",
] as const;

const ARTIFACT_KEYS = ["id", "name", "sha256", "run_id", "attempt"] as const;

export class PrepareCiDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "PrepareCiDecodeError";
  }
}

function isLeapYear(year: number): boolean {
  return (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
}

function daysInMonth(year: number, month: number): number {
  switch (month) {
    case 1:
    case 3:
    case 5:
    case 7:
    case 8:
    case 10:
    case 12:
      return 31;
    case 4:
    case 6:
    case 9:
    case 11:
      return 30;
    case 2:
      return isLeapYear(year) ? 29 : 28;
    default:
      return 0;
  }
}

export function parseRfc3339Utc(value: string, path: string): ParsedTimestamp {
  const m = RFC3339_UTC_RE.exec(value);
  if (m === null) {
    throw new PrepareCiDecodeError(`${path}: must be a valid RFC 3339 UTC timestamp ending with 'Z'`);
  }
  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hour = Number(m[4]);
  const minute = Number(m[5]);
  const second = Number(m[6]);
  const fracRaw = m[7] ?? "";

  if (month < 1 || month > 12) {
    throw new PrepareCiDecodeError(`${path}: invalid month in timestamp '${value}'`);
  }
  const maxDay = daysInMonth(year, month);
  if (day < 1 || day > maxDay) {
    throw new PrepareCiDecodeError(`${path}: invalid day in timestamp '${value}'`);
  }
  if (hour > 23 || minute > 59 || second > 59) {
    throw new PrepareCiDecodeError(`${path}: invalid time in timestamp '${value}'`);
  }

  const ms = Date.UTC(year, month - 1, day, hour, minute, second, 0);
  const fracNanos = BigInt(fracRaw.padEnd(9, "0"));
  const nanos = BigInt(ms) * 1_000_000n + fracNanos;

  return { raw: value, nanos };
}

function assertExactKeys(obj: JsonObject, required: readonly string[], path: string): void {
  const allowed = new Set<string>(required);
  const missing = required.filter((k) => !obj.has(k));
  const extra = [...obj.keys()].filter((k) => !allowed.has(k));
  if (missing.length > 0 || extra.length > 0) {
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(", ")}`);
    if (extra.length > 0) parts.push(`unexpected: ${extra.join(", ")}`);
    throw new PrepareCiDecodeError(`${path}: invalid fields (${parts.join("; ")})`);
  }
}

function requireObject(value: JsonValue | undefined, path: string): JsonObject {
  if (!(value instanceof Map)) {
    throw new PrepareCiDecodeError(`${path}: must be an object`);
  }
  return value;
}

function requireNonEmptyString(value: JsonValue | undefined, path: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new PrepareCiDecodeError(`${path}: must be a non-empty string`);
  }
  return value;
}

function requireBoolean(value: JsonValue | undefined, path: string): boolean {
  if (typeof value !== "boolean") {
    throw new PrepareCiDecodeError(`${path}: must be a boolean`);
  }
  return value;
}

function requireHex64(value: JsonValue | undefined, path: string): string {
  const str = requireNonEmptyString(value, path);
  if (!SHA256_RE.test(str)) {
    throw new PrepareCiDecodeError(`${path}: must be a 64-character lowercase hex string`);
  }
  return str;
}

function requirePositiveDecimalString(value: JsonValue | undefined, path: string): string {
  const str = requireNonEmptyString(value, path);
  if (!POSITIVE_DECIMAL_RE.test(str)) {
    throw new PrepareCiDecodeError(`${path}: must be a positive decimal string`);
  }
  return str;
}

function isSafeIdSegment(id: string): boolean {
  if (id.length === 0 || id === "." || id === "..") return false;
  if (id.includes("/") || id.includes("\\") || id.includes("\0")) return false;
  return true;
}

function requireUniqueIdArray(value: JsonValue | undefined, path: string): readonly string[] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new PrepareCiDecodeError(`${path}: must be a non-empty array`);
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < value.length; i += 1) {
    const item = requireNonEmptyString(value[i], `${path}[${i}]`);
    if (!isSafeIdSegment(item)) {
      throw new PrepareCiDecodeError(`${path}[${i}]: invalid ID segment '${item}'`);
    }
    if (seen.has(item)) {
      throw new PrepareCiDecodeError(`${path}[${i}]: duplicate ID '${item}'`);
    }
    seen.add(item);
    out.push(item);
  }
  return out;
}

function assertExactIdSet(
  actual: readonly string[],
  expected: readonly string[],
  path: string,
): void {
  const expectedSet = new Set<string>(expected);
  const actualSet = new Set<string>(actual);
  const missing = expected.filter((id) => !actualSet.has(id));
  const extra = actual.filter((id) => !expectedSet.has(id));
  if (missing.length > 0 || extra.length > 0) {
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(", ")}`);
    if (extra.length > 0) parts.push(`extra: ${extra.join(", ")}`);
    throw new PrepareCiDecodeError(
      `${path}: modified required ID set for ${PILOT_INPUT_SET_VERSION} (${parts.join("; ")})`,
    );
  }
}

export function decodeExpectationBytes(bytes: Uint8Array): Expectation {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new PrepareCiDecodeError(`expectation: ${err.message}`);
    }
    throw err;
  }

  const obj = requireObject(root, "expectation");
  assertExactKeys(obj, EXPECTATION_ROOT_KEYS, "expectation");

  const version = requireNonEmptyString(obj.get("version"), "expectation.version");
  if (version !== PREPARE_CI_VERSION) {
    throw new PrepareCiDecodeError(
      `expectation.version: expected '${PREPARE_CI_VERSION}', got '${version}'`,
    );
  }

  const expectation_id = requireNonEmptyString(
    obj.get("expectation_id"),
    "expectation.expectation_id",
  );
  const repository = requireNonEmptyString(obj.get("repository"), "expectation.repository");
  const workflow = requireNonEmptyString(obj.get("workflow"), "expectation.workflow");
  const ref = requireNonEmptyString(obj.get("ref"), "expectation.ref");
  const event = requireNonEmptyString(obj.get("event"), "expectation.event");
  const mode = requireNonEmptyString(obj.get("mode"), "expectation.mode");
  if (mode !== "standard") {
    throw new PrepareCiDecodeError(`expectation.mode: expected 'standard', got '${mode}'`);
  }
  const control_sha = requireHex64(obj.get("control_sha"), "expectation.control_sha");
  const candidate_sha = requireHex64(obj.get("candidate_sha"), "expectation.candidate_sha");
  const input_set_version = requireNonEmptyString(
    obj.get("input_set_version"),
    "expectation.input_set_version",
  );
  if (input_set_version !== PILOT_INPUT_SET_VERSION) {
    throw new PrepareCiDecodeError(
      `expectation.input_set_version: unsupported version '${input_set_version}' (expected '${PILOT_INPUT_SET_VERSION}')`,
    );
  }
  const primary_ids = requireUniqueIdArray(obj.get("primary_ids"), "expectation.primary_ids");
  const repeat_ids = requireUniqueIdArray(obj.get("repeat_ids"), "expectation.repeat_ids");

  assertExactIdSet(primary_ids, APPROVED_PILOT_PRIMARY_IDS, "expectation.primary_ids");
  assertExactIdSet(repeat_ids, APPROVED_PILOT_REPEAT_IDS, "expectation.repeat_ids");

  const recordedRaw = obj.get("recorded_at");
  const startRaw = obj.get("start");
  const endRaw = obj.get("end");
  if (recordedRaw === null || startRaw === null || endRaw === null) {
    throw new PrepareCiDecodeError(
      "expectation: unfilled template (recorded_at, start, and end must be non-null RFC 3339 UTC timestamps)",
    );
  }

  const recorded_at = parseRfc3339Utc(
    requireNonEmptyString(recordedRaw, "expectation.recorded_at"),
    "expectation.recorded_at",
  );
  const start = parseRfc3339Utc(
    requireNonEmptyString(startRaw, "expectation.start"),
    "expectation.start",
  );
  const end = parseRfc3339Utc(
    requireNonEmptyString(endRaw, "expectation.end"),
    "expectation.end",
  );

  if (!(recorded_at.nanos < start.nanos && start.nanos < end.nanos)) {
    throw new PrepareCiDecodeError(
      `expectation: timestamps must satisfy recorded_at < start < end (got ${recorded_at.raw}, ${start.raw}, ${end.raw})`,
    );
  }

  return {
    version: PREPARE_CI_VERSION,
    expectation_id,
    repository,
    workflow,
    ref,
    event,
    mode,
    control_sha,
    candidate_sha,
    input_set_version,
    primary_ids,
    repeat_ids,
    recorded_at,
    start,
    end,
  };
}

export function decodeInventoryBytes(bytes: Uint8Array): Inventory {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new PrepareCiDecodeError(`inventory: ${err.message}`);
    }
    throw err;
  }

  const obj = requireObject(root, "inventory");
  assertExactKeys(obj, INVENTORY_ROOT_KEYS, "inventory");

  const version = requireNonEmptyString(obj.get("version"), "inventory.version");
  if (version !== PREPARE_CI_VERSION) {
    throw new PrepareCiDecodeError(
      `inventory.version: expected '${PREPARE_CI_VERSION}', got '${version}'`,
    );
  }

  const sourceRaw = requireNonEmptyString(obj.get("source"), "inventory.source");
  if (sourceRaw !== "github" && sourceRaw !== "simulation") {
    throw new PrepareCiDecodeError(
      `inventory.source: expected 'github' or 'simulation', got '${sourceRaw}'`,
    );
  }
  const source: InventorySource = sourceRaw;

  const captured_at = parseRfc3339Utc(
    requireNonEmptyString(obj.get("captured_at"), "inventory.captured_at"),
    "inventory.captured_at",
  );
  const complete = requireBoolean(obj.get("complete"), "inventory.complete");

  const runsRaw = obj.get("runs");
  if (!Array.isArray(runsRaw)) {
    throw new PrepareCiDecodeError("inventory.runs: must be an array");
  }

  const runs: InventoryRun[] = [];
  for (let i = 0; i < runsRaw.length; i += 1) {
    const rPath = `inventory.runs[${i}]`;
    const rObj = requireObject(runsRaw[i], rPath);
    assertExactKeys(rObj, RUN_KEYS, rPath);

    const artifactsObj = requireObject(rObj.get("artifacts"), `${rPath}.artifacts`);
    const artifacts = new Map<string, InventoryArtifact>();
    for (const [role, aVal] of artifactsObj.entries()) {
      if (role.length === 0) {
        throw new PrepareCiDecodeError(`${rPath}.artifacts: role key must be non-empty`);
      }
      const aPath = `${rPath}.artifacts.${role}`;
      const aObj = requireObject(aVal, aPath);
      assertExactKeys(aObj, ARTIFACT_KEYS, aPath);
      artifacts.set(role, {
        id: requirePositiveDecimalString(aObj.get("id"), `${aPath}.id`),
        name: requireNonEmptyString(aObj.get("name"), `${aPath}.name`),
        sha256: requireHex64(aObj.get("sha256"), `${aPath}.sha256`),
        run_id: requirePositiveDecimalString(aObj.get("run_id"), `${aPath}.run_id`),
        attempt: requirePositiveDecimalString(aObj.get("attempt"), `${aPath}.attempt`),
      });
    }

    runs.push({
      repository: requireNonEmptyString(rObj.get("repository"), `${rPath}.repository`),
      workflow: requireNonEmptyString(rObj.get("workflow"), `${rPath}.workflow`),
      ref: requireNonEmptyString(rObj.get("ref"), `${rPath}.ref`),
      event: requireNonEmptyString(rObj.get("event"), `${rPath}.event`),
      mode: requireNonEmptyString(rObj.get("mode"), `${rPath}.mode`),
      control_sha: requireHex64(rObj.get("control_sha"), `${rPath}.control_sha`),
      candidate_sha: requireHex64(rObj.get("candidate_sha"), `${rPath}.candidate_sha`),
      run_id: requirePositiveDecimalString(rObj.get("run_id"), `${rPath}.run_id`),
      attempt: requirePositiveDecimalString(rObj.get("attempt"), `${rPath}.attempt`),
      created_at: parseRfc3339Utc(
        requireNonEmptyString(rObj.get("created_at"), `${rPath}.created_at`),
        `${rPath}.created_at`,
      ),
      workflow_sha: requireHex64(rObj.get("workflow_sha"), `${rPath}.workflow_sha`),
      artifacts,
    });
  }

  return {
    version: PREPARE_CI_VERSION,
    source,
    captured_at,
    complete,
    runs,
  };
}
