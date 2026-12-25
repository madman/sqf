import { INT64_MAX, type DemoInput, type DemoObservation } from "../assessment/types.js";
import {
  JsonParseError,
  parseStrictJsonBytes,
  type JsonObject,
  type JsonValue,
} from "../json/parse.js";

const ROOT_KEYS = [
  "subject",
  "revision",
  "target",
  "rule",
  "rule_revision",
  "rps",
  "limit_ms",
  "evaluated",
  "observation",
] as const;

const OBSERVATION_KEYS = [
  "id",
  "revision",
  "target",
  "p95_ms",
  "rps",
  "usable",
] as const;

export class DemoDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DemoDecodeError";
  }
}

function assertExactKeys(obj: JsonObject, expected: readonly string[], label: string): void {
  if (obj.size !== expected.length) {
    const missing = expected.filter((k) => !obj.has(k));
    const extra = [...obj.keys()].filter((k) => !expected.includes(k));
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(", ")}`);
    if (extra.length > 0) parts.push(`unexpected: ${extra.join(", ")}`);
    throw new DemoDecodeError(`Invalid ${label} fields (${parts.join("; ")})`);
  }
  for (const key of expected) {
    if (!obj.has(key)) {
      const extra = [...obj.keys()].filter((k) => !expected.includes(k));
      throw new DemoDecodeError(
        `Invalid ${label} fields (missing: ${key}${extra.length > 0 ? `; unexpected: ${extra.join(", ")}` : ""})`,
      );
    }
  }
}

function requireNonEmptyString(value: JsonValue | undefined, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new DemoDecodeError(`Field '${field}' must be a non-empty string`);
  }
  return value;
}

function requireBoolean(value: JsonValue | undefined, field: string): boolean {
  if (typeof value !== "boolean") {
    throw new DemoDecodeError(`Field '${field}' must be a boolean`);
  }
  return value;
}

function requireInt64Range(
  value: JsonValue | undefined,
  field: string,
  min: bigint,
  max: bigint,
): bigint {
  if (typeof value !== "bigint") {
    throw new DemoDecodeError(`Field '${field}' must be an integer`);
  }
  if (value < min || value > max) {
    throw new DemoDecodeError(`Field '${field}' must be in range [${min}, ${max}]`);
  }
  return value;
}

function decodeObservation(value: JsonValue | undefined): DemoObservation | null {
  if (value === null) {
    return null;
  }
  if (!(value instanceof Map)) {
    throw new DemoDecodeError("Field 'observation' must be an object or null");
  }
  assertExactKeys(value, OBSERVATION_KEYS, "observation");
  return {
    id: requireNonEmptyString(value.get("id"), "observation.id"),
    revision: requireNonEmptyString(value.get("revision"), "observation.revision"),
    target: requireNonEmptyString(value.get("target"), "observation.target"),
    p95_ms: requireInt64Range(value.get("p95_ms"), "observation.p95_ms", 0n, INT64_MAX),
    rps: requireInt64Range(value.get("rps"), "observation.rps", 1n, INT64_MAX),
    usable: requireBoolean(value.get("usable"), "observation.usable"),
  };
}

export function decodeDemoInputBytes(bytes: Uint8Array): DemoInput {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new DemoDecodeError(err.message);
    }
    throw err;
  }

  if (!(root instanceof Map)) {
    throw new DemoDecodeError("Input JSON root must be an object");
  }

  assertExactKeys(root, ROOT_KEYS, "input");

  const rule = root.get("rule");
  if (rule !== "demo.p95") {
    throw new DemoDecodeError("Field 'rule' must equal 'demo.p95'");
  }

  const ruleRevision = root.get("rule_revision");
  if (ruleRevision !== "1") {
    throw new DemoDecodeError("Field 'rule_revision' must equal '1'");
  }

  const limitRaw = root.get("limit_ms");
  const limit_ms =
    limitRaw === null
      ? null
      : requireInt64Range(limitRaw, "limit_ms", 0n, INT64_MAX);

  return {
    subject: requireNonEmptyString(root.get("subject"), "subject"),
    revision: requireNonEmptyString(root.get("revision"), "revision"),
    target: requireNonEmptyString(root.get("target"), "target"),
    rule: "demo.p95",
    rule_revision: "1",
    rps: requireInt64Range(root.get("rps"), "rps", 1n, INT64_MAX),
    limit_ms,
    evaluated: requireBoolean(root.get("evaluated"), "evaluated"),
    observation: decodeObservation(root.get("observation")),
  };
}
