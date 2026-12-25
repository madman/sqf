import { INT64_MAX } from "../assessment/types.js";
import {
  JsonParseError,
  parseStrictJsonBytes,
  type JsonObject,
  type JsonValue,
} from "../json/parse.js";
import type { Obligation, ReconcileInput, RecordedResult, ResultOutcome } from "./types.js";

const ROOT_KEYS = ["obligations", "results"] as const;

const OBLIGATION_KEYS = [
  "obligation_id",
  "subject",
  "revision",
  "target",
  "rule",
  "rule_revision",
  "rps",
  "limit_ms",
] as const;

const RESULT_KEYS = [...OBLIGATION_KEYS, "outcome", "reason"] as const;

export class ReconcileDecodeError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ReconcileDecodeError";
  }
}

function assertExactKeys(obj: JsonObject, expected: readonly string[], label: string): void {
  if (obj.size !== expected.length) {
    const missing = expected.filter((k) => !obj.has(k));
    const extra = [...obj.keys()].filter((k) => !expected.includes(k));
    const parts: string[] = [];
    if (missing.length > 0) parts.push(`missing: ${missing.join(", ")}`);
    if (extra.length > 0) parts.push(`unexpected: ${extra.join(", ")}`);
    throw new ReconcileDecodeError(`Invalid ${label} fields (${parts.join("; ")})`);
  }
  for (const key of expected) {
    if (!obj.has(key)) {
      const extra = [...obj.keys()].filter((k) => !expected.includes(k));
      throw new ReconcileDecodeError(
        `Invalid ${label} fields (missing: ${key}${extra.length > 0 ? `; unexpected: ${extra.join(", ")}` : ""})`,
      );
    }
  }
}

function requireNonEmptyString(value: JsonValue | undefined, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new ReconcileDecodeError(`Field '${field}' must be a non-empty string`);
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
    throw new ReconcileDecodeError(`Field '${field}' must be an integer`);
  }
  if (value < min || value > max) {
    throw new ReconcileDecodeError(`Field '${field}' must be in range [${min}, ${max}]`);
  }
  return value;
}

function requireOutcome(value: JsonValue | undefined, field: string): ResultOutcome {
  if (value === null || value === "Pass" || value === "Fail" || value === "Inconclusive") {
    return value;
  }
  throw new ReconcileDecodeError(`Field '${field}' must be 'Pass', 'Fail', 'Inconclusive', or null`);
}

function decodeObligationFields(obj: JsonObject, label: string): Obligation {
  const limitRaw = obj.get("limit_ms");
  const limit_ms =
    limitRaw === null ? null : requireInt64Range(limitRaw, `${label}.limit_ms`, 0n, INT64_MAX);
  return {
    obligation_id: requireNonEmptyString(obj.get("obligation_id"), `${label}.obligation_id`),
    subject: requireNonEmptyString(obj.get("subject"), `${label}.subject`),
    revision: requireNonEmptyString(obj.get("revision"), `${label}.revision`),
    target: requireNonEmptyString(obj.get("target"), `${label}.target`),
    rule: requireNonEmptyString(obj.get("rule"), `${label}.rule`),
    rule_revision: requireNonEmptyString(obj.get("rule_revision"), `${label}.rule_revision`),
    rps: requireInt64Range(obj.get("rps"), `${label}.rps`, 1n, INT64_MAX),
    limit_ms,
  };
}

function decodeObligation(value: JsonValue | undefined, index: number): Obligation {
  if (!(value instanceof Map)) {
    throw new ReconcileDecodeError(`obligations[${index}] must be an object`);
  }
  assertExactKeys(value, OBLIGATION_KEYS, `obligations[${index}]`);
  return decodeObligationFields(value, `obligations[${index}]`);
}

function decodeResult(value: JsonValue | undefined, index: number): RecordedResult {
  if (!(value instanceof Map)) {
    throw new ReconcileDecodeError(`results[${index}] must be an object`);
  }
  assertExactKeys(value, RESULT_KEYS, `results[${index}]`);
  const base = decodeObligationFields(value, `results[${index}]`);
  return {
    ...base,
    outcome: requireOutcome(value.get("outcome"), `results[${index}].outcome`),
    reason: requireNonEmptyString(value.get("reason"), `results[${index}].reason`),
  };
}

export function decodeReconcileInputBytes(bytes: Uint8Array): ReconcileInput {
  let root: JsonValue;
  try {
    root = parseStrictJsonBytes(bytes);
  } catch (err: unknown) {
    if (err instanceof JsonParseError) {
      throw new ReconcileDecodeError(err.message);
    }
    throw err;
  }

  if (!(root instanceof Map)) {
    throw new ReconcileDecodeError("Input JSON root must be an object");
  }

  assertExactKeys(root, ROOT_KEYS, "reconcile input");

  const obligationsRaw = root.get("obligations");
  if (!Array.isArray(obligationsRaw)) {
    throw new ReconcileDecodeError("Field 'obligations' must be an array");
  }

  const resultsRaw = root.get("results");
  if (!Array.isArray(resultsRaw)) {
    throw new ReconcileDecodeError("Field 'results' must be an array");
  }

  const obligations: Obligation[] = [];
  const seenIds = new Set<string>();
  for (let i = 0; i < obligationsRaw.length; i += 1) {
    const ob = decodeObligation(obligationsRaw[i], i);
    if (seenIds.has(ob.obligation_id)) {
      throw new ReconcileDecodeError(`Duplicate obligation_id: ${JSON.stringify(ob.obligation_id)}`);
    }
    seenIds.add(ob.obligation_id);
    obligations.push(ob);
  }

  const results: RecordedResult[] = [];
  for (let i = 0; i < resultsRaw.length; i += 1) {
    results.push(decodeResult(resultsRaw[i], i));
  }

  return { obligations, results };
}
