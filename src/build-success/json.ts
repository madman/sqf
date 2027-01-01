/**
 * Strict JSON parsing and digest helpers for build.success.
 *
 * Reuses src/json/parse.ts for RFC-strict UTF-8 JSON parsing (fatal UTF-8,
 * duplicate object key rejection, non-negative integers only, no trailing tokens)
 * and layers explicit BOM rejection, byte-size budgets, and nesting-depth budgets.
 *
 * Identity boundary:
 * - Message/wire identity (`rawDigest`, `payloadDigest`) hashes exact source bytes.
 * - Structural identity in policy/bootstrap (`canonicalDigest`) sorts object keys
 *   recursively by ASCII code unit order without whitespace.
 */

import { JsonParseError, parseStrictJsonBytes, type JsonValue } from "../json/parse.js";
import { sha256Hex } from "../replay-ci/checks.js";

export const DEFAULT_MAX_BUILD_JSON_BYTES = 16 * 1024 * 1024;
export const DEFAULT_MAX_BUILD_JSON_DEPTH = 32;

const utf8Encoder = new TextEncoder();

export type BuildErrorCode =
  | "INVALID_UTF8"
  | "BOM_FORBIDDEN"
  | "SIZE_LIMIT"
  | "DEPTH_LIMIT"
  | "INVALID_JSON"
  | "DUPLICATE_KEY"
  | "SCHEMA_VERSION"
  | "UNKNOWN_FIELD"
  | "MISSING_FIELD"
  | "TYPE_ERROR"
  | "ENUM_ERROR"
  | "FORBIDDEN_METRIC_FIELD"
  | "BINDING_MISMATCH"
  | "BOOTSTRAP_MISMATCH"
  | "PAYLOAD_DIGEST"
  | "MATERIAL_DIGEST"
  | "MATERIAL_SIZE"
  | "MATERIAL_REF"
  | "INSPECTION_DIGEST"
  | "DUPLICATE_INSPECTION"
  | "MISSING_INSPECTION"
  | "DUPLICATE_REQUEST"
  | "EVALUATION_PROFILE_REFUSED"
  | "OUTCOME_RULE";

export class BuildContractError extends Error {
  readonly code: BuildErrorCode;

  constructor(code: BuildErrorCode, message: string) {
    super(message);
    this.name = "BuildContractError";
    this.code = code;
  }
}

export interface BuildJsonParseOptions {
  readonly maxBytes?: number;
  readonly maxDepth?: number;
}

export function sha256PrefixedBytes(bytes: Uint8Array): string {
  return `sha256:${sha256Hex(bytes)}`;
}

export function utf8Encode(text: string): Uint8Array {
  return utf8Encoder.encode(text);
}

function assertDepth(value: JsonValue, depth: number, maxDepth: number): void {
  if (depth > maxDepth) {
    throw new BuildContractError("DEPTH_LIMIT", `JSON nesting depth exceeds limit ${maxDepth}`);
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      assertDepth(item, depth + 1, maxDepth);
    }
    return;
  }
  if (value instanceof Map) {
    for (const v of value.values()) {
      assertDepth(v, depth + 1, maxDepth);
    }
  }
}

export function parseStrictBuildJsonBytes(
  bytes: Uint8Array,
  options: BuildJsonParseOptions = {},
): JsonValue {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BUILD_JSON_BYTES;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_BUILD_JSON_DEPTH;

  if (bytes.byteLength > maxBytes) {
    throw new BuildContractError("SIZE_LIMIT", `Input size ${bytes.byteLength} exceeds budget ${maxBytes}`);
  }
  if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    throw new BuildContractError("BOM_FORBIDDEN", "UTF-8 BOM is not allowed");
  }

  let value: JsonValue;
  try {
    value = parseStrictJsonBytes(bytes);
  } catch (err) {
    const msg = err instanceof JsonParseError ? err.message : "Invalid JSON";
    if (msg.startsWith("Duplicate object key")) {
      throw new BuildContractError("DUPLICATE_KEY", msg);
    }
    if (msg === "Invalid UTF-8 byte sequence") {
      throw new BuildContractError("INVALID_UTF8", msg);
    }
    throw new BuildContractError("INVALID_JSON", msg);
  }

  assertDepth(value, 0, maxDepth);
  return value;
}

/**
 * Compute a deterministic canonical digest over a plain JSON-serializable structure
 * (sorted object keys, compact UTF-8, preserving Unicode strings).
 */
export function canonicalBuildJsonString(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new BuildContractError("TYPE_ERROR", "Expected non-negative safe integer in canonical JSON");
    }
    return String(value);
  }
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new BuildContractError("TYPE_ERROR", "Expected non-negative integer in canonical JSON");
    }
    return value.toString(10);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalBuildJsonString(item)).join(",")}]`;
  }
  if (value instanceof Map) {
    const keys = Array.from(value.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts: string[] = [];
    for (const k of keys) {
      parts.push(`${JSON.stringify(String(k))}:${canonicalBuildJsonString(value.get(k))}`);
    }
    return `{${parts.join(",")}}`;
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec)
      .filter((k) => rec[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalBuildJsonString(rec[k])}`).join(",")}}`;
  }
  throw new BuildContractError("TYPE_ERROR", `Unsupported value type: ${typeof value}`);
}

export function canonicalBuildDigest(value: unknown): string {
  return sha256PrefixedBytes(utf8Encode(canonicalBuildJsonString(value)));
}

/**
 * Compare exact wire-byte identity (`rawDigest`) with canonical structural identity
 * (`structuralDigest`) for two strict JSON payloads.
 *
 * Two representations with the same fields in different key orders or whitespace
 * produce the same `structuralDigest` while keeping distinct `rawDigest` values.
 */
export function compareByteAndStructuralDigest(
  bytesA: Uint8Array,
  bytesB: Uint8Array,
  options: BuildJsonParseOptions = {},
): {
  readonly rawDigestA: string;
  readonly rawDigestB: string;
  readonly structuralDigestA: string;
  readonly structuralDigestB: string;
  readonly sameRawBytes: boolean;
  readonly sameStructure: boolean;
} {
  const parsedA = parseStrictBuildJsonBytes(bytesA, options);
  const parsedB = parseStrictBuildJsonBytes(bytesB, options);
  const rawDigestA = sha256PrefixedBytes(bytesA);
  const rawDigestB = sha256PrefixedBytes(bytesB);
  const structuralDigestA = canonicalBuildDigest(parsedA);
  const structuralDigestB = canonicalBuildDigest(parsedB);
  return {
    rawDigestA,
    rawDigestB,
    structuralDigestA,
    structuralDigestB,
    sameRawBytes: rawDigestA === rawDigestB,
    sameStructure: structuralDigestA === structuralDigestB,
  };
}
