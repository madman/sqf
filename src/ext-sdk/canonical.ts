/**
 * Pure zero-I/O canonical JSON serializer, strict UTF-8/JSON parser,
 * and SHA-256 digest helpers compatible with SQF E-03 canonical profile.
 */

import { createHash } from "node:crypto";
import {
  EXT_SDK_MAX_JSON_DEPTH,
  EXT_SDK_MAX_PACKAGE_BYTES,
  type ExtSdkFailure,
} from "./types.js";

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
export const PATH_ID_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?:\x2f[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const SEMVER_RE = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;
export const SIMPLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
export const SAFE_REL_PATH_RE = /^[A-Za-z0-9._-]+(?:\x2f[A-Za-z0-9._-]+)*$/;

export type SdkJsonValue =
  | null
  | boolean
  | bigint
  | string
  | SdkJsonValue[]
  | Map<string, SdkJsonValue>;

export function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function isAsciiString(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) < 0x20 || value.charCodeAt(i) > 0x7e) return false;
  }
  return true;
}

export function isSdkDigest(value: string): boolean {
  return value.length === 71 && DIGEST_RE.test(value);
}

export function isSdkPathId(value: string): boolean {
  return value.length <= 240 && PATH_ID_RE.test(value);
}

export function isSdkSemver(value: string): boolean {
  return value.length <= 128 && SEMVER_RE.test(value);
}

export function isSdkSimpleId(value: string): boolean {
  return SIMPLE_ID_RE.test(value);
}

export function isSdkSafeRelPath(value: string): boolean {
  if (value.length === 0 || value.length > 240) return false;
  if (!SAFE_REL_PATH_RE.test(value)) return false;
  return value.split("/").every((seg) => seg !== "." && seg !== "..");
}

export function computeSdkDigest(bytes: Uint8Array): string {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

/**
 * Serialize a plain value using the SQF E-03 canonical JSON profile:
 * compact UTF-8 JSON without BOM, whitespace, or trailing LF, with object
 * keys sorted recursively by ASCII code unit order. Rejects non-ASCII strings,
 * negative/fractional numbers, undefined, and unsupported value types.
 */
export function canonicalizeSdkJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error("Canonical JSON profile only permits non-negative safe integers");
    }
    return String(value);
  }
  if (typeof value === "bigint") {
    if (value < 0n || value > BigInt(Number.MAX_SAFE_INTEGER)) {
      throw new Error("Canonical JSON profile only permits non-negative safe integers");
    }
    return value.toString(10);
  }
  if (typeof value === "string") {
    if (!isAsciiString(value)) {
      throw new Error("Canonical JSON profile requires printable ASCII strings");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeSdkJson(item)).join(",")}]`;
  }
  if (value instanceof Map) {
    const keys = Array.from(value.keys()).sort(compareAscii);
    const parts: string[] = [];
    for (const k of keys) {
      if (typeof k !== "string" || !isAsciiString(k)) {
        throw new Error("Canonical JSON profile requires printable ASCII object keys");
      }
      parts.push(`${JSON.stringify(k)}:${canonicalizeSdkJson(value.get(k))}`);
    }
    return `{${parts.join(",")}}`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareAscii);
    const parts: string[] = [];
    for (const k of keys) {
      if (!isAsciiString(k)) {
        throw new Error("Canonical JSON profile requires printable ASCII object keys");
      }
      const v = record[k];
      if (v === undefined) {
        throw new Error(`Undefined value for canonical JSON key: ${k}`);
      }
      parts.push(`${JSON.stringify(k)}:${canonicalizeSdkJson(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalizeSdkJsonBytes(value: unknown): Uint8Array {
  return utf8Encoder.encode(canonicalizeSdkJson(value));
}

export function canonicalSdkDigest(value: unknown): string {
  return computeSdkDigest(canonicalizeSdkJsonBytes(value));
}

class StrictJsonError extends Error {
  readonly code: "invalid-json" | "duplicate-key";
  constructor(code: "invalid-json" | "duplicate-key", message: string) {
    super(message);
    this.code = code;
  }
}

function parseStrictJsonText(text: string): SdkJsonValue {
  let i = 0;
  const len = text.length;

  function skipWs(): void {
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        i += 1;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    const start = i;
    if (text[i] !== '"') throw new StrictJsonError("invalid-json", "Expected string");
    i += 1;
    while (i < len) {
      const ch = text.charCodeAt(i);
      if (ch === 0x22) {
        i += 1;
        return JSON.parse(text.slice(start, i)) as string;
      }
      if (ch === 0x5c) {
        i += 2;
        continue;
      }
      if (ch < 0x20) {
        throw new StrictJsonError("invalid-json", "Unescaped control character in string");
      }
      i += 1;
    }
    throw new StrictJsonError("invalid-json", "Unterminated string");
  }

  function parseNumber(): bigint {
    const start = i;
    if (text[i] === "-") {
      throw new StrictJsonError("invalid-json", "Negative numbers are not permitted");
    }
    if (text[i] === "0") {
      i += 1;
    } else if (i < len && text.charCodeAt(i) >= 0x31 && text.charCodeAt(i) <= 0x39) {
      i += 1;
      while (i < len && text.charCodeAt(i) >= 0x30 && text.charCodeAt(i) <= 0x39) {
        i += 1;
      }
    } else {
      throw new StrictJsonError("invalid-json", "Invalid number");
    }
    if (i < len && (text[i] === "." || text[i] === "e" || text[i] === "E")) {
      throw new StrictJsonError("invalid-json", "Fractional or exponent numbers are not permitted");
    }
    const digits = text.slice(start, i);
    if (digits.length > 16 || (digits.length === 16 && digits > String(Number.MAX_SAFE_INTEGER))) {
      throw new StrictJsonError("invalid-json", "Integer exceeds the safe integer range");
    }
    return BigInt(digits);
  }

  function parseValue(depth: number): SdkJsonValue {
    if (depth > EXT_SDK_MAX_JSON_DEPTH) {
      throw new StrictJsonError("invalid-json", "Maximum JSON depth exceeded");
    }
    skipWs();
    if (i >= len) throw new StrictJsonError("invalid-json", "Unexpected end of JSON");
    const ch = text[i];
    if (ch === "{") {
      i += 1;
      const obj = new Map<string, SdkJsonValue>();
      skipWs();
      if (text[i] === "}") {
        i += 1;
        return obj;
      }
      while (true) {
        skipWs();
        if (text[i] !== '"') throw new StrictJsonError("invalid-json", "Expected object key");
        const key = parseString();
        if (obj.has(key)) {
          throw new StrictJsonError("duplicate-key", `Duplicate object key: ${key}`);
        }
        skipWs();
        if (text[i] !== ":") throw new StrictJsonError("invalid-json", "Expected ':'");
        i += 1;
        const val = parseValue(depth + 1);
        obj.set(key, val);
        skipWs();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "}") {
          i += 1;
          return obj;
        }
        throw new StrictJsonError("invalid-json", "Expected ',' or '}'");
      }
    }
    if (ch === "[") {
      i += 1;
      const arr: SdkJsonValue[] = [];
      skipWs();
      if (text[i] === "]") {
        i += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue(depth + 1));
        skipWs();
        if (text[i] === ",") {
          i += 1;
          continue;
        }
        if (text[i] === "]") {
          i += 1;
          return arr;
        }
        throw new StrictJsonError("invalid-json", "Expected ',' or ']'");
      }
    }
    if (ch === '"') return parseString();
    if (ch === "t" && text.startsWith("true", i)) {
      i += 4;
      return true;
    }
    if (ch === "f" && text.startsWith("false", i)) {
      i += 5;
      return false;
    }
    if (ch === "n" && text.startsWith("null", i)) {
      i += 4;
      return null;
    }
    return parseNumber();
  }

  const root = parseValue(0);
  skipWs();
  if (i !== len) {
    throw new StrictJsonError("invalid-json", "Trailing content after JSON value");
  }
  return root;
}

function checkAsciiAndDepth(value: SdkJsonValue, depth: number, maxDepth: number): boolean {
  if (depth > maxDepth) return false;
  if (typeof value === "string") return isAsciiString(value);
  if (Array.isArray(value)) {
    return value.every((item) => checkAsciiAndDepth(item, depth + 1, maxDepth));
  }
  if (value instanceof Map) {
    for (const [k, v] of value.entries()) {
      if (!isAsciiString(k) || !checkAsciiAndDepth(v, depth + 1, maxDepth)) return false;
    }
    return true;
  }
  return true;
}

export function parseStrictSdkJsonBytes(
  bytes: Uint8Array,
  maxBytes: number = EXT_SDK_MAX_PACKAGE_BYTES,
): { readonly ok: true; readonly value: SdkJsonValue } | ExtSdkFailure {
  if (bytes.byteLength > maxBytes) {
    return { ok: false, reason: "size", detail: `payload exceeds ${maxBytes} bytes` };
  }
  if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { ok: false, reason: "invalid-json", detail: "UTF-8 BOM is not allowed" };
  }
  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    return { ok: false, reason: "invalid-utf8", detail: "payload is not valid UTF-8" };
  }
  let value: SdkJsonValue;
  try {
    value = parseStrictJsonText(text);
  } catch (err) {
    if (err instanceof StrictJsonError) {
      return { ok: false, reason: err.code, detail: err.message };
    }
    return { ok: false, reason: "invalid-json", detail: "failed to parse JSON" };
  }
  if (!checkAsciiAndDepth(value, 0, EXT_SDK_MAX_JSON_DEPTH)) {
    return {
      ok: false,
      reason: "depth-or-encoding-exceeded",
      detail: "payload exceeds depth limit or contains text outside printable ASCII",
    };
  }
  return { ok: true, value };
}
