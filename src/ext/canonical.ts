import { lstatSync, realpathSync } from "node:fs";
import { isAbsolute, join, relative, resolve } from "node:path";
import { checkNoSymlinkPath, readBoundedFileNoFollow } from "../collect-ci/storage.js";
import { JsonParseError, parseStrictJson, type JsonObject, type JsonValue } from "../json/parse.js";
import { sha256Hex } from "../replay-ci/checks.js";

export const MAX_EXT_JSON_BYTES = 1048576;
export const MAX_EXT_JSON_DEPTH = 32;

const utf8Encoder = new TextEncoder();
const utf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
export const PATH_ID_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+(?:\x2f[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
export const SEMVER_RE = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)$/;
export const SIMPLE_ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
export const LOCAL_LOCATOR_RE = /^local:[a-z0-9-]+$/;
export const DECIMAL_POS_RE = /^[1-9][0-9]{0,18}$/;
export const DECIMAL_NONNEG_RE = /^(?:0|[1-9][0-9]{0,18})$/;

export function isDigest(value: string): boolean {
  return value.length <= 128 && DIGEST_RE.test(value);
}

export function isPathId(value: string): boolean {
  return value.length <= 240 && PATH_ID_RE.test(value);
}

export function isSemver(value: string): boolean {
  return value.length <= 128 && SEMVER_RE.test(value);
}

export function isSimpleId(value: string): boolean {
  return value.length <= 128 && SIMPLE_ID_RE.test(value);
}

export function isLocalLocator(value: string): boolean {
  return value.length <= 128 && LOCAL_LOCATOR_RE.test(value);
}

export function isAsciiString(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    if (value.charCodeAt(i) > 0x7f) return false;
  }
  return true;
}

export function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function sha256Digest(bytes: Uint8Array): string {
  return `sha256:${sha256Hex(bytes)}`;
}

export type ParseExtResult =
  | { readonly ok: true; readonly value: JsonValue }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

function checkDepth(value: JsonValue, depth: number, maxDepth: number): boolean {
  if (depth > maxDepth) return false;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (!checkDepth(item, depth + 1, maxDepth)) return false;
    }
    return true;
  }
  if (value instanceof Map) {
    for (const [k, v] of value.entries()) {
      if (!isAsciiString(k) || !checkDepth(v, depth + 1, maxDepth)) return false;
    }
    return true;
  }
  if (typeof value === "string") {
    return isAsciiString(value);
  }
  return true;
}

function checkDepthOnly(value: JsonValue, depth: number, maxDepth: number): boolean {
  if (depth > maxDepth) return false;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (!checkDepthOnly(item, depth + 1, maxDepth)) return false;
    }
    return true;
  }
  if (value instanceof Map) {
    for (const v of value.values()) {
      if (!checkDepthOnly(v, depth + 1, maxDepth)) return false;
    }
    return true;
  }
  return true;
}

export interface ParseExtOptions {
  readonly maxBytes?: number;
  readonly maxDepth?: number;
  readonly asciiOnly?: boolean;
}

export function parseStrictExtJsonBytes(
  bytes: Uint8Array,
  options: ParseExtOptions = {},
): ParseExtResult {
  const maxBytes = options.maxBytes ?? MAX_EXT_JSON_BYTES;
  const maxDepth = options.maxDepth ?? MAX_EXT_JSON_DEPTH;
  const asciiOnly = options.asciiOnly ?? true;

  if (bytes.byteLength > maxBytes) {
    return { ok: false, reason: "size" };
  }
  // Reject UTF-8 BOM explicitly.
  if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    return { ok: false, reason: "invalid-json", detail: "UTF-8 BOM is not allowed" };
  }

  let text: string;
  try {
    text = utf8Decoder.decode(bytes);
  } catch {
    return { ok: false, reason: "invalid-utf8" };
  }

  let value: JsonValue;
  try {
    value = parseStrictJson(text);
  } catch (err) {
    const msg = err instanceof JsonParseError ? err.message : "Invalid JSON";
    if (msg.startsWith("Duplicate object key")) {
      return { ok: false, reason: "duplicate-key", detail: msg };
    }
    return { ok: false, reason: "invalid-json", detail: msg };
  }

  if (asciiOnly) {
    if (!checkDepth(value, 0, maxDepth)) {
      return { ok: false, reason: "depth-or-encoding-exceeded" };
    }
  } else if (!checkDepthOnly(value, 0, maxDepth)) {
    return { ok: false, reason: "depth-exceeded" };
  }

  return { ok: true, value };
}

/**
 * Serialize a plain data structure using the E-03 canonical profile:
 * compact JSON without BOM, whitespace, or trailing LF, with object keys sorted
 * recursively by ASCII code unit order. Non-ASCII strings/keys are rejected.
 */
export function canonicalJsonString(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new Error("Canonical JSON profile only permits non-negative safe integers");
    }
    return String(value);
  }
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new Error("Canonical JSON profile only permits non-negative integers");
    }
    return value.toString(10);
  }
  if (typeof value === "string") {
    if (!isAsciiString(value)) {
      throw new Error("Canonical JSON profile requires ASCII-only strings");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonString(item)).join(",")}]`;
  }
  if (value instanceof Map) {
    const keys = Array.from(value.keys()).sort(compareAscii);
    const parts: string[] = [];
    for (const k of keys) {
      if (typeof k !== "string" || !isAsciiString(k)) {
        throw new Error("Canonical JSON profile requires ASCII-only object keys");
      }
      parts.push(`${JSON.stringify(k)}:${canonicalJsonString(value.get(k))}`);
    }
    return `{${parts.join(",")}}`;
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareAscii);
    const parts: string[] = [];
    for (const k of keys) {
      if (!isAsciiString(k)) {
        throw new Error("Canonical JSON profile requires ASCII-only object keys");
      }
      const v = record[k];
      if (v === undefined) {
        throw new Error(`Undefined value for canonical JSON key: ${k}`);
      }
      parts.push(`${JSON.stringify(k)}:${canonicalJsonString(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  return utf8Encoder.encode(canonicalJsonString(value));
}

export function canonicalDigest(value: unknown): string {
  return sha256Digest(canonicalJsonBytes(value));
}

export function isPlainJsonObject(value: JsonValue): value is JsonObject {
  return value instanceof Map;
}

export function hasExactKeys(obj: JsonObject, keys: readonly string[]): boolean {
  if (obj.size !== keys.length) return false;
  for (const k of keys) {
    if (!obj.has(k)) return false;
  }
  return true;
}

export function expectStringField(obj: JsonObject, key: string): string | null {
  const v = obj.get(key);
  return typeof v === "string" ? v : null;
}

export function expectArrayField(obj: JsonObject, key: string): readonly JsonValue[] | null {
  const v = obj.get(key);
  return Array.isArray(v) ? v : null;
}

export function expectIntField(obj: JsonObject, key: string, min: bigint, max: bigint): number | null {
  const v = obj.get(key);
  if (typeof v !== "bigint") return null;
  if (v < min || v > max) return null;
  return Number(v);
}

/**
 * Check uniqueItems by canonical JSON representation.
 */
export function hasUniqueCanonicalItems(items: readonly unknown[]): boolean {
  const seen = new Set<string>();
  for (const item of items) {
    const key = canonicalJsonString(item);
    if (seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}

export type SafeReadResult =
  | { readonly ok: true; readonly bytes: Uint8Array }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

/**
 * Read a regular file strictly inside `rootDir` without following symlinks and
 * rejecting path traversal, backslashes, or absolute paths.
 */
export function readSafeRegularFile(
  rootDir: string,
  relPath: string,
  maxBytes: number = MAX_EXT_JSON_BYTES,
): SafeReadResult {
  if (relPath.length === 0 || isAbsolute(relPath) || relPath.includes("\\") || relPath.includes("\0")) {
    return { ok: false, reason: "invalid-path", detail: relPath };
  }
  const segments = relPath.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      return { ok: false, reason: "invalid-path", detail: relPath };
    }
  }

  const rootAbs = resolve(rootDir);
  const rootSym = checkNoSymlinkPath(rootAbs);
  if (!rootSym.ok) {
    return { ok: false, reason: "symlink-forbidden", detail: rootDir };
  }

  let rootReal: string;
  try {
    const rootStat = lstatSync(rootAbs);
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      return { ok: false, reason: "symlink-forbidden", detail: rootDir };
    }
    rootReal = realpathSync(rootAbs);
  } catch {
    return { ok: false, reason: "missing-bytes", detail: rootDir };
  }

  let current = rootAbs;
  for (const seg of segments) {
    current = join(current, seg);
    let st;
    try {
      st = lstatSync(current);
    } catch (err: unknown) {
      const code = (err as NodeJS.ErrnoException | null)?.code;
      if (code === "ENOENT") return { ok: false, reason: "missing-bytes", detail: relPath };
      return { ok: false, reason: "unreadable", detail: relPath };
    }
    if (st.isSymbolicLink()) {
      return { ok: false, reason: "symlink-forbidden", detail: relPath };
    }
  }

  const targetReal = realpathSync(current);
  const relCheck = relative(rootReal, targetReal);
  if (relCheck.startsWith("..") || isAbsolute(relCheck)) {
    return { ok: false, reason: "symlink-escape", detail: relPath };
  }

  const read = readBoundedFileNoFollow(current, maxBytes, "ext_file");
  if (!read.ok) {
    if (read.reason === "storage_symlink_forbidden") {
      return { ok: false, reason: "symlink-forbidden", detail: relPath };
    }
    if (read.reason.endsWith("_missing")) {
      return { ok: false, reason: "missing-bytes", detail: relPath };
    }
    if (read.reason.endsWith("_size_exceeded")) {
      return { ok: false, reason: "size", detail: relPath };
    }
    return { ok: false, reason: read.reason, detail: relPath };
  }
  return { ok: true, bytes: read.bytes };
}
