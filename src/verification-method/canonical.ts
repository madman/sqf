/**
 * Pure zero-I/O canonical JSON and SHA-256 helpers for the neutral
 * verification-method layer.
 *
 * Intentionally has zero dependencies on product adapters, Go parameters,
 * historical build formats, filesystem I/O, or rule IDs.
 */

import { createHash } from "node:crypto";

const utf8Encoder = new TextEncoder();

export const SHA256_DIGEST_RE = /^sha256:[0-9a-f]{64}$/;

export function compareAscii(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function sha256Prefixed(bytes: Uint8Array): string {
  const hex = createHash("sha256").update(bytes).digest("hex");
  return `sha256:${hex}`;
}

export function isSha256Digest(value: string): boolean {
  return SHA256_DIGEST_RE.test(value);
}

/**
 * Deterministic compact JSON serializer with recursively sorted object keys.
 * Rejects undefined, NaN, Infinity, and unsupported types.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value) || !Number.isSafeInteger(value)) {
      throw new Error("Canonical JSON only permits safe finite integers");
    }
    return String(value);
  }
  if (typeof value === "bigint") {
    return value.toString(10);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (value instanceof Map) {
    const entries = Array.from(value.entries())
      .map(([k, v]) => {
        if (typeof k !== "string") {
          throw new Error("Canonical JSON Map keys must be strings");
        }
        return [k, v] as const;
      })
      .sort(([a], [b]) => compareAscii(a, b));
    return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalJson(v)}`).join(",")}}`;
  }
  if (typeof value === "object") {
    const rec = value as Record<string, unknown>;
    const keys = Object.keys(rec).sort(compareAscii);
    const parts: string[] = [];
    for (const key of keys) {
      const v = rec[key];
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(v)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalJsonBytes(value: unknown): Uint8Array {
  return utf8Encoder.encode(canonicalJson(value));
}

export function canonicalDigest(value: unknown): string {
  return sha256Prefixed(canonicalJsonBytes(value));
}
