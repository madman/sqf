import { parseStrictJson, type JsonObject, type JsonValue } from "../json/parse.js";

const utf8DecoderNoBom = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

export class StrictFormatError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "StrictFormatError";
  }
}

export function hasUtf8Bom(bytes: Uint8Array): boolean {
  return bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf;
}

export function decodeStrictUtf8NoBom(bytes: Uint8Array, maxBytes: number): string {
  if (bytes.byteLength > maxBytes) {
    throw new StrictFormatError("Input exceeds maximum allowed byte length");
  }
  if (hasUtf8Bom(bytes)) {
    throw new StrictFormatError("UTF-8 BOM is not allowed");
  }
  try {
    return utf8DecoderNoBom.decode(bytes);
  } catch {
    throw new StrictFormatError("Invalid UTF-8 byte sequence");
  }
}

export function parseStrictJsonBytesNoBom(bytes: Uint8Array, maxBytes: number): JsonValue {
  const text = decodeStrictUtf8NoBom(bytes, maxBytes);
  try {
    return parseStrictJson(text);
  } catch {
    throw new StrictFormatError("Invalid strict JSON");
  }
}

/**
 * Strict JSON parser for JWT headers/payloads:
 * - rejects duplicate keys (including via \uXXXX escapes)
 * - rejects invalid control chars and malformed escapes
 * - allows negative/fractional numbers as raw strings so claim checks
 *   can distinguish token_time from token_format cleanly.
 */
export type JwtJsonValue =
  | null
  | boolean
  | string
  | { readonly __jwtNumber: true; readonly raw: string }
  | readonly JwtJsonValue[]
  | ReadonlyMap<string, JwtJsonValue>;

export function parseStrictJwtJson(text: string): JwtJsonValue {
  let pos = 0;
  const len = text.length;

  function skipWs(): void {
    while (pos < len) {
      const code = text.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    const start = pos;
    if (text.charCodeAt(pos) !== 0x22) {
      throw new StrictFormatError("Expected string");
    }
    pos += 1;
    while (pos < len) {
      const code = text.charCodeAt(pos);
      if (code === 0x22) {
        pos += 1;
        const raw = text.slice(start, pos);
        try {
          return JSON.parse(raw) as string;
        } catch {
          throw new StrictFormatError("Invalid JSON string");
        }
      }
      if (code < 0x20) {
        throw new StrictFormatError("Unescaped control character in string");
      }
      if (code === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new StrictFormatError("Unterminated escape");
        }
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          if (pos + 4 >= len) {
            throw new StrictFormatError("Incomplete unicode escape");
          }
          for (let i = 1; i <= 4; i += 1) {
            const hex = text.charCodeAt(pos + i);
            const isHex =
              (hex >= 0x30 && hex <= 0x39) ||
              (hex >= 0x41 && hex <= 0x46) ||
              (hex >= 0x61 && hex <= 0x66);
            if (!isHex) {
              throw new StrictFormatError("Invalid hex digit");
            }
          }
          pos += 5;
        } else if (
          esc === 0x22 ||
          esc === 0x5c ||
          esc === 0x2f ||
          esc === 0x62 ||
          esc === 0x66 ||
          esc === 0x6e ||
          esc === 0x72 ||
          esc === 0x74
        ) {
          pos += 1;
        } else {
          throw new StrictFormatError("Invalid escape sequence");
        }
      } else {
        pos += 1;
      }
    }
    throw new StrictFormatError("Unterminated string");
  }

  function parseNumber(): { readonly __jwtNumber: true; readonly raw: string } {
    const start = pos;
    if (text.charCodeAt(pos) === 0x2d) {
      pos += 1;
    }
    if (pos >= len) {
      throw new StrictFormatError("Invalid number");
    }
    if (text.charCodeAt(pos) === 0x30) {
      pos += 1;
    } else if (text.charCodeAt(pos) >= 0x31 && text.charCodeAt(pos) <= 0x39) {
      pos += 1;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    } else {
      throw new StrictFormatError("Invalid number");
    }
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      pos += 1;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictFormatError("Invalid fraction");
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }
    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      pos += 1;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictFormatError("Invalid exponent");
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }
    return { __jwtNumber: true, raw: text.slice(start, pos) };
  }

  function parseObject(): ReadonlyMap<string, JwtJsonValue> {
    pos += 1;
    skipWs();
    const map = new Map<string, JwtJsonValue>();
    if (pos < len && text.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return map;
    }
    while (true) {
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x22) {
        throw new StrictFormatError("Expected object key");
      }
      const key = parseString();
      if (map.has(key)) {
        throw new StrictFormatError("Duplicate object key");
      }
      skipWs();
      if (pos >= len || text.charCodeAt(pos) !== 0x3a) {
        throw new StrictFormatError("Expected colon");
      }
      pos += 1;
      skipWs();
      const val = parseValue();
      map.set(key, val);
      skipWs();
      if (pos >= len) {
        throw new StrictFormatError("Unterminated object");
      }
      const ch = text.charCodeAt(pos);
      if (ch === 0x7d) {
        pos += 1;
        return map;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new StrictFormatError("Expected comma or brace");
    }
  }

  function parseArray(): readonly JwtJsonValue[] {
    pos += 1;
    skipWs();
    const arr: JwtJsonValue[] = [];
    if (pos < len && text.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return arr;
    }
    while (true) {
      skipWs();
      arr.push(parseValue());
      skipWs();
      if (pos >= len) {
        throw new StrictFormatError("Unterminated array");
      }
      const ch = text.charCodeAt(pos);
      if (ch === 0x5d) {
        pos += 1;
        return arr;
      }
      if (ch === 0x2c) {
        pos += 1;
        continue;
      }
      throw new StrictFormatError("Expected comma or bracket");
    }
  }

  function parseLiteral(lit: string, value: null | boolean): null | boolean {
    if (text.startsWith(lit, pos)) {
      pos += lit.length;
      return value;
    }
    throw new StrictFormatError("Invalid literal");
  }

  function parseValue(): JwtJsonValue {
    skipWs();
    if (pos >= len) {
      throw new StrictFormatError("Unexpected end of JSON");
    }
    const ch = text.charCodeAt(pos);
    if (ch === 0x7b) return parseObject();
    if (ch === 0x5b) return parseArray();
    if (ch === 0x22) return parseString();
    if (ch === 0x74) return parseLiteral("true", true);
    if (ch === 0x66) return parseLiteral("false", false);
    if (ch === 0x6e) return parseLiteral("null", null);
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) return parseNumber();
    throw new StrictFormatError("Unexpected token");
  }

  const root = parseValue();
  skipWs();
  if (pos !== len) {
    throw new StrictFormatError("Trailing content");
  }
  return root;
}

export function asObject(value: JsonValue): JsonObject | null {
  return value instanceof Map ? value : null;
}

export function requireExactKeys(obj: JsonObject, expectedKeys: readonly string[]): boolean {
  if (obj.size !== expectedKeys.length) {
    return false;
  }
  for (const key of expectedKeys) {
    if (!obj.has(key)) {
      return false;
    }
  }
  return true;
}

export function asNonEmptyString(value: JsonValue | undefined): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

const POSITIVE_DECIMAL_RE = /^[1-9][0-9]*$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const SHA1_HEX_RE = /^[0-9a-f]{40}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;

export function isPositiveDecimalString(value: unknown): value is string {
  return typeof value === "string" && POSITIVE_DECIMAL_RE.test(value);
}

export function isSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX_RE.test(value);
}

export function isSha1Hex(value: unknown): value is string {
  return typeof value === "string" && SHA1_HEX_RE.test(value);
}

/** Syntax only. The receiver must also enforce the repository binding. */
export function isWorkflowOid(value: unknown): value is string {
  return isSha1Hex(value) || isSha256Hex(value);
}

export function isValidChallenge(value: unknown): value is string {
  if (typeof value !== "string" || value.length !== 43 || !BASE64URL_RE.test(value)) {
    return false;
  }
  const decoded = Buffer.from(value, "base64url");
  if (decoded.byteLength !== 32) {
    return false;
  }
  return decoded.toString("base64url") === value;
}

export function isSafeUnixSeconds(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

export function parseJwtIntegerSeconds(value: JwtJsonValue | undefined): number | null {
  if (value === undefined || value === null || typeof value !== "object" || !("__jwtNumber" in value)) {
    return null;
  }
  if (!/^(?:0|[1-9][0-9]*)$/.test(value.raw)) {
    return null;
  }
  const n = Number(value.raw);
  if (!Number.isSafeInteger(n) || String(n) !== value.raw) {
    return null;
  }
  return n;
}

export function isBase64UrlSegment(segment: string): boolean {
  return segment.length > 0 && BASE64URL_RE.test(segment);
}
