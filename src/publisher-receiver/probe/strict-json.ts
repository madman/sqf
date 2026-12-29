const DECIMAL_ID_RE = /^[1-9][0-9]*$/;

export class StrictJsonError extends Error {
  readonly code: "STOP_INVALID" | "STOP_DUPLICATE_KEY";

  constructor(code: "STOP_INVALID" | "STOP_DUPLICATE_KEY", message: string) {
    super(message);
    this.name = "StrictJsonError";
    this.code = code;
  }
}

/**
 * Pure strict JSON parser that preserves integer tokens as canonical decimal
 * strings before any conversion to JS Number, and rejects duplicate object keys
 * (including via \uXXXX escapes) and non-finite literals.
 */
export function parseStrictDecimalJson(text: string): unknown {
  if (typeof text !== "string") {
    throw new StrictJsonError("STOP_INVALID", "JSON input must be a string");
  }
  let pos = 0;
  const len = text.length;

  function skipWs(): void {
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseString(): string {
    if (text.charCodeAt(pos) !== 0x22) {
      throw new StrictJsonError("STOP_INVALID", "Expected string");
    }
    const start = pos;
    pos += 1;
    while (pos < len) {
      const c = text.charCodeAt(pos);
      if (c === 0x22) {
        pos += 1;
        return JSON.parse(text.slice(start, pos)) as string;
      }
      if (c < 0x20) {
        throw new StrictJsonError("STOP_INVALID", "Unescaped control character");
      }
      if (c === 0x5c) {
        pos += 1;
        if (pos >= len) {
          throw new StrictJsonError("STOP_INVALID", "Unterminated escape");
        }
        const esc = text.charCodeAt(pos);
        if (esc === 0x75) {
          if (pos + 4 >= len) {
            throw new StrictJsonError("STOP_INVALID", "Incomplete unicode escape");
          }
          for (let i = 1; i <= 4; i += 1) {
            const h = text.charCodeAt(pos + i);
            const ok =
              (h >= 0x30 && h <= 0x39) ||
              (h >= 0x41 && h <= 0x46) ||
              (h >= 0x61 && h <= 0x66);
            if (!ok) {
              throw new StrictJsonError("STOP_INVALID", "Invalid unicode escape");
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
          throw new StrictJsonError("STOP_INVALID", "Invalid escape sequence");
        }
      } else {
        pos += 1;
      }
    }
    throw new StrictJsonError("STOP_INVALID", "Unterminated string");
  }

  function parseNumber(): string | number {
    const start = pos;
    let isFloat = false;
    if (text.charCodeAt(pos) === 0x2d) {
      pos += 1;
    }
    if (pos >= len) {
      throw new StrictJsonError("STOP_INVALID", "Incomplete number");
    }
    if (text.charCodeAt(pos) === 0x30) {
      pos += 1;
    } else if (text.charCodeAt(pos) >= 0x31 && text.charCodeAt(pos) <= 0x39) {
      pos += 1;
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    } else {
      throw new StrictJsonError("STOP_INVALID", "Invalid number");
    }
    if (pos < len && text.charCodeAt(pos) === 0x2e) {
      isFloat = true;
      pos += 1;
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError("STOP_INVALID", "Invalid fraction");
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }
    if (pos < len && (text.charCodeAt(pos) === 0x65 || text.charCodeAt(pos) === 0x45)) {
      isFloat = true;
      pos += 1;
      if (pos < len && (text.charCodeAt(pos) === 0x2b || text.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      if (pos >= len || text.charCodeAt(pos) < 0x30 || text.charCodeAt(pos) > 0x39) {
        throw new StrictJsonError("STOP_INVALID", "Invalid exponent");
      }
      while (pos < len && text.charCodeAt(pos) >= 0x30 && text.charCodeAt(pos) <= 0x39) {
        pos += 1;
      }
    }
    const raw = text.slice(start, pos);
    if (isFloat) {
      const n = Number(raw);
      if (!Number.isFinite(n)) {
        throw new StrictJsonError("STOP_INVALID", "Non-finite number");
      }
      return n;
    }
    return raw;
  }

  function parseValue(): unknown {
    skipWs();
    if (pos >= len) {
      throw new StrictJsonError("STOP_INVALID", "Unexpected end of JSON");
    }
    const c = text.charCodeAt(pos);
    if (c === 0x7b) {
      pos += 1;
      const obj = Object.create(null) as Record<string, unknown>;
      const seen = new Set<string>();
      skipWs();
      if (text.charCodeAt(pos) === 0x7d) {
        pos += 1;
        return obj;
      }
      while (true) {
        skipWs();
        const key = parseString();
        if (seen.has(key)) {
          throw new StrictJsonError("STOP_DUPLICATE_KEY", `Duplicate key: ${key}`);
        }
        seen.add(key);
        skipWs();
        if (text.charCodeAt(pos) !== 0x3a) {
          throw new StrictJsonError("STOP_INVALID", "Expected ':'");
        }
        pos += 1;
        obj[key] = parseValue();
        skipWs();
        const next = text.charCodeAt(pos);
        if (next === 0x2c) {
          pos += 1;
          continue;
        }
        if (next === 0x7d) {
          pos += 1;
          return obj;
        }
        throw new StrictJsonError("STOP_INVALID", "Expected ',' or '}'");
      }
    }
    if (c === 0x5b) {
      pos += 1;
      const arr: unknown[] = [];
      skipWs();
      if (text.charCodeAt(pos) === 0x5d) {
        pos += 1;
        return arr;
      }
      while (true) {
        arr.push(parseValue());
        skipWs();
        const next = text.charCodeAt(pos);
        if (next === 0x2c) {
          pos += 1;
          continue;
        }
        if (next === 0x5d) {
          pos += 1;
          return arr;
        }
        throw new StrictJsonError("STOP_INVALID", "Expected ',' or ']'");
      }
    }
    if (c === 0x22) return parseString();
    if (c === 0x2d || (c >= 0x30 && c <= 0x39)) return parseNumber();
    if (text.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (text.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (text.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    throw new StrictJsonError("STOP_INVALID", "Unexpected token");
  }

  const value = parseValue();
  skipWs();
  if (pos !== len) {
    throw new StrictJsonError("STOP_INVALID", "Trailing characters");
  }
  return value;
}

export type CanonicalIdResult =
  | { readonly ok: true; readonly value: string }
  | { readonly ok: false; readonly reason: "STOP_ID" | "STOP_PRECISION" };

export function normalizeCanonicalId(value: unknown): CanonicalIdResult {
  if (typeof value === "string") {
    if (!DECIMAL_ID_RE.test(value)) {
      return { ok: false, reason: "STOP_ID" };
    }
    return { ok: true, value };
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value <= 0) {
      return { ok: false, reason: "STOP_PRECISION" };
    }
    return { ok: true, value: String(value) };
  }
  return { ok: false, reason: "STOP_ID" };
}
